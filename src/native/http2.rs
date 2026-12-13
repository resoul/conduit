//! Minimal server-side HTTP/2 (RFC 9113) prior-knowledge (`h2c`) transport for gRPC.
//!
//! Decoupled from VM execution via `trait H2CallHandler`. Uses bounded queues,
//! per-stream and connection flow-control windows, two-phase `GOAWAY` shutdown,
//! and strict DoS protections (rapid reset CVE-2023-44487, `CONTINUATION` flood,
//! HPACK bomb, `SETTINGS`/`PING` flood, empty `DATA`, zero `WINDOW_UPDATE`, Slowloris).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::native::hpack::{
    self, DEFAULT_MAX_HEADER_LIST_SIZE, DEFAULT_MAX_HEADERS, DEFAULT_TABLE_SIZE, Header,
    HpackDecoder, HpackErrorKind,
};

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const DATA: u8 = 0x0;
pub const HEADERS: u8 = 0x1;
pub const PRIORITY: u8 = 0x2;
pub const RST_STREAM: u8 = 0x3;
pub const SETTINGS: u8 = 0x4;
pub const PUSH_PROMISE: u8 = 0x5;
pub const PING: u8 = 0x6;
pub const GOAWAY: u8 = 0x7;
pub const WINDOW_UPDATE: u8 = 0x8;
pub const CONTINUATION: u8 = 0x9;

pub const END_STREAM: u8 = 0x1;
pub const ACK: u8 = 0x1;
pub const END_HEADERS: u8 = 0x4;
pub const PADDED: u8 = 0x8;
pub const PRIORITY_FLAG: u8 = 0x20;

pub const NO_ERROR: u32 = 0x0;
pub const PROTOCOL_ERROR: u32 = 0x1;
pub const INTERNAL_ERROR: u32 = 0x2;
pub const FLOW_CONTROL_ERROR: u32 = 0x3;
pub const STREAM_CLOSED: u32 = 0x5;
pub const FRAME_SIZE_ERROR: u32 = 0x6;
pub const REFUSED_STREAM: u32 = 0x7;
pub const CANCEL: u32 = 0x8;
pub const COMPRESSION_ERROR: u32 = 0x9;
pub const ENHANCE_YOUR_CALM: u32 = 0xb;

pub const SETTING_HEADER_TABLE_SIZE: u16 = 0x1;
pub const SETTING_ENABLE_PUSH: u16 = 0x2;
pub const SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x3;
pub const SETTING_INITIAL_WINDOW_SIZE: u16 = 0x4;
pub const SETTING_MAX_FRAME_SIZE: u16 = 0x5;
pub const SETTING_MAX_HEADER_LIST_SIZE: u16 = 0x6;

pub const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
pub const MAX_ALLOWED_FRAME_SIZE: usize = 16_777_215;
pub const MAX_CONCURRENT_STREAMS: usize = 64;
pub const STREAM_WINDOW: i64 = 256 * 1024;
pub const CONNECTION_WINDOW: i64 = 1024 * 1024;
pub const DEFAULT_WINDOW: i64 = 65_535;
pub const MAX_WINDOW: i64 = 0x7fff_ffff;
pub const DEFAULT_MAX_HEADER_BLOCK: usize = 16 * 1024;
pub const DEFAULT_MAX_CONTINUATIONS: usize = 8;
pub const DEFAULT_MAX_EMPTY_DATA_FRAMES: usize = 8;
pub const DEFAULT_MAX_RESETS_IN_WINDOW: usize = 50;
pub const DEFAULT_MAX_RESETS_ZERO_COMPLETED: usize = 20;
pub const DEFAULT_MAX_CONTROL_FRAMES_PER_SEC: usize = 50;
pub const DEFAULT_OUT_QUEUE_CAP: usize = 256;
pub const DEFAULT_INBOUND_CHUNKS_CAP: usize = 1024;

#[derive(Debug, Clone)]
pub struct H2Config {
    pub max_frame_size: usize,
    pub max_concurrent_streams: usize,
    pub max_header_list_size: usize,
    pub max_header_block_size: usize,
    pub max_headers: usize,
    pub max_continuations: usize,
    pub max_empty_data_frames: usize,
    pub max_resets_per_window: usize,
    pub max_resets_zero_completed: usize,
    pub reset_window: Duration,
    pub max_control_frames_per_sec: usize,
    pub out_queue_cap: usize,
    pub idle_timeout: Duration,
    pub write_timeout: Duration,
    pub stop_grace: Duration,
}

impl Default for H2Config {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_concurrent_streams: MAX_CONCURRENT_STREAMS,
            max_header_list_size: DEFAULT_MAX_HEADER_LIST_SIZE,
            max_header_block_size: DEFAULT_MAX_HEADER_BLOCK,
            max_headers: DEFAULT_MAX_HEADERS,
            max_continuations: DEFAULT_MAX_CONTINUATIONS,
            max_empty_data_frames: DEFAULT_MAX_EMPTY_DATA_FRAMES,
            max_resets_per_window: DEFAULT_MAX_RESETS_IN_WINDOW,
            max_resets_zero_completed: DEFAULT_MAX_RESETS_ZERO_COMPLETED,
            reset_window: Duration::from_secs(10),
            max_control_frames_per_sec: DEFAULT_MAX_CONTROL_FRAMES_PER_SEC,
            out_queue_cap: DEFAULT_OUT_QUEUE_CAP,
            idle_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(30),
            stop_grace: Duration::from_secs(5),
        }
    }
}

pub trait H2CallHandler: Send + Sync + 'static {
    /// Accepts an incoming HTTP/2 request stream for execution.
    /// Returning `false` refuses the stream with `REFUSED_STREAM` before body processing.
    fn dispatch(&self, call: H2Call) -> bool;
}

pub struct H2Call {
    pub stream_id: u32,
    pub headers: Vec<Header>,
    pub body: H2Body,
    pub response: H2Response,
    pub reset: Arc<AtomicBool>,
    pub shutdown: Arc<AtomicBool>,
    pub peer: String,
}

impl H2Call {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BodyEvent {
    Data(Vec<u8>),
    End,
    Timeout,
    Reset,
}

enum BodyItem {
    Data(Vec<u8>),
    End,
}

pub struct H2Body {
    receiver: Receiver<BodyItem>,
    conn: Arc<H2Conn>,
    id: u32,
    reset: Arc<AtomicBool>,
    remote_eof: Arc<AtomicBool>,
    ended: bool,
}

impl H2Body {
    pub fn read(&mut self, wait: Duration) -> BodyEvent {
        if self.ended {
            return BodyEvent::End;
        }
        match self.receiver.recv_timeout(wait) {
            Ok(BodyItem::Data(chunk)) => {
                self.conn.consumed(self.id, chunk.len());
                BodyEvent::Data(chunk)
            }
            Ok(BodyItem::End) => {
                self.ended = true;
                BodyEvent::End
            }
            Err(RecvTimeoutError::Timeout) => {
                if self.reset.load(Ordering::Acquire) {
                    BodyEvent::Reset
                } else {
                    BodyEvent::Timeout
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                if self.remote_eof.load(Ordering::Acquire) && !self.reset.load(Ordering::Acquire) {
                    self.ended = true;
                    BodyEvent::End
                } else {
                    BodyEvent::Reset
                }
            }
        }
    }

    pub fn ack_consumed(&self, len: usize) {
        self.conn.consumed(self.id, len);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancelled;

#[derive(Clone)]
pub struct H2Response {
    conn: Arc<H2Conn>,
    id: u32,
    reset: Arc<AtomicBool>,
}

impl H2Response {
    fn check(&self) -> Result<(), Cancelled> {
        if self.reset.load(Ordering::Acquire) || self.conn.is_closed() {
            Err(Cancelled)
        } else {
            Ok(())
        }
    }

    pub fn send_headers(&self, headers: &[(&str, &str)], end_stream: bool) -> Result<(), Cancelled> {
        let block = hpack::encode(headers);
        self.send_preencoded_headers(&block, end_stream)
    }

    pub fn send_preencoded_headers(&self, block: &[u8], end_stream: bool) -> Result<(), Cancelled> {
        self.check()?;
        let max = self.conn.peer_max_frame();
        self.conn.push_blocking(
            header_frames(self.id, block, end_stream, max),
            &self.reset,
            None,
        )?;
        if end_stream {
            self.conn.local_closed(self.id);
        }
        Ok(())
    }

    pub fn send_trailers(&self, trailers: &[(&str, &str)]) -> Result<(), Cancelled> {
        self.send_headers(trailers, true)
    }

    pub fn send_preencoded_trailers(&self, block: &[u8]) -> Result<(), Cancelled> {
        self.send_preencoded_headers(block, true)
    }

    /// Attempts to coalesce HEADERS + 5-byte gRPC framed payload + trailing HEADERS into a single
    /// HTTP/2 write when the frame fits `peer_max_frame` and flow-control windows, falling back
    /// to standard chunked DATA streaming otherwise. Returns `Err(headers_sent)`.
    pub fn send_preencoded_unary_grpc(
        &self,
        initial_headers_block: &[u8],
        payload: &[u8],
        trailers_block: &[u8],
        deadline: Option<Instant>,
    ) -> Result<(), bool> {
        self.check().map_err(|_| false)?;
        let framed_len = 5usize.saturating_add(payload.len());
        let coalesced = self
            .conn
            .try_coalesced_unary_grpc(
                self.id,
                &self.reset,
                initial_headers_block,
                payload,
                trailers_block,
                framed_len,
                deadline,
            )
            .map_err(|_| false)?;
        if coalesced {
            return Ok(());
        }
        self.send_preencoded_headers(initial_headers_block, false)
            .map_err(|_| false)?;
        let mut framed = Vec::with_capacity(framed_len);
        framed.push(0);
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(payload);
        self.send_data_with_deadline(&framed, deadline)
            .map_err(|_| true)?;
        self.send_preencoded_trailers(trailers_block)
            .map_err(|_| true)
    }

    pub fn send_data(&self, data: &[u8]) -> Result<(), Cancelled> {
        self.send_data_with_deadline(data, None)
    }

    pub fn send_data_with_deadline(
        &self,
        data: &[u8],
        deadline: Option<Instant>,
    ) -> Result<(), Cancelled> {
        let mut offset = 0;
        while offset < data.len() {
            let take = self.conn.enqueue_data(self.id, &self.reset, &data[offset..], deadline)?;
            offset += take;
        }
        Ok(())
    }

    pub fn finish(&self) {
        self.conn.abandon(self.id);
    }

    pub fn reset(&self, code: u32) {
        let _ = self.conn.reset_stream(self.id, code);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
}

pub fn frame_bytes(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags]);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn header_frames(stream: u32, block: &[u8], end_stream: bool, max_frame: usize) -> Vec<u8> {
    let max_frame = max_frame.max(1);
    if block.is_empty() {
        let flags = END_HEADERS | if end_stream { END_STREAM } else { 0 };
        return frame_bytes(HEADERS, flags, stream, &[]);
    }
    let mut out = Vec::with_capacity(block.len() + 18);
    let total_chunks = block.len().div_ceil(max_frame);
    for (index, chunk) in block.chunks(max_frame).enumerate() {
        let last = index + 1 == total_chunks;
        let mut flags = if last { END_HEADERS } else { 0 };
        if index == 0 {
            if end_stream {
                flags |= END_STREAM;
            }
            out.extend_from_slice(&frame_bytes(HEADERS, flags, stream, chunk));
        } else {
            out.extend_from_slice(&frame_bytes(CONTINUATION, flags, stream, chunk));
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnError {
    pub code: u32,
    pub message: String,
    pub broken: bool,
}

impl ConnError {
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            broken: false,
        }
    }

    pub fn protocol(message: impl Into<String>) -> Self {
        Self::new(PROTOCOL_ERROR, message)
    }

    pub fn broken(err: io::Error) -> Self {
        Self {
            code: INTERNAL_ERROR,
            message: err.to_string(),
            broken: true,
        }
    }
}

pub enum FramePoll {
    Frame(Frame),
    Idle,
    Eof,
}

pub struct FrameReader {
    buf: Vec<u8>,
    need_preface: bool,
    max_frame_size: usize,
}

impl FrameReader {
    pub fn new(need_preface: bool, initial_bytes: Vec<u8>, max_frame_size: usize) -> Self {
        Self {
            buf: initial_bytes,
            need_preface,
            max_frame_size,
        }
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    pub fn poll(&mut self, socket: &mut TcpStream) -> Result<FramePoll, ConnError> {
        loop {
            if let Some(frame) = self.try_parse()? {
                return Ok(FramePoll::Frame(frame));
            }
            let mut chunk = [0u8; 16 * 1024];
            match socket.read(&mut chunk) {
                Ok(0) => return Ok(FramePoll::Eof),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(FramePoll::Idle);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(ConnError::broken(e)),
            }
        }
    }

    pub fn try_parse(&mut self) -> Result<Option<Frame>, ConnError> {
        if self.need_preface {
            let have = self.buf.len().min(PREFACE.len());
            if self.buf[..have] != PREFACE[..have] {
                return Err(ConnError::protocol("invalid HTTP/2 connection preface"));
            }
            if self.buf.len() < PREFACE.len() {
                return Ok(None);
            }
            self.buf.drain(..PREFACE.len());
            self.need_preface = false;
        }
        if self.buf.len() < 9 {
            return Ok(None);
        }
        let len = (usize::from(self.buf[0]) << 16)
            | (usize::from(self.buf[1]) << 8)
            | usize::from(self.buf[2]);
        if len > self.max_frame_size {
            return Err(ConnError::new(
                FRAME_SIZE_ERROR,
                format!(
                    "frame length {} exceeds max {}",
                    len, self.max_frame_size
                ),
            ));
        }
        if self.buf.len() < 9 + len {
            return Ok(None);
        }
        let stream =
            u32::from_be_bytes([self.buf[5], self.buf[6], self.buf[7], self.buf[8]]) & 0x7fff_ffff;
        let frame = Frame {
            kind: self.buf[3],
            flags: self.buf[4],
            stream,
            payload: self.buf[9..9 + len].to_vec(),
        };
        self.buf.drain(..9 + len);
        Ok(Some(frame))
    }
}

enum Out {
    Bytes(Vec<u8>),
    Close,
}

struct StreamState {
    send_window: i64,
    recv_window: i64,
    pending_credit: i64,
    remote_closed: bool,
    remote_eof: Arc<AtomicBool>,
    empty_data_count: usize,
    inbound: Option<SyncSender<BodyItem>>,
    reset: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
}

struct H2State {
    send_window: i64,
    initial_send_window: i64,
    peer_max_frame: usize,
    streams: HashMap<u32, StreamState>,
    closed: bool,
    completed_streams: usize,
    // Non-accumulating allowance for one bandwidth-probe PING per 16 KiB of DATA.
    data_since_ping: usize,
    retry_credit: bool,
    data_waiting: bool,
}

pub(crate) struct H2Conn {
    state: Mutex<H2State>,
    cond: Condvar,
    out: SyncSender<Out>,
    closed_atomic: AtomicBool,
}

impl H2Conn {
    fn new(out: SyncSender<Out>, peer_max_frame: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(H2State {
                send_window: DEFAULT_WINDOW,
                initial_send_window: DEFAULT_WINDOW,
                peer_max_frame,
                streams: HashMap::new(),
                closed: false,
                completed_streams: 0,
                data_since_ping: 0,
                retry_credit: false,
                data_waiting: false,
            }),
            cond: Condvar::new(),
            out,
            closed_atomic: AtomicBool::new(false),
        })
    }

    fn is_closed(&self) -> bool {
        self.closed_atomic.load(Ordering::Acquire)
    }

    fn peer_max_frame(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peer_max_frame
    }

    fn push_control(&self, bytes: Vec<u8>) -> Result<(), ConnError> {
        match self.out.try_send(Out::Bytes(bytes)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(ConnError::new(
                ENHANCE_YOUR_CALM,
                "outgoing frame queue saturated",
            )),
            Err(TrySendError::Disconnected(_)) => {
                self.close();
                Err(ConnError {
                    code: INTERNAL_ERROR,
                    message: "writer closed".to_string(),
                    broken: true,
                })
            }
        }
    }

    fn push_frame_control(
        &self,
        kind: u8,
        flags: u8,
        stream: u32,
        payload: &[u8],
    ) -> Result<(), ConnError> {
        self.push_control(frame_bytes(kind, flags, stream, payload))
    }

    fn push_blocking(
        &self,
        mut bytes: Vec<u8>,
        reset: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<(), Cancelled> {
        loop {
            if reset.load(Ordering::Acquire)
                || self.is_closed()
                || deadline.is_some_and(|dl| Instant::now() >= dl)
            {
                return Err(Cancelled);
            }
            match self.out.try_send(Out::Bytes(bytes)) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Full(Out::Bytes(returned))) => {
                    bytes = returned;
                    let wait = match deadline {
                        Some(dl) => {
                            let rem = dl.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                return Err(Cancelled);
                            }
                            rem.min(Duration::from_millis(5))
                        }
                        None => Duration::from_millis(5),
                    };
                    thread::sleep(wait);
                }
                Err(TrySendError::Full(Out::Close)) => return Err(Cancelled),
                Err(TrySendError::Disconnected(_)) => return Err(Cancelled),
            }
        }
    }

    fn close(&self) {
        self.closed_atomic.store(true, Ordering::Release);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        for stream in state.streams.values_mut() {
            stream.reset.store(true, Ordering::Release);
            stream.inbound = None;
        }
        self.cond.notify_all();
    }

    fn cancel_all(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for (&id, stream) in state.streams.iter_mut() {
            stream.reset.store(true, Ordering::Release);
            stream.inbound = None;
            let _ = self.out.try_send(Out::Bytes(frame_bytes(
                RST_STREAM,
                0,
                id,
                &CANCEL.to_be_bytes(),
            )));
        }
        state.streams.clear();
        self.cond.notify_all();
    }

    fn announce_shutdown(&self) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for stream in state.streams.values() {
            stream.shutdown.store(true, Ordering::Release);
        }
    }

    fn open_streams(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .streams
            .len()
    }

    fn completed_streams(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .completed_streams
    }

    fn enqueue_data(
        &self,
        id: u32,
        reset: &AtomicBool,
        data: &[u8],
        deadline: Option<Instant>,
    ) -> Result<usize, Cancelled> {
        let mut pending = None;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if state.closed
                || reset.load(Ordering::Acquire)
                || deadline.is_some_and(|dl| Instant::now() >= dl)
            {
                return Err(Cancelled);
            }
            let conn_win = state.send_window;
            let max_frame = state.peer_max_frame;
            let Some(stream) = state.streams.get_mut(&id) else {
                return Err(Cancelled);
            };
            let available = conn_win.min(stream.send_window);
            if available > 0 {
                let take = data.len().min(max_frame).min(available as usize);
                // Commit both windows only once the writer owns the DATA frame.
                let frame = pending.take().filter(|bytes: &Vec<u8>| bytes.len() == 9 + take)
                    .unwrap_or_else(|| frame_bytes(DATA, 0, id, &data[..take]));
                match self.out.try_send(Out::Bytes(frame)) {
                    Ok(()) => {
                        stream.send_window -= take as i64;
                        state.send_window -= take as i64;
                        state.data_since_ping = state.data_since_ping.saturating_add(take);
                        return Ok(take);
                    }
                    Err(TrySendError::Full(Out::Bytes(frame))) => {
                        pending = Some(frame);
                        state.data_waiting = true;
                    }
                    Err(_) => return Err(Cancelled),
                }
            }
            let wait = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(Cancelled);
                    }
                    rem.min(Duration::from_millis(50))
                }
                None => Duration::from_millis(50),
            };
            state = self
                .cond
                .wait_timeout(state, wait)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_coalesced_unary_grpc(
        &self,
        id: u32,
        reset: &AtomicBool,
        init_block: &[u8],
        payload: &[u8],
        trailers_block: &[u8],
        framed_len: usize,
        deadline: Option<Instant>,
    ) -> Result<bool, Cancelled> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed
            || reset.load(Ordering::Acquire)
            || deadline.is_some_and(|dl| Instant::now() >= dl)
        {
            return Err(Cancelled);
        }
        let max_frame = state.peer_max_frame;
        if framed_len > max_frame
            || init_block.len() > max_frame
            || trailers_block.len() > max_frame
        {
            return Ok(false);
        }
        let conn_win = state.send_window;
        let Some(stream) = state.streams.get_mut(&id) else {
            return Err(Cancelled);
        };
        let available = conn_win.min(stream.send_window);
        if (framed_len as i64) > available {
            return Ok(false);
        }

        let total_len = 9 + init_block.len() + 9 + framed_len + 9 + trailers_block.len();
        let mut combined = Vec::with_capacity(total_len);
        push_frame_into(&mut combined, HEADERS, END_HEADERS, id, init_block);
        let len_u32 = framed_len as u32;
        combined.push((len_u32 >> 16) as u8);
        combined.push((len_u32 >> 8) as u8);
        combined.push(len_u32 as u8);
        combined.push(DATA);
        combined.push(0);
        combined.extend_from_slice(&(id & 0x7fff_ffff).to_be_bytes());
        combined.push(0);
        combined.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        combined.extend_from_slice(payload);
        push_frame_into(
            &mut combined,
            HEADERS,
            END_STREAM | END_HEADERS,
            id,
            trailers_block,
        );

        match self.out.try_send(Out::Bytes(combined)) {
            Ok(()) => {
                stream.send_window -= framed_len as i64;
                state.send_window -= framed_len as i64;
                state.data_since_ping = state.data_since_ping.saturating_add(framed_len);
                if let Some(removed) = state.streams.remove(&id) {
                    state.completed_streams = state.completed_streams.saturating_add(1);
                    if !removed.remote_closed {
                        let _ = self.out.try_send(Out::Bytes(frame_bytes(
                            RST_STREAM,
                            0,
                            id,
                            &NO_ERROR.to_be_bytes(),
                        )));
                    }
                }
                self.cond.notify_all();
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    fn consumed(&self, id: u32, n: usize) {
        if n == 0 {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(stream) = state.streams.get_mut(&id) else {
            return;
        };
        if stream.remote_closed {
            return;
        }
        stream.pending_credit += n as i64;
        if !self.flush_credit(id, stream) {
            state.retry_credit = true;
        }
    }

    // Only advertise credit locally once the peer's update is queued.
    fn flush_credit(&self, id: u32, stream: &mut StreamState) -> bool {
        if stream.remote_closed || stream.pending_credit < STREAM_WINDOW / 4 {
            return true;
        }
        let credit = stream.pending_credit;
        let update = frame_bytes(WINDOW_UPDATE, 0, id, &(credit as u32).to_be_bytes());
        if self.out.try_send(Out::Bytes(update)).is_err() {
            return false;
        }
        stream.pending_credit = 0;
        stream.recv_window += credit;
        true
    }

    fn writer_dequeued(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.retry_credit && !state.closed {
            state.retry_credit = state.streams.iter_mut()
                .any(|(&id, stream)| !self.flush_credit(id, stream));
        }
        if state.data_waiting {
            state.data_waiting = false;
            self.cond.notify_all();
        }
    }

    fn local_closed(&self, id: u32) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(stream) = state.streams.remove(&id) {
            state.completed_streams = state.completed_streams.saturating_add(1);
            if !stream.remote_closed {
                let _ = self.out.try_send(Out::Bytes(frame_bytes(
                    RST_STREAM,
                    0,
                    id,
                    &NO_ERROR.to_be_bytes(),
                )));
            }
        }
        self.cond.notify_all();
    }

    fn abandon(&self, id: u32) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(stream) = state.streams.remove(&id) {
            stream.reset.store(true, Ordering::Release);
            let _ = self.out.try_send(Out::Bytes(frame_bytes(
                RST_STREAM,
                0,
                id,
                &INTERNAL_ERROR.to_be_bytes(),
            )));
        }
        self.cond.notify_all();
    }

    fn reset_stream(&self, id: u32, code: u32) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let existed = match state.streams.remove(&id) {
            Some(stream) => {
                stream.reset.store(true, Ordering::Release);
                let _ = self.out.try_send(Out::Bytes(frame_bytes(
                    RST_STREAM,
                    0,
                    id,
                    &code.to_be_bytes(),
                )));
                true
            }
            None => false,
        };
        self.cond.notify_all();
        existed
    }

    fn reset_by_peer(&self, id: u32) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(stream) = state.streams.remove(&id) {
            stream.reset.store(true, Ordering::Release);
        }
        self.cond.notify_all();
    }
}

fn push_frame_into(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

fn writer_loop(mut socket: TcpStream, queue: Receiver<Out>, conn: Arc<H2Conn>) {
    let mut batch = Vec::with_capacity(64 * 1024);
    while let Ok(item) = queue.recv() {
        match item {
            Out::Bytes(bytes) => {
                conn.writer_dequeued();
                let mut close_after = false;
                if let Ok(next) = queue.try_recv() {
                    batch.clear();
                    batch.extend_from_slice(&bytes);
                    match next {
                        Out::Bytes(more) => {
                            conn.writer_dequeued();
                            batch.extend_from_slice(&more);
                            while batch.len() < 64 * 1024 {
                                match queue.try_recv() {
                                    Ok(Out::Bytes(extra)) => {
                                        conn.writer_dequeued();
                                        batch.extend_from_slice(&extra);
                                    }
                                    Ok(Out::Close) => {
                                        close_after = true;
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                        Out::Close => {
                            close_after = true;
                        }
                    }
                    if socket.write_all(&batch).is_err() {
                        conn.close();
                        let _ = socket.shutdown(Shutdown::Both);
                        return;
                    }
                    if close_after {
                        let _ = socket.flush();
                        let _ = socket.shutdown(Shutdown::Write);
                        return;
                    }
                } else if socket.write_all(&bytes).is_err() {
                    conn.close();
                    let _ = socket.shutdown(Shutdown::Both);
                    return;
                }
            }
            Out::Close => {
                let _ = socket.flush();
                let _ = socket.shutdown(Shutdown::Write);
                return;
            }
        }
    }
}

struct WindowRateLimit {
    window_start: Instant,
    window: Duration,
    count: usize,
}

impl WindowRateLimit {
    fn new(window: Duration) -> Self {
        Self {
            window_start: Instant::now(),
            window,
            count: 0,
        }
    }

    fn record_exceeded(&mut self, limit: usize) -> bool {
        if self.window_start.elapsed() >= self.window {
            self.window_start = Instant::now();
            self.count = 0;
        }
        self.count += 1;
        self.count > limit
    }
}

struct PendingHeaderBlock {
    stream: u32,
    end_stream: bool,
    block: Vec<u8>,
    continuations: usize,
}

pub(crate) struct H2Session<H: H2CallHandler> {
    conn: Arc<H2Conn>,
    handler: Arc<H>,
    config: H2Config,
    decoder: HpackDecoder,
    highest_seen: u32,
    last_accepted: u32,
    pending: Option<PendingHeaderBlock>,
    shutdown_phase: ShutdownPhase,
    deadline: Option<Instant>,
    ping_ack_received: bool,
    resets: WindowRateLimit,
    consecutive_resets_without_completion: usize,
    last_completed_snapshot: usize,
    controls: WindowRateLimit,
    probes: WindowRateLimit,
    peer: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownPhase {
    Running,
    /// First `GOAWAY(0x7FFF_FFFF)` + `PING` sent; waiting briefly for `PING ACK`.
    GoawayPhase1 { phase1_deadline: Instant },
    /// Second `GOAWAY(last_accepted)` sent; draining open streams until `stop_grace`.
    GoawayPhase2,
    Cancelled,
}

const SHUTDOWN_PING_OPAQUE: [u8; 8] = *b"cnd_shut";

impl<H: H2CallHandler> H2Session<H> {
    pub(crate) fn new(
        conn: Arc<H2Conn>,
        handler: Arc<H>,
        config: H2Config,
        peer: String,
    ) -> Self {
        let decoder = HpackDecoder::with_limits(
            DEFAULT_TABLE_SIZE,
            config.max_header_list_size,
            config.max_headers,
        );
        let reset_window = config.reset_window;
        Self {
            conn,
            handler,
            config,
            decoder,
            highest_seen: 0,
            last_accepted: 0,
            pending: None,
            shutdown_phase: ShutdownPhase::Running,
            deadline: None,
            ping_ack_received: false,
            resets: WindowRateLimit::new(reset_window),
            consecutive_resets_without_completion: 0,
            last_completed_snapshot: 0,
            controls: WindowRateLimit::new(Duration::from_secs(1)),
            probes: WindowRateLimit::new(Duration::from_secs(1)),
            peer,
        }
    }

    pub(crate) fn send_initial_settings(&self) -> Result<(), ConnError> {
        let mut payload = Vec::with_capacity(24);
        let mut push_setting = |id: u16, value: u32| {
            payload.extend_from_slice(&id.to_be_bytes());
            payload.extend_from_slice(&value.to_be_bytes());
        };
        push_setting(SETTING_HEADER_TABLE_SIZE, DEFAULT_TABLE_SIZE as u32);
        push_setting(SETTING_ENABLE_PUSH, 0);
        push_setting(
            SETTING_MAX_CONCURRENT_STREAMS,
            self.config.max_concurrent_streams as u32,
        );
        push_setting(SETTING_INITIAL_WINDOW_SIZE, STREAM_WINDOW as u32);
        push_setting(SETTING_MAX_FRAME_SIZE, self.config.max_frame_size as u32);
        push_setting(
            SETTING_MAX_HEADER_LIST_SIZE,
            self.config.max_header_list_size as u32,
        );
        self.conn.push_frame_control(SETTINGS, 0, 0, &payload)?;
        self.conn.push_frame_control(
            WINDOW_UPDATE,
            0,
            0,
            &((CONNECTION_WINDOW - DEFAULT_WINDOW) as u32).to_be_bytes(),
        )?;
        Ok(())
    }

    fn send_goaway(&self, last_stream_id: u32, code: u32, debug: &str) {
        let mut payload = Vec::with_capacity(8 + debug.len());
        payload.extend_from_slice(&(last_stream_id & 0x7fff_ffff).to_be_bytes());
        payload.extend_from_slice(&code.to_be_bytes());
        payload.extend_from_slice(debug.as_bytes());
        let _ = self.conn.push_frame_control(GOAWAY, 0, 0, &payload);
    }

    fn begin_shutdown(&mut self) {
        if self.shutdown_phase != ShutdownPhase::Running {
            return;
        }
        // Two-phase GOAWAY: first signal draining with 2^31-1 + PING to flush in-flight client HEADERS.
        self.send_goaway(0x7fff_ffff, NO_ERROR, "draining");
        let _ = self
            .conn
            .push_frame_control(PING, 0, 0, &SHUTDOWN_PING_OPAQUE);
        self.conn.announce_shutdown();
        let now = Instant::now();
        self.deadline = Some(now + self.config.stop_grace);
        let ping_wait = (self.config.stop_grace / 4).clamp(
            Duration::from_millis(20),
            Duration::from_millis(500),
        );
        self.shutdown_phase = ShutdownPhase::GoawayPhase1 {
            phase1_deadline: now + ping_wait,
        };
    }

    fn step_shutdown(&mut self) -> bool {
        match self.shutdown_phase {
            ShutdownPhase::Running => false,
            ShutdownPhase::GoawayPhase1 { phase1_deadline } => {
                if self.ping_ack_received || Instant::now() >= phase1_deadline {
                    self.send_goaway(self.last_accepted, NO_ERROR, "shutting down");
                    self.shutdown_phase = ShutdownPhase::GoawayPhase2;
                }
                self.conn.open_streams() == 0 && self.shutdown_phase == ShutdownPhase::GoawayPhase2
            }
            ShutdownPhase::GoawayPhase2 => {
                if self.conn.open_streams() == 0 {
                    return true;
                }
                if let Some(deadline) = self.deadline
                    && Instant::now() >= deadline
                {
                    self.conn.cancel_all();
                    self.deadline = Some(Instant::now() + Duration::from_millis(500));
                    self.shutdown_phase = ShutdownPhase::Cancelled;
                }
                false
            }
            ShutdownPhase::Cancelled => {
                self.conn.open_streams() == 0
                    || self.deadline.is_some_and(|d| Instant::now() >= d)
            }
        }
    }

    fn fail(&mut self, err: ConnError) {
        if !err.broken {
            self.send_goaway(self.last_accepted, err.code, &err.message);
        }
        self.shutdown_phase = ShutdownPhase::GoawayPhase2;
    }

    fn stream_error(&self, stream: u32, code: u32) {
        if !self.conn.reset_stream(stream, code) {
            let _ = self
                .conn
                .push_frame_control(RST_STREAM, 0, stream, &code.to_be_bytes());
        }
    }

    fn is_open(&self, stream: u32) -> bool {
        self.conn
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .streams
            .contains_key(&stream)
    }

    pub(crate) fn handle_frame(&mut self, frame: Frame) -> Result<(), ConnError> {
        if let Some(pending) = &self.pending
            && (frame.kind != CONTINUATION || frame.stream != pending.stream)
        {
            return Err(ConnError::protocol(
                "non-CONTINUATION frame interleaved inside header block",
            ));
        }

        match frame.kind {
            DATA => self.on_data(frame),
            HEADERS => self.on_headers(frame),
            CONTINUATION => self.on_continuation(frame),
            PRIORITY => {
                if frame.stream == 0 {
                    return Err(ConnError::protocol("PRIORITY frame on stream 0"));
                }
                if frame.payload.len() != 5 {
                    return Err(ConnError::new(
                        FRAME_SIZE_ERROR,
                        "PRIORITY frame must be 5 bytes",
                    ));
                }
                Ok(())
            }
            RST_STREAM => {
                if frame.stream == 0 || frame.payload.len() != 4 {
                    return Err(ConnError::new(
                        if frame.stream == 0 {
                            PROTOCOL_ERROR
                        } else {
                            FRAME_SIZE_ERROR
                        },
                        "invalid RST_STREAM frame",
                    ));
                }
                if self.resets.record_exceeded(self.config.max_resets_per_window) {
                    return Err(ConnError::new(
                        ENHANCE_YOUR_CALM,
                        "rapid RST_STREAM rate limit exceeded",
                    ));
                }
                let completed = self.conn.completed_streams();
                if completed == self.last_completed_snapshot {
                    self.consecutive_resets_without_completion += 1;
                    if self.consecutive_resets_without_completion
                        > self.config.max_resets_zero_completed
                    {
                        return Err(ConnError::new(
                            ENHANCE_YOUR_CALM,
                            "rapid reset abuse detected",
                        ));
                    }
                } else {
                    self.last_completed_snapshot = completed;
                    self.consecutive_resets_without_completion = 1;
                }
                self.conn.reset_by_peer(frame.stream);
                Ok(())
            }
            SETTINGS => self.on_settings(frame),
            PUSH_PROMISE => Err(ConnError::protocol("client PUSH_PROMISE is forbidden")),
            PING => {
                if frame.stream != 0 || frame.payload.len() != 8 {
                    return Err(ConnError::new(
                        if frame.stream != 0 {
                            PROTOCOL_ERROR
                        } else {
                            FRAME_SIZE_ERROR
                        },
                        "invalid PING frame",
                    ));
                }
                if frame.flags & ACK != 0 {
                    if frame.payload.as_slice() == SHUTDOWN_PING_OPAQUE {
                        self.ping_ack_received = true;
                    }
                    return Ok(());
                }
                // grpc-go measures bandwidth during large responses. Only exempt
                // a bounded number of probes backed by fresh outbound DATA.
                let progress = {
                    let mut state = self.conn.state.lock().unwrap_or_else(|e| e.into_inner());
                    if state.data_since_ping >= DEFAULT_MAX_FRAME_SIZE {
                        state.data_since_ping = 0;
                        true
                    } else {
                        false
                    }
                };
                let probe = progress && !self.probes.record_exceeded(1024);
                if !probe && self.controls.record_exceeded(self.config.max_control_frames_per_sec) {
                    return Err(ConnError::new(
                        ENHANCE_YOUR_CALM,
                        "PING flood detected",
                    ));
                }
                self.conn
                    .push_frame_control(PING, ACK, 0, &frame.payload)?;
                Ok(())
            }
            GOAWAY => {
                if frame.stream != 0 || frame.payload.len() < 8 {
                    return Err(ConnError::protocol("invalid GOAWAY frame"));
                }
                Ok(())
            }
            WINDOW_UPDATE => self.on_window_update(frame),
            _ => Ok(()),
        }
    }

    fn on_settings(&mut self, frame: Frame) -> Result<(), ConnError> {
        if frame.stream != 0 {
            return Err(ConnError::protocol("SETTINGS frame on non-zero stream"));
        }
        if frame.flags & ACK != 0 {
            if !frame.payload.is_empty() {
                return Err(ConnError::new(
                    FRAME_SIZE_ERROR,
                    "SETTINGS ACK must have empty payload",
                ));
            }
            return Ok(());
        }
        if self
            .controls
            .record_exceeded(self.config.max_control_frames_per_sec)
        {
            return Err(ConnError::new(
                ENHANCE_YOUR_CALM,
                "SETTINGS flood detected",
            ));
        }
        if !frame.payload.len().is_multiple_of(6) {
            return Err(ConnError::new(
                FRAME_SIZE_ERROR,
                "SETTINGS payload length not a multiple of 6",
            ));
        }
        {
            let mut state = self.conn.state.lock().unwrap_or_else(|e| e.into_inner());
            for pair in frame.payload.as_chunks::<6>().0 {
                let id = u16::from_be_bytes([pair[0], pair[1]]);
                let value = u32::from_be_bytes([pair[2], pair[3], pair[4], pair[5]]);
                match id {
                    SETTING_INITIAL_WINDOW_SIZE => {
                        if i64::from(value) > MAX_WINDOW {
                            return Err(ConnError::new(
                                FLOW_CONTROL_ERROR,
                                "INITIAL_WINDOW_SIZE exceeds 2^31 - 1",
                            ));
                        }
                        let delta = i64::from(value) - state.initial_send_window;
                        state.initial_send_window = i64::from(value);
                        for stream in state.streams.values_mut() {
                            let Some(next) = stream.send_window.checked_add(delta) else {
                                return Err(ConnError::new(
                                    FLOW_CONTROL_ERROR,
                                    "stream send window overflow",
                                ));
                            };
                            if next > MAX_WINDOW {
                                return Err(ConnError::new(
                                    FLOW_CONTROL_ERROR,
                                    "stream send window exceeds 2^31 - 1",
                                ));
                            }
                            stream.send_window = next;
                        }
                    }
                    SETTING_MAX_FRAME_SIZE => {
                        if !(DEFAULT_MAX_FRAME_SIZE..=MAX_ALLOWED_FRAME_SIZE)
                            .contains(&(value as usize))
                        {
                            return Err(ConnError::protocol("MAX_FRAME_SIZE out of bounds"));
                        }
                        state.peer_max_frame = value as usize;
                    }
                    _ => {}
                }
            }
            self.conn.cond.notify_all();
        }
        self.conn.push_frame_control(SETTINGS, ACK, 0, &[])?;
        Ok(())
    }

    fn on_window_update(&mut self, frame: Frame) -> Result<(), ConnError> {
        if frame.payload.len() != 4 {
            return Err(ConnError::new(
                FRAME_SIZE_ERROR,
                "WINDOW_UPDATE payload must be 4 bytes",
            ));
        }
        let increment = i64::from(
            u32::from_be_bytes([
                frame.payload[0],
                frame.payload[1],
                frame.payload[2],
                frame.payload[3],
            ]) & 0x7fff_ffff,
        );
        if frame.stream == 0 {
            if increment == 0 {
                return Err(ConnError::protocol("zero-increment connection WINDOW_UPDATE"));
            }
            let mut state = self.conn.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.send_window + increment > MAX_WINDOW {
                return Err(ConnError::new(
                    FLOW_CONTROL_ERROR,
                    "connection send window overflow",
                ));
            }
            state.send_window += increment;
            self.conn.cond.notify_all();
            return Ok(());
        }
        if increment == 0 {
            self.stream_error(frame.stream, PROTOCOL_ERROR);
            return Ok(());
        }
        let overflow = {
            let mut state = self.conn.state.lock().unwrap_or_else(|e| e.into_inner());
            match state.streams.get_mut(&frame.stream) {
                Some(stream) => {
                    stream.send_window += increment;
                    self.conn.cond.notify_all();
                    stream.send_window > MAX_WINDOW
                }
                None => false,
            }
        };
        if overflow {
            self.stream_error(frame.stream, FLOW_CONTROL_ERROR);
        }
        Ok(())
    }

    fn on_data(&mut self, frame: Frame) -> Result<(), ConnError> {
        if frame.stream == 0 {
            return Err(ConnError::protocol("DATA frame on stream 0"));
        }
        let total = frame.payload.len();
        let mut body: &[u8] = &frame.payload;
        let mut padding = 0usize;
        if frame.flags & PADDED != 0 {
            let Some((&pad, rest)) = body.split_first() else {
                return Err(ConnError::new(
                    FRAME_SIZE_ERROR,
                    "padded DATA frame missing pad length",
                ));
            };
            if usize::from(pad) > rest.len() {
                return Err(ConnError::protocol("DATA padding exceeds payload"));
            }
            body = &rest[..rest.len() - usize::from(pad)];
            padding = total - body.len();
        }
        if total > 0 {
            self.conn
                .push_frame_control(WINDOW_UPDATE, 0, 0, &(total as u32).to_be_bytes())?;
        }
        let end_stream = frame.flags & END_STREAM != 0;
        if frame.stream > self.highest_seen {
            return Err(ConnError::protocol("DATA on idle stream"));
        }
        let mut stream_err: Option<u32> = None;
        let mut calm_err: Option<&'static str> = None;
        {
            let mut state = self.conn.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(stream) = state.streams.get_mut(&frame.stream) {
                if stream.remote_closed {
                    stream_err = Some(STREAM_CLOSED);
                } else if total as i64 > stream.recv_window {
                    stream_err = Some(FLOW_CONTROL_ERROR);
                } else {
                    if body.is_empty() && !end_stream {
                        stream.empty_data_count += 1;
                        if stream.empty_data_count > self.config.max_empty_data_frames {
                            calm_err = Some("empty DATA frame flood");
                        }
                    } else if !body.is_empty() {
                        stream.empty_data_count = 0;
                    }
                    if calm_err.is_none() {
                        stream.recv_window -= total as i64;
                        if let Some(inbound) = &stream.inbound {
                            if !body.is_empty()
                                && matches!(
                                    inbound.try_send(BodyItem::Data(body.to_vec())),
                                    Err(TrySendError::Full(_))
                                )
                            {
                                stream_err = Some(FLOW_CONTROL_ERROR);
                            }
                            if stream_err.is_none() && end_stream {
                                stream.remote_eof.store(true, Ordering::Release);
                                let _ = inbound.try_send(BodyItem::End);
                            }
                        }
                        if end_stream {
                            stream.remote_eof.store(true, Ordering::Release);
                            stream.remote_closed = true;
                            stream.inbound = None;
                        }
                    }
                }
            }
        }
        if padding > 0 && stream_err.is_none() && calm_err.is_none() {
            self.conn.consumed(frame.stream, padding);
        }
        if let Some(msg) = calm_err {
            return Err(ConnError::new(ENHANCE_YOUR_CALM, msg));
        }
        if let Some(code) = stream_err {
            self.stream_error(frame.stream, code);
        }
        Ok(())
    }

    fn on_headers(&mut self, frame: Frame) -> Result<(), ConnError> {
        if frame.stream == 0 {
            return Err(ConnError::protocol("HEADERS frame on stream 0"));
        }
        let mut data: &[u8] = &frame.payload;
        if frame.flags & PADDED != 0 {
            let Some((&pad, rest)) = data.split_first() else {
                return Err(ConnError::new(
                    FRAME_SIZE_ERROR,
                    "padded HEADERS missing pad length",
                ));
            };
            if usize::from(pad) > rest.len() {
                return Err(ConnError::protocol("HEADERS padding exceeds payload"));
            }
            data = &rest[..rest.len() - usize::from(pad)];
        }
        if frame.flags & PRIORITY_FLAG != 0 {
            if data.len() < 5 {
                return Err(ConnError::new(
                    FRAME_SIZE_ERROR,
                    "PRIORITY HEADERS shorter than 5 bytes",
                ));
            }
            data = &data[5..];
        }
        if data.len() > self.config.max_header_block_size {
            return Err(ConnError::new(
                ENHANCE_YOUR_CALM,
                "header block exceeds limit",
            ));
        }
        let end_stream = frame.flags & END_STREAM != 0;
        if frame.flags & END_HEADERS != 0 {
            self.finish_headers(frame.stream, end_stream, data)
        } else {
            self.pending = Some(PendingHeaderBlock {
                stream: frame.stream,
                end_stream,
                block: data.to_vec(),
                continuations: 0,
            });
            Ok(())
        }
    }

    fn on_continuation(&mut self, frame: Frame) -> Result<(), ConnError> {
        let Some(mut pending) = self.pending.take() else {
            return Err(ConnError::protocol("unexpected CONTINUATION without HEADERS"));
        };
        pending.continuations += 1;
        if pending.continuations > self.config.max_continuations {
            return Err(ConnError::new(
                ENHANCE_YOUR_CALM,
                "CONTINUATION flood limit exceeded",
            ));
        }
        if pending.block.len() + frame.payload.len() > self.config.max_header_block_size {
            return Err(ConnError::new(
                ENHANCE_YOUR_CALM,
                "CONTINUATION header block exceeds limit",
            ));
        }
        pending.block.extend_from_slice(&frame.payload);
        if frame.flags & END_HEADERS != 0 {
            self.finish_headers(pending.stream, pending.end_stream, &pending.block)
        } else {
            self.pending = Some(pending);
            Ok(())
        }
    }

    fn finish_headers(
        &mut self,
        stream: u32,
        end_stream: bool,
        block: &[u8],
    ) -> Result<(), ConnError> {
        let headers = self.decoder.decode(block).map_err(|e| match e.kind {
            HpackErrorKind::HeaderListTooLarge => ConnError::new(ENHANCE_YOUR_CALM, e.message),
            HpackErrorKind::CompressionError => ConnError::new(COMPRESSION_ERROR, e.message),
        })?;

        if self.is_open(stream) {
            if !end_stream {
                self.stream_error(stream, PROTOCOL_ERROR);
                return Ok(());
            }
            let mut state = self.conn.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.streams.get_mut(&stream) {
                if let Some(inbound) = entry.inbound.take() {
                    let _ = inbound.try_send(BodyItem::End);
                }
                entry.remote_closed = true;
            }
            return Ok(());
        }

        if stream.is_multiple_of(2) {
            return Err(ConnError::protocol("client stream ID must be odd"));
        }
        if stream <= self.highest_seen {
            self.stream_error(stream, STREAM_CLOSED);
            return Ok(());
        }
        self.highest_seen = stream;

        if !headers.iter().any(|(n, _)| n == ":method")
            || !headers.iter().any(|(n, _)| n == ":path")
        {
            self.stream_error(stream, PROTOCOL_ERROR);
            return Ok(());
        }

        if self.shutdown_phase != ShutdownPhase::Running
            || self.conn.open_streams() >= self.config.max_concurrent_streams
        {
            self.stream_error(stream, REFUSED_STREAM);
            return Ok(());
        }

        self.open_stream(stream, end_stream, headers);
        Ok(())
    }

    fn open_stream(&mut self, id: u32, end_stream: bool, headers: Vec<Header>) {
        let (sender, receiver) = mpsc::sync_channel::<BodyItem>(DEFAULT_INBOUND_CHUNKS_CAP);
        let reset = Arc::new(AtomicBool::new(false));
        let remote_eof = Arc::new(AtomicBool::new(end_stream));
        let shutdown = Arc::new(AtomicBool::new(
            self.shutdown_phase != ShutdownPhase::Running,
        ));
        {
            let mut state = self.conn.state.lock().unwrap_or_else(|e| e.into_inner());
            let inbound = if end_stream {
                let _ = sender.try_send(BodyItem::End);
                None
            } else {
                Some(sender)
            };
            let send_window = state.initial_send_window;
            state.streams.insert(
                id,
                StreamState {
                    send_window,
                    recv_window: STREAM_WINDOW,
                    pending_credit: 0,
                    remote_closed: end_stream,
                    remote_eof: Arc::clone(&remote_eof),
                    empty_data_count: 0,
                    inbound,
                    reset: Arc::clone(&reset),
                    shutdown: Arc::clone(&shutdown),
                },
            );
        }
        self.last_accepted = id;
        let call = H2Call {
            stream_id: id,
            headers,
            body: H2Body {
                receiver,
                conn: Arc::clone(&self.conn),
                id,
                reset: Arc::clone(&reset),
                remote_eof,
                ended: false,
            },
            response: H2Response {
                conn: Arc::clone(&self.conn),
                id,
                reset: Arc::clone(&reset),
            },
            reset,
            shutdown,
            peer: self.peer.clone(),
        };
        if !self.handler.dispatch(call) {
            let _ = self.conn.reset_stream(id, REFUSED_STREAM);
        }
    }
}

/// Optional handle returned if tracking an active HTTP/2 connection externally.
pub struct H2ConnectionTracker {
    active: Arc<AtomicUsize>,
    cond: Condvar,
    lock: Mutex<()>,
}

impl Default for H2ConnectionTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl H2ConnectionTracker {
    pub fn new() -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            cond: Condvar::new(),
            lock: Mutex::new(()),
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub fn wait_for_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        while self.active.load(Ordering::Acquire) > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .cond
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
        true
    }

    fn enter(&self) {
        self.active.fetch_add(1, Ordering::AcqRel);
    }

    fn leave(&self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            self.cond.notify_all();
        }
    }
}

struct ConnTrackerGuard(Option<Arc<H2ConnectionTracker>>);
impl Drop for ConnTrackerGuard {
    fn drop(&mut self) {
        if let Some(t) = &self.0 {
            t.leave();
        }
    }
}

/// Serves an HTTP/2 prior-knowledge connection using `Arc` ownership (no `thread::scope`).
///
/// If `preface_already_consumed` is true, `initial_bytes` are the bytes following the 24-byte preface.
#[allow(clippy::too_many_arguments)]
pub fn serve_connection<H: H2CallHandler>(
    mut socket: TcpStream,
    preface_already_consumed: bool,
    initial_bytes: Vec<u8>,
    peer: String,
    handler: Arc<H>,
    config: H2Config,
    stopping: Arc<dyn Fn() -> bool + Send + Sync>,
    tracker: Option<Arc<H2ConnectionTracker>>,
) {
    if let Some(t) = &tracker {
        t.enter();
    }
    let _tracker_guard = ConnTrackerGuard(tracker);

    let _ = socket.set_nonblocking(false);
    let _ = socket.set_nodelay(true);
    let _ = socket.set_read_timeout(Some(Duration::from_millis(50)));
    let _ = socket.set_write_timeout(Some(config.write_timeout));

    let Ok(writer_socket) = socket.try_clone() else {
        return;
    };

    let (queue_tx, queue_rx) = mpsc::sync_channel::<Out>(config.out_queue_cap);
    let conn = H2Conn::new(queue_tx, config.max_frame_size);
    let writer_conn = Arc::clone(&conn);
    let writer_handle: Option<JoinHandle<()>> = thread::Builder::new()
        .name("conduit-h2-writer".to_string())
        .spawn(move || writer_loop(writer_socket, queue_rx, writer_conn))
        .ok();
    if writer_handle.is_none() {
        return;
    }

    let mut session = H2Session::new(Arc::clone(&conn), handler, config.clone(), peer);
    if session.send_initial_settings().is_err() {
        conn.close();
        let _ = conn.out.try_send(Out::Close);
        if let Some(h) = writer_handle {
            let _ = h.join();
        }
        return;
    }

    let mut reader = FrameReader::new(
        !preface_already_consumed,
        initial_bytes,
        config.max_frame_size,
    );
    let mut last_activity = Instant::now();

    loop {
        if conn.is_closed() {
            break;
        }
        if stopping() {
            session.begin_shutdown();
        }
        if session.step_shutdown() {
            break;
        }
        match reader.poll(&mut socket) {
            Ok(FramePoll::Frame(frame)) => {
                last_activity = Instant::now();
                if let Err(err) = session.handle_frame(frame) {
                    session.fail(err);
                    break;
                }
            }
            Ok(FramePoll::Idle) => {
                if conn.open_streams() == 0 && last_activity.elapsed() >= config.idle_timeout {
                    break;
                }
            }
            Ok(FramePoll::Eof) => break,
            Err(err) => {
                session.fail(err);
                break;
            }
        }
    }

    conn.close();
    let _ = conn.out.send(Out::Close);
    if let Some(h) = writer_handle {
        let _ = h.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct NoopHandler {
        calls: AtomicUsize,
    }

    impl H2CallHandler for NoopHandler {
        fn dispatch(&self, _call: H2Call) -> bool {
            self.calls.fetch_add(1, Ordering::Relaxed);
            true
        }
    }

    fn make_test_session(config: H2Config) -> (H2Session<NoopHandler>, Receiver<Out>, Arc<NoopHandler>) {
        let (tx, rx) = mpsc::sync_channel(config.out_queue_cap);
        let conn = H2Conn::new(tx, config.max_frame_size);
        let handler = Arc::new(NoopHandler {
            calls: AtomicUsize::new(0),
        });
        let session = H2Session::new(conn, Arc::clone(&handler), config, "127.0.0.1:0".into());
        (session, rx, handler)
    }

    fn drain_out_frames(rx: &Receiver<Out>) -> Vec<Frame> {
        let mut raw = Vec::new();
        while let Ok(Out::Bytes(chunk)) = rx.try_recv() {
            raw.extend_from_slice(&chunk);
        }
        let mut reader = FrameReader::new(false, raw, MAX_ALLOWED_FRAME_SIZE);
        let mut frames = Vec::new();
        while let Ok(Some(f)) = reader.try_parse() {
            frames.push(f);
        }
        frames
    }

    #[test]
    fn full_writer_queue_retries_credit_without_inflating_receive_window() {
        let (mut session, rx, _) = make_test_session(H2Config {
            out_queue_cap: 1,
            ..Default::default()
        });
        session.open_stream(1, false, vec![]);
        let conn = &session.conn;
        let credit = STREAM_WINDOW / 4;
        conn.state.lock().unwrap().streams.get_mut(&1).unwrap().recv_window -= credit;
        conn.push_frame_control(PING, 0, 0, &[0; 8]).unwrap();
        conn.consumed(1, credit as usize);
        {
            let state = conn.state.lock().unwrap();
            assert_eq!(state.streams[&1].recv_window, STREAM_WINDOW - credit);
            assert_eq!(state.streams[&1].pending_credit, credit);
        }
        assert_eq!(drain_out_frames(&rx)[0].kind, PING);
        conn.writer_dequeued();
        let frames = drain_out_frames(&rx);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, WINDOW_UPDATE);
        assert_eq!(frames[0].stream, 1);
        assert_eq!(frames[0].payload, (credit as u32).to_be_bytes());
        conn.writer_dequeued();
        assert!(drain_out_frames(&rx).is_empty());
        let state = conn.state.lock().unwrap();
        assert_eq!(state.streams[&1].recv_window, STREAM_WINDOW);
        assert_eq!(state.streams[&1].pending_credit, 0);
    }

    #[test]
    fn timed_out_data_does_not_spend_connection_or_stream_credit() {
        let (mut session, rx, _) = make_test_session(H2Config {
            out_queue_cap: 1,
            ..Default::default()
        });
        session.open_stream(1, false, vec![]);
        let conn = &session.conn;
        let reset = AtomicBool::new(false);
        conn.push_frame_control(PING, 0, 0, &[0; 8]).unwrap();
        let deadline = Instant::now() + Duration::from_millis(10);
        assert_eq!(conn.enqueue_data(1, &reset, b"abc", Some(deadline)), Err(Cancelled));
        assert_eq!(drain_out_frames(&rx)[0].kind, PING);
        conn.writer_dequeued();
        assert_eq!(conn.enqueue_data(1, &reset, b"x", None), Ok(1));
        assert_eq!(drain_out_frames(&rx)[0].payload, b"x");
        let state = conn.state.lock().unwrap();
        assert_eq!(state.send_window, DEFAULT_WINDOW - 1);
        assert_eq!(state.streams[&1].send_window, DEFAULT_WINDOW - 1);
    }

    #[test]
    fn frame_parser_and_header_continuations() {
        let block = vec![7u8; 25];
        let bytes = header_frames(3, &block, true, 10);
        let mut reader = FrameReader::new(false, bytes, DEFAULT_MAX_FRAME_SIZE);
        let f1 = reader.try_parse().unwrap().unwrap();
        let f2 = reader.try_parse().unwrap().unwrap();
        let f3 = reader.try_parse().unwrap().unwrap();
        assert_eq!((f1.kind, f1.flags, f1.payload.len()), (HEADERS, END_STREAM, 10));
        assert_eq!((f2.kind, f2.flags, f2.payload.len()), (CONTINUATION, 0, 10));
        assert_eq!((f3.kind, f3.flags, f3.payload.len()), (CONTINUATION, END_HEADERS, 5));
        assert!(reader.try_parse().unwrap().is_none());
    }

    #[test]
    fn rejects_dos_rapid_reset_cve_2023_44487() {
        let cfg = H2Config {
            max_resets_zero_completed: 5,
            ..H2Config::default()
        };
        let (mut session, _rx, handler) = make_test_session(cfg);
        let req_block = hpack::encode(&[(":method", "POST"), (":path", "/svc/M")]);
        let mut triggered = false;
        for i in 0..10 {
            let sid = (i * 2 + 1) as u32;
            session
                .handle_frame(Frame {
                    kind: HEADERS,
                    flags: END_HEADERS,
                    stream: sid,
                    payload: req_block.clone(),
                })
                .unwrap();
            match session.handle_frame(Frame {
                kind: RST_STREAM,
                flags: 0,
                stream: sid,
                payload: CANCEL.to_be_bytes().to_vec(),
            }) {
                Err(e) if e.code == ENHANCE_YOUR_CALM => {
                    triggered = true;
                    break;
                }
                Ok(()) => {}
                Err(other) => panic!("unexpected err: {:?}", other),
            }
        }
        assert!(triggered);
        assert!(handler.calls.load(Ordering::Relaxed) >= 5);
    }

    #[test]
    fn rejects_dos_continuation_flood_and_settings_ping_flood() {
        let cfg = H2Config {
            max_continuations: 3,
            ..H2Config::default()
        };
        let (mut session, _rx, _) = make_test_session(cfg);
        session
            .handle_frame(Frame {
                kind: HEADERS,
                flags: 0,
                stream: 1,
                payload: vec![0x83],
            })
            .unwrap();
        for _ in 0..3 {
            session
                .handle_frame(Frame {
                    kind: CONTINUATION,
                    flags: 0,
                    stream: 1,
                    payload: vec![0x83],
                })
                .unwrap();
        }
        let err = session
            .handle_frame(Frame {
                kind: CONTINUATION,
                flags: END_HEADERS,
                stream: 1,
                payload: vec![0x83],
            })
            .unwrap_err();
        assert_eq!(err.code, ENHANCE_YOUR_CALM);

        // PING flood
        let cfg2 = H2Config {
            max_control_frames_per_sec: 4,
            ..H2Config::default()
        };
        let (mut session2, _rx2, _) = make_test_session(cfg2);
        for _ in 0..4 {
            session2
                .handle_frame(Frame {
                    kind: PING,
                    flags: 0,
                    stream: 0,
                    payload: [1; 8].to_vec(),
                })
                .unwrap();
        }
        let err2 = session2
            .handle_frame(Frame {
                kind: PING,
                flags: 0,
                stream: 0,
                payload: [1; 8].to_vec(),
            })
            .unwrap_err();
        assert_eq!(err2.code, ENHANCE_YOUR_CALM);
    }

    #[test]
    fn data_progress_allows_one_extra_ping_without_banking_credit() {
        let (mut session, _rx, _) = make_test_session(H2Config {
            max_control_frames_per_sec: 1,
            ..H2Config::default()
        });
        session.open_stream(1, false, vec![]);
        let ping = || Frame { kind: PING, flags: 0, stream: 0, payload: vec![0; 8] };
        session.handle_frame(ping()).unwrap();
        for _ in 0..2 {
            session.conn.enqueue_data(1, &AtomicBool::new(false), &vec![0; DEFAULT_MAX_FRAME_SIZE], None).unwrap();
        }
        session.handle_frame(ping()).unwrap();
        assert_eq!(session.handle_frame(ping()).unwrap_err().code, ENHANCE_YOUR_CALM);
    }

    #[test]
    fn rejects_dos_empty_data_zero_window_update_and_window_overflow() {
        let cfg = H2Config {
            max_empty_data_frames: 2,
            ..H2Config::default()
        };
        let (mut session, rx, _) = make_test_session(cfg);
        let req_block = hpack::encode(&[(":method", "POST"), (":path", "/svc/M")]);
        session
            .handle_frame(Frame {
                kind: HEADERS,
                flags: END_HEADERS,
                stream: 1,
                payload: req_block,
            })
            .unwrap();

        // Zero-increment connection WINDOW_UPDATE -> PROTOCOL_ERROR
        let err_zero = session
            .handle_frame(Frame {
                kind: WINDOW_UPDATE,
                flags: 0,
                stream: 0,
                payload: 0u32.to_be_bytes().to_vec(),
            })
            .unwrap_err();
        assert_eq!(err_zero.code, PROTOCOL_ERROR);

        // Connection window overflow -> FLOW_CONTROL_ERROR
        let err_ov = session
            .handle_frame(Frame {
                kind: WINDOW_UPDATE,
                flags: 0,
                stream: 0,
                payload: (MAX_WINDOW as u32).to_be_bytes().to_vec(),
            })
            .unwrap_err();
        assert_eq!(err_ov.code, FLOW_CONTROL_ERROR);

        // Empty DATA flood -> ENHANCE_YOUR_CALM
        for _ in 0..2 {
            session
                .handle_frame(Frame {
                    kind: DATA,
                    flags: 0,
                    stream: 1,
                    payload: Vec::new(),
                })
                .unwrap();
        }
        let err_empty = session
            .handle_frame(Frame {
                kind: DATA,
                flags: 0,
                stream: 1,
                payload: Vec::new(),
            })
            .unwrap_err();
        assert_eq!(err_empty.code, ENHANCE_YOUR_CALM);

        // Zero-increment stream WINDOW_UPDATE -> RST_STREAM(PROTOCOL_ERROR)
        let (mut session2, rx2, _) = make_test_session(H2Config::default());
        session2
            .handle_frame(Frame {
                kind: WINDOW_UPDATE,
                flags: 0,
                stream: 1,
                payload: 0u32.to_be_bytes().to_vec(),
            })
            .unwrap();
        let frames = drain_out_frames(&rx2);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, RST_STREAM);
        assert_eq!(
            u32::from_be_bytes(frames[0].payload.clone().try_into().unwrap()),
            PROTOCOL_ERROR
        );
        drop(rx);
    }

    #[test]
    fn two_phase_goaway_and_rejects_push_promise() {
        let cfg = H2Config {
            stop_grace: Duration::from_millis(80),
            ..H2Config::default()
        };
        let (mut session, rx, _) = make_test_session(cfg);

        // PUSH_PROMISE -> PROTOCOL_ERROR
        assert_eq!(
            session
                .handle_frame(Frame {
                    kind: PUSH_PROMISE,
                    flags: END_HEADERS,
                    stream: 1,
                    payload: vec![0; 5],
                })
                .unwrap_err()
                .code,
            PROTOCOL_ERROR
        );

        // Two-phase GOAWAY
        session.begin_shutdown();
        let f_phase1 = drain_out_frames(&rx);
        assert_eq!(f_phase1.len(), 2);
        assert_eq!(f_phase1[0].kind, GOAWAY);
        assert_eq!(
            u32::from_be_bytes(f_phase1[0].payload[0..4].try_into().unwrap()),
            0x7fff_ffff
        );
        assert_eq!(f_phase1[1].kind, PING);

        session
            .handle_frame(Frame {
                kind: PING,
                flags: ACK,
                stream: 0,
                payload: SHUTDOWN_PING_OPAQUE.to_vec(),
            })
            .unwrap();
        assert!(session.step_shutdown());
        let f_phase2 = drain_out_frames(&rx);
        assert_eq!(f_phase2.len(), 1);
        assert_eq!(f_phase2[0].kind, GOAWAY);
        assert_eq!(
            u32::from_be_bytes(f_phase2[0].payload[0..4].try_into().unwrap()),
            0
        );
    }

    #[test]
    fn end_stream_preserved_when_inbound_queue_is_full() {
        struct CaptureHandler(Mutex<Vec<H2Call>>);
        impl H2CallHandler for CaptureHandler {
            fn dispatch(&self, call: H2Call) -> bool {
                self.0.lock().unwrap().push(call);
                true
            }
        }
        let config = H2Config::default();
        let (tx, rx) = mpsc::sync_channel(config.out_queue_cap);
        let conn = H2Conn::new(tx, config.max_frame_size);
        let handler = Arc::new(CaptureHandler(Mutex::new(Vec::new())));
        let mut session = H2Session::new(conn, Arc::clone(&handler), config, "127.0.0.1:0".into());
        let hdr = hpack::encode(&[
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/echo.v1.Echo/Chat"),
            (":authority", "localhost"),
            ("content-type", "application/grpc"),
        ]);
        session
            .handle_frame(Frame {
                kind: HEADERS,
                flags: END_HEADERS,
                stream: 1,
                payload: hdr,
            })
            .unwrap();

        let mut call = handler.0.lock().unwrap().remove(0);
        // Send DEFAULT_INBOUND_CHUNKS_CAP frames with END_STREAM on the 1024th frame;
        // BodyItem::End cannot fit in the full sync_channel, yet H2Body::read must still yield End.
        for i in 0..DEFAULT_INBOUND_CHUNKS_CAP {
            let flags = if i + 1 == DEFAULT_INBOUND_CHUNKS_CAP {
                END_STREAM
            } else {
                0
            };
            session
                .handle_frame(Frame {
                    kind: DATA,
                    flags,
                    stream: 1,
                    payload: vec![b'x'],
                })
                .unwrap();
            while rx.try_recv().is_ok() {}
        }

        for _ in 0..DEFAULT_INBOUND_CHUNKS_CAP {
            match call.body.read(Duration::from_millis(20)) {
                BodyEvent::Data(bytes) => assert_eq!(bytes.len(), 1),
                other => panic!("expected Data chunk, got {:?}", other),
            }
        }
        assert_eq!(call.body.read(Duration::from_millis(20)), BodyEvent::End);
    }
}
