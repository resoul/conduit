use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::frontend::compile_source;
use crate::native::hpack::{self, HpackDecoder};
use crate::native::http2::{
    self, DATA, END_HEADERS, END_STREAM, FrameReader, HEADERS, PREFACE,
    SETTING_INITIAL_WINDOW_SIZE, SETTINGS, WINDOW_UPDATE,
};
use crate::native::json_decode::decode_json_with_plan;
use crate::native::json_encode::encode_json_obj;
use crate::native::{JsonDecodePlan, JsonType};
use crate::proto::codec::{decode_obj, encode_obj};
use crate::vm::value::{Obj, StructData};
use crate::vm::{ExecResult, Permissions, Vm};

#[derive(Clone, Debug)]
pub(crate) struct BenchStat {
    pub name: String,
    pub ops: usize,
    pub ops_per_sec: f64,
    pub mb_per_sec: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
}

pub(crate) fn print_machine_header(filter: &str) {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    println!(
        "Conduit v{} | os={} arch={} cpus={} | command: conduit bench --filter {}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        cpus,
        filter
    );
}

pub(crate) fn print_stat_header() {
    println!(
        "{:<34} {:>8} {:>12} {:>10} {:>10} {:>10} {:>10}",
        "Benchmark", "Samples", "Ops/s", "MB/s", "p50(us)", "p95(us)", "p99(us)"
    );
    println!("{}", "-".repeat(100));
}

pub(crate) fn print_stat(st: &BenchStat) {
    println!(
        "{:<34} {:>8} {:>12.1} {:>10.2} {:>10.2} {:>10.2} {:>10.2}",
        st.name, st.ops, st.ops_per_sec, st.mb_per_sec, st.p50_us, st.p95_us, st.p99_us
    );
}

pub(crate) fn summarize_samples(
    name: impl Into<String>,
    mut samples_ns: Vec<f64>,
    total_wall: Duration,
    bytes_per_op: usize,
) -> BenchStat {
    samples_ns.sort_by(|a, b| a.total_cmp(b));
    let n = samples_ns.len().max(1);
    let pct = |p: f64| -> f64 {
        let idx = (((n - 1) as f64) * p).round() as usize;
        samples_ns.get(idx).copied().unwrap_or(0.0) / 1000.0
    };
    let secs = total_wall.as_secs_f64().max(1e-9);
    let ops = samples_ns.len();
    let ops_per_sec = (ops as f64) / secs;
    let mb_per_sec = ((ops as f64) * (bytes_per_op as f64)) / (1024.0 * 1024.0 * secs);
    BenchStat {
        name: name.into(),
        ops,
        ops_per_sec,
        mb_per_sec,
        p50_us: pct(0.50),
        p95_us: pct(0.95),
        p99_us: pct(0.99),
    }
}

const BENCH_TIMEOUT: Duration = Duration::from_secs(10);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .unwrap()
        .port()
}

fn proto_encode_msg(seq: i64, text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + text.len());
    // field 1: int64 seq
    if seq != 0 {
        out.push(0x08);
        let mut v = seq as u64;
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            } else {
                out.push(b | 0x80);
            }
        }
    }
    // field 2: string text
    out.push(0x12);
    let mut len = text.len();
    loop {
        let b = (len & 0x7f) as u8;
        len >>= 7;
        if len == 0 {
            out.push(b);
            break;
        } else {
            out.push(b | 0x80);
        }
    }
    out.extend_from_slice(text.as_bytes());
    out
}

fn frame_grpc_bytes(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut f = Vec::with_capacity(9 + payload.len());
    f.push((len >> 16) as u8);
    f.push((len >> 8) as u8);
    f.push(len as u8);
    f.push(kind);
    f.push(flags);
    f.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    f.extend_from_slice(payload);
    f
}

struct StreamSlot {
    mu: Mutex<(bool, Option<i32>, Vec<u8>)>,
    cv: Condvar,
}

struct BenchH2Writer {
    stream: TcpStream,
    next_sid: u32,
}

struct BenchH2Client {
    writer: Arc<Mutex<BenchH2Writer>>,
    slots: Arc<Mutex<HashMap<u32, Arc<StreamSlot>>>>,
    req_hdr_64: Vec<u8>,
    req_hdr_stream: Vec<u8>,
    reader_handle: Option<std::thread::JoinHandle<()>>,
}

impl BenchH2Client {
    fn connect(port: u16) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect H2 bench");
        stream.set_nodelay(true).unwrap();
        stream.set_write_timeout(Some(BENCH_TIMEOUT)).unwrap();
        stream.write_all(PREFACE).unwrap();
        let mut settings = Vec::with_capacity(12);
        settings.extend_from_slice(&SETTING_INITIAL_WINDOW_SIZE.to_be_bytes());
        settings.extend_from_slice(&(16u32 * 1024 * 1024).to_be_bytes());
        stream
            .write_all(&build_h2_frame(SETTINGS, 0, 0, &settings))
            .unwrap();
        stream
            .write_all(&build_h2_frame(
                WINDOW_UPDATE,
                0,
                0,
                &(16u32 * 1024 * 1024).to_be_bytes(),
            ))
            .unwrap();
        stream.flush().unwrap();

        let reader_stream = stream.try_clone().unwrap();
        let slots = Arc::new(Mutex::new(HashMap::<u32, Arc<StreamSlot>>::new()));
        let slots_bg = Arc::clone(&slots);
        let writer = Arc::new(Mutex::new(BenchH2Writer {
            stream,
            next_sid: 1,
        }));
        let writer_ctrl = Arc::clone(&writer);

        let reader_handle = std::thread::Builder::new()
            .name("bench-h2-reader".into())
            .spawn(move || {
                let mut rs = reader_stream;
                let mut reader = FrameReader::new(false, Vec::new(), 16 * 1024 * 1024);
                let mut dec = HpackDecoder::new(4096);
                let mut buf = [0u8; 64 * 1024];
                let mut conn_unacked = 0usize;
                'read: loop {
                    match rs.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            reader.feed(&buf[..n]);
                            loop {
                                let frame = match reader.try_parse() {
                                    Ok(Some(frame)) => frame,
                                    Ok(None) => break,
                                    Err(_) => break 'read,
                                };
                                match frame.kind {
                                    SETTINGS if (frame.flags & http2::ACK) == 0 => {
                                        if let Ok(mut w) = writer_ctrl.lock() {
                                            let _ = w.stream.write_all(&build_h2_frame(
                                                SETTINGS,
                                                http2::ACK,
                                                0,
                                                &[],
                                            ));
                                        }
                                    }
                                    DATA => {
                                        conn_unacked += frame.payload.len();
                                        if conn_unacked >= 4 * 1024 * 1024 {
                                            let ack = conn_unacked as u32;
                                            conn_unacked = 0;
                                            if let Ok(mut w) = writer_ctrl.lock() {
                                                let _ = w.stream.write_all(&build_h2_frame(
                                                    WINDOW_UPDATE,
                                                    0,
                                                    0,
                                                    &ack.to_be_bytes(),
                                                ));
                                            }
                                        }
                                        let mut slice = frame.payload.as_slice();
                                        if (frame.flags & http2::PADDED) != 0 && !slice.is_empty() {
                                            let pad = slice[0] as usize;
                                            if pad < slice.len() {
                                                slice = &slice[1..slice.len() - pad];
                                            }
                                        }
                                        let slot_opt =
                                            slots_bg.lock().unwrap().get(&frame.stream).cloned();
                                        if let Some(slot) = slot_opt {
                                            let mut st = slot.mu.lock().unwrap();
                                            st.2.extend_from_slice(slice);
                                            if (frame.flags & END_STREAM) != 0 {
                                                st.0 = true;
                                                slot.cv.notify_one();
                                            }
                                        }
                                    }
                                    http2::RST_STREAM | http2::GOAWAY => break 'read,
                                    HEADERS => {
                                        let Ok(hdrs) = dec.decode(&frame.payload) else {
                                            break 'read;
                                        };
                                        let status = hdrs
                                            .iter()
                                            .find(|(k, _)| k == "grpc-status")
                                            .and_then(|(_, v)| v.parse::<i32>().ok());
                                        if (frame.flags & END_STREAM) != 0 || status.is_some() {
                                            let slot_opt = {
                                                let mut map = slots_bg.lock().unwrap();
                                                if (frame.flags & END_STREAM) != 0 {
                                                    map.remove(&frame.stream)
                                                } else {
                                                    map.get(&frame.stream).cloned()
                                                }
                                            };
                                            if let Some(slot) = slot_opt {
                                                let mut st = slot.mu.lock().unwrap();
                                                if let Some(code) = status {
                                                    st.1 = Some(code);
                                                }
                                                if (frame.flags & END_STREAM) != 0 {
                                                    st.0 = true;
                                                    slot.cv.notify_one();
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                let drained: Vec<_> = slots_bg.lock().unwrap().drain().map(|(_, v)| v).collect();
                for slot in drained {
                    let mut st = slot.mu.lock().unwrap();
                    st.0 = true;
                    slot.cv.notify_one();
                }
            })
            .unwrap();

        let authority = format!("127.0.0.1:{port}");
        let req_hdr_64 = hpack::encode(&[
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/bench.v1.Bench/Echo"),
            (":authority", &authority),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
        ]);
        let req_hdr_stream = hpack::encode(&[
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/bench.v1.Bench/Stream1k"),
            (":authority", &authority),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
        ]);

        Self {
            writer,
            slots,
            req_hdr_64,
            req_hdr_stream,
            reader_handle: Some(reader_handle),
        }
    }

    fn call_raw(&self, is_stream: bool, grpc_framed_req: &[u8]) -> Result<Vec<u8>, String> {
        let hdr = if is_stream {
            &self.req_hdr_stream
        } else {
            &self.req_hdr_64
        };
        let slot = Arc::new(StreamSlot {
            mu: Mutex::new((false, None, Vec::new())),
            cv: Condvar::new(),
        });
        {
            let mut w = self.writer.lock().unwrap();
            let sid = w.next_sid;
            w.next_sid += 2;
            self.slots.lock().unwrap().insert(sid, Arc::clone(&slot));
            let max_frame = http2::DEFAULT_MAX_FRAME_SIZE;
            let mut wire = Vec::with_capacity(32 + hdr.len() + grpc_framed_req.len());
            wire.extend_from_slice(&build_h2_frame(HEADERS, END_HEADERS, sid, hdr));
            if grpc_framed_req.is_empty() {
                wire.extend_from_slice(&build_h2_frame(DATA, END_STREAM, sid, &[]));
            } else {
                let mut offset = 0usize;
                while offset < grpc_framed_req.len() {
                    let end = (offset + max_frame).min(grpc_framed_req.len());
                    let flags = if end == grpc_framed_req.len() {
                        END_STREAM
                    } else {
                        0
                    };
                    wire.extend_from_slice(&build_h2_frame(
                        DATA,
                        flags,
                        sid,
                        &grpc_framed_req[offset..end],
                    ));
                    offset = end;
                }
            }
            w.stream.write_all(&wire).map_err(|e| e.to_string())?;
        }
        let (mut st, _) = slot
            .cv
            .wait_timeout_while(slot.mu.lock().unwrap(), BENCH_TIMEOUT, |st| !st.0)
            .unwrap();
        if !st.0 {
            return Err("benchmark RPC timed out".into());
        }
        match st.1 {
            Some(0) => {}
            Some(status) => return Err(format!("benchmark RPC failed with grpc-status {status}")),
            None => return Err("benchmark RPC lost its trailers".into()),
        }
        if !is_stream && st.2 != grpc_framed_req {
            return Err("incorrect gRPC echo body".into());
        }
        Ok(std::mem::take(&mut st.2))
    }
}

impl Drop for BenchH2Client {
    fn drop(&mut self) {
        if let Ok(w) = self.writer.lock() {
            let _ = w.stream.shutdown(std::net::Shutdown::Both);
        }
        if let Some(h) = self.reader_handle.take() {
            h.join().expect("H2 reader failed");
        }
    }
}

struct Http1KeepAliveConn {
    port: u16,
    stream: TcpStream,
    reader: BufReader<TcpStream>,
}

impl Http1KeepAliveConn {
    fn connect(port: u16) -> std::io::Result<Self> {
        let stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(BENCH_TIMEOUT))?;
        stream.set_read_timeout(Some(BENCH_TIMEOUT))?;
        let reader = BufReader::new(stream.try_clone()?);
        Ok(Self {
            port,
            stream,
            reader,
        })
    }

    fn post_json(&mut self, host: &str, body: &str) -> std::io::Result<()> {
        let req = format!(
            "POST /echo HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
            body.len()
        );
        self.stream.write_all(req.as_bytes())?;
        let mut line = String::new();
        self.reader.read_line(&mut line)?;
        if !line.starts_with("HTTP/1.1 200 ") {
            return Err(std::io::Error::other(format!("HTTP echo failed: {line}")));
        }
        let mut len = None;
        let mut close = false;
        loop {
            line.clear();
            if self.reader.read_line(&mut line)? == 0 {
                return Err(std::io::Error::other("truncated HTTP response"));
            }
            if line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    len = Some(v.trim().parse::<usize>().map_err(std::io::Error::other)?);
                } else if k.eq_ignore_ascii_case("connection") {
                    close = v.trim().eq_ignore_ascii_case("close");
                }
            }
        }
        if len != Some(body.len()) {
            return Err(std::io::Error::other("unexpected HTTP echo length"));
        }
        let mut response = vec![0; body.len()];
        self.reader.read_exact(&mut response)?;
        if response != body.as_bytes() {
            return Err(std::io::Error::other("incorrect HTTP echo body"));
        }
        if close {
            *self = Self::connect(self.port)?;
        }
        Ok(())
    }
}

fn run_codec_microbenchmarks() -> Result<Vec<BenchStat>, String> {
    let mut out = Vec::new();
    let schema_mod = compile_source(
        r#"
import * as grpc from "cdt.grpc"
struct Msg {
    @proto.tag(1) seq: Int
    @proto.tag(2) text: String
}
@proto.package("bench.v1")
service CodecBench {
    rpc Ping(m: Msg) -> Msg { return m }
}
"#,
    )?;
    let schemas = &schema_mod.struct_schemas;
    let proto_schema = &schema_mod.grpc_services[0].schema;
    let (msg_id, msg_schema_id) = proto_schema
        .messages
        .iter()
        .enumerate()
        .find(|(_, m)| m.name == "Msg")
        .map(|(i, m)| (i as u32, m.schema_id))
        .ok_or("missing Msg proto schema")?;
    let json_plan = JsonDecodePlan::compile(&JsonType::Struct(msg_schema_id), schemas);

    for (label, text_len, iters) in [("64b", 52usize, 50_000usize), ("16kib", 16 * 1024, 5_000)] {
        let mut s = StructData::new(msg_schema_id, 1, 1);
        s.set_scalar(0, 42);
        s.set_obj(0, Obj::str("a".repeat(text_len)));
        let obj = Obj::Record(Arc::new(s));

        let json_bytes = encode_json_obj(&obj, schemas).map_err(|e| e.message)?;
        let proto_bytes = encode_obj(proto_schema, msg_id, &obj).map_err(|e| e.0)?;

        let mut samples = Vec::with_capacity(iters);
        let t_wall = Instant::now();
        for _ in 0..iters {
            let t0 = Instant::now();
            let enc = encode_obj(proto_schema, msg_id, &obj).unwrap();
            std::hint::black_box(enc);
            samples.push(t0.elapsed().as_nanos() as f64);
        }
        out.push(summarize_samples(
            format!("grpc_proto_encode_{label}"),
            samples,
            t_wall.elapsed(),
            proto_bytes.len(),
        ));

        let mut samples = Vec::with_capacity(iters);
        let t_wall = Instant::now();
        for _ in 0..iters {
            let t0 = Instant::now();
            let enc = encode_json_obj(&obj, schemas).unwrap();
            std::hint::black_box(enc);
            samples.push(t0.elapsed().as_nanos() as f64);
        }
        out.push(summarize_samples(
            format!("grpc_json_encode_{label}"),
            samples,
            t_wall.elapsed(),
            json_bytes.len(),
        ));

        let mut samples = Vec::with_capacity(iters);
        let t_wall = Instant::now();
        for _ in 0..iters {
            let t0 = Instant::now();
            let dec = decode_obj(proto_schema, msg_id, &proto_bytes).unwrap();
            std::hint::black_box(dec);
            samples.push(t0.elapsed().as_nanos() as f64);
        }
        out.push(summarize_samples(
            format!("grpc_proto_decode_{label}"),
            samples,
            t_wall.elapsed(),
            proto_bytes.len(),
        ));

        let mut samples = Vec::with_capacity(iters);
        let t_wall = Instant::now();
        for _ in 0..iters {
            let t0 = Instant::now();
            let dec = decode_json_with_plan(&json_bytes, &json_plan).unwrap();
            std::hint::black_box(dec);
            samples.push(t0.elapsed().as_nanos() as f64);
        }
        out.push(summarize_samples(
            format!("grpc_json_decode_{label}"),
            samples,
            t_wall.elapsed(),
            json_bytes.len(),
        ));
    }

    let hpack_headers = [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", "/bench.v1.Bench/Echo"),
        (":authority", "127.0.0.1:50051"),
        ("content-type", "application/grpc"),
        ("te", "trailers"),
        ("user-agent", "conduit-bench/0.5.1"),
        ("grpc-timeout", "5S"),
    ];
    let encoded_hdr = hpack::encode(&hpack_headers);
    let hpack_iters = 30_000usize;
    let mut enc_samples = Vec::with_capacity(hpack_iters);
    let t_wall = Instant::now();
    for _ in 0..hpack_iters {
        let t0 = Instant::now();
        let b = hpack::encode(&hpack_headers);
        std::hint::black_box(b);
        enc_samples.push(t0.elapsed().as_nanos() as f64);
    }
    out.push(summarize_samples(
        "grpc_hpack_encode",
        enc_samples,
        t_wall.elapsed(),
        encoded_hdr.len(),
    ));

    let mut dec = HpackDecoder::new(4096);
    let mut dec_samples = Vec::with_capacity(hpack_iters);
    let t_wall = Instant::now();
    for _ in 0..hpack_iters {
        let t0 = Instant::now();
        let h = dec.decode(&encoded_hdr).unwrap();
        std::hint::black_box(h);
        dec_samples.push(t0.elapsed().as_nanos() as f64);
    }
    out.push(summarize_samples(
        "grpc_hpack_decode",
        dec_samples,
        t_wall.elapsed(),
        encoded_hdr.len(),
    ));

    Ok(out)
}

pub(crate) fn run_grpc_benchmarks(filter: &str) -> Result<bool, String> {
    print_machine_header(filter);
    print_stat_header();

    for st in run_codec_microbenchmarks()? {
        print_stat(&st);
    }

    let port = free_port();
    let payload_1k = "a".repeat(1024);
    let src = format!(
        r#"
import * as app from "cdt.app"
import * as chan from "cdt.chan"
import * as grpc from "cdt.grpc"
import * as http from "cdt.http"
import * as json from "cdt.json"

const PAYLOAD_1K = "{payload_1k}"

struct Msg {{
    @proto.tag(1) seq: Int
    @proto.tag(2) text: String
}}

struct StreamReq {{
    @proto.tag(1) count: Int
    @proto.tag(2) size: Int
}}

@proto.package("bench.v1")
service Bench {{
    rpc Echo(req: Msg) -> Msg {{
        return Msg(seq: req.seq, text: req.text)
    }}

    rpc Stream1k(req: StreamReq) -> stream Msg {{
        ch := chan.open<Msg>(64)
        spawn {{
            var i = 0
            while i < req.count {{
                ch.send(Msg(seq: i, text: PAYLOAD_1K))
                i += 1
            }}
            ch.close()
        }}
        return ch
    }}
}}

func http_echo(req: http.Request) -> http.Response {{
    switch json.decode<Msg>(req.body) {{
        case Msg(m):
            switch json.encode(m) {{
                case String(payload):
                    return http.json(payload)
                case _:
                    return http.text("encode error")
            }}
        case _:
            return http.text("decode error")
    }}
}}

func http_sse(_req: http.Request) -> http.Response {{
    ch := chan.open<http.SseEvent>(64)
    spawn {{
        var i = 0
        while i < 1000 {{
            ch.send(http.SseEvent(event: nil, id: nil, data: PAYLOAD_1K, retry: nil))
            i += 1
        }}
        ch.close()
    }}
    return http.sse(ch)
}}

router Api {{
    post "/echo" => http_echo
    get "/sse1k" => http_sse
}}

app BenchSvc {{
    http Api on "127.0.0.1:{port}"
    grpc Bench
    shutdown 1s
}}

export func start_bench() -> app.App | app.AppError {{
    return app.start<BenchSvc>()
}}

export func stop_bench(h: app.App) -> Void | app.AppError {{
    return h.stop()
}}
"#
    );

    let module = compile_source(&src)?;
    let start_fid = module.func_id("start_bench").ok_or("missing start_bench")?;
    let stop_fid = module.func_id("stop_bench").ok_or("missing stop_bench")?;

    let mut vm = Vm::with_permissions(Permissions::allow_all());
    let ExecResult::Obj(handle_obj) = vm
        .call(&module, start_fid, &[], &[])
        .map_err(|e| e.message)?
    else {
        return Err("start_bench failed".to_string());
    };
    if let Obj::Record(rec) = &handle_obj
        && rec.schema_id == crate::vm::value::SCHEMA_APP_ERROR
    {
        return Err(format!(
            "bench server failed: {}",
            rec.get_obj(1).format_obj()
        ));
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        if Instant::now() >= deadline {
            let _ = vm.call(&module, stop_fid, &[], std::slice::from_ref(&handle_obj));
            return Err("bench server bind timeout".to_string());
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let result = run_transport_benchmarks(port, &payload_1k);
    let stopped = vm
        .call(&module, stop_fid, &[], std::slice::from_ref(&handle_obj))
        .map_err(|e| e.message)?;
    if let ExecResult::Obj(err) = stopped
        && !matches!(err, Obj::Empty)
    {
        return Err(format!("bench shutdown failed: {}", err.format_obj()));
    }
    result?;
    Ok(true)
}

fn measure_concurrent(
    concurrency: usize,
    worker: impl Fn() -> Result<Vec<f64>, String> + Sync,
) -> Result<Vec<f64>, String> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..concurrency).map(|_| scope.spawn(&worker)).collect();
        let mut samples = Vec::new();
        for handle in handles {
            samples.extend(handle.join().map_err(|_| "benchmark worker panicked")??);
        }
        Ok(samples)
    })
}

fn run_transport_benchmarks(port: u16, payload_1k: &str) -> Result<(), String> {
    let host = format!("127.0.0.1:{port}");
    for (size_lbl, text_len) in [("64b", 42usize), ("16kib", 16 * 1024)] {
        let text = "x".repeat(text_len);
        let json_body = format!("{{\"seq\":1,\"text\":\"{text}\"}}");
        let grpc_framed = frame_grpc_bytes(&proto_encode_msg(1, &text));

        for conc in [1usize, 8, 32] {
            let total_ops = match (size_lbl, conc) {
                ("64b", 1) => 600,
                ("64b", _) => 2400,
                ("16kib", 1) => 300,
                ("16kib", _) => 1200,
                _ => 600,
            };
            let per_worker = total_ops / conc;

            // HTTP/1.1 JSON persistent connections
            let t_wall = Instant::now();
            let samples = measure_concurrent(conc, || {
                let mut conn = Http1KeepAliveConn::connect(port).map_err(|e| e.to_string())?;
                conn.post_json(&host, &json_body)
                    .map_err(|e| e.to_string())?;
                let mut local = Vec::with_capacity(per_worker);
                for _ in 0..per_worker {
                    let t0 = Instant::now();
                    conn.post_json(&host, &json_body)
                        .map_err(|e| e.to_string())?;
                    local.push(t0.elapsed().as_nanos() as f64);
                }
                Ok(local)
            })?;
            print_stat(&summarize_samples(
                format!("http1_json_{size_lbl}_c{conc}"),
                samples,
                t_wall.elapsed(),
                json_body.len(),
            ));

            // gRPC Protobuf multiplexed on ONE h2c TCP connection
            let h2_client = BenchH2Client::connect(port);
            h2_client.call_raw(false, &grpc_framed)?;
            let t_wall = Instant::now();
            let samples = measure_concurrent(conc, || {
                let mut local = Vec::with_capacity(per_worker);
                for _ in 0..per_worker {
                    let t0 = Instant::now();
                    h2_client.call_raw(false, &grpc_framed)?;
                    local.push(t0.elapsed().as_nanos() as f64);
                }
                Ok(local)
            })?;
            print_stat(&summarize_samples(
                format!("grpc_proto_{size_lbl}_c{conc}"),
                samples,
                t_wall.elapsed(),
                grpc_framed.len(),
            ));
        }
    }

    // Server streaming: 1,000 x 1 KiB messages (SSE vs gRPC stream T)
    let stream_bursts = 5usize;
    let mut sse_samples = Vec::with_capacity(stream_bursts);
    let expected_event = format!("data: {payload_1k}");
    let t_sse = Instant::now();
    for _ in 0..stream_bursts {
        let t0 = Instant::now();
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let req = format!("GET /sse1k HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::with_capacity(1100 * 1024);
        s.set_read_timeout(Some(BENCH_TIMEOUT)).unwrap();
        s.read_to_end(&mut buf).expect("SSE read failed");
        assert!(buf.starts_with(b"HTTP/1.1 200 "), "SSE request failed");
        assert_eq!(
            std::str::from_utf8(&buf)
                .unwrap()
                .lines()
                .filter(|line| *line == expected_event)
                .count(),
            1000,
            "incomplete SSE stream"
        );
        sse_samples.push(t0.elapsed().as_nanos() as f64);
    }
    print_stat(&summarize_samples(
        "http1_sse_1000x1kib_burst",
        sse_samples,
        t_sse.elapsed(),
        1000 * 1024,
    ));

    let h2_stream_cli = BenchH2Client::connect(port);
    let mut stream_req_payload = Vec::new();
    stream_req_payload.push(0x08);
    // count = 1000 (varint: 0xe8, 0x07)
    stream_req_payload.extend_from_slice(&[0xe8, 0x07]);
    stream_req_payload.push(0x10);
    // size = 1024 (varint: 0x80, 0x08)
    stream_req_payload.extend_from_slice(&[0x80, 0x08]);
    let stream_framed = frame_grpc_bytes(&stream_req_payload);
    let mut grpc_stream_samples = Vec::with_capacity(stream_bursts);
    let expected_stream: Vec<u8> = (0..1000)
        .flat_map(|seq| frame_grpc_bytes(&proto_encode_msg(seq, payload_1k)))
        .collect();
    let t_gstream = Instant::now();
    for _ in 0..stream_bursts {
        let t0 = Instant::now();
        let data = h2_stream_cli.call_raw(true, &stream_framed)?;
        if data != expected_stream {
            return Err("incomplete or out-of-order gRPC stream".into());
        }
        grpc_stream_samples.push(t0.elapsed().as_nanos() as f64);
    }
    print_stat(&summarize_samples(
        "grpc_stream_1000x1kib_burst",
        grpc_stream_samples,
        t_gstream.elapsed(),
        1000 * 1024,
    ));

    Ok(())
}
