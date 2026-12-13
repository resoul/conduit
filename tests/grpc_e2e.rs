use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use conduit::frontend::compile_source;
use conduit::ir::bundle::{decode_bundle, encode_bundle};
use conduit::native::grpc::frame_message;
use conduit::native::hpack::{self, Header, HpackDecoder};
use conduit::native::http2::{
    self, ACK, CANCEL, CONTINUATION, DATA, END_HEADERS, END_STREAM, ENHANCE_YOUR_CALM,
    FLOW_CONTROL_ERROR, GOAWAY, HEADERS, PING, PREFACE, PROTOCOL_ERROR, REFUSED_STREAM, RST_STREAM,
    SETTING_INITIAL_WINDOW_SIZE, SETTINGS, WINDOW_UPDATE, frame_bytes, header_frames,
};
use conduit::proto::render::render_proto_files;
use conduit::proto::wire::{WIRE_VARINT, WireRaw, WireReader, encode_bytes, encode_tag, encode_varint};
use conduit::vm::{Permissions, Vm};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .unwrap()
        .port()
}

fn wait_port_open(port: u16) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
            return s;
        }
        assert!(Instant::now() < deadline, "timed out waiting for port {}", port);
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Debug, Clone)]
struct RawFrame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

fn read_raw_frame(stream: &mut TcpStream) -> std::io::Result<Option<RawFrame>> {
    let mut hdr = [0u8; 9];
    match stream.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let kind = hdr[3];
    let flags = hdr[4];
    let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok(Some(RawFrame {
        kind,
        flags,
        stream: sid,
        payload,
    }))
}

#[derive(Debug, Default, Clone)]
struct StreamResponse {
    initial_headers: Vec<Header>,
    data_bytes: Vec<u8>,
    trailers: Vec<Header>,
    rst_code: Option<u32>,
    ended: bool,
}

impl StreamResponse {
    fn grpc_status(&self) -> Option<i32> {
        self.trailers
            .iter()
            .chain(self.initial_headers.iter())
            .find(|(k, _)| k == "grpc-status")
            .and_then(|(_, v)| v.parse::<i32>().ok())
    }

    fn grpc_message(&self) -> Option<String> {
        self.trailers
            .iter()
            .chain(self.initial_headers.iter())
            .find(|(k, _)| k == "grpc-message")
            .map(|(_, v)| conduit::native::grpc::percent_decode(v))
    }

    fn messages(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos + 5 <= self.data_bytes.len() {
            let compressed = self.data_bytes[pos];
            assert_eq!(compressed, 0, "unexpected compressed flag");
            let len = u32::from_be_bytes([
                self.data_bytes[pos + 1],
                self.data_bytes[pos + 2],
                self.data_bytes[pos + 3],
                self.data_bytes[pos + 4],
            ]) as usize;
            pos += 5;
            out.push(self.data_bytes[pos..pos + len].to_vec());
            pos += len;
        }
        assert_eq!(pos, self.data_bytes.len(), "trailing bytes in gRPC body");
        out
    }
}

struct TestH2Client {
    stream: TcpStream,
    decoder: HpackDecoder,
    next_sid: u32,
    streams: HashMap<u32, StreamResponse>,
    pending_headers: HashMap<u32, (Vec<u8>, bool)>,
    goaways: Vec<(u32, u32)>,
    ping_ack: Option<[u8; 8]>,
    closed: bool,
}

impl TestH2Client {
    fn connect(port: u16, split_preface: bool, initial_window: Option<u32>) -> Self {
        let mut stream = wait_port_open(port);
        if split_preface {
            stream.write_all(&PREFACE[..4]).unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_millis(15));
            stream.write_all(&PREFACE[4..18]).unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_millis(15));
            stream.write_all(&PREFACE[18..]).unwrap();
        } else {
            stream.write_all(PREFACE).unwrap();
        }
        let settings_payload = match initial_window {
            Some(w) => {
                let mut p = Vec::new();
                p.extend_from_slice(&SETTING_INITIAL_WINDOW_SIZE.to_be_bytes());
                p.extend_from_slice(&w.to_be_bytes());
                p
            }
            None => Vec::new(),
        };
        stream
            .write_all(&frame_bytes(SETTINGS, 0, 0, &settings_payload))
            .unwrap();
        stream.flush().unwrap();

        let mut cli = Self {
            stream,
            decoder: HpackDecoder::new(hpack::DEFAULT_MAX_HEADER_LIST_SIZE),
            next_sid: 1,
            streams: HashMap::new(),
            pending_headers: HashMap::new(),
            goaways: Vec::new(),
            ping_ack: None,
            closed: false,
        };
        cli.pump_until(Duration::from_millis(120), |_| false);
        cli
    }

    fn alloc_stream(&mut self) -> u32 {
        let sid = self.next_sid;
        self.next_sid += 2;
        self.streams.insert(sid, StreamResponse::default());
        sid
    }

    fn start_grpc_stream(
        &mut self,
        path: &str,
        extra_headers: &[(&str, &str)],
        end_stream: bool,
    ) -> u32 {
        let sid = self.alloc_stream();
        let mut hdrs = vec![
            (":method", "POST"),
            (":scheme", "http"),
            (":path", path),
            (":authority", "localhost"),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
        ];
        hdrs.extend_from_slice(extra_headers);
        let block = hpack::encode(&hdrs);
        let frames = header_frames(sid, &block, end_stream, 16_384);
        self.stream.write_all(&frames).unwrap();
        self.stream.flush().unwrap();
        sid
    }

    fn send_grpc_message(&mut self, sid: u32, msg: &[u8], end_stream: bool) {
        let framed = frame_message(msg).unwrap();
        let flags = if end_stream { END_STREAM } else { 0 };
        self.stream
            .write_all(&frame_bytes(DATA, flags, sid, &framed))
            .unwrap();
        self.stream.flush().unwrap();
    }

    fn finish_send(&mut self, sid: u32) {
        self.stream
            .write_all(&frame_bytes(DATA, END_STREAM, sid, &[]))
            .unwrap();
        self.stream.flush().unwrap();
    }

    fn send_rst(&mut self, sid: u32, code: u32) {
        self.stream
            .write_all(&frame_bytes(RST_STREAM, 0, sid, &code.to_be_bytes()))
            .unwrap();
        self.stream.flush().unwrap();
    }

    fn pump_once(&mut self, timeout: Duration) -> bool {
        let _ = self.stream.set_read_timeout(Some(timeout));
        match read_raw_frame(&mut self.stream) {
            Ok(Some(frame)) => {
                match frame.kind {
                    SETTINGS => {
                        if frame.flags & ACK == 0 {
                            let _ = self.stream.write_all(&frame_bytes(SETTINGS, ACK, 0, &[]));
                            let _ = self.stream.flush();
                        }
                    }
                    PING => {
                        if frame.flags & ACK != 0 {
                            self.ping_ack = frame.payload.as_slice().try_into().ok();
                        } else if frame.payload.len() == 8 {
                            let _ = self
                                .stream
                                .write_all(&frame_bytes(PING, ACK, 0, &frame.payload));
                            let _ = self.stream.flush();
                        }
                    }
                    GOAWAY => {
                        if frame.payload.len() >= 8 {
                            let last_sid = u32::from_be_bytes([
                                frame.payload[0],
                                frame.payload[1],
                                frame.payload[2],
                                frame.payload[3],
                            ]) & 0x7fff_ffff;
                            let code = u32::from_be_bytes([
                                frame.payload[4],
                                frame.payload[5],
                                frame.payload[6],
                                frame.payload[7],
                            ]);
                            self.goaways.push((last_sid, code));
                        }
                    }
                    RST_STREAM => {
                        if frame.payload.len() == 4 {
                            let code = u32::from_be_bytes([
                                frame.payload[0],
                                frame.payload[1],
                                frame.payload[2],
                                frame.payload[3],
                            ]);
                            let entry = self.streams.entry(frame.stream).or_default();
                            entry.rst_code = Some(code);
                            entry.ended = true;
                        }
                    }
                    HEADERS => {
                        let end_h = frame.flags & END_HEADERS != 0;
                        let end_s = frame.flags & END_STREAM != 0;
                        if end_h {
                            let decoded = self.decoder.decode(&frame.payload).unwrap();
                            let entry = self.streams.entry(frame.stream).or_default();
                            if entry.initial_headers.is_empty() && !end_s {
                                entry.initial_headers = decoded;
                            } else if entry.initial_headers.is_empty() && end_s {
                                entry.initial_headers = decoded;
                                entry.ended = true;
                            } else {
                                entry.trailers = decoded;
                                if end_s {
                                    entry.ended = true;
                                }
                            }
                        } else {
                            self.pending_headers
                                .insert(frame.stream, (frame.payload, end_s));
                        }
                    }
                    CONTINUATION => {
                        if let Some((mut buf, mut end_s)) =
                            self.pending_headers.remove(&frame.stream)
                        {
                            buf.extend_from_slice(&frame.payload);
                            end_s |= frame.flags & END_STREAM != 0;
                            if frame.flags & END_HEADERS != 0 {
                                let decoded = self.decoder.decode(&buf).unwrap();
                                let entry = self.streams.entry(frame.stream).or_default();
                                if entry.initial_headers.is_empty() && !end_s {
                                    entry.initial_headers = decoded;
                                } else {
                                    entry.trailers = decoded;
                                    if end_s {
                                        entry.ended = true;
                                    }
                                }
                            } else {
                                self.pending_headers.insert(frame.stream, (buf, end_s));
                            }
                        }
                    }
                    DATA => {
                        let len = frame.payload.len();
                        let entry = self.streams.entry(frame.stream).or_default();
                        entry.data_bytes.extend_from_slice(&frame.payload);
                        if frame.flags & END_STREAM != 0 {
                            entry.ended = true;
                        }
                        // The small shutdown response fits in the initial window.
                        // Avoid writing back to a closing socket before reading its trailers.
                        if len > 0 && self.goaways.is_empty() {
                            let inc = len as u32;
                            let _ = self.stream.write_all(&frame_bytes(
                                WINDOW_UPDATE,
                                0,
                                0,
                                &inc.to_be_bytes(),
                            ));
                            let _ = self.stream.write_all(&frame_bytes(
                                WINDOW_UPDATE,
                                0,
                                frame.stream,
                                &inc.to_be_bytes(),
                            ));
                            let _ = self.stream.flush();
                        }
                    }
                    WINDOW_UPDATE => {}
                    _ => {}
                }
                true
            }
            Ok(None) => {
                self.closed = true;
                false
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            Err(_) => {
                self.closed = true;
                false
            }
        }
    }

    fn pump_until<F: FnMut(&Self) -> bool>(&mut self, timeout: Duration, mut done: F) {
        let deadline = Instant::now() + timeout;
        while !done(self) && !self.closed && Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            self.pump_once(rem.min(Duration::from_millis(30)));
        }
    }

    fn unary_call(
        &mut self,
        path: &str,
        extra_headers: &[(&str, &str)],
        req_msg: &[u8],
    ) -> StreamResponse {
        let sid = self.start_grpc_stream(path, extra_headers, false);
        self.send_grpc_message(sid, req_msg, true);
        self.pump_until(Duration::from_secs(5), |c| {
            c.streams.get(&sid).is_some_and(|s| s.ended)
        });
        self.streams.get(&sid).cloned().unwrap()
    }
}

fn proto_encode_string(tag: u32, s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    if !s.is_empty() {
        encode_bytes(&mut out, tag, s.as_bytes());
    }
    out
}

fn proto_encode_int(tag: u32, v: i64) -> Vec<u8> {
    let mut out = Vec::new();
    if v != 0 {
        encode_tag(&mut out, tag, WIRE_VARINT);
        encode_varint(&mut out, v as u64);
    }
    out
}

fn proto_decode_fields(bytes: &[u8]) -> Vec<(u32, u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut r = WireReader::new(bytes);
    while !r.is_done() {
        let (tag, raw) = r.read_field().unwrap();
        match raw {
            WireRaw::Varint(v) => out.push((tag, v, Vec::new())),
            WireRaw::Bytes(b) => out.push((tag, 0, b.to_vec())),
            WireRaw::Fixed64(v) => out.push((tag, v, Vec::new())),
            WireRaw::Fixed32(v) => out.push((tag, u64::from(v), Vec::new())),
        }
    }
    out
}

fn run_bg_app_source(src: &str) -> (Vm, Arc<conduit::ir::Module>, conduit::vm::value::Obj) {
    let module = Arc::new(compile_source(src).unwrap_or_else(|e| panic!("compile failed:\n{}", e)));
    let main_id = module.func_id("main").expect("main function");
    let mut vm = Vm::with_permissions(Permissions::allow_all());
    let res = vm.call(&module, main_id, &[], &[]).expect("top-level run failed");
    let handle = match res {
        conduit::vm::ExecResult::Obj(o) => {
            if let conduit::vm::value::Obj::Record(rec) = &o
                && rec.schema_id == conduit::vm::value::SCHEMA_APP_ERROR
            {
                panic!("app.start failed: {} ({})", rec.get_obj(0).format_obj(), rec.get_obj(1).format_obj());
            }
            o
        }
        other => panic!("expected Obj handle from main(), got {:?}", other),
    };
    (vm, module, handle)
}

#[test]
fn grpc_compiler_negative_diagnostics() {
    let conflict = compile_source(r#"
        enum Shape { @proto.tag(1) Rect(@proto.tag(1) label: String) }
        struct ShapeRectPayload { @proto.tag(1) label: String }
        struct Req { @proto.tag(1) shape: Shape }
        service Svc { rpc Ping(req: Req) -> Req { return req } }
    "#).expect_err("payload must not shadow a user type");
    assert!(conflict.contains("ShapeRectPayload") && conflict.contains("collides"), "{conflict}");

    let cases: &[(&str, &str)] = &[
        (
            "missing tag",
            r#"
            struct Req { name: String }
            service Svc { rpc Ping(req: Req) -> Req { return req } }
            "#,
        ),
        (
            "tag zero",
            r#"
            struct Req { @proto.tag(0) name: String }
            service Svc { rpc Ping(req: Req) -> Req { return req } }
            "#,
        ),
        (
            "duplicate tag",
            r#"
            struct Req { @proto.tag(1) a: String, @proto.tag(1) b: String }
            service Svc { rpc Ping(req: Req) -> Req { return req } }
            "#,
        ),
        (
            "reserved range 19000..=19999",
            r#"
            struct Req { @proto.tag(19001) a: String }
            service Svc { rpc Ping(req: Req) -> Req { return req } }
            "#,
        ),
        (
            "proto reserved collision",
            r#"
            @proto.reserved(2, 5..7, "old")
            struct Req { @proto.tag(6) name: String }
            service Svc { rpc Ping(req: Req) -> Req { return req } }
            "#,
        ),
        (
            "generic struct in rpc",
            r#"
            struct Boxed<T> { @proto.tag(1) v: T }
            service Svc { rpc Ping(req: Boxed<String>) -> Boxed<String> { return req } }
            "#,
        ),
        (
            "non-optional cycle",
            r#"
            struct Node { @proto.tag(1) next: Node }
            service Svc { rpc Ping(req: Node) -> Node { return req } }
            "#,
        ),
        (
            "bad grpc status",
            r#"
            @grpc.status("NOT_A_REAL_CODE")
            error Bad { message: String }
            struct Req { @proto.tag(1) name: String }
            service Svc { rpc Ping(req: Req) -> Req | Bad { return req } }
            "#,
        ),
        (
            "grpc context not last",
            r#"
            import * as grpc from "cdt.grpc"
            struct Req { @proto.tag(1) name: String }
            service Svc { rpc Ping(ctx: grpc.Context, req: Req) -> Req { return req } }
            "#,
        ),
        (
            "void in stream",
            r#"
            struct Req { @proto.tag(1) name: String }
            service Svc { rpc Bad(req: stream Void) -> Req { return Req(name: "") } }
            "#,
        ),
        (
            "app grpc addr conflict",
            r#"
            import * as http from "cdt.http"
            struct Req { @proto.tag(1) name: String }
            service Svc { rpc Ping(req: Req) -> Req { return req } }
            func hello(_req: http.Request) -> http.Response { return http.text("ok") }
            router Api { get "/" => hello }
            app Conflict {
                http Api on "127.0.0.1:18080"
                grpc Svc on "127.0.0.1:18081"
            }
            "#,
        ),
    ];

    for (label, src) in cases {
        let res = compile_source(src);
        assert!(res.is_err(), "expected compile error for '{}'", label);
    }
}

#[test]
fn grpc_all_modes_shared_port_features_and_dos() {
    let port = free_port();
    let src = format!(
        r#"
        import * as app from "cdt.app"
        import * as chan from "cdt.chan"
        import * as grpc from "cdt.grpc"
        import * as http from "cdt.http"
        import * as time from "cdt.time"
        import * as validation from "cdt.validation"

        enum Role {{
            @proto.tag(0) Guest
            @proto.tag(1) Admin
        }}

        enum Shape {{
            @proto.tag(1) Circle(@proto.tag(1) radius: Float)
            @proto.tag(2) Rect(@proto.tag(1) label: String)
        }}

        @grpc.status("NOT_FOUND")
        error NotFoundErr {{
            message: String
        }}

        @grpc.status("ALREADY_EXISTS")
        error DupErr {{
            message: String
        }}

        struct HelloReq {{
            @proto.tag(1) @validation.min_len(1) name: String
            @proto.tag(2) role: Role
            @proto.tag(3) shape: Shape?
        }}

        struct HelloResp {{
            @proto.tag(1) message: String
            @proto.tag(2) meta_hdr: String
            @proto.tag(3) has_deadline: Bool
            @proto.tag(4) role: Role
            @proto.tag(5) tags: [String]
            @proto.tag(6) attrs: Map<String, Int>
        }}

        struct Tick {{
            @proto.tag(1) n: Int
            @proto.tag(2) text: String
        }}

        struct SumResp {{
            @proto.tag(1) total: Int
            @proto.tag(2) count: Int
        }}

        @proto.package("demo.v1")
        service Demo {{
            rpc EchoText(value: String) -> String {{ return value }}
            rpc EchoBytes(value: Bytes) -> Bytes {{ return value }}
            rpc StreamText(value: String) -> stream String {{
                ch := chan.open<String>(2)
                spawn {{
                    ch.send(value)
                    ch.close()
                }}
                return ch
            }}
            rpc StreamBytes(value: Bytes) -> stream Bytes {{
                ch := chan.open<Bytes>(2)
                spawn {{
                    ch.send(value)
                    ch.close()
                }}
                return ch
            }}
            rpc SayHello(req: HelloReq, ctx: grpc.Context) -> HelloResp | NotFoundErr {{
                if req.name == "missing" {{
                    return NotFoundErr(message: "no such user")
                }}
                hdr := ctx.metadata("x-trace") ?? "none"
                has_dl := ctx.deadline_ms() != nil
                _peer := ctx.peer()
                return HelloResp(
                    message: "hello {{req.name}}",
                    meta_hdr: hdr,
                    has_deadline: has_dl,
                    role: req.role,
                    tags: ["a", "b"],
                    attrs: ["k": 7],
                )
            }}

            rpc Square(n: Int) -> Int {{
                return n * n
            }}

            rpc Ping() -> Void | DupErr {{
                return
            }}

            rpc PingFail() -> Void | DupErr {{
                return DupErr(message: "duplicate ping")
            }}

            rpc CountUp(n: Int, ctx: grpc.Context) -> stream Tick {{
                ch := chan.open<Tick>(8)
                spawn {{
                    var i = 0
                    while i < n {{
                        if ctx.cancelled() {{
                            ch.close()
                            return
                        }}
                        ch.send(Tick(n: i, text: "tick-{{i}}"))
                        i += 1
                    }}
                    ch.close()
                }}
                return ch
            }}

            rpc FailAfterOne(n: Int) -> stream Tick {{
                ch := chan.open<Tick>(4)
                spawn {{
                    if n > 0 {{
                        ch.send(Tick(n: 1, text: "first"))
                    }}
                    ch.fail(NotFoundErr(message: "boom-midstream"))
                }}
                return ch
            }}

            rpc Sum(reqs: stream Tick) -> SumResp {{
                var total = 0
                var count = 0
                for item in reqs {{
                    total += item.n
                    count += 1
                }}
                return SumResp(total: total, count: count)
            }}

            rpc Chat(reqs: stream Tick, ctx: grpc.Context) -> stream Tick {{
                out := chan.open<Tick>(8)
                spawn {{
                    for item in reqs {{
                        if ctx.cancelled() {{
                            break
                        }}
                        out.send(Tick(n: item.n * 10, text: "echo:{{item.text}}"))
                    }}
                    out.close()
                }}
                return out
            }}

            rpc SlowWait(n: Int, ctx: grpc.Context) -> Int {{
                var spins = 0
                while spins < 100 && !ctx.cancelled() {{
                    _s := time.sleep(10)
                    spins += 1
                }}
                if ctx.cancelled() {{
                    return -1
                }}
                return n
            }}

            rpc CpuSpin(n: Int) -> Int {{
                var acc = 0
                while n >= 0 {{
                    acc += 1
                }}
                return acc
            }}

            rpc BlockingSleep(ms: Int) -> Int {{
                _s := time.sleep(ms)
                return ms
            }}

            rpc ChatValidated(reqs: stream HelloReq) -> stream Tick {{
                out := chan.open<Tick>(4)
                spawn {{
                    var idx = 0
                    for item in reqs {{
                        out.send(Tick(n: idx, text: item.name))
                        idx += 1
                    }}
                    out.close()
                }}
                return out
            }}
        }}

        func hello_handler(_req: http.Request) -> http.Response {{
            return http.text("http-ok")
        }}

        router Api {{
            get "/hello" => hello_handler
        }}

        app Shared {{
            http Api on "127.0.0.1:{port}"
            grpc Demo
            shutdown 500ms
        }}

        export func main() -> app.App | app.AppError {{
            return app.start<Shared>()
        }}

        export func stop_srv(h: app.App) -> Void | app.AppError {{
            return h.stop()
        }}
        "#
    );

    let (mut vm, module, handle) = run_bg_app_source(&src);

    // 1. Plain HTTP/1.1 request on the SAME port (plus "PRI / HTTP/1.1" fallback).
    {
        let mut s = wait_port_open(port);
        s.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("HTTP/1.1 200 OK") && resp.contains("http-ok"), "{}", resp);

        let mut pri = wait_port_open(port);
        pri.write_all(b"PRI ").unwrap();
        pri.flush().unwrap();
        std::thread::sleep(Duration::from_millis(10));
        pri.write_all(b"/hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut pri_resp = String::new();
        pri.read_to_string(&mut pri_resp).unwrap();
        assert!(
            pri_resp.contains("405")
                || pri_resp.contains("400")
                || pri_resp.contains("404")
                || pri_resp.contains("200"),
            "{}",
            pri_resp
        );
    }

    // 2. Connect H2 client with split 24-byte preface across writes!
    let mut cli = TestH2Client::connect(port, true, None);

    for (kind, value) in [("Text", "Привет".as_bytes()), ("Bytes", &b"\xff\x00\x80"[..])] {
        for data in [value, &[]] {
            let mut payload = Vec::new();
            if !data.is_empty() {
                encode_bytes(&mut payload, 1, data);
            }
            for mode in ["Echo", "Stream"] {
                let path = format!("/demo.v1.Demo/{mode}{kind}");
                let r = cli.unary_call(&path, &[], &payload);
                assert_eq!(r.grpc_status(), Some(0), "{path}");
                assert_eq!(r.messages(), [payload.clone()], "{path}");
            }
        }
    }

    // 3. Unary OK + metadata + enum + list + map.
    let mut req = proto_encode_string(1, "world");
    req.extend_from_slice(&proto_encode_int(2, 1));
    let r = cli.unary_call("/demo.v1.Demo/SayHello", &[("x-trace", "abc-123")], &req);
    assert_eq!(r.grpc_status(), Some(0));
    let fields = proto_decode_fields(&r.messages()[0]);
    assert!(fields.iter().any(|(t, _, b)| *t == 1 && b == b"hello world"));
    assert!(fields.iter().any(|(t, _, b)| *t == 2 && b == b"abc-123"));
    assert!(fields.iter().any(|(t, v, _)| *t == 4 && *v == 1));

    // 4. Unary @grpc.status("NOT_FOUND") error mapping.
    let missing_req = proto_encode_string(1, "missing");
    let r_nf = cli.unary_call("/demo.v1.Demo/SayHello", &[], &missing_req);
    assert_eq!(r_nf.grpc_status(), Some(conduit::native::grpc::NOT_FOUND));
    assert_eq!(r_nf.grpc_message().as_deref(), Some("no such user"));

    // 5. Validation failure -> INVALID_ARGUMENT (empty name fails min_len(1)).
    let r_bad = cli.unary_call("/demo.v1.Demo/SayHello", &[], &[]);
    assert_eq!(r_bad.grpc_status(), Some(conduit::native::grpc::INVALID_ARGUMENT));

    // 6. Scalar wrapper RPC.
    let sq_req = proto_encode_int(1, 9);
    let r_sq = cli.unary_call("/demo.v1.Demo/Square", &[], &sq_req);
    assert_eq!(r_sq.grpc_status(), Some(0));
    let sq_fields = proto_decode_fields(&r_sq.messages()[0]);
    assert_eq!(sq_fields[0].1, 81);

    // 7. Void OK & Void | Error.
    let r_ping = cli.unary_call("/demo.v1.Demo/Ping", &[], &[]);
    assert_eq!(r_ping.grpc_status(), Some(0));
    let r_pf = cli.unary_call("/demo.v1.Demo/PingFail", &[], &[]);
    assert_eq!(r_pf.grpc_status(), Some(conduit::native::grpc::ALREADY_EXISTS));

    // 8. Missing method -> UNIMPLEMENTED, bad content-type -> HTTP 415, bad method -> 405.
    let r_unimpl = cli.unary_call("/demo.v1.Demo/NoSuchMethod", &[], &[]);
    assert_eq!(r_unimpl.grpc_status(), Some(conduit::native::grpc::UNIMPLEMENTED));

    let bad_ct_sid = cli.alloc_stream();
    let bad_ct_hdrs = hpack::encode(&[
        (":method", "POST"),
        (":scheme", "http"),
        (":path", "/demo.v1.Demo/SayHello"),
        (":authority", "localhost"),
        ("content-type", "application/json"),
    ]);
    cli.stream
        .write_all(&header_frames(bad_ct_sid, &bad_ct_hdrs, true, 16_384))
        .unwrap();
    cli.stream.flush().unwrap();
    cli.pump_until(Duration::from_secs(2), |c| c.streams[&bad_ct_sid].ended);
    assert!(
        cli.streams[&bad_ct_sid]
            .initial_headers
            .iter()
            .any(|(k, v)| k == ":status" && v == "415")
    );

    // 9. Server-streaming OK & midstream fail via Chan.fail(err).
    let r_stream = cli.unary_call("/demo.v1.Demo/CountUp", &[], &proto_encode_int(1, 4));
    assert_eq!(r_stream.grpc_status(), Some(0));
    assert_eq!(r_stream.messages().len(), 4);

    let r_fail_mid = cli.unary_call("/demo.v1.Demo/FailAfterOne", &[], &proto_encode_int(1, 1));
    assert_eq!(r_fail_mid.grpc_status(), Some(conduit::native::grpc::NOT_FOUND));
    assert_eq!(r_fail_mid.messages().len(), 1);
    assert_eq!(r_fail_mid.grpc_message().as_deref(), Some("boom-midstream"));

    let r_fail_before = cli.unary_call("/demo.v1.Demo/FailAfterOne", &[], &proto_encode_int(1, 0));
    assert_eq!(r_fail_before.grpc_status(), Some(conduit::native::grpc::NOT_FOUND));
    assert_eq!(r_fail_before.messages().len(), 0);

    // 10. Client-streaming.
    let cs_sid = cli.start_grpc_stream("/demo.v1.Demo/Sum", &[], false);
    for i in 1..=5 {
        let mut t = proto_encode_int(1, i);
        t.extend_from_slice(&proto_encode_string(2, "x"));
        cli.send_grpc_message(cs_sid, &t, false);
    }
    cli.finish_send(cs_sid);
    cli.pump_until(Duration::from_secs(5), |c| c.streams[&cs_sid].ended);
    let cs_resp = &cli.streams[&cs_sid];
    assert_eq!(cs_resp.grpc_status(), Some(0));
    let sum_fields = proto_decode_fields(&cs_resp.messages()[0]);
    assert!(sum_fields.iter().any(|(t, v, _)| *t == 1 && *v == 15));
    assert!(sum_fields.iter().any(|(t, v, _)| *t == 2 && *v == 5));

    // 11. Bidi streaming.
    let bd_sid = cli.start_grpc_stream("/demo.v1.Demo/Chat", &[], false);
    for i in 1..=3 {
        let mut t = proto_encode_int(1, i);
        t.extend_from_slice(&proto_encode_string(2, &format!("m{}", i)));
        cli.send_grpc_message(bd_sid, &t, false);
    }
    cli.finish_send(bd_sid);
    cli.pump_until(Duration::from_secs(5), |c| c.streams[&bd_sid].ended);
    assert_eq!(cli.streams[&bd_sid].grpc_status(), Some(0));
    assert_eq!(cli.streams[&bd_sid].messages().len(), 3);

    // 12. Parallel streams + metadata isolation.
    let s1 = cli.start_grpc_stream("/demo.v1.Demo/SayHello", &[("x-trace", "trace-1")], false);
    let s2 = cli.start_grpc_stream("/demo.v1.Demo/SayHello", &[("x-trace", "trace-2")], false);
    cli.send_grpc_message(s1, &proto_encode_string(1, "one"), true);
    cli.send_grpc_message(s2, &proto_encode_string(1, "two"), true);
    cli.pump_until(Duration::from_secs(5), |c| {
        c.streams[&s1].ended && c.streams[&s2].ended
    });
    let f1 = proto_decode_fields(&cli.streams[&s1].messages()[0]);
    let f2 = proto_decode_fields(&cli.streams[&s2].messages()[0]);
    assert!(f1.iter().any(|(t, _, b)| *t == 2 && b == b"trace-1"));
    assert!(f2.iter().any(|(t, _, b)| *t == 2 && b == b"trace-2"));

    // 13. grpc-timeout deadline exceeded (with & without ctx.cancelled()) + RST_STREAM cancellation.
    let dl_resp = cli.unary_call(
        "/demo.v1.Demo/SlowWait",
        &[("grpc-timeout", "40m")],
        &proto_encode_int(1, 7),
    );
    assert_eq!(
        dl_resp.grpc_status(),
        Some(conduit::native::grpc::DEADLINE_EXCEEDED)
    );

    let cpu_started = Instant::now();
    let cpu_resp = cli.unary_call(
        "/demo.v1.Demo/CpuSpin",
        &[("grpc-timeout", "40m")],
        &proto_encode_int(1, 1),
    );
    assert_eq!(
        cpu_resp.grpc_status(),
        Some(conduit::native::grpc::DEADLINE_EXCEEDED)
    );
    assert!(cpu_started.elapsed() < Duration::from_secs(2));

    let sleep_started = Instant::now();
    let sleep_resp = cli.unary_call(
        "/demo.v1.Demo/BlockingSleep",
        &[("grpc-timeout", "40m")],
        &proto_encode_int(1, 5000),
    );
    assert_eq!(
        sleep_resp.grpc_status(),
        Some(conduit::native::grpc::DEADLINE_EXCEEDED)
    );
    assert!(sleep_started.elapsed() < Duration::from_secs(2));

    // Worker stays healthy for subsequent RPCs after interrupted deadline calls.
    let after_dl = cli.unary_call("/demo.v1.Demo/Square", &[], &proto_encode_int(1, 6));
    assert_eq!(after_dl.grpc_status(), Some(0));
    assert_eq!(proto_decode_fields(&after_dl.messages()[0])[0].1, 36);

    // Bidi stream validation error preserves INVALID_ARGUMENT instead of UNAVAILABLE.
    let bd_val_sid = cli.start_grpc_stream("/demo.v1.Demo/ChatValidated", &[], false);
    cli.send_grpc_message(bd_val_sid, &[], false);
    cli.pump_until(Duration::from_secs(3), |c| c.streams[&bd_val_sid].ended);
    assert_eq!(
        cli.streams[&bd_val_sid].grpc_status(),
        Some(conduit::native::grpc::INVALID_ARGUMENT)
    );

    let rst_sid = cli.start_grpc_stream("/demo.v1.Demo/SlowWait", &[], false);
    cli.send_grpc_message(rst_sid, &proto_encode_int(1, 7), true);
    std::thread::sleep(Duration::from_millis(20));
    cli.send_rst(rst_sid, CANCEL);

    // 14. Small client initial window flow control + zero-window deadline unblock.
    let mut win_cli = TestH2Client::connect(port, false, Some(64));
    let win_resp = win_cli.unary_call("/demo.v1.Demo/CountUp", &[], &proto_encode_int(1, 8));
    assert_eq!(win_resp.grpc_status(), Some(0));
    assert_eq!(win_resp.messages().len(), 8);

    let mut stalled_cli = TestH2Client::connect(port, false, Some(0));
    let stalled_started = Instant::now();
    let stalled_resp = stalled_cli.unary_call(
        "/demo.v1.Demo/CountUp",
        &[("grpc-timeout", "60m")],
        &proto_encode_int(1, 8),
    );
    assert_eq!(
        stalled_resp.grpc_status(),
        Some(conduit::native::grpc::DEADLINE_EXCEEDED)
    );
    assert!(stalled_started.elapsed() < Duration::from_secs(2));
    drop(stalled_cli);

    // 15. Real-TCP DoS checks (rapid reset, CONTINUATION flood, zero WINDOW_UPDATE, empty DATA flood).
    {
        let mut s = wait_port_open(port);
        s.write_all(PREFACE).unwrap();
        s.write_all(&frame_bytes(SETTINGS, 0, 0, &[])).unwrap();
        // Zero WINDOW_UPDATE on stream 0 -> PROTOCOL_ERROR
        s.write_all(&frame_bytes(WINDOW_UPDATE, 0, 0, &0u32.to_be_bytes()))
            .unwrap();
        s.flush().unwrap();
        let mut saw_proto_err = false;
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            match read_raw_frame(&mut s) {
                Ok(Some(f)) if f.kind == GOAWAY => {
                    let code = u32::from_be_bytes([f.payload[4], f.payload[5], f.payload[6], f.payload[7]]);
                    if code == PROTOCOL_ERROR {
                        saw_proto_err = true;
                        break;
                    }
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        assert!(saw_proto_err, "expected PROTOCOL_ERROR GOAWAY on zero WINDOW_UPDATE");
    }
    {
        let mut s = wait_port_open(port);
        s.write_all(PREFACE).unwrap();
        s.write_all(&frame_bytes(SETTINGS, 0, 0, &[])).unwrap();
        // Connection window overflow -> FLOW_CONTROL_ERROR
        s.write_all(&frame_bytes(
            WINDOW_UPDATE,
            0,
            0,
            &(http2::MAX_WINDOW as u32).to_be_bytes(),
        ))
        .unwrap();
        s.flush().unwrap();
        let mut saw_fc = false;
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            match read_raw_frame(&mut s) {
                Ok(Some(f)) if f.kind == GOAWAY => {
                    let code = u32::from_be_bytes([f.payload[4], f.payload[5], f.payload[6], f.payload[7]]);
                    if code == FLOW_CONTROL_ERROR {
                        saw_fc = true;
                        break;
                    }
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        assert!(saw_fc, "expected FLOW_CONTROL_ERROR GOAWAY on window overflow");
    }
    {
        // Rapid reset CVE-2023-44487 over live TCP -> ENHANCE_YOUR_CALM / close
        let mut s = wait_port_open(port);
        s.write_all(PREFACE).unwrap();
        s.write_all(&frame_bytes(SETTINGS, 0, 0, &[])).unwrap();
        let hdr = hpack::encode(&[
            (":method", "POST"),
            (":path", "/demo.v1.Demo/SlowWait"),
            ("content-type", "application/grpc"),
        ]);
        for i in 0..25u32 {
            let sid = i * 2 + 1;
            let _ = s.write_all(&frame_bytes(HEADERS, END_HEADERS, sid, &hdr));
            let _ = s.write_all(&frame_bytes(RST_STREAM, 0, sid, &CANCEL.to_be_bytes()));
        }
        let _ = s.flush();
        let mut saw_rapid_reject = false;
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            match read_raw_frame(&mut s) {
                Ok(Some(f)) if f.kind == GOAWAY => {
                    let code = u32::from_be_bytes([f.payload[4], f.payload[5], f.payload[6], f.payload[7]]);
                    assert!(code == ENHANCE_YOUR_CALM || code == PROTOCOL_ERROR);
                    saw_rapid_reject = true;
                    break;
                }
                Ok(None) | Err(_) => {
                    saw_rapid_reject = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_rapid_reject);
    }
    {
        let mut s = wait_port_open(port);
        s.write_all(PREFACE).unwrap();
        s.write_all(&frame_bytes(SETTINGS, 0, 0, &[])).unwrap();
        // CONTINUATION flood (> 8 continuations)
        let hdr = hpack::encode(&[
            (":method", "POST"),
            (":path", "/demo.v1.Demo/Square"),
            ("content-type", "application/grpc"),
        ]);
        s.write_all(&frame_bytes(HEADERS, 0, 1, &hdr)).unwrap();
        for _ in 0..10 {
            s.write_all(&frame_bytes(CONTINUATION, 0, 1, &[0x82])).unwrap();
        }
        s.flush().unwrap();
        let mut got_goaway_or_close = false;
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            match read_raw_frame(&mut s) {
                Ok(Some(f)) if f.kind == GOAWAY => {
                    let code = u32::from_be_bytes([f.payload[4], f.payload[5], f.payload[6], f.payload[7]]);
                    assert!(code == ENHANCE_YOUR_CALM || code == PROTOCOL_ERROR);
                    got_goaway_or_close = true;
                    break;
                }
                Ok(None) | Err(_) => {
                    got_goaway_or_close = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(got_goaway_or_close);
    }

    // 16. Two-phase GOAWAY + clean shutdown via app handle.
    drop(cli);
    drop(win_cli);
    let stop_id = module.func_id("stop_srv").expect("stop_srv");
    let stop_res = vm
        .call(&module, stop_id, &[], std::slice::from_ref(&handle))
        .expect("stop_srv");
    assert!(matches!(
        stop_res,
        conduit::vm::ExecResult::Scalar(0)
            | conduit::vm::ExecResult::Void
            | conduit::vm::ExecResult::Obj(conduit::vm::value::Obj::Empty)
    ));
}

#[test]
fn grpc_only_port_shutdown_goaway_limits_bundle_and_cli() {
    let port = free_port();
    let src = format!(
        r#"
        import * as app from "cdt.app"
        import * as grpc from "cdt.grpc"
        import * as time from "cdt.time"

        struct EchoReq {{
            @proto.tag(1) text: String
        }}

        struct EchoResp {{
            @proto.tag(1) text: String
        }}

        @proto.package("echo.v1")
        service Echo {{
            rpc Say(req: EchoReq) -> EchoResp {{
                return EchoResp(text: req.text)
            }}

            rpc Slow(req: EchoReq) -> EchoResp {{
                _s := time.sleep(80)
                return EchoResp(text: "done:{{req.text}}")
            }}
        }}

        app GrpcOnly {{
            grpc Echo on "127.0.0.1:{port}"
            shutdown 500ms
        }}

        export func start_srv() -> app.App | app.AppError {{
            return app.start<GrpcOnly>()
        }}

        export func stop_srv(h: app.App) -> Void | app.AppError {{
            return h.stop()
        }}

        test "service static call in test block" {{
            out := Echo.Say(EchoReq(text: "unit"))
            assert_eq(out.text, "unit")
        }}
        "#
    );

    // Compile, encode .cdtb bundle, decode .cdtb bundle, execute!
    let compiled = compile_source(&src).expect("compile grpc-only");
    let main_id = compiled
        .functions
        .iter()
        .position(|f| f.name == "start_srv")
        .unwrap() as u32;
    let bundle_bytes = encode_bundle(&compiled, main_id, 1).expect("encode bundle");
    let (decoded_mod, decoded_start_id, _) = decode_bundle(&bundle_bytes).expect("decode bundle");
    let decoded_mod = Arc::new(decoded_mod);

    // Check rendered .proto output deterministically.
    let proto_text = render_proto_files(&decoded_mod.grpc_services);
    assert!(proto_text.contains("package echo.v1;"), "{}", proto_text);
    assert!(proto_text.contains("service Echo {"), "{}", proto_text);
    assert!(proto_text.contains("rpc Say(EchoReq) returns (EchoResp);"), "{}", proto_text);

    // Start gRPC-only server from decoded .cdtb bundle!
    let mut vm = Vm::with_permissions(Permissions::allow_all());
    let start_res = vm
        .call(&decoded_mod, decoded_start_id, &[], &[])
        .expect("start_srv");
    let handle_obj = match start_res {
        conduit::vm::ExecResult::Obj(o) => {
            if let conduit::vm::value::Obj::Record(rec) = &o
                && rec.schema_id == conduit::vm::value::SCHEMA_APP_ERROR
            {
                panic!("app.start failed: {} ({})", rec.get_obj(0).format_obj(), rec.get_obj(1).format_obj());
            }
            o
        }
        other => panic!("expected AppHandle, got {:?}", other),
    };

    // 1. Plain HTTP/1.1 on gRPC-only port -> 404 Not Found.
    {
        let mut s = wait_port_open(port);
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "{}", resp);
    }

    // 2. Start Slow RPC, then trigger graceful shutdown -> observe two-phase GOAWAY + completed RPC!
    let mut cli = TestH2Client::connect(port, false, None);
    let slow_sid = cli.start_grpc_stream("/echo.v1.Echo/Slow", &[], false);
    // The ACK proves the server processed HEADERS before shutdown.
    // Hold the body until GOAWAY so the RPC cannot finish before stop_srv.
    let marker = *b"accepted";
    cli.stream.write_all(&frame_bytes(PING, 0, 0, &marker)).unwrap();
    cli.pump_until(Duration::from_secs(3), |c| c.ping_ack == Some(marker));
    assert_eq!(cli.ping_ack, Some(marker), "server did not acknowledge request barrier");
    assert!(!cli.streams[&slow_sid].ended, "{:?}", cli.streams[&slow_sid]);

    // Keep servicing the shutdown PING while stop_srv waits for active calls.
    let client = std::thread::spawn(move || {
        cli.pump_until(Duration::from_secs(3), |c| c.goaways.len() >= 2);
        assert_eq!(
            cli.goaways,
            [(0x7fff_ffff, http2::NO_ERROR), (slow_sid, http2::NO_ERROR)],
            "unexpected GOAWAY sequence, response={:?}", cli.streams[&slow_sid]
        );
        cli.send_grpc_message(slow_sid, &proto_encode_string(1, "grace"), true);
        cli.pump_until(Duration::from_secs(3), |c| c.streams[&slow_sid].ended);
        cli.streams.remove(&slow_sid).unwrap()
    });

    let stop_id = decoded_mod
        .functions
        .iter()
        .position(|f| f.name == "stop_srv")
        .unwrap() as u32;
    let stop_res = vm
        .call(&decoded_mod, stop_id, &[], std::slice::from_ref(&handle_obj))
        .expect("stop_srv");
    assert!(matches!(
        stop_res,
        conduit::vm::ExecResult::Scalar(0)
            | conduit::vm::ExecResult::Void
            | conduit::vm::ExecResult::Obj(conduit::vm::value::Obj::Empty)
    ));

    let response = client.join().unwrap();
    assert_eq!(response.grpc_status(), Some(0), "{response:?}");
    let dec = proto_decode_fields(&response.messages()[0]);
    assert!(dec.iter().any(|(t, _, b)| *t == 1 && b == b"done:grace"));

    // 3. CLI `conduit proto`, `conduit routes`, and `conduit test`
    let dir = std::env::temp_dir().join(format!("conduit_grpc_cli_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file_path = dir.join("svc.cdt");
    std::fs::write(&file_path, &src).unwrap();

    let exe = env!("CARGO_BIN_EXE_conduit");
    let proto_out = std::process::Command::new(exe)
        .args(["proto", file_path.to_str().unwrap()])
        .output()
        .expect("run conduit proto");
    assert!(proto_out.status.success(), "{}", String::from_utf8_lossy(&proto_out.stderr));
    let proto_stdout = String::from_utf8_lossy(&proto_out.stdout);
    assert!(proto_stdout.contains("syntax = \"proto3\";"), "{}", proto_stdout);
    assert!(proto_stdout.contains("service Echo {"), "{}", proto_stdout);

    let routes_out = std::process::Command::new(exe)
        .args(["routes", file_path.to_str().unwrap()])
        .output()
        .expect("run conduit routes");
    assert!(routes_out.status.success(), "{}", String::from_utf8_lossy(&routes_out.stderr));
    let routes_stdout = String::from_utf8_lossy(&routes_out.stdout);
    assert!(routes_stdout.contains("RPC /echo.v1.Echo/Say"), "{}", routes_stdout);

    let test_out = std::process::Command::new(exe)
        .args(["test", file_path.to_str().unwrap()])
        .output()
        .expect("run conduit test");
    assert!(test_out.status.success(), "{}", String::from_utf8_lossy(&test_out.stderr));

    // Optional protoc validation if installed in PATH
    if let Ok(protoc_ver) = std::process::Command::new("protoc").arg("--version").output()
        && protoc_ver.status.success()
    {
        let proto_file = dir.join("echo.proto");
        let desc_file = dir.join("echo.desc");
        std::fs::write(&proto_file, proto_stdout.as_bytes()).unwrap();
        let p_out = std::process::Command::new("protoc")
            .arg(format!("--proto_path={}", dir.display()))
            .arg(format!("--descriptor_set_out={}", desc_file.display()))
            .arg(&proto_file)
            .output()
            .unwrap();
        assert!(p_out.status.success(), "protoc rejected rendered proto: {}", String::from_utf8_lossy(&p_out.stderr));
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = (REFUSED_STREAM, http2::NO_ERROR, Instant::now);
}

#[test]
fn grpc_multi_package_proto_out_dir_and_validation() {
    let src = r#"
        struct AlphaMsg {
            @proto.tag(1) id: String
        }
        struct BetaMsg {
            @proto.tag(1) code: Int
        }

        @proto.package("alpha.v1")
        service Alpha {
            rpc Ping(req: AlphaMsg) -> AlphaMsg {
                return req
            }
        }

        @proto.package("beta.v1")
        service Beta {
            rpc Check(req: BetaMsg) -> BetaMsg {
                return req
            }
        }
    "#;

    let dir = std::env::temp_dir().join(format!("conduit_multi_proto_{}", std::process::id()));
    let out_dir = dir.join("proto_out");
    std::fs::create_dir_all(&dir).unwrap();
    let file_path = dir.join("multi.cdt");
    std::fs::write(&file_path, src).unwrap();

    let exe = env!("CARGO_BIN_EXE_conduit");

    // Writing multiple packages to a single file must fail cleanly with --out-dir guidance.
    let single_path = dir.join("combined.proto");
    let single_res = std::process::Command::new(exe)
        .args([
            "proto",
            file_path.to_str().unwrap(),
            "-o",
            single_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!single_res.status.success());
    let single_err = String::from_utf8_lossy(&single_res.stderr);
    assert!(single_err.contains("--out-dir"), "{}", single_err);

    // Detect normalized filename collisions before writing any package.
    let collision = dir.join("collision.cdt");
    std::fs::write(&collision, src.replace("beta.v1", "alpha_v1")).unwrap();
    let result = std::process::Command::new(exe)
        .arg("proto").arg(&collision).arg("--out-dir").arg(&out_dir)
        .output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("collide"));
    assert!(!out_dir.join("alpha_v1.proto").exists());

    // Exporting with --out-dir produces valid per-package .proto files.
    let dir_res = std::process::Command::new(exe)
        .args([
            "proto",
            file_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dir_res.status.success(),
        "{}",
        String::from_utf8_lossy(&dir_res.stderr)
    );

    let alpha_proto = out_dir.join("alpha_v1.proto");
    let beta_proto = out_dir.join("beta_v1.proto");
    let alpha_txt = std::fs::read_to_string(&alpha_proto).unwrap();
    let beta_txt = std::fs::read_to_string(&beta_proto).unwrap();
    assert!(alpha_txt.contains("package alpha.v1;"), "{}", alpha_txt);
    assert!(!alpha_txt.contains("package beta.v1;"), "{}", alpha_txt);
    assert!(beta_txt.contains("package beta.v1;"), "{}", beta_txt);
    assert!(!beta_txt.contains("package alpha.v1;"), "{}", beta_txt);

    if let Ok(protoc_ver) = std::process::Command::new("protoc").arg("--version").output()
        && protoc_ver.status.success()
    {
        let desc = dir.join("multi.desc");
        let p_out = std::process::Command::new("protoc")
            .arg(format!("--proto_path={}", out_dir.display()))
            .arg(format!("--descriptor_set_out={}", desc.display()))
            .arg(&alpha_proto)
            .arg(&beta_proto)
            .output()
            .unwrap();
        assert!(
            p_out.status.success(),
            "protoc rejected multi-package --out-dir files: {}",
            String::from_utf8_lossy(&p_out.stderr)
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn grpc_max_message_bytes_all_modes_and_metrics_observability() {
    let port = free_port();
    let src = format!(
        r#"
import * as app from "cdt.app"
import * as chan from "cdt.chan"
import * as grpc from "cdt.grpc"
import * as http from "cdt.http"
import * as metrics from "cdt.metrics"
import * as time from "cdt.time"

struct Msg {{
    @proto.tag(1) text: String
}}

@proto.package("limits.v1")
service Limits {{
    rpc EchoUnary(req: Msg) -> Msg {{
        return Msg(text: req.text)
    }}

    rpc EchoServer(req: Msg) -> stream Msg {{
        ch := chan.open<Msg>(2)
        spawn {{
            ch.send(Msg(text: req.text))
            ch.close()
        }}
        return ch
    }}

    rpc EchoClient(reqs: stream Msg) -> Msg {{
        var count = 0
        for _item in reqs {{
            count += 1
        }}
        return Msg(text: "n={{count}}")
    }}

    rpc EchoBidi(reqs: stream Msg) -> stream Msg {{
        ch := chan.open<Msg>(4)
        spawn {{
            for item in reqs {{
                ch.send(item)
            }}
            ch.close()
        }}
        return ch
    }}

    rpc KeepStreamOpen(_req: Msg) -> stream Msg {{
        ch := chan.open<Msg>(2)
        spawn {{
            ch.send(Msg(text: "open"))
            _s := time.sleep(5000)
            ch.close()
        }}
        return ch
    }}
}}

func health(_req: http.Request) -> http.Response {{
    return http.text("ok")
}}

router Api {{
    get "/health" => health
}}

app Svc {{
    http Api on "127.0.0.1:{port}"
    grpc Limits
    metrics "/metrics"
    shutdown 300ms
}}

export func main() -> Void {{
    h := app.start<Svc>()
    switch h {{
        case app.AppError(err):
            fail("start failed: {{err.message}}")
        case app.App(handle):
            _ = http.get("http://127.0.0.1:{port}/ready-noop")
            _s := time.sleep(60000)
            _ = handle.stop()
    }}
}}
"#
    );

    let dir = std::env::temp_dir().join(format!(
        "conduit_grpc_limits_e2e_{}_{}",
        std::process::id(),
        port
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cdt_path = dir.join("svc.cdt");
    std::fs::write(&cdt_path, &src).unwrap();

    // Run inside a short-lived conduit child process with CONDUIT_GRPC_MAX_MESSAGE_BYTES=256.
    // Replace main() with deterministic script harness running in a single VM process so we can invoke
    // app.start / app.stop directly with custom env var CONDUIT_GRPC_MAX_MESSAGE_BYTES=256.
    let self_test_src = format!(
        r#"
import * as app from "cdt.app"
import * as chan from "cdt.chan"
import * as grpc from "cdt.grpc"
import * as http from "cdt.http"
import * as metrics from "cdt.metrics"
import * as time from "cdt.time"

struct Msg {{
    @proto.tag(1) text: String
}}

@proto.package("limits.v1")
service Limits {{
    rpc EchoUnary(req: Msg) -> Msg {{
        return Msg(text: req.text)
    }}
    rpc EchoServer(req: Msg) -> stream Msg {{
        ch := chan.open<Msg>(2)
        spawn {{
            ch.send(Msg(text: req.text))
            ch.close()
        }}
        return ch
    }}
    rpc EchoClient(reqs: stream Msg) -> Msg {{
        var count = 0
        for _item in reqs {{
            count += 1
        }}
        return Msg(text: "n={{count}}")
    }}
    rpc EchoBidi(reqs: stream Msg) -> stream Msg {{
        ch := chan.open<Msg>(4)
        spawn {{
            for item in reqs {{
                ch.send(item)
            }}
            ch.close()
        }}
        return ch
    }}
}}

func health(_req: http.Request) -> http.Response {{
    return http.text("ok")
}}

router Api {{
    get "/health" => health
}}

app Svc {{
    http Api on "127.0.0.1:{port}"
    grpc Limits
    metrics "/metrics"
    shutdown 300ms
}}

export func main() -> Void {{
    _r := app.run<Svc>()
}}
"#
    );
    std::fs::write(&cdt_path, self_test_src).unwrap();

    let exe = env!("CARGO_BIN_EXE_conduit");
    let mut child = std::process::Command::new(exe)
        .args(["run", cdt_path.to_str().unwrap()])
        .env("CONDUIT_GRPC_MAX_MESSAGE_BYTES", "256")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for server listener ready.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            panic!(
                "server exited early ({status}): stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "server failed to bind port {port}");
        std::thread::sleep(Duration::from_millis(15));
    }

    let ok_payload = proto_encode_string(1, "hello");
    let big_payload = proto_encode_string(1, &"x".repeat(300));

    let mut cli = TestH2Client::connect(port, false, None);
    // 1. All 4 modes accept <= 256B messages.
    let s1 = cli.start_grpc_stream("/limits.v1.Limits/EchoUnary", &[], false);
    cli.send_grpc_message(s1, &ok_payload, true);
    let s2 = cli.start_grpc_stream("/limits.v1.Limits/EchoServer", &[], false);
    cli.send_grpc_message(s2, &ok_payload, true);
    let s3 = cli.start_grpc_stream("/limits.v1.Limits/EchoClient", &[], false);
    cli.send_grpc_message(s3, &ok_payload, true);
    let s4 = cli.start_grpc_stream("/limits.v1.Limits/EchoBidi", &[], false);
    cli.send_grpc_message(s4, &ok_payload, true);
    cli.pump_until(Duration::from_secs(3), |c| {
        [s1, s2, s3, s4].iter().all(|id| c.streams[id].ended)
    });
    for id in [s1, s2, s3, s4] {
        assert_eq!(cli.streams[&id].grpc_status(), Some(0), "id={id} {:?}", cli.streams[&id]);
    }

    // 2. All 4 modes reject > 256B inbound messages with RESOURCE_EXHAUSTED (8).
    let b1 = cli.start_grpc_stream("/limits.v1.Limits/EchoUnary", &[], false);
    cli.send_grpc_message(b1, &big_payload, true);
    let b2 = cli.start_grpc_stream("/limits.v1.Limits/EchoServer", &[], false);
    cli.send_grpc_message(b2, &big_payload, true);
    let b3 = cli.start_grpc_stream("/limits.v1.Limits/EchoClient", &[], false);
    cli.send_grpc_message(b3, &big_payload, true);
    let b4 = cli.start_grpc_stream("/limits.v1.Limits/EchoBidi", &[], false);
    cli.send_grpc_message(b4, &big_payload, true);
    cli.pump_until(Duration::from_secs(3), |c| {
        [b1, b2, b3, b4].iter().all(|id| c.streams[id].ended)
    });
    for id in [b1, b2, b3, b4] {
        assert_eq!(cli.streams[&id].grpc_status(), Some(8), "expected RESOURCE_EXHAUSTED for {id}: {:?}", cli.streams[&id]);
    }
    drop(cli);

    // Give H2 connection teardown a moment, then scrape /metrics over HTTP/1.1.
    std::thread::sleep(Duration::from_millis(40));
    let mut http_s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    http_s
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut metrics_resp = String::new();
    http_s.read_to_string(&mut metrics_resp).unwrap();
    assert!(metrics_resp.contains("200 OK"), "{metrics_resp}");
    assert!(
        metrics_resp.contains("conduit_grpc_requests_total{service=\"Limits\",method=\"EchoUnary\",status=\"OK\"} 1"),
        "{metrics_resp}"
    );
    assert!(
        metrics_resp.contains("conduit_grpc_requests_total{service=\"Limits\",method=\"EchoBidi\",status=\"RESOURCE_EXHAUSTED\"} 1"),
        "{metrics_resp}"
    );
    assert!(
        metrics_resp.contains("conduit_grpc_request_duration_seconds_count{service=\"Limits\",method=\"EchoServer\"} 2"),
        "{metrics_resp}"
    );
    assert!(
        metrics_resp.contains("conduit_grpc_connections_active 0\n"),
        "{metrics_resp}"
    );
    assert!(
        metrics_resp.contains("conduit_grpc_streams_active 0\n"),
        "{metrics_resp}"
    );
    assert!(
        metrics_resp.contains("conduit_tasks_completed_total "),
        "{metrics_resp}"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn grpc_streaming_rpc_child_task_scope_and_cancel_on_rst() {
    let port = free_port();
    let src = format!(
        r#"
import * as app from "cdt.app"
import * as cache from "cdt.cache"
import * as chan from "cdt.chan"
import * as grpc from "cdt.grpc"
import * as http from "cdt.http"
import * as time from "cdt.time"

struct StreamReq {{
    @proto.tag(1) count: Int
}}

struct StreamItem {{
    @proto.tag(1) seq: Int
}}

@proto.package("scope.v1")
service ScopedSvc {{
    rpc StreamWithTask(req: StreamReq) -> stream StreamItem {{
        out := chan.open<StreamItem>(4)
        // Handle-backed child task must stay alive for the full lifetime of the stream!
        _producer := spawn {{
            var i = 0
            while i < req.count {{
                _s := time.sleep(5)
                out.send(StreamItem(seq: i))
                i += 1
            }}
            out.close()
        }}
        return out
    }}

    rpc SlowCancel(req: StreamReq, ctx: grpc.Context) -> stream StreamItem {{
        out := chan.open<StreamItem>(2)
        c := cache.open("scope_test")
        _worker := spawn {{
            out.send(StreamItem(seq: 1))
            _s := time.sleep(5000)
            c.set("finished", "yes")
            out.close()
        }}
        return out
    }}
}}

func health_ok(_req: http.Request) -> http.Response {{
    return http.text("ok")
}}

router ScopeApi {{
    get "/health" => health_ok
}}

app ScopedApp {{
    http ScopeApi on "127.0.0.1:{port}"
    grpc ScopedSvc
    metrics "/metrics"
    shutdown 1s
}}

export func main() -> Void {{
    _r := app.run<ScopedApp>()
}}
"#
    );

    let dir = std::env::temp_dir().join(format!("conduit_grpc_scope_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cdt_path = dir.join("scoped.cdt");
    std::fs::write(&cdt_path, src).unwrap();

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_conduit"))
        .args(["run", cdt_path.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "server failed to bind");
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut cli = TestH2Client::connect(port, false, None);
    // 1. Server stream with handle-backed child task produces all 4 items before closing.
    let sid1 = cli.start_grpc_stream("/scope.v1.ScopedSvc/StreamWithTask", &[], false);
    cli.send_grpc_message(sid1, &proto_encode_int(1, 4), true);
    cli.pump_until(Duration::from_secs(3), |c| c.streams[&sid1].ended);
    assert_eq!(cli.streams[&sid1].grpc_status(), Some(0));
    assert_eq!(
        cli.streams[&sid1].messages().len(),
        4,
        "child spawn producer in RPC must stay alive for full stream"
    );

    // 2. Client RST_STREAM cancels SlowCancel RPC scope and its child task immediately.
    let sid2 = cli.start_grpc_stream("/scope.v1.ScopedSvc/SlowCancel", &[], false);
    cli.send_grpc_message(sid2, &proto_encode_int(1, 1), true);
    cli.pump_until(Duration::from_secs(2), |c| !c.streams[&sid2].data_bytes.is_empty());
    cli.send_rst(sid2, 8);

    // Poll /metrics over HTTP/1.1 on the shared port to verify the child task actually exited and cancelled.
    let poll_dl = Instant::now() + Duration::from_secs(3);
    let mut metrics_ok = false;
    let mut last_body = String::new();
    while Instant::now() < poll_dl {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut body = String::new();
        let _ = std::io::Read::read_to_string(&mut s, &mut body);
        if body.contains("conduit_tasks_cancelled_total ")
            && !body.contains("conduit_tasks_cancelled_total 0\n")
            && body.contains("conduit_tasks_active 0\n")
            && body.contains("conduit_grpc_requests_total{service=\"ScopedSvc\",method=\"SlowCancel\",status=\"CANCELLED\"} 1\n")
        {
            metrics_ok = true;
            break;
        }
        last_body = body;
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        metrics_ok,
        "expected child task inside cancelled RPC to cancel and exit; last /metrics:\n{last_body}"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
