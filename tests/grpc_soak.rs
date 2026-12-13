// RSS, thread and descriptor sampling currently require /proc or macOS ps/lsof.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use conduit::native::hpack::{self, HpackDecoder};
use conduit::native::http2::{
    self, CANCEL, DATA, END_HEADERS, END_STREAM, FrameReader, HEADERS, PREFACE, RST_STREAM,
    SETTING_INITIAL_WINDOW_SIZE, SETTINGS, WINDOW_UPDATE,
};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn conduit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_conduit")
}

#[derive(Debug, Clone, Copy, Default)]
struct ProcTelemetry {
    rss_bytes: u64,
    threads: usize,
    open_fds: usize,
}

fn read_process_metrics(pid: u32) -> ProcTelemetry {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let value = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("missing {key} in /proc/{pid}/status"))
        };
        ProcTelemetry {
            rss_bytes: value("VmRSS:") * 1024,
            threads: value("Threads:") as usize,
            open_fds: std::fs::read_dir(format!("/proc/{pid}/fd"))
                .unwrap()
                .count(),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let rss_bytes = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()
            .ok()
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
            .map(|kib| kib * 1024)
            .unwrap_or(0);
        let threads = Command::new("ps")
            .args(["-M", "-p", &pid.to_string()])
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .count()
                    .saturating_sub(1)
            })
            .unwrap_or(0);
        let open_fds = Command::new("lsof")
            .args(["-n", "-P", "-p", &pid.to_string()])
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .count()
                    .saturating_sub(1)
            })
            .unwrap_or(0);
        ProcTelemetry {
            rss_bytes,
            threads,
            open_fds,
        }
    }
}

fn sample_process_metrics(pid: u32) -> ProcTelemetry {
    let tel = read_process_metrics(pid);
    assert!(
        tel.rss_bytes > 0 && tel.threads > 0 && tel.open_fds > 0,
        "incomplete process metrics for {pid}: {tel:?}"
    );
    tel
}

fn http_get(port: u16, path: &str) -> Result<String, String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).map_err(|e| e.to_string())?;
    Ok(resp)
}

fn parse_metric_value(metrics_body: &str, name: &str) -> Option<f64> {
    for line in metrics_body.lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix(name)
            && (rest.starts_with(' ') || rest.starts_with('\t'))
        {
            return rest.trim().parse::<f64>().ok();
        }
    }
    None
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

fn proto_encode_string(tag: u32, val: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + val.len());
    out.push(((tag << 3) | 2) as u8);
    let mut len = val.len();
    loop {
        let b = (len & 0x7f) as u8;
        len >>= 7;
        if len == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
    out.extend_from_slice(val.as_bytes());
    out
}

fn proto_encode_int(tag: u32, mut val: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    out.push((tag << 3) as u8);
    loop {
        let b = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
    out
}

fn frame_grpc(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

struct SoakH2Conn {
    stream: TcpStream,
    reader: FrameReader,
    dec: HpackDecoder,
    next_sid: u32,
    host: String,
    conn_unacked: usize,
}

impl SoakH2Conn {
    fn connect(port: u16) -> Result<Self, String> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        stream.write_all(PREFACE).map_err(|e| e.to_string())?;
        let mut settings = Vec::with_capacity(6);
        settings.extend_from_slice(&SETTING_INITIAL_WINDOW_SIZE.to_be_bytes());
        settings.extend_from_slice(&(4u32 * 1024 * 1024).to_be_bytes());
        stream
            .write_all(&build_h2_frame(SETTINGS, 0, 0, &settings))
            .map_err(|e| e.to_string())?;
        stream
            .write_all(&build_h2_frame(
                WINDOW_UPDATE,
                0,
                0,
                &(8u32 * 1024 * 1024).to_be_bytes(),
            ))
            .map_err(|e| e.to_string())?;
        Ok(Self {
            stream,
            reader: FrameReader::new(false, Vec::new(), 1024 * 1024),
            dec: HpackDecoder::new(4096),
            next_sid: 1,
            host: format!("127.0.0.1:{port}"),
            conn_unacked: 0,
        })
    }

    fn call(
        &mut self,
        path: &str,
        extra_hdrs: &[(&str, &str)],
        msgs: &[Vec<u8>],
        rst_after_headers: bool,
    ) -> Result<(i32, usize), String> {
        let sid = self.next_sid;
        self.next_sid += 2;
        let mut hdrs = vec![
            (":method", "POST"),
            (":scheme", "http"),
            (":path", path),
            (":authority", self.host.as_str()),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
        ];
        hdrs.extend_from_slice(extra_hdrs);
        let hpack_block = hpack::encode(&hdrs);
        let mut out = build_h2_frame(HEADERS, END_HEADERS, sid, &hpack_block);
        if rst_after_headers {
            if let Some(first) = msgs.first() {
                out.extend_from_slice(&build_h2_frame(DATA, 0, sid, &frame_grpc(first)));
            }
            out.extend_from_slice(&build_h2_frame(RST_STREAM, 0, sid, &CANCEL.to_be_bytes()));
            self.stream.write_all(&out).map_err(|e| e.to_string())?;
            return Ok((-1, 0));
        }

        if msgs.is_empty() {
            out.extend_from_slice(&build_h2_frame(DATA, END_STREAM, sid, &[]));
        } else {
            for (i, m) in msgs.iter().enumerate() {
                let flags = if i + 1 == msgs.len() { END_STREAM } else { 0 };
                out.extend_from_slice(&build_h2_frame(DATA, flags, sid, &frame_grpc(m)));
            }
        }
        self.stream.write_all(&out).map_err(|e| e.to_string())?;

        let deadline = Instant::now() + Duration::from_secs(4);
        let mut buf = [0u8; 8192];
        let mut data_bytes = 0usize;
        let mut status = None;
        let mut ended = false;
        while !ended {
            while let Some(frame) = self.reader.try_parse().map_err(|e| e.message)? {
                match frame.kind {
                    SETTINGS if (frame.flags & http2::ACK) == 0 => {
                        let _ =
                            self.stream
                                .write_all(&build_h2_frame(SETTINGS, http2::ACK, 0, &[]));
                    }
                    DATA if frame.stream == sid => {
                        self.conn_unacked += frame.payload.len();
                        if self.conn_unacked >= 2 * 1024 * 1024 {
                            let ack = self.conn_unacked as u32;
                            self.conn_unacked = 0;
                            let _ = self.stream.write_all(&build_h2_frame(
                                WINDOW_UPDATE,
                                0,
                                0,
                                &ack.to_be_bytes(),
                            ));
                        }
                        data_bytes += frame.payload.len();
                        if (frame.flags & END_STREAM) != 0 {
                            ended = true;
                        }
                    }
                    HEADERS if frame.stream == sid => {
                        let dec = self.dec.decode(&frame.payload).map_err(|e| e.message)?;
                        for (k, v) in dec {
                            if k == "grpc-status" {
                                status = v.parse::<i32>().ok();
                            }
                        }
                        if (frame.flags & END_STREAM) != 0 {
                            ended = true;
                        }
                    }
                    RST_STREAM if frame.stream == sid => {
                        return Ok((-2, data_bytes));
                    }
                    _ => {}
                }
            }
            if ended {
                break;
            }
            if Instant::now() >= deadline {
                return Err(format!("stream {sid} timed out on {path}"));
            }
            match self.stream.read(&mut buf) {
                Ok(0) => return Err("unexpected H2 EOF".to_string()),
                Ok(n) => self.reader.feed(&buf[..n]),
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok((status.unwrap_or(-3), data_bytes))
    }
}

fn wait_port_ready(port: u16, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut se) = child.stderr.take() {
                let _ = se.read_to_string(&mut err);
            }
            panic!("server exited early ({st}): {err}");
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "server failed to bind port {port}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct SoakServer(Child);

impl Drop for SoakServer {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn shutdown_server(mut server: SoakServer) {
    let child = &mut server.0;
    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let _ = Command::new("kill").args(["-TERM", &pid]).status();
    }
    let dl = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            assert!(st.success(), "soak server exited with {st}");
            return;
        }
        if Instant::now() >= dl {
            let _ = child.kill();
            let _ = child.wait();
            panic!("soak server did not stop gracefully");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn median_u64(vals: &[u64]) -> u64 {
    if vals.is_empty() {
        return 0;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

fn percentile_us(lat_us: &[u64], p: f64) -> u64 {
    if lat_us.is_empty() {
        return 0;
    }
    let mut s = lat_us.to_vec();
    s.sort_unstable();
    let idx = (((s.len() - 1) as f64) * p).round() as usize;
    s[idx]
}

#[test]
#[ignore]
fn grpc_streaming_mixed_soak() {
    let soak_secs: u64 = std::env::var("CONDUIT_SOAK_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60)
        .max(5);
    let port = free_port();
    let dir =
        std::env::temp_dir().join(format!("conduit_grpc_soak_{}_{}", std::process::id(), port));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cdt_path = dir.join("soak_srv.cdt");

    let src = format!(
        r#"
import * as app from "cdt.app"
import * as chan from "cdt.chan"
import * as grpc from "cdt.grpc"
import * as http from "cdt.http"
import * as time from "cdt.time"
import * as validation from "cdt.validation"

@grpc.status("NOT_FOUND")
error MissingErr {{
    message: String
}}

@grpc.status("ABORTED")
error AbortedErr {{
    message: String
}}

struct Msg {{
    @proto.tag(1) @validation.min_len(1) text: String
}}

struct StreamReq {{
    @proto.tag(1) count: Int
    @proto.tag(2) fail_after: Int
}}

struct DelayReq {{
    @proto.tag(1) ms: Int
}}

@proto.package("soak.v1")
service Soak {{
    rpc Unary(req: Msg) -> Msg | MissingErr {{
        if req.text == "missing" {{
            return MissingErr(message: "not found")
        }}
        return Msg(text: req.text)
    }}

    rpc ServerStream(req: StreamReq) -> stream Msg | AbortedErr {{
        ch := chan.open<Msg>(8)
        spawn {{
            var i = 0
            while i < req.count {{
                if req.fail_after > 0 && i >= req.fail_after {{
                    ch.fail(AbortedErr(message: "midstream fail"))
                    return
                }}
                ch.send(Msg(text: "item-{{i}}"))
                i += 1
            }}
            ch.close()
        }}
        return ch
    }}

    rpc ClientStream(reqs: stream Msg) -> Msg {{
        var n = 0
        for _m in reqs {{
            n += 1
        }}
        return Msg(text: "c={{n}}")
    }}

    rpc Bidi(reqs: stream Msg) -> stream Msg {{
        ch := chan.open<Msg>(8)
        spawn {{
            for m in reqs {{
                ch.send(m)
            }}
            ch.close()
        }}
        return ch
    }}

    rpc CpuSpin(req: DelayReq) -> Msg {{
        var i = 0
        while i < req.ms * 500000 {{
            i += 1
        }}
        return Msg(text: "ok")
    }}

    rpc SleepWait(req: DelayReq) -> Msg {{
        _s := time.sleep(req.ms)
        return Msg(text: "slept")
    }}
}}

func health(_req: http.Request) -> http.Response {{
    return http.text("ok")
}}

func burst_tasks(_req: http.Request) -> http.Response {{
    done := chan.open<Int>(50)
    var i = 0
    while i < 50 {{
        spawn {{
            _ok := done.send(1)
        }}
        i += 1
    }}
    var got = 0
    while got < 50 {{
        _v := done.recv()
        got += 1
    }}
    done.close()
    return http.text("50")
}}

router Api {{
    get "/health" => health
    post "/burst" => burst_tasks
}}

app SoakApp {{
    http Api on "127.0.0.1:{port}"
    grpc Soak
    metrics "/metrics"
    shutdown 2s
}}

export func main() -> Void {{
    _r := app.run<SoakApp>()
}}
"#
    );
    std::fs::write(&cdt_path, src).unwrap();

    let child = Command::new(conduit_bin())
        .args(["run", cdt_path.to_str().unwrap()])
        .env("CONDUIT_MAX_TASKS", "128")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = SoakServer(child);
    wait_port_ready(port, &mut child.0);
    let pid = child.0.id();

    // Close warmup connections and wait for a quiescent baseline.
    {
        let mut warm = SoakH2Conn::connect(port).unwrap();
        for _ in 0..30 {
            let (st, _) = warm
                .call(
                    "/soak.v1.Soak/Unary",
                    &[],
                    &[proto_encode_string(1, "warm")],
                    false,
                )
                .unwrap();
            assert_eq!(st, 0);
            let mut sreq = proto_encode_int(1, 3);
            sreq.extend_from_slice(&proto_encode_int(2, 0));
            let (st2, _) = warm
                .call("/soak.v1.Soak/ServerStream", &[], &[sreq], false)
                .unwrap();
            assert_eq!(st2, 0);
        }
        drop(warm);
    }
    std::thread::sleep(Duration::from_millis(500));
    assert!(http_get(port, "/health").unwrap().contains("ok"));
    let baseline = sample_process_metrics(pid);
    let m0 = http_get(port, "/metrics").unwrap();
    assert_eq!(parse_metric_value(&m0, "conduit_tasks_active"), Some(0.0));
    assert_eq!(
        parse_metric_value(&m0, "conduit_grpc_connections_active"),
        Some(0.0)
    );
    assert_eq!(
        parse_metric_value(&m0, "conduit_grpc_streams_active"),
        Some(0.0)
    );
    println!(
        "[soak baseline pid={pid}] rss={} KiB threads={} fds={} duration={}s",
        baseline.rss_bytes / 1024,
        baseline.threads,
        baseline.open_fds,
        soak_secs
    );

    let stop = Arc::new(AtomicBool::new(false));
    let total_ok = Arc::new(AtomicU64::new(0));
    let total_unexpected_err = Arc::new(AtomicU64::new(0));
    let interval_latencies = Arc::new(Mutex::new(Vec::<u64>::new()));

    let run_window = |secs: u64| -> Vec<u64> {
        let start_ok = total_ok.load(Ordering::Relaxed);
        stop.store(false, Ordering::Release);
        let mut workers = Vec::new();
        for w in 0..4u64 {
            let stop_w = Arc::clone(&stop);
            let ok_w = Arc::clone(&total_ok);
            let err_w = Arc::clone(&total_unexpected_err);
            let lat_w = Arc::clone(&interval_latencies);
            workers.push(std::thread::spawn(move || {
                let mut conn = None;
                let mut resets = 0;
                let mut last_drop = Instant::now();
                let mut iter = 0u64;
                while !stop_w.load(Ordering::Acquire) {
                    // Rotate intentionally before the per-connection rapid-reset limit.
                    // A GOAWAY or EOF on a normal call is always an error.
                    if conn.is_none() || resets >= 32 {
                        resets = 0;
                        conn = Some(SoakH2Conn::connect(port).expect("connect soak worker"));
                    }
                    let c = conn.as_mut().unwrap();
                    let t0 = Instant::now();
                    let op = (iter + w) % 10;
                    let res = match op {
                        0..=2 => c
                            .call(
                                "/soak.v1.Soak/Unary",
                                &[],
                                &[proto_encode_string(1, "hello")],
                                false,
                            )
                            .map(|(st, _)| st == 0),
                        3 => c
                            .call(
                                "/soak.v1.Soak/Unary",
                                &[],
                                &[proto_encode_string(1, "")],
                                false,
                            )
                            .map(|(st, _)| st == 3), // validation INVALID_ARGUMENT
                        4 => c
                            .call(
                                "/soak.v1.Soak/Unary",
                                &[],
                                &[proto_encode_string(1, "missing")],
                                false,
                            )
                            .map(|(st, _)| st == 5), // NOT_FOUND
                        5 => {
                            let mut sreq = proto_encode_int(1, 5);
                            sreq.extend_from_slice(&proto_encode_int(
                                2,
                                if iter.is_multiple_of(3) { 2 } else { 0 },
                            ));
                            let expected = if iter.is_multiple_of(3) { 10 } else { 0 }; // ABORTED or OK
                            c.call("/soak.v1.Soak/ServerStream", &[], &[sreq], false)
                                .map(|(st, _)| st == expected)
                        }
                        6 => c
                            .call(
                                "/soak.v1.Soak/ClientStream",
                                &[],
                                &[proto_encode_string(1, "a"), proto_encode_string(1, "b")],
                                false,
                            )
                            .map(|(st, _)| st == 0),
                        7 => c
                            .call(
                                "/soak.v1.Soak/Bidi",
                                &[],
                                &[proto_encode_string(1, "x"), proto_encode_string(1, "y")],
                                false,
                            )
                            .map(|(st, _)| st == 0),
                        8 => {
                            if iter.is_multiple_of(4) {
                                c.call(
                                    "/soak.v1.Soak/CpuSpin",
                                    &[("grpc-timeout", "10m")],
                                    &[proto_encode_int(1, 200)],
                                    false,
                                )
                                .map(|(st, _)| st == 4) // DEADLINE_EXCEEDED
                            } else if iter % 4 == 1 {
                                c.call(
                                    "/soak.v1.Soak/SleepWait",
                                    &[("grpc-timeout", "10m")],
                                    &[proto_encode_int(1, 200)],
                                    false,
                                )
                                .map(|(st, _)| st == 4)
                            } else {
                                resets += 1;
                                c.call(
                                    "/soak.v1.Soak/ServerStream",
                                    &[],
                                    &[proto_encode_int(1, 100)],
                                    true,
                                )
                                .map(|(st, _)| st == -1)
                            }
                        }
                        _ => {
                            // Keep port churn bounded during the 15 minute run.
                            if last_drop.elapsed() >= Duration::from_secs(1) {
                                let mut temp = TcpStream::connect(("127.0.0.1", port)).unwrap();
                                temp.write_all(PREFACE).unwrap();
                                drop(temp);
                                last_drop = Instant::now();
                            }
                            c.call(
                                "/soak.v1.Soak/Unary",
                                &[],
                                &[proto_encode_string(1, "live")],
                                false,
                            )
                            .map(|(st, _)| st == 0)
                        }
                    };
                    match res {
                        Ok(true) => {
                            ok_w.fetch_add(1, Ordering::Relaxed);
                            let us = t0.elapsed().as_micros() as u64;
                            if let Ok(mut g) = lat_w.lock() {
                                g.push(us);
                            }
                        }
                        Ok(false) => {
                            err_w.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            if err_w.fetch_add(1, Ordering::Relaxed) < 5 {
                                eprintln!("soak worker {w} operation {op} failed: {e}");
                            }
                            conn = None;
                        }
                    }
                    iter += 1;
                }
            }));
        }

        let start = Instant::now();
        let mut rss_samples = Vec::new();
        while start.elapsed() < Duration::from_secs(secs) {
            let sleep_step = Duration::from_secs(5)
                .min(Duration::from_secs(secs).saturating_sub(start.elapsed()));
            if sleep_step.is_zero() {
                break;
            }
            std::thread::sleep(sleep_step);
            let tel = sample_process_metrics(pid);
            rss_samples.push(tel.rss_bytes);
            let m = http_get(port, "/metrics").expect("read metrics during soak");
            let active_tasks =
                parse_metric_value(&m, "conduit_tasks_active").expect("missing active tasks");
            let batch = {
                let mut g = interval_latencies.lock().unwrap();
                std::mem::take(&mut *g)
            };
            println!(
                "[soak t={:>3}s] rss={} KiB threads={} fds={} tasks={} ops={} err={} p50={}us p95={}us p99={}us",
                start.elapsed().as_secs(),
                tel.rss_bytes / 1024,
                tel.threads,
                tel.open_fds,
                active_tasks,
                total_ok.load(Ordering::Relaxed),
                total_unexpected_err.load(Ordering::Relaxed),
                percentile_us(&batch, 0.50),
                percentile_us(&batch, 0.95),
                percentile_us(&batch, 0.99),
            );
        }
        stop.store(true, Ordering::Release);
        for h in workers {
            h.join().expect("soak worker panicked");
        }
        let completed = total_ok.load(Ordering::Relaxed) - start_ok;
        assert!(
            completed >= 100,
            "insufficient successful operations: {completed}"
        );
        rss_samples
    };

    let rss_samples = run_window(soak_secs);
    // Check quartile RSS medians; if monotonically rising, repeat a 15s confirmation cycle.
    if rss_samples.len() >= 4 {
        let q_len = rss_samples.len() / 4;
        let q1 = median_u64(&rss_samples[..q_len]);
        let q2 = median_u64(&rss_samples[q_len..2 * q_len]);
        let q3 = median_u64(&rss_samples[2 * q_len..3 * q_len]);
        let q4 = median_u64(&rss_samples[3 * q_len..]);
        println!(
            "[soak RSS quartiles KiB] Q1={} Q2={} Q3={} Q4={}",
            q1 / 1024,
            q2 / 1024,
            q3 / 1024,
            q4 / 1024
        );
        if q1 < q2 && q2 < q3 && q3 < q4 {
            println!("[soak notice] monotonic RSS quartile rise; running 15s confirmation cycle");
            let extra = run_window(15);
            println!(
                "[confirmation RSS KiB] {:?}",
                extra.iter().map(|n| n / 1024).collect::<Vec<_>>()
            );
        }
    }

    let unexpected_errs = total_unexpected_err.load(Ordering::Relaxed);
    // Cooldown drain
    std::thread::sleep(Duration::from_millis(1200));
    assert!(http_get(port, "/health").unwrap().contains("ok"));
    let end_tel = sample_process_metrics(pid);
    let m_end = http_get(port, "/metrics").unwrap();
    let end_tasks = parse_metric_value(&m_end, "conduit_tasks_active").unwrap_or(-1.0);
    let end_conns = parse_metric_value(&m_end, "conduit_grpc_connections_active").unwrap_or(-1.0);
    let end_streams = parse_metric_value(&m_end, "conduit_grpc_streams_active").unwrap_or(-1.0);
    println!(
        "[soak post-cooldown] rss={} KiB (delta={} KiB) threads={} (base {}) fds={} (base {}) tasks={} conns={} streams={} errs={}",
        end_tel.rss_bytes / 1024,
        (end_tel.rss_bytes as i64 - baseline.rss_bytes as i64) / 1024,
        end_tel.threads,
        baseline.threads,
        end_tel.open_fds,
        baseline.open_fds,
        end_tasks,
        end_conns,
        end_streams,
        unexpected_errs
    );

    shutdown_server(child);
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        unexpected_errs, 0,
        "unexpected RPC failures observed during soak"
    );
    assert_eq!(end_tasks, 0.0, "active tasks did not return to zero");
    assert_eq!(
        end_conns, 0.0,
        "active gRPC connections did not return to zero"
    );
    assert_eq!(
        end_streams, 0.0,
        "active gRPC streams did not return to zero"
    );
    let rss_limit = (8u64 * 1024 * 1024).max(baseline.rss_bytes / 10);
    assert!(
        end_tel.rss_bytes <= baseline.rss_bytes + rss_limit,
        "RSS grew too much: base={} end={} limit_delta={}",
        baseline.rss_bytes,
        end_tel.rss_bytes,
        rss_limit
    );
    assert!(
        end_tel.threads <= baseline.threads + 2,
        "thread leak: base={} end={}",
        baseline.threads,
        end_tel.threads
    );
    assert!(
        end_tel.open_fds <= baseline.open_fds + 2,
        "FD leak: base={} end={}",
        baseline.open_fds,
        end_tel.open_fds
    );
}

#[test]
#[ignore]
fn soak_10k_short_tasks_bounded_concurrency() {
    let port = free_port();
    let dir =
        std::env::temp_dir().join(format!("conduit_task_soak_{}_{}", std::process::id(), port));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cdt_path = dir.join("tasks_srv.cdt");

    let src = format!(
        r#"
import * as app from "cdt.app"
import * as chan from "cdt.chan"
import * as http from "cdt.http"

func health(_req: http.Request) -> http.Response {{
    return http.text("ok")
}}

func burst50(_req: http.Request) -> http.Response {{
    done := chan.open<Int>(50)
    var i = 0
    while i < 50 {{
        spawn {{
            _ok := done.send(1)
        }}
        i += 1
    }}
    var got = 0
    while got < 50 {{
        _v := done.recv()
        got += 1
    }}
    done.close()
    return http.text("50")
}}

router Api {{
    get "/health" => health
    post "/burst50" => burst50
}}

app TaskApp {{
    http Api on "127.0.0.1:{port}"
    metrics "/metrics"
    shutdown 1s
}}

export func main() -> Void {{
    _r := app.run<TaskApp>()
}}
"#
    );
    std::fs::write(&cdt_path, src).unwrap();

    let child = Command::new(conduit_bin())
        .args(["run", cdt_path.to_str().unwrap()])
        .env("CONDUIT_MAX_TASKS", "64")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = SoakServer(child);
    wait_port_ready(port, &mut child.0);
    let pid = child.0.id();

    fn http_post_burst(port: u16, conn: &mut Option<(TcpStream, std::io::BufReader<TcpStream>)>) {
        use std::io::BufRead;
        for attempt in 0..2 {
            if conn.is_none() {
                let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let r = std::io::BufReader::new(s.try_clone().unwrap());
                *conn = Some((s, r));
            }
            let (s, r) = conn.as_mut().unwrap();
            let req = "POST /burst50 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
            if s.write_all(req.as_bytes()).is_err() {
                *conn = None;
                continue;
            }
            let mut line = String::new();
            let mut content_len = 0usize;
            let mut close = false;
            let mut ok = true;
            loop {
                line.clear();
                match r.read_line(&mut line) {
                    Ok(0) | Err(_) => {
                        ok = false;
                        break;
                    }
                    Ok(_) => {
                        if line == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            } else if k.trim().eq_ignore_ascii_case("connection")
                                && v.trim().eq_ignore_ascii_case("close")
                            {
                                close = true;
                            }
                        }
                    }
                }
            }
            if !ok {
                *conn = None;
                if attempt == 0 {
                    continue;
                }
                panic!("burst50 HTTP connection failed");
            }
            let mut body = vec![0u8; content_len];
            if r.read_exact(&mut body).is_err() {
                *conn = None;
                if attempt == 0 {
                    continue;
                }
                panic!("burst50 body read failed");
            }
            assert_eq!(body, b"50", "burst did not finish");
            if close {
                *conn = None;
            }
            return;
        }
        panic!("burst50 failed after reconnect");
    }

    // Warmup 2 bursts (100 tasks)
    let mut http_conn = None;
    for _ in 0..2 {
        http_post_burst(port, &mut http_conn);
    }
    http_conn = None;
    std::thread::sleep(Duration::from_millis(200));
    let baseline = sample_process_metrics(pid);

    // 200 waves x 50 tasks = 10,000 tasks under CONDUIT_MAX_TASKS=64.
    for wave in 0..200 {
        http_post_burst(port, &mut http_conn);
        if wave % 50 == 49 {
            let tel = sample_process_metrics(pid);
            println!(
                "[10k tasks wave {}/200] rss={} KiB threads={} fds={}",
                wave + 1,
                tel.rss_bytes / 1024,
                tel.threads,
                tel.open_fds
            );
        }
    }
    drop(http_conn);
    std::thread::sleep(Duration::from_millis(200));
    let end_tel = sample_process_metrics(pid);
    let m_end = http_get(port, "/metrics").unwrap();
    let completed = parse_metric_value(&m_end, "conduit_tasks_completed_total").unwrap_or(0.0);
    let active = parse_metric_value(&m_end, "conduit_tasks_active").unwrap_or(-1.0);
    println!(
        "[10k tasks done] completed={} active={} rss_delta={} KiB threads={} (base {}) fds={} (base {})",
        completed,
        active,
        (end_tel.rss_bytes as i64 - baseline.rss_bytes as i64) / 1024,
        end_tel.threads,
        baseline.threads,
        end_tel.open_fds,
        baseline.open_fds
    );

    shutdown_server(child);
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        completed, 10_100.0,
        "expected 100 warmup + 10,000 measured tasks"
    );
    assert_eq!(active, 0.0, "active={active}");
    assert!(end_tel.threads <= baseline.threads + 2);
    assert!(end_tel.open_fds <= baseline.open_fds + 2);
    let rss_limit = (8u64 * 1024 * 1024).max(baseline.rss_bytes / 10);
    assert!(end_tel.rss_bytes <= baseline.rss_bytes + rss_limit);
}
