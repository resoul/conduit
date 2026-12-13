use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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

fn require_interop_env() -> bool {
    std::env::var("CONDUIT_REQUIRE_INTEROP").as_deref() == Ok("1")
}

fn find_tool(name: &str) -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
            #[cfg(windows)]
            {
                let exe = dir.join(format!("{name}.exe"));
                if exe.is_file() {
                    return Some(exe);
                }
            }
        }
    }
    None
}

fn check_tool(name: &str) -> Option<PathBuf> {
    match find_tool(name) {
        Some(p) => Some(p),
        None => {
            if require_interop_env() {
                panic!(
                    "CONDUIT_REQUIRE_INTEROP=1 set, but required tool '{name}' was not found in PATH"
                );
            }
            eprintln!("[SKIP grpc_interop] missing tool '{name}'");
            None
        }
    }
}

fn python_has_grpc(python_bin: &Path) -> bool {
    Command::new(python_bin)
        .args(["-c", "import grpc, grpc_tools.protoc"])
        .status()
        .is_ok_and(|s| s.success())
}

fn copy_dir_files(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() {
            fs::copy(&path, dst.join(entry.file_name())).unwrap();
        }
    }
}

fn wait_port(port: u16, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut se) = child.stderr.take() {
                let _ = se.read_to_string(&mut err);
            }
            panic!("interop server exited early ({st}): {err}");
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

fn http_get(port: u16, path: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    resp
}

fn parse_metric(body: &str, name: &str) -> Option<f64> {
    for line in body.lines() {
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

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_grpcurl(args: &[&str]) -> std::process::Output {
    Command::new("grpcurl").args(args).output().unwrap()
}

fn run_grpcurl_with_stdin(args: &[&str], stdin_data: &str) -> std::process::Output {
    let mut child = Command::new("grpcurl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut si) = child.stdin.take() {
        si.write_all(stdin_data.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn grpc_multi_client_interop_suite() {
    let shared_port = free_port();
    let grpc_only_port = free_port();
    let bulk_str = format!("CNDT{}", "a".repeat(65_532));

    let cdt_src = format!(
        r#"
import * as app from "cdt.app"
import * as chan from "cdt.chan"
import * as grpc from "cdt.grpc"
import * as http from "cdt.http"
import * as metrics from "cdt.metrics"
import * as time from "cdt.time"
import * as validation from "cdt.validation"

const BULK_CHUNK = "{bulk_str}"

@grpc.status("NOT_FOUND")
error NotFoundErr {{
    message: String
}}

@grpc.status("PERMISSION_DENIED")
error DeniedErr {{
    message: String
}}

enum Role {{
    @proto.tag(0) Viewer
    @proto.tag(1) Admin
}}

enum Shape {{
    @proto.tag(1) Circle(@proto.tag(1) radius: Float)
    @proto.tag(2) Rect(@proto.tag(1) label: String)
}}

struct Meta {{
    @proto.tag(1) tags: [String]
    @proto.tag(2) counts: Map<String, Int>
}}

struct InspectReq {{
    @proto.tag(1) @validation.min_len(1) name: String
    @proto.tag(2) role: Role
    @proto.tag(3) meta: Meta?
    @proto.tag(4) shape: Shape?
}}

struct InspectResp {{
    @proto.tag(1) trace: String
    @proto.tag(2) role: Role
    @proto.tag(3) summary: String
}}

struct StreamReq {{
    @proto.tag(1) count: Int
    @proto.tag(2) fail_after: Int
}}

struct StreamItem {{
    @proto.tag(1) seq: Int
    @proto.tag(2) label: String
}}

struct NumMsg {{
    @proto.tag(1) val: Int
}}

struct ChatMsg {{
    @proto.tag(1) body: String
}}

struct BulkReq {{
    @proto.tag(1) chunks: Int
    @proto.tag(2) chunk_size: Int
}}

struct BulkChunk {{
    @proto.tag(1) payload: Bytes
}}

struct DelayReq {{
    @proto.tag(1) ms: Int
}}

// Hold the mixed batch until the server actually sees all calls on one connection.
// The per-client gauge keeps the gate open while individual calls complete.
func batch_ready(batch: String) -> Bool {{
    if batch == "" {{ return true }}
    marker := "interop_{{batch}}_ready"
    var attempt = 0
    while attempt < 500 {{
        report := metrics.render()
        if report.contains("{{marker}} 1\n") {{ return true }}
        if report.contains("conduit_grpc_streams_active 64\n") && report.contains("conduit_grpc_connections_active 1\n") {{
            switch metrics.gauge(marker) {{
                case metrics.Gauge(g):
                    _set := g.set(1)
                    return true
                case _: return false
            }}
        }}
        _wait := time.sleep(10)
        attempt += 1
    }}
    return false
}}

@proto.package("alpha.v1")
service Alpha {{
    rpc Inspect(req: InspectReq, ctx: grpc.Context) -> InspectResp | NotFoundErr | DeniedErr {{
        if !batch_ready(ctx.metadata("x-batch") ?? "") {{
            return NotFoundErr(message: "expected 64 active RPCs on one connection")
        }}
        if req.name == "missing" {{
            return NotFoundErr(message: "resource not found")
        }}
        if req.name == "denied" {{
            return DeniedErr(message: "access denied")
        }}
        var shape_lbl = "none"
        switch req.shape {{
            case Shape(s):
                switch s {{
                    case Shape.Circle(radius):
                        shape_lbl = "circle:{{radius}}"
                    case Shape.Rect(label):
                        shape_lbl = label
                }}
            case Nil:
        }}
        var count_kv = "none"
        switch req.meta {{
            case Meta(m):
                for (k, v) in m.counts {{
                    count_kv = "{{k}}={{v}}"
                }}
            case Nil:
        }}
        trace := ctx.metadata("x-trace") ?? "none"
        return InspectResp(trace: trace, role: req.role, summary: "{{req.name}}:{{shape_lbl}}:{{count_kv}}")
    }}

    rpc StreamItems(req: StreamReq, ctx: grpc.Context) -> stream StreamItem | NotFoundErr {{
        if !batch_ready(ctx.metadata("x-batch") ?? "") {{
            return NotFoundErr(message: "expected 64 active RPCs on one connection")
        }}
        ch := chan.open<StreamItem>(8)
        spawn {{
            var i = 0
            while i < req.count {{
                if req.fail_after > 0 && i >= req.fail_after {{
                    ch.fail(NotFoundErr(message: "failed after {{i}}"))
                    return
                }}
                ch.send(StreamItem(seq: i, label: "item-{{i}}"))
                i += 1
            }}
            ch.close()
        }}
        return ch
    }}

    rpc SumValues(reqs: stream NumMsg) -> Int {{
        var total = 0
        for item in reqs {{
            total += item.val
        }}
        return total
    }}

    rpc Chat(reqs: stream ChatMsg) -> stream ChatMsg {{
        ch := chan.open<ChatMsg>(8)
        spawn {{
            for item in reqs {{
                ch.send(ChatMsg(body: "echo:{{item.body}}"))
            }}
            ch.close()
        }}
        return ch
    }}

    rpc BulkBytes(req: BulkReq) -> stream BulkChunk {{
        ch := chan.open<BulkChunk>(4)
        spawn {{
            var i = 0
            while i < req.chunks {{
                ch.send(BulkChunk(payload: Bytes(BULK_CHUNK)))
                i += 1
            }}
            ch.close()
        }}
        return ch
    }}

    rpc SlowStream(req: DelayReq, ctx: grpc.Context) -> stream StreamItem {{
        ch := chan.open<StreamItem>(4)
        spawn {{
            ch.send(StreamItem(seq: 0, label: "first"))
            var waited = 0
            while waited < req.ms && !ctx.cancelled() {{
                _s := time.sleep(20)
                waited += 20
            }}
            ch.close()
        }}
        return ch
    }}

    rpc SlowUnary(req: DelayReq) -> StreamItem {{
        _s := time.sleep(req.ms)
        return StreamItem(seq: 1, label: "done")
    }}
}}

@proto.package("beta.v1")
service Beta {{
    rpc Ping() -> Void {{
        return
    }}

    rpc Version() -> String {{
        return "0.5.1"
    }}
}}

func health(_req: http.Request) -> http.Response {{
    return http.text("ok")
}}

router Api {{
    get "/health" => health
}}

app SharedApp {{
    http Api on "127.0.0.1:{shared_port}"
    grpc Alpha
    grpc Beta
    metrics "/metrics"
    shutdown 1s
}}

app GrpcOnlyApp {{
    grpc Alpha on "127.0.0.1:{grpc_only_port}"
    shutdown 1s
}}

export func main() -> Void {{
    _mode := "{mode}"
}}
"#,
        mode = "shared"
    );

    let dir = std::env::temp_dir().join(format!("conduit_interop_cli_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let proto_dir = dir.join("proto");
    fs::create_dir_all(&proto_dir).unwrap();

    // Write shared & grpc-only entrypoints using the exact same contract file!
    let contract_path = dir.join("contract.cdt");
    let cdt_clean = cdt_src.replace(
        "export func main() -> Void {\n    _mode := \"shared\"\n}",
        "export func main() -> Void {\n    _r := app.run<SharedApp>()\n}",
    );
    fs::write(&contract_path, &cdt_clean).unwrap();

    let grpc_only_cdt = dir.join("grpc_only.cdt");
    fs::write(
        &grpc_only_cdt,
        cdt_src.replace(
            "export func main() -> Void {\n    _mode := \"shared\"\n}",
            "export func main() -> Void {\n    _r := app.run<GrpcOnlyApp>()\n}",
        ),
    )
    .unwrap();

    // Export multi-package .proto without manual edits.
    let export_out = Command::new(conduit_bin())
        .args([
            "proto",
            contract_path.to_str().unwrap(),
            "--out-dir",
            proto_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        export_out.status.success(),
        "conduit proto --out-dir failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let alpha_proto = proto_dir.join("alpha_v1.proto");
    let beta_proto = proto_dir.join("beta_v1.proto");
    assert!(alpha_proto.is_file() && beta_proto.is_file());

    // Ensure protoc is present before proceeding with external ecosystem checks.
    let Some(_protoc) = check_tool("protoc") else {
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    let protoset = dir.join("svc.protoset");
    let desc_out = Command::new("protoc")
        .arg(format!("--proto_path={}", proto_dir.display()))
        .arg("--include_imports")
        .arg(format!("--descriptor_set_out={}", protoset.display()))
        .arg(&alpha_proto)
        .arg(&beta_proto)
        .output()
        .unwrap();
    assert!(
        desc_out.status.success(),
        "protoc descriptor build failed: {}",
        String::from_utf8_lossy(&desc_out.stderr)
    );

    // Start both Conduit servers cleanly.
    let mut shared_srv = ServerGuard(
        Command::new(conduit_bin())
            .args(["run", contract_path.to_str().unwrap()])
            .env("CONDUIT_GRPC_WORKERS", "64")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut grpc_only_srv = ServerGuard(
        Command::new(conduit_bin())
            .args(["run", grpc_only_cdt.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    wait_port(shared_port, &mut shared_srv.0);
    wait_port(grpc_only_port, &mut grpc_only_srv.0);
    assert!(http_get(shared_port, "/health").contains("ok"));

    let shared_addr = format!("127.0.0.1:{shared_port}");
    let grpc_only_addr = format!("127.0.0.1:{grpc_only_port}");

    let mut ran_client = false;

    // 1. grpcurl checks (skipped if absent unless CONDUIT_REQUIRE_INTEROP=1).
    if check_tool("grpcurl").is_some() {
        ran_client = true;
        let ps = protoset.to_str().unwrap();
        // Unary + custom header + nested + enum + oneof + list + map.
        let r_unary = run_grpcurl(&[
            "-plaintext",
            "-protoset",
            ps,
            "-H",
            "x-trace: cli-123",
            "-d",
            r#"{"name":"linus","role":"ROLE_Admin","meta":{"tags":["t"],"counts":{"x":9}},"shape":{"rect":{"label":"panel"}}}"#,
            &shared_addr,
            "alpha.v1.Alpha/Inspect",
        ]);
        assert!(
            r_unary.status.success(),
            "{}",
            String::from_utf8_lossy(&r_unary.stderr)
        );
        let out_unary = String::from_utf8_lossy(&r_unary.stdout);
        assert!(
            out_unary.contains("cli-123") && out_unary.contains("linus:panel:x=9"),
            "{out_unary}"
        );

        // Empty (Void) on beta.v1 shared & gRPC-only port.
        let version = run_grpcurl(&[
            "-plaintext",
            "-protoset",
            ps,
            "-d",
            "{}",
            &shared_addr,
            "beta.v1.Beta/Version",
        ]);
        assert!(
            version.status.success(),
            "{}",
            String::from_utf8_lossy(&version.stderr)
        );
        assert!(String::from_utf8_lossy(&version.stdout).contains("0.5.1"));
        let r_empty = run_grpcurl(&[
            "-plaintext",
            "-protoset",
            ps,
            "-d",
            "{}",
            &shared_addr,
            "beta.v1.Beta/Ping",
        ]);
        assert!(
            r_empty.status.success(),
            "{}",
            String::from_utf8_lossy(&r_empty.stderr)
        );
        let r_only = run_grpcurl(&[
            "-plaintext",
            "-protoset",
            ps,
            "-d",
            r#"{"name":"gonly","role":"ROLE_Viewer"}"#,
            &grpc_only_addr,
            "alpha.v1.Alpha/Inspect",
        ]);
        assert!(
            r_only.status.success(),
            "{}",
            String::from_utf8_lossy(&r_only.stderr)
        );

        // Server stream + midstream fail after 3 items.
        let r_sstream = run_grpcurl(&[
            "-plaintext",
            "-protoset",
            ps,
            "-d",
            r#"{"count":5,"fail_after":3}"#,
            &shared_addr,
            "alpha.v1.Alpha/StreamItems",
        ]);
        assert!(!r_sstream.status.success());
        let s_out = String::from_utf8_lossy(&r_sstream.stdout);
        let s_err = String::from_utf8_lossy(&r_sstream.stderr);
        assert!(
            s_out.contains("item-0") && s_out.contains("item-2"),
            "stdout={s_out}"
        );
        assert!(s_err.contains("NotFound"), "stderr={s_err}");

        // Client stream + Bidi via chunked stdin.
        let r_cstream = run_grpcurl_with_stdin(
            &[
                "-plaintext",
                "-protoset",
                ps,
                "-d",
                "@",
                &shared_addr,
                "alpha.v1.Alpha/SumValues",
            ],
            "{\"val\":3}\n{\"val\":4}\n",
        );
        assert!(
            r_cstream.status.success(),
            "{}",
            String::from_utf8_lossy(&r_cstream.stderr)
        );
        assert!(String::from_utf8_lossy(&r_cstream.stdout).contains("\"7\""));

        let r_bidi = run_grpcurl_with_stdin(
            &[
                "-plaintext",
                "-protoset",
                ps,
                "-d",
                "@",
                &shared_addr,
                "alpha.v1.Alpha/Chat",
            ],
            "{\"body\":\"one\"}\n{\"body\":\"two\"}\n",
        );
        assert!(
            r_bidi.status.success(),
            "{}",
            String::from_utf8_lossy(&r_bidi.stderr)
        );
        let bidi_out = String::from_utf8_lossy(&r_bidi.stdout);
        assert!(
            bidi_out.contains("echo:one") && bidi_out.contains("echo:two"),
            "{bidi_out}"
        );

        // Timeout (-max-time) & error statuses (NOT_FOUND, PERMISSION_DENIED, INVALID_ARGUMENT).
        let r_to = run_grpcurl(&[
            "-plaintext",
            "-protoset",
            ps,
            "-max-time",
            "0.05",
            "-d",
            r#"{"ms":2000}"#,
            &shared_addr,
            "alpha.v1.Alpha/SlowUnary",
        ]);
        assert!(!r_to.status.success());
        assert!(
            String::from_utf8_lossy(&r_to.stderr).contains("DeadlineExceeded"),
            "{}",
            String::from_utf8_lossy(&r_to.stderr)
        );

        for (name, code_str) in [
            ("missing", "NotFound"),
            ("denied", "PermissionDenied"),
            ("", "InvalidArgument"),
        ] {
            let payload = format!("{{\"name\":\"{name}\"}}");
            let r_err = run_grpcurl(&[
                "-plaintext",
                "-protoset",
                ps,
                "-d",
                &payload,
                &shared_addr,
                "alpha.v1.Alpha/Inspect",
            ]);
            assert!(!r_err.status.success());
            let err_txt = String::from_utf8_lossy(&r_err.stderr);
            assert!(err_txt.contains(code_str), "name={name}: {err_txt}");
        }
        println!("[OK grpc_interop] grpcurl checks passed");
    }

    // 2. Go (google.golang.org/grpc) checks.
    if check_tool("go").is_some()
        && check_tool("protoc-gen-go").is_some()
        && check_tool("protoc-gen-go-grpc").is_some()
    {
        ran_client = true;
        let go_work = dir.join("go");
        let go_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/grpc_interop/go");
        copy_dir_files(&go_src, &go_work);

        let go_gen = Command::new("protoc")
            .arg(format!("--proto_path={}", proto_dir.display()))
            .arg(format!("--go_out={}", go_work.display()))
            .arg("--go_opt=module=conduit_interop")
            .arg("--go_opt=Malpha_v1.proto=conduit_interop/gen/alphav1")
            .arg("--go_opt=Mbeta_v1.proto=conduit_interop/gen/betav1")
            .arg(format!("--go-grpc_out={}", go_work.display()))
            .arg("--go-grpc_opt=module=conduit_interop")
            .arg("--go-grpc_opt=Malpha_v1.proto=conduit_interop/gen/alphav1")
            .arg("--go-grpc_opt=Mbeta_v1.proto=conduit_interop/gen/betav1")
            .arg(&alpha_proto)
            .arg(&beta_proto)
            .output()
            .unwrap();
        assert!(
            go_gen.status.success(),
            "protoc go codegen failed: {}",
            String::from_utf8_lossy(&go_gen.stderr)
        );

        let go_tidy = Command::new("go")
            .current_dir(&go_work)
            .args(["mod", "tidy"])
            .output()
            .unwrap();
        assert!(
            go_tidy.status.success(),
            "go mod tidy failed: {}",
            String::from_utf8_lossy(&go_tidy.stderr)
        );

        let go_run = Command::new("go")
            .current_dir(&go_work)
            .args([
                "run",
                ".",
                "--shared",
                &shared_addr,
                "--grpc-only",
                &grpc_only_addr,
            ])
            .output()
            .unwrap();
        assert!(
            go_run.status.success(),
            "Go interop client failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&go_run.stdout),
            String::from_utf8_lossy(&go_run.stderr)
        );
        assert!(String::from_utf8_lossy(&go_run.stdout).contains("GO_INTEROP_OK"));
        println!("[OK grpc_interop] Go grpc-go checks passed");
    }

    // 3. Python (grpcio) checks.
    if let Some(py) = check_tool("python3").or_else(|| check_tool("python")) {
        if python_has_grpc(&py) {
            ran_client = true;
            let py_work = dir.join("py");
            let py_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/grpc_interop/py");
            copy_dir_files(&py_src, &py_work);

            let py_gen = Command::new(&py)
                .args([
                    "-m",
                    "grpc_tools.protoc",
                    &format!("--proto_path={}", proto_dir.display()),
                    &format!("--python_out={}", py_work.display()),
                    &format!("--grpc_python_out={}", py_work.display()),
                    alpha_proto.to_str().unwrap(),
                    beta_proto.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                py_gen.status.success(),
                "grpc_tools.protoc failed: {}",
                String::from_utf8_lossy(&py_gen.stderr)
            );

            let py_run = Command::new(&py)
                .current_dir(&py_work)
                .args([
                    "client.py",
                    "--shared",
                    &shared_addr,
                    "--grpc-only",
                    &grpc_only_addr,
                ])
                .output()
                .unwrap();
            assert!(
                py_run.status.success(),
                "Python grpcio client failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&py_run.stdout),
                String::from_utf8_lossy(&py_run.stderr)
            );
            assert!(String::from_utf8_lossy(&py_run.stdout).contains("PY_INTEROP_OK"));
            println!("[OK grpc_interop] Python grpcio checks passed");
        } else if require_interop_env() {
            panic!("CONDUIT_REQUIRE_INTEROP=1 set, but python grpcio/grpc_tools is not installed");
        } else {
            eprintln!("[SKIP grpc_interop] missing python packages 'grpcio' / 'grpcio-tools'");
        }
    }

    // Verify active tasks, connections, and streams return to 0 after clients exit.
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let m = http_get(shared_port, "/metrics");
        let idle = [
            "conduit_tasks_active",
            "conduit_grpc_connections_active",
            "conduit_grpc_streams_active",
        ]
        .iter()
        .all(|name| match parse_metric(&m, name) {
            Some(value) => value == 0.0,
            None => !ran_client,
        });
        if idle {
            break;
        }
        assert!(Instant::now() < until, "server did not drain:\n{m}");
        std::thread::sleep(Duration::from_millis(20));
    }

    drop(shared_srv);
    drop(grpc_only_srv);
    let _ = fs::remove_dir_all(&dir);
}
