# Changelog

All notable changes to the **Conduit** language are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [0.5.2] - 2026-12-13

### Added & Changed

* **Structured Concurrency, Task Handles (`Task<T>`), `await`, `join_all` & `chan.select`**:
  * Added `spawn` expression returning `Task<T>` (`src/frontend/{ast,parser_expr,check,check_native,check_call,linker,reachability,monomorph_subst}.rs`, `src/ir/{lower_expr,lower_call,lower_ext,lower_native,mod}.rs`), preserving detached statement `spawn` and existing user `struct Task` compatibility.
  * Added contextual `await` prefix operator, `Task.join()`, `Task.join_timeout(ms)`, `Task.is_done()`, `Task.cancel()`, `join_all(tasks)`, and `join_all_timeout(tasks, ms)` returning `T | TaskError` (`kind` in `"panicked"`, `"runtime_error"`, `"cancelled"`, `"pool_exhausted"`, `"spawn_failed"`, `"timeout"`).
  * Implemented `Obj::Task(Arc<TaskState>)` and `TaskScope` (`src/native/task.rs`, `src/vm/{value,mod,exec_map,exec_chan,exec_http,exec_grpc}.rs`) with single terminal state transition, self-join detection, panic/error capture, automatic cleanup of completed unreferenced handles, and parent scope draining across `main`/tests, HTTP requests, cron jobs, and full gRPC streaming RPC lifetimes.
  * Added `chan.select(channels, timeout_ms?) -> SelectResult<T>` (`SelectResult.Recv(index, value)`, `SelectResult.Timeout`, `SelectResult.AllClosed`) with dedicated per-channel `SelectNotifier` subscribers (`src/native/chan.rs`) separate from HTTP/SSE reactor wakers, full queue draining after `close()`/`fail()`, fair rotation, and `switch` exhaustiveness checking.
  * Updated LSP hover/completion (`src/lsp_docs.rs`), TextMate grammar (`editors/textmate/conduit.tmLanguage.json`), `docs/src/language/control-flow.md`, `docs/src/library/chan.md`, `examples/testing/service_test.cdt`, and bumped version to `0.5.2`.

### Tests

* Added unit, race-stress, and E2E/bundle tests in `src/native/task.rs`, `src/native/chan.rs`, `src/frontend/tests_native.rs`, and `tests/grpc_e2e.rs` (`grpc_streaming_rpc_child_task_scope_and_cancel_on_rst`).

## [0.5.1] - 2026-12-13

### Added & Changed

* **Task Spawning, Cancellation & Shutdown Unification**:
  * Updated `SpawnTracker` (`src/vm/mod.rs`, `src/vm/exec_map.rs`, `exec_cold.rs`, `native/cron.rs`, `exec_http.rs`) to reserve slots atomically via `try_reserve_task`, spawn OS threads with `std::thread::Builder::spawn`, and release permits via RAII (`SpawnPermit`) on normal return, panic, cancellation, or OS thread creation failure.
  * Added configurable task ceiling `CONDUIT_MAX_TASKS` (default `1024`, clamped range `1..=65536` with startup warning on invalid values; accounted separately from transport driver threads and gRPC concurrency caps) raising a controlled VM error without blocking on exhaustion.
  * Propagated parent `CancelToken` and closest absolute deadline to child `spawn` VMs (`earlier_deadline`), checking cancellation across VM loops, `time.sleep`, and blocking `Chan<T>` operations (`send_with_cancel`, `recv_with_cancel` in `src/native/chan.rs` and `src/vm/exec_chan.rs`) without closing shared channels when a single waiter is cancelled.
  * Unified application shutdown (`src/vm/exec_app.rs`, `src/vm/exec_grpc.rs`) around one shutdown deadline (`AppShutdown`, `shutdown_until`) + `200 ms` bounded join cleanup reserve (`BoundedJoinHandle`), forcing cancellation on stragglers at expiry and recording unfinished counts.
  * Limited forced task cancellation to the app being stopped. Apps in one VM tree still share the task ceiling. Failed startup cancels tasks started by hooks and releases partially started gRPC workers.
  * Separated runtime task metrics (`conduit_tasks_active`, `conduit_tasks_completed_total`, `conduit_tasks_cancelled_total`, `conduit_tasks_rejected_total`, `conduit_app_shutdown_tasks_unfinished_total`) from gRPC metrics (`conduit_grpc_connections_active`, `conduit_grpc_streams_active`, `conduit_grpc_requests_total{service,method,status}`, `conduit_grpc_request_duration_seconds{service,method}`, `conduit_grpc_shutdown_workers_unfinished_total`) in `src/native/metrics.rs` without unbounded ID labels.
* **gRPC Limits & Transport Fast Paths**:
  * Fixed top-level `String` and `Bytes` responses and allowed bounded bandwidth probes during large grpc-go transfers.
  * Changed `--out-dir` filenames from `alpha.v1.proto` to `alpha_v1.proto` and oneof payload names from `Shape_Rect` to `ShapeRectPayload` for Python and Go code generation. Regenerate clients and update filename mappings and payload references. RPC paths and field numbers are unchanged.
  * Added `CONDUIT_GRPC_MAX_MESSAGE_BYTES` (default `4194304` / 4 MiB, range `128..=67108864`) enforced across all four RPC streaming modes (`src/vm/exec_grpc.rs`).
  * Added pre-encoded HPACK static response/trailer frames (`src/native/grpc.rs`), coalesced unary HTTP/2 frame emission (`try_coalesced_unary_grpc` in `src/native/http2.rs`), and batched `writer_loop` flushing up to 64 KiB; skipped `GrpcContextData` allocation when an RPC omits `ctx`.
* **Benchmarks, Soak Testing, Interop & Security CI**:
  * Added `conduit bench --filter grpc` and `conduit bench --filter spawn` workloads (`src/benchmarks/workloads_grpc.rs`, `src/benchmarks/workloads_spawn.rs`).
  * Added multi-client interop harness (`tests/grpc_interop_cli.rs`, `tests/grpc_interop/{go,py}/`) and dedicated `grpc-interop` job in `.github/workflows/ci.yml` verifying `alpha.v1` + `beta.v1` across `grpcurl`, `grpc-go`, and `grpcio`.
  * Added standalone soak suite (`tests/grpc_soak.rs`, `#[ignore]`) verifying separate-PID RSS/thread/FD stability across mixed gRPC streaming/reset/timeout load and 10,000+ bounded short `spawn` tasks.
  * Extended `.github/workflows/security.yml` with >=60s fuzzing and binary seed corpora under `fuzz/corpus/{hpack_decode,h2_frames,grpc_framing,proto_decode_schema}/`, Miri checks for `native::{hpack,grpc,chan}` / `proto::{wire,codec,render}` / `vm::cancel_tests`, and ASan coverage for `--test grpc_e2e`.

## [0.5.0] - 2026-12-13

### Added

* **Zero-Dependency Server-Side gRPC + Protobuf + HTTP/2 (`h2c`) + HPACK (`cdt.grpc`)**:
  * Added declarative `service` blocks, `rpc` endpoints across all four streaming modes (unary, server-streaming, client-streaming, bidirectional), `stream T` sugar (`Chan<T>`), `grpc.Context` (`metadata`, `deadline_ms`, `cancelled`, `peer`), and `app { grpc Svc [on "addr"] }` lifecycle integration (`src/frontend/check_grpc.rs`, `src/vm/exec_grpc.rs`, `src/vm/exec_app.rs`).
  * Added explicit wire-safety annotations (`@proto.package`, `@proto.tag`, `@proto.reserved`, `@grpc.status`), zero-codegen schema & codec (`src/proto/{wire,schema,codec,render}.rs`), `.cdtb` bundle persistence & validation (`src/ir/{mod,lower,bundle}.rs`), and `Chan.fail(err)` (`src/native/chan.rs`) for midstream and initial gRPC error delivery.
  * Implemented full RFC 7541 HPACK (`src/native/hpack.rs`), RFC 9113 HTTP/2 (`h2c`) server transport (`src/native/http2.rs`) with bounded output queues, flow-control windows, two-phase `GOAWAY` shutdown, and DoS protections (CVE-2023-44487 rapid reset, `CONTINUATION`/`PING`/`SETTINGS`/empty-`DATA` flood limits, HPACK bomb & zero-`WINDOW_UPDATE` rejection), plus gRPC framing/status helpers (`src/native/grpc.rs`).
  * Added shared TCP port protocol detection (`h2c` 24-byte preface handoff alongside HTTP/1.1, SSE, and WebSockets in `src/native/http_reactor.rs` and `src/vm/exec_http.rs`) and HTTP/1.1 `404` fallback on gRPC-only ports.
  * Added `conduit proto <file.cdt> [-o <file.proto> | --out-dir <dir>]` deterministic proto3 renderer (multi-package directory export), `conduit routes` RPC listing, `grpc-stream-blocking-send` lint (`src/lint.rs`), LSP completion/hover (`src/lsp.rs`, `src/lsp_docs.rs`), and 4 libFuzzer targets (`hpack_decode`, `h2_frames`, `grpc_framing`, `proto_decode_schema` in `fuzz/Cargo.toml` and `.github/workflows/security.yml`).
  * Removed the global channel registry (`Obj::Chan(Arc<ChannelState>)`), preserved `END_STREAM` on full `H2Body` queues, unified VM/sleep/channel/window cancellation with request arrival deadlines and bounded worker shutdown, and prioritized `pump_err` over generic cancellation in bidi streams.

### Tests & Documentation

* Added unit suites for proto wire/schema/codec/render, HPACK, HTTP/2 & DoS scenarios, gRPC framing/status, and `Chan.fail`, plus end-to-end loopback/bundle/CLI suite in `tests/grpc_e2e.rs` and example project in `examples/grpc/`.
* Added `docs/src/library/grpc.md`, updated `README.md`, `docs/src/library/{chan,app,index}.md`, `docs/src/SUMMARY.md`, `docs/.vitepress/config.ts`, `docs/src/security.md`, TextMate grammar (`editors/textmate/`), and bumped version to `0.5.0`.

## [0.4.8] - 2026-12-10

### Added

* **Zero-dependency SMTP Mail (`cdt.mail`)**:
  * Added built-in SMTP client (`mail.connect`, `Client.send`, `Client.close`) supporting implicit TLS (`smtps://`) and mandatory `STARTTLS` (`smtp://`) with `VerifyFull` / `VerifyCa` TLS verification, `ca_file` + `sslpin`, and loopback-only `starttls=none` (`src/native/mail.rs`, `src/vm/exec_mail.rs`).
  * Implemented TLS-only `AUTH PLAIN` / `AUTH LOGIN` with volatile zeroization (`Zeroize` / `Zeroizing`), `command_with_limit` (`12_288`-byte limit for `AUTH`), cached `EHLO` capabilities per session, `RSET` recovery after rejections, broken-connection marking (`kind: "closed"`), and STARTTLS plaintext-injection rejection.
  * Added typed `Address`, `Message`, `Attachment`, and `MailError` (`SCHEMA_MAIL_*`, `EXT_MAIL_OP = 60`), ergonomic optional named fields in `check_mail_record_ctor` / `lower_mail_record_ctor` (`src/frontend/check_ext.rs`, `src/ir/lower_ext.rs`), RFC 5322 `Date` / `Message-ID` / `MIME-Version`, hidden `bcc`, `multipart/alternative` + `multipart/related` + `multipart/mixed`, folded `Content-Disposition`, RFC 2047 / 2231 encodings, SIMD-backed Base64 (`crypto::encode_base64`), CRLF dot-stuffing, and `mail.render_html` / `mail.render_text` (`src/native/mail_template.rs`).
  * Enforced both `--allow-net` and `--allow-read` (for `ca_file`) permissions via `mail_connect_policy` prior to DNS/TCP activity, plus `fuzz/fuzz_targets/mail_wire.rs` in `fuzz/Cargo.toml` and `.github/workflows/security.yml`.

### Tests & Documentation

* Added unit & generic mock-TLS session tests in `src/native/mail.rs`, sandbox net/`ca_file` permission tests in `src/vm/permissions.rs`, loopback + OpenSSL `smtps://` integration suite in `tests/mail_smtp.rs`, bundle/`spawn` E2E test in `src/frontend/tests_native.rs`, and `cdt.mail` coverage in `examples/testing/service_test.cdt`.
* Added `docs/src/library/mail.md`, LSP hover/completion (`mail.Client`, `cdt.mail`), and updated `README.md`, `docs/src/security.md`, `docs/src/SUMMARY.md`, `docs/src/library/index.md`, `docs/.vitepress/config.ts`, `docs/src/introduction.md`, and `docs/src/internals/architecture.md`, bumping version to `0.4.8`.

## [0.4.7] - 2026-12-09

### Added

* **VM Trust Boundary (`checked-vm`, Execution Fuel & `bundle_exec` Fuzzing)**:
  * Added Cargo feature `checked-vm` (`Cargo.toml`) switching `src/vm/{exec,exec_cold,mod}.rs` from raw pointer indexing to bounds-checked slice indexing with zero `unsafe`, verified in CI (`.github/workflows/security.yml`).
  * Added execution instruction fuel limits (`Vm::set_fuel`, `Vm::clear_fuel`, `Vm::call_with_fuel`) and opcode-pair transition profiling (`Vm::enable_op_profile`, `Vm::take_op_profile`, `vm::opcode::op_name`) via cold VM `exec_hooks` bits `4` and `8`.
  * Added `fuzz/fuzz_targets/bundle_exec.rs` (`decode_bundle` -> `Module::validate` -> `Vm::call_with_fuel(..., 10_000)`).
* **Supply Chain & Reproducible Lockfiles**:
  * Updated `src/pkg.rs` to check out exact commit SHAs from `conduit.lock` on fresh git clones rather than cloning shallow default branches.
  * Added optional `minisign` release archive signing in `.github/workflows/release.yml` and signature verification in `install.sh` (`CONDUIT_MINISIGN_PUBKEY`, `CONDUIT_REQUIRE_SIG=1`).
* **Configurable HTTP Request Body Limit (`Router.max_body` / `CONDUIT_HTTP_MAX_BODY`)**:
  * Added `Router.max_body(bytes: Int) -> Void` and `CONDUIT_HTTP_MAX_BODY` environment override (`env > Router.max_body > MAX_BODY = 1 MiB`, clamped `1024..=67108864` bytes) across `src/native/{http,http_reactor}.rs`, `src/vm/exec_http.rs`, `src/frontend/check_sys.rs`, and `src/ir/{mod,lower_native}.rs`.
* **Benchmark Opcode-Pair Profiler (`conduit bench --op-pairs`)**:
  * Added `benchmarks::run_all_with_options` and `conduit bench --op-pairs` CLI flag (`src/benchmarks/mod.rs`, `src/main.rs`) reporting top 20 VM opcode transition pairs outside timed benchmark samples.

### Changed & Optimized

* **P-256 64-Bit Field Arithmetic**: Converted NIST P-256 `Fe` limbs in `src/native/tls/crypto/p256.rs` from `[u32; 8]` to constant-time `[u64; 4]` with `u128` multiply-accumulate, symmetric `sq()`, and constant-time NIST Solinas reduction.
* **Hardware SHA-256 Verification**: Gated `aarch64` (`sha2`) and `x86_64` (`sha+ssse3+sse4.1`) SHA-256 paths explicitly with `not(miri)` and added `native::crypto::tests::sha256_hw_and_scalar_parity_across_lengths`.

### Fixed

* **`http.rs` UTF-8 Range Header Panic**: Fixed `parse_single_byte_range` (`src/native/http.rs`) to inspect `trimmed.as_bytes()[..6]` before slicing `&trimmed[6..]`, preventing panics on multibyte UTF-8 inputs discovered by `http_parse` fuzzing.
* **Wire Reader Overflow (`mysql.rs` / `pg.rs`)**: Switched offset bounds checks in `PktReader::take` / `PktReader::lenenc_bytes` (`src/native/mysql.rs`) and `Reader::take` (`src/native/pg.rs`) to `checked_add`, preventing integer overflow panics on truncated `0xfe` length-encoded integers discovered by `db_redis_wire` fuzzing.
* **Query String Slice Underflow (`url.rs`)**: Guarded empty slices in `sub_range` and `decode_query_str` (`src/native/url.rs`) so bare query keys without `=` (such as `"\n"` / `?flag`) do not subtract unrelated static `""` pointers, fixing the crash discovered by `jwt_url_csv` fuzzing.

### Tests & Documentation

* Added `vm::tests::fuel_limit_and_checked_vm_bundle_exec_never_panic`, `pkg::tests::locked_git_rev_extracts_commit_sha`, `vm::exec_http::tests::http_max_body_limit_loopback_e2e`, and `native::crypto::tests::sha256_hw_and_scalar_parity_across_lengths`.
* Updated `README.md` (`cdt.jwt` supported algorithms), `docs/src/library/http.md`, `docs/src/security.md`, `docs/src/getting-started/cli.md`, and bumped version to `0.4.7`.

## [0.4.6] - 2026-12-09

### Added

* **Copy-on-Write (`var`) Field & Index Mutations**:
  * Allowed field mutations (`p.x = val`), list/map index mutations (`xs[i] = val`, `m[k] = val`), nested lvalue chains (`st.grid[r][c] += 1`), and compound assignments (`+=`, `-=`, `*=`, `/=`, `%=`) on `var` bindings via `EXT_COW_SET = 58`, preserving immutable value-snapshot CoW isolation for aliases and copies (`src/frontend/{ast,parser_stmt,check,check_call,reachability,linker}.rs`, `src/ir/{lower,lower_call,mod}.rs`, `src/vm/{opcode,exec_map}.rs`).
  * Added `list.set(index: Int, val: T) -> Void | IndexError`.
* **User Methods, Interfaces & Generic Bounds**:
  * Added behavioral `interface` declarations, inherent and trait `impl [Iface for] Type { ... }` blocks, `Self` substitution, static methods (`Point.origin()`), instance methods (`p.scaled(2)`), generic implementations (`impl<T> Box<T>`), and `<T: A + B>` interface bounds checked at monomorphization across module boundaries and `.cdtb` bundles (`src/frontend/{monomorph_reg,monomorph,check,check_call}.rs`, `src/lsp.rs`).
* **Package Manager (`conduit.toml`, `conduit.lock`)**:
  * Added zero-dependency `src/pkg.rs` with `conduit init`, `conduit new`, `conduit add`, and `conduit update`, supporting `path` and `git` dependencies, SHA-256 directory tree verification via `conduit.lock`, `safe_join` containment, and bare/subpath package imports.
* **Testing Framework Upgrades (`conduit test`)**:
  * Added contextual lifecycle hooks (`before_each`, `after_each` guaranteed to run on failure), reusable `fixture` factories injected into `test "name"(fix) { ... }`, table-driven `test "name" for pat in expr { ... }`, test-only mocking (`stub`, `unstub`, `mock_calls` via `EXT_TEST_MOCK = 59` with cold `Vm.exec_hooks`), and `conduit test --coverage` per-file/total line and function coverage reporting.
* **Security Boundaries & Fuzzing**:
  * Removed the last production `unwrap()` in network code (`src/native/ws.rs`).
  * Added 4 new `cargo-fuzz` targets (`http_parse`, `db_redis_wire`, `jwt_url_csv`, `frontend_compiler`) and expanded `Miri` CI checks in `.github/workflows/security.yml`.
  * Added `docs/src/security.md` and documented `record spread` and plaintext HTTP/1.1 + reverse proxy TLS/HTTP2 termination.

### Tests & Documentation

* Added comprehensive tests for CoW mutations (`vm::tests::cow_field_and_index_mutation_isolation`), methods/interfaces/bounds (`frontend::tests_generics::methods_interfaces_bounds_and_cross_module_bundle`), package manager (`pkg::tests` and `cli_pkg_new_init_add_update_and_lockfile_verification`), hooks/fixtures/table tests/mocks/coverage (`cdt_test_hooks_fixtures_table_and_stub_mocking` and `cli_test_hooks_table_mock_and_coverage`), and new fuzz helpers.
* Updated `docs/src/language/{variables,types,functions,collections,modules}.md`, `docs/src/library/http.md`, `docs/src/getting-started/cli.md`, `docs/src/security.md`, `src/lsp_docs.rs`, `editors/textmate/conduit.tmLanguage.json`, `README.md`, and bumped version to `0.4.6`.

## [0.4.5] - 2026-12-09

### Added

* **Typed WebSocket JSON & Validation (`WsConn.send_json` / `recv_json` / `recv_json_timeout`)**:
  * Added `conn.send_json<T>(val: T) -> Void | ws.WsError`, `conn.recv_json<T>() -> T | Nil | ws.WsError`, and `conn.recv_json_timeout<T>(timeout_ms: Int) -> T | Nil | ws.WsError` (`WS_SEND_JSON = 13`, `WS_RECV_JSON = 14`, `WS_RECV_JSON_TIMEOUT = 15` in `src/native/ws.rs`, `src/frontend/check_sys.rs`, `src/ir/lower_native.rs`, `src/ir/mod.rs`, `src/vm/exec_ws.rs`).
  * Supports structs, tagged-union data `enum`s, maps, lists, and scalars with full `.cdtb` bundle persistence of `JsonDecodePlan` and `@validation.*` `ValidationStructPlan`.
  * Surfaces `"encode_error"`, `"decode_error"`, `"validation_failed"`, and binary `"protocol_error"` via `ws.WsError` without tearing down the WebSocket connection so handlers can reply with typed errors and continue serving.
* **`examples/realtime_chat/` Overhaul**:
  * Rebuilt `examples/realtime_chat/main.cdt` on the complete `0.4.1`–`0.4.5` real-time stack (`ClientMsg` / `ServerMsg` data `enum`s with `@validation.*`, `cdt.topic` room fan-out across WS `/ws/chat/:room`, SSE `/events/:room`, and `POST /rooms/:room/broadcast`, cancelable heartbeat `spawn`, `log.error`, map literals, and `switch` expressions).

### Fixed

* **Capitalized `case Nil:` Switch Pattern Parsing**: Updated `Parser::parse_pattern` (`src/frontend/parser_stmt.rs`) so standalone `case Nil:` parses as `PatternKind::Nil` (matching lowercase `case nil:`) instead of a catch-all variable binding that shadowed subsequent `Error` arms in `switch` statements.

### Tests & Documentation

* Added `frontend::tests_native::cdt_ws_typed_json_validation_and_bundle_e2e` and `vm::exec_http::tests::http_ws_typed_json_validation_and_error_recovery_loopback_e2e`.
* Updated `docs/src/library/ws.md`, `docs/src/getting-started/installation.md`, `README.md`, `examples/realtime_chat/README.md`, `src/lsp_docs.rs`, `ROADMAP.md`, and bumped version to `0.4.5`.

## [0.4.4] - 2026-12-09

### Added

* **Typed In-Process Pub/Sub (`cdt.topic`)**:
  * Added process-wide `TopicHub` with generational handle validation (`src/native/topic.rs`), VM dispatcher `EXT_TOPIC_OP = 57` (`src/vm/exec_topic.rs`), and handle/error schemas (`SCHEMA_TOPIC_HANDLE`, `SCHEMA_TOPIC_ERROR` in `src/vm/value.rs`).
  * Exposed `topic.open<T>(name: String) -> Topic<T>`, `topic.try_open<T>(name: String) -> Topic<T> | TopicError`, `topic.drop(name: String) -> Bool`, and `Topic<T>` methods `.publish(val)`, `.subscribe(capacity?) -> Chan<T>`, `.join(conn: ws.WsConn)`, `.leave(conn: ws.WsConn) -> Bool`, `.subscribers() -> Int`, and `.name() -> String`.
  * Enforced compile-time element type checking across generic `Topic<T>` calls, pattern matching (`case Topic<T>(_):` / `case TopicError(e):`), `.cdtb` bundle roundtrip, and runtime element-type mismatch checks per topic name.
  * Integrated zero-bridge WebSocket delivery via `ServerWsQueues` (lazy single serialization per broadcast: raw UTF-8 text frames for `String`, binary frames for `Bytes`, `data` text frames for `http.SseEvent`, and JSON text frames for structs/enums/collections) alongside `Chan<T>` subscribers for `http.sse(t.subscribe(64))` and `http.stream`.
  * Added non-blocking slow-consumer and disconnect protection: saturated bounded channels and closed `Chan<T>` / `WsConn` subscribers are immediately detached during `publish()` without blocking publishers or healthy clients.

### Fixed

* **Windows / Non-Reactor HTTP+WS Server Deadlock**: Offloaded `drive_ws_connection_blocking` onto dedicated `conduit-ws-io` threads and switched non-reactor `serve_http_listener_impl` (`src/vm/exec_http.rs`) from per-worker channels to a shared `SharedConnQueue`, preventing idle HTTP workers from starving behind active WebSocket connections.
* **CI Sanitizer & Stress Test Bounds**: Enabled `-C opt-level=2` for ASan builds in `.github/workflows/security.yml` and adjusted Miri/debug wall-clock thresholds in `src/native/regex.rs`.

### Tests & Documentation

* Added multi-threaded unit tests (`native::topic::tests`), `.cdtb` bundle + negative type-check tests (`frontend::tests_native::cdt_topic_pubsub_types_drop_errors_and_bundle_e2e`), and HTTP/WS/SSE loopback broadcast E2E tests (`vm::exec_http::tests::http_topic_broadcast_ws_and_sse_loopback_e2e`).
* Added `docs/src/library/topic.md`, updated `docs/src/SUMMARY.md`, `docs/.vitepress/config.ts`, `docs/src/library/{index,http,ws,chan}.md`, `README.md`, `src/lsp_docs.rs`, `editors/textmate/`, `ROADMAP.md`, and bumped version to `0.4.4`.

## [0.4.3] - 2026-12-08

### Added

* **Hierarchical `CancelToken` & Structured `spawn` Cancellation**:
  * Added thread-safe hierarchical `CancelToken` (`src/vm/mod.rs`, `VmHostState::cancel_token`) with iterative propagation, weak child pruning on churn, and lock-ordered zero-lost-wakeup condition waiting.
  * `EXT_SPAWN` (`src/vm/exec_map.rs`), HTTP routers/servers (`src/native/http.rs`, `src/native/http_reactor.rs`, `src/vm/exec_http.rs`), server WebSocket sessions (`src/native/ws.rs`), cron schedulers (`src/native/cron.rs`, `src/vm/exec_cron.rs`), and `cdt.app` coordinators (`src/vm/exec_app.rs`) inherit child `CancelToken` scopes and cancel automatically on connection close (`conn.close()`, peer disconnect), `r.stop()`, `app.stop()`, or `SIGINT`/`SIGTERM`.
* **Interruptible `time.sleep`**:
  * Updated `TimeOpKind::Sleep` (`src/native/time.rs`) to wait via `CancelToken::sleep_interruptible(...)`, waking immediately when a WebSocket client disconnects or a server/app shuts down and returning `time.TimeError`.
* **Security & Hardening**:
  * Enabled `#![warn(clippy::undocumented_unsafe_blocks)]` in `src/lib.rs` and `src/main.rs` and documented `// SAFETY:` invariants across VM, pipeline, SIMD, reactor, and TLS modules.
  * Added volatile `zeroize()` clearing for consumed slices in `fill_random_bytes` (`src/native/crypto.rs`).
  * Added SHA-256 SPKI / certificate pinning across the built-in TLS client (`TlsConfig::pin_sha256`, `verify_cert_pins`, `SessionKey` ticket isolation), `http.Client.pin_sha256(...)`, and `?sslpin=` URL parameters for PostgreSQL, MySQL, and `rediss://`.
  * Hardened Linux static file serving (`resolve_static_file_with_headers` in `src/native/http.rs`) with `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` (falling back gracefully on pre-5.6 kernels).
  * Added `miri` and `asan` jobs to `.github/workflows/security.yml` and documented CRL/OCSP boundaries alongside pinning across `docs/src/library/{http,ws,db,redis}.md`.

### Tests & Documentation

* Added unit tests (`vm::cancel_tests::cancel_token_hierarchy_immediate_wakeup_and_weak_pruning`, `native::tls::verify::tests::sha256_pin_parsing_and_spki_cert_verification`), TLS 1.2/1.3 OpenSSL pinning interop checks, `cdt_http_client_pin_sha256_bundle_and_invalid_pin_e2e`, loopback HTTP/WS cancellation E2E (`vm::exec_http::tests::http_ws_spawn_cancel_and_interruptible_sleep_loopback_e2e`), and `cli_e2e` runner verification (`cli_test_ws_spawn_cancel_and_shutdown_e2e`).
* Updated `examples/realtime_chat/` (cancelable heartbeat `spawn`) and `examples/testing/service_test.cdt` (scheduler cancellation test), `docs/src/library/{time,http,ws,db,redis}.md`, `docs/src/getting-started/installation.md`, `ROADMAP.md`, and bumped version to `0.4.3`.

## [0.4.2] - 2026-12-08

### Added

* **Optional Binding (`guard x := opt else { ... }` & `if x := opt { ... }`)**:
  * Added `StmtKind::GuardLet`, `StmtKind::IfLet`, and optional binding support inside `if` expressions (`ExprKind::IfExpr`) across `src/frontend/ast.rs`, `src/frontend/parser_stmt.rs`, `src/frontend/check.rs`, and `src/ir/`.
  * Strictly requires `T?` optional values, enforces that `guard` `else` blocks diverge (`return`, `break`, `continue`, `fail`), keeps unwrapped `x: T` scoped strictly to the post-`guard` block or `if` `then` branch (never leaking into `else`), and lowers cleanly without new VM opcodes.
* **`if` and `switch` Expressions**:
  * Allowed `if ... { ... } else { ... }` (including `else if` chains and `if x := opt`) and `switch ... { ... }` directly in value-producing positions (`:=`, `return`, function calls, struct fields) with branch-type unification, diverging branch handling, nested `temp_floor` register preservation, and tail-branch promotion.
* **Switch Literals, Integer Ranges & Multi-Case Arms**:
  * Added `TokenKind::DotDotEq` (`..=`) in `src/frontend/lexer.rs` and `PatternKind::{IntLit, StringLit, BoolLit, IntRange, Or}` in `src/frontend/ast.rs`, `src/frontend/parser_stmt.rs`, `src/frontend/check.rs`, and `src/ir/lower_loops.rs`.
  * Enforces exhaustiveness across `Bool` (`true` + `false`), `Enum`/`DataEnum`, open domains (`Int`, `String`), and switch expressions, while lowering dense integer literal/range switches through `Op::SwitchIntImm` jump tables.
* **Built-In Linter (`conduit lint` & LSP Warnings)**:
  * Added `src/lint.rs` with 12 static/typed rules (`discarded-error`, `unreachable-code`, `self-comparison`, `sql-interpolation`, `unused-var`, `unused-param`, `unnecessary-mut`, `unused-import`, `redundant-bool`, `prefer-compound-assign`, `prefer-map-literal`, `empty-block`), inline `// lint-ignore: ...` suppression, `--deny-warnings`, `--ignore`, `--json`, and LSP `severity: 2` (`conduit-lint`) diagnostics in `src/lsp.rs`.

### Documentation & Tooling

* Updated `src/fmt.rs` (switch expression formatting), `editors/textmate/conduit.tmLanguage.json` (`..=`), `docs/src/language/{control-flow,errors}.md`, `docs/src/getting-started/{installation,cli,editors}.md`, `examples/` (modernized to `0.4.1`–`0.4.2` syntax and `conduit lint --deny-warnings` clean), `ROADMAP.md`, and bumped crate/extension version to `0.4.2`.

## [0.4.1] - 2026-12-08

### Added

* **Contextual Keywords After `.` and `?.`**:
  * Added `TokenKind::keyword_str` (`src/frontend/lexer.rs`) and `Parser::expect_member_ident` (`src/frontend/parser.rs`, `src/frontend/parser_expr.rs`, `src/frontend/parser_stmt.rs`) so keyword tokens (`error`, `type`, `default`, `in`, `as`, `case`, `return`, etc.) are accepted cleanly as member, method, enum-variant, annotation-subtarget, and qualified-pattern names after `.` and `?.` (enabling `log.error(...)` directly; showcased in `examples/realtime_chat/main.cdt` and verified in LSP hover/diagnostics).
* **Compound Assignment Operators (`+=`, `-=`, `*=`, `/=`, `%=`)**:
  * Lexed `PlusEq`, `MinusEq`, `StarEq`, `SlashEq`, `PercentEq` (`src/frontend/lexer.rs`) and desugared them in `src/frontend/parser_stmt.rs` to `target = target <op> rhs`, preserving `var` mutability enforcement, strict `Int`/`Float` typing, `String += String` concatenation, and existing in-place loop optimizations (`AddIntImm`/`SubIntImm`, `ForRangeStep`) with zero new VM opcodes.
  * Added explicit compile-time diagnostics in `src/frontend/check.rs` for non-assignable targets (`Field assignment is not supported...`, `Invalid assignment target...`) alongside `Index assignment is not supported`, and updated `editors/textmate/conduit.tmLanguage.json` operator scopes.
* **`Map` Literals (`["k": v]` and `[:]`)**:
  * Added `ExprKind::MapLit` (`src/frontend/ast.rs`) and unambiguous parsing for empty `[:]` and populated `["k": v, ...]` map literals (with optional trailing comma) in `src/frontend/parser_expr.rs`, preserving `[T]()`, `[K: V]()`, `[]`, list literals, and indexing.
  * Added bidirectional contextual type inference in `src/frontend/check.rs` (`Map<K, V>`, `Map<K, V>?`, single-`Map` error unions) and generic call argument inference in `src/frontend/monomorph.rs` / `src/frontend/monomorph_subst.rs`.
  * Lowered directly to `Op::NewMap` + `Op::MapSetIntInt` / `EXT_MAP_SET` in `src/ir/lower_expr.rs` with zero new VM opcodes or intermediate pair lists.

### Documentation

* Updated `docs/src/language/variables.md`, `docs/src/language/collections.md`, `docs/src/getting-started/installation.md`, `ROADMAP.md`, and bumped crate/extension version to `0.4.1`.

## [0.4.0] - 2026-12-04

### Added

* **Server-Sent Events (`http.sse`, `http.SseEvent`) & Streaming Responses (`http.stream`)**:
  * Added `http.SseEvent { event: String?, id: String?, data: String, retry: Int? }`, `http.sse(ch: Chan<SseEvent>, keep_alive_ms?: Int) -> http.Response`, and `http.stream(ch: Chan<Bytes | String>, content_type?: String) -> http.Response` (`HTTP_SSE = 79`, `HTTP_STREAM = 80`, `SCHEMA_HTTP_SSE_EVENT`, `SCHEMA_HTTP_STREAM_BODY`, `src/native/http.rs`, `src/vm/exec_http.rs`).
  * Integrated non-blocking `ConnPhase::Streaming` into the `kqueue`/`epoll` HTTP reactor (`src/native/http_reactor.rs`) with `cdt.chan` wakers (`ChanTryRecv`), write backpressure, periodic `: keep-alive\n\n` comments, automatic channel closure on client disconnect or server shutdown, and blocking fallback on Windows + synchronous `r.dispatch(...)` drain for tests.
* **Zero-Dependency RFC 6455 WebSockets (`cdt.ws`)**:
  * Implemented full RFC 6455 codec & client in `src/native/ws.rs` (sharing `crypto::sha1_bytes`): Upgrade handshake validation, streaming `WsFrameDecoder`, masking/unmasking, Continuation reassembly with interleaved control frames, strict UTF-8 & close-code checks, bounded inbound/outbound queues, and `ws.connect(url, headers?, deny_private?) -> WsConn | WsError` (`ws://` and `wss://` over `native::tls` with `Permissions::check_net` and optional SSRF filtering).
  * Wired `cdt.ws` (`WsConn`, `WsMessage`, `WsError`), `EXT_WS_OP = 56` (`src/vm/exec_ws.rs`), declarative `router` `ws "/path" => handler` (including `group` and `guard` context), `Router.{ws, ws_limits, ws_protocols}` (`HTTP_ROUTE_WS = 81`, `HTTP_ROUTER_WS_LIMITS = 82`, `HTTP_ROUTER_WS_PROTOCOLS = 83`), `conduit routes` `WS` output, `.cdtb` bundle serialization, `ConnPhase::WebSocket` in `http_reactor.rs`, and blocking Windows fallback.
  * Added unit, fuzz, OpenSSL `s_server` `wss://` interop, `.cdtb` bundle, sandbox, and loopback churn/FD-leak/shutdown E2E tests.
* **Isolated Fuzzing & C2SP Wycheproof Security Suite (zero dependencies in root `Cargo.toml`)**:
  * Added standalone `fuzz/` (`cargo-fuzz`) workspace with 7 targets (`ws_frames`, `tls_x509_handshake`, `compress_deflate`, `http_forms`, `regex_compile_match`, `bundle_decode`, `json_decode`).
  * Added zero-dependency `tools/wycheproof/` CLI runner (`conduit-wycheproof`) validating Conduit's `native::tls::crypto` primitives (AES-GCM hw+portable, ChaCha20-Poly1305, X25519, ECDH P-256, ECDSA P-256/P-384, RSA PKCS#1 v1.5 & PSS, HMAC, HKDF) against official C2SP Wycheproof JSON vectors (`testvectors_v1/`, `7282` vectors passed across `28` suites).
  * Added `.github/workflows/security.yml` running C2SP Wycheproof validation and `cargo-fuzz` smoke runs in CI and weekly schedules.

### Changed (Breaking)

* **Verified TLS by Default for Non-Loopback `pg` and `mysql` Connections**:
  * `parse_pg_url` (`src/native/pg.rs`) now defaults non-loopback hosts to `sslmode=verify-full` (`PgSslMode::VerifyFull`) and `parse_mysql_url` (`src/native/mysql.rs`) defaults non-loopback hosts to `ssl-mode=verify_identity` (`MysqlSslMode::VerifyIdentity`), while keeping loopback hosts (`localhost`, `127.0.0.1`, `::1`) plaintext by default and preserving explicit opt-out (`?sslmode=disable` / `?ssl-mode=disabled`).
* **`crypto.verify_password` Returns `Bool | CryptoError`**:
  * Changed signature from `(password: String, encoded: String) -> Bool` to `(password: String, encoded: String) -> Bool | CryptoError` (`CRYPTO_VERIFY_PASSWORD` in `src/native/crypto.rs`, `src/frontend/check_sys.rs`, `src/ir/lower_native.rs`, `src/ir/mod.rs`, `src/vm/exec_sys.rs`) so Argon2id gate saturation surfaces explicitly via `CryptoError { kind: "overloaded", ... }` (preserving constant-time work on malformed inputs and automatic `503` when propagated with `?`).

### Documentation & Examples

* Added `examples/realtime_chat/` (`main.cdt`, `README.md`) showcasing WebSockets, SSE, and chunked streaming, and updated `examples/web_app/` and `examples/README.md`.
* Created `docs/src/library/ws.md` and `docs/src/guides/migrating-0.4.md`, updated `docs/src/library/{index,http,db,redis,crypto}.md`, `docs/src/SUMMARY.md`, `docs/.vitepress/config.ts`, `docs/src/getting-started/installation.md`, `README.md`, `src/lsp_docs.rs`, `editors/textmate/`, `ROADMAP.md`, and bumped version to `0.4.0`.

## [0.3.9] - 2026-12-04

### Added

* **Process-Wide Prometheus Metrics (`cdt.metrics`, zero external dependencies)**:
  * Added `src/native/metrics.rs` and VM dispatch (`src/vm/exec_metrics.rs`, `EXT_METRICS_OP = 55`, `SCHEMA_METRICS_{COUNTER,GAUGE,HISTOGRAM,ERROR}`).
  * Added `metrics.counter(name, help?) -> Counter | MetricsError`, `metrics.gauge(name, help?) -> Gauge | MetricsError`, `metrics.histogram(name, help?, buckets?) -> Histogram | MetricsError`, `metrics.render() -> String`, and `metrics.reset() -> Void`.
  * Supports `Counter` (`.inc`, `.add`), `Gauge` (`.set`, `.inc`, `.dec`, `.add`), and `Histogram` (`.observe` with cumulative `_bucket`, `+Inf`, `_sum`, `_count`), lock-free unlabeled atomic fast paths, optional `Map<String, String>` labels with strict `[a-zA-Z_][a-zA-Z0-9_]*` validation, `__` / histogram `le` guards, `MAX_SERIES_PER_METRIC = 4096` cardinality cap, and Prometheus text format `0.0.4` escaping.
* **Built-in HTTP & `app` Observability (`metrics`, `request_id`, `access_log`)**:
  * Added root-only `router` directives `metrics [path]`, `request_id [Bool]`, `access_log [Bool]`, `app` clause `metrics [path]` (serialized cleanly in `.cdtb` bundles via `AppPlan::metrics_path`), and imperative `Router` methods `.metrics(path?)`, `.request_id(enabled?)`, `.access_log(enabled?)` (`HTTP_ROUTER_METRICS = 76`, `HTTP_ROUTER_REQUEST_ID = 77`, `HTTP_ROUTER_ACCESS_LOG = 78`, reflected in `conduit routes`).
  * Automatically serves Prometheus metrics on the configured path (`text/plain; version=0.0.4; charset=utf-8`, after `before` hooks) and tracks `http_requests_total`, `http_request_duration_seconds`, `http_in_flight_requests`, and `http_rejected_total` (`rate_limit`, `max_conns`, `max_conns_per_ip`, `queue_full`, `overload`, `bad_request`, `handler_error`) with route-pattern cardinality bounds.
  * Added sanitized `X-Request-Id` passthrough/generation (`crypto::generate_request_id`) exposed to handlers and all outgoing responses, plus structured text/JSON HTTP access logging (`log::emit_access_log` with control-character sanitization).
* **Release Provenance & Docs**:
  * Added SLSA / Sigstore build provenance attestation (`actions/attest-build-provenance@v2` with `id-token: write` and `attestations: write`) in `.github/workflows/release.yml` and verification guide in `docs/src/getting-started/installation.md`.
  * Created `docs/src/library/metrics.md`, updated `docs/src/SUMMARY.md`, `docs/src/library/{index,http,app,log}.md`, `src/lsp_docs.rs`, `ROADMAP.md`, and bumped version to `0.3.9`.

## [0.3.8] - 2026-12-04

### Added

* **HTTP Sliding-Window Rate Limiter (`cdt.http`)**:
  * Added declarative `rate_limit <N> / <duration>` inside `router` root or `group "/prefix" { ... }` blocks and imperative `Router.rate_limit(max_requests: Int, window_ms: Int) -> Router` (`HTTP_ROUTER_RATE_LIMIT = 74`, `src/openapi.rs` `conduit routes` display).
  * Implemented zero-dependency sliding-window rate limiting in `RateLimitStore` (`src/native/http.rs`, `src/vm/exec_http.rs`) keyed by client IPv4 address / IPv6 `/64` prefix, resolving right-to-left `X-Forwarded-For` hops only when direct peer belongs to `trusted_proxies`, with monotonic `Instant` timing and bounded eviction (`MAX_RATE_LIMIT_BUCKETS = 65_536`).
  * Emits `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` on allowed requests and rejects bursts with `429 Too Many Requests`, `Retry-After`, and `X-RateLimit-*` (preserving configured CORS headers).
* **Advanced Static File Serving (`ETag`, `Last-Modified`, `304`, `Range` / `206` / `416`)**:
  * Added zero-dependency IMF-fixdate HTTP date formatting/parsing, weak `ETag` generation (`W/"<size_hex>-<mtime_hex>"`), `Last-Modified`, conditional `If-None-Match` / `If-Modified-Since` (`304 Not Modified` without body transfer), `Accept-Ranges: bytes`, and single byte-range streaming (`Range: bytes=...` -> `206 Partial Content` + `Content-Range` via `seek` and `ReactorFileBody`, or `416 Range Not Satisfiable`) in `src/native/http.rs` and `src/vm/exec_http.rs`.
* **Zero-Dependency `gzip` & `deflate` Compression (`src/native/compress.rs`)**:
  * Added RFC 1951 DEFLATE decompressor (stored, fixed Huffman, dynamic Huffman), RFC 1952 `gzip` decoder (`FEXTRA`/`FNAME`/`FCOMMENT`/`FHCRC`, CRC32 + ISIZE verification, strict `max_output` zip-bomb limit), `inflate_deflate_http`, and LZ77 + fixed-Huffman `gzip_compress`.
  * Updated outbound `http.get` / `http.Client` to advertise `Accept-Encoding: gzip, deflate` by default and transparently decompress `Content-Encoding: gzip`, `x-gzip`, and `deflate` responses.
  * Added declarative `compress [Bool]` (`router` root) and `Router.compress(enabled?: Bool) -> Router` (`HTTP_ROUTER_COMPRESS = 75`) for automatic server-side `gzip` compression (`>= 256` bytes, compressible `text/*`, JSON, JavaScript, XML, SVG types when `Accept-Encoding` accepts `gzip`, setting `Content-Encoding: gzip` + `Vary: Accept-Encoding` when smaller).
  * Updated `docs/src/library/http.md`, `docs/src/getting-started/installation.md`, `src/lsp_docs.rs`, `ROADMAP.md`, and added unit, `.cdtb` bundle, and loopback E2E tests.

### Performance

* **VM Bytecode Optimizer, Execution Fast Paths, Per-Worker HTTP Queues & Release PGO**:
  * Removed global `overflow-checks = true` from `[profile.release]` in `Cargo.toml` (VM/pipeline integer ops already enforce explicit `.checked_*` overflow errors while native parsers/crypto/TLS avoid redundant bounds arithmetic checks).
  * Replaced shared `Arc<Mutex<mpsc::Receiver>>` worker queues in `serve_router_reactor` (`ReactorJobDispatch`, conn-id sharded with overflow fallback) and `serve_router_fallback` with lock-free per-worker `mpsc::sync_channel` queues (`src/native/http_reactor.rs`, `src/vm/exec_http.rs`).
  * Cached 64-bit FxHash (`AtomicU64`) inside `VmString` (invalidated on `make_owned_mut`) and upgraded `OrderedMap::get_str` from linear scan to `O(1)` indexed lookup on maps larger than `SMALL_MAP_LIMIT` (`src/vm/string.rs`, `src/vm/value.rs`).
  * Eliminated redundant frame bounds checks and `Vec` pointer reloads on non-growing `CallSelfIntImm` / `CallDirect` / recursive `ReturnScalar` fast paths (`src/vm/mod.rs`, `src/vm/exec.rs`), and outlined `StructData::get_obj` `DeferredField` resolution into `#[cold]` helpers (`src/vm/value.rs`).
  * Added CFG backward-liveness pass (`src/ir/lower_opt.rs`, wired via `src/ir/lower.rs`) promoting dead-source object operations (`TakeObj`, `ListAppendObjMove`, `NewRecordMove`) and fusing intra-block field/add/len pairs (`GetFieldStrLen`, `GetFieldListLen`, `AddIntFieldScalar`) with `.cdtb` bundle codec support (`src/vm/opcode.rs`, `src/ir/bundle.rs`, `src/ir/mod.rs`, `src/vm/exec.rs`).
  * Enabled two-pass Profile-Guided Optimization (PGO) for native release targets in `.github/workflows/release.yml`.

## [0.3.7] - 2026-12-03

### Added

* **Linear-Time Regular Expressions (`cdt.regex`, Thompson NFA / PikeVM, zero external dependencies)**:
  * Added `src/native/regex.rs` implementing a bounded, ReDoS-immune O(N * M) regex compiler and PikeVM (`SCHEMA_REGEX`, `SCHEMA_REGEX_MATCH`, `SCHEMA_REGEX_ERROR`, `Obj::Regex`, `EXT_REGEX_OP = 53`).
  * Added `regex.compile(pattern) -> Regex | RegexError` and `Regex` methods `.is_match(text)`, `.find(text) -> Match?`, `.find_all(text) -> [Match]`, `.captures(text) -> [String?]?`, `.replace(text, rep)`, `.replace_all(text, rep)`, and `.split(text) -> [String]`.
  * Supports literals, `.`, `^`, `$`, `\b`/`\B`, classes `[...]` / `[^...]`, shorthands (`\d`/`\D`/`\w`/`\W`/`\s`/`\S`), quantifiers `*`, `+`, `?`, `{m,n}` (greedy and lazy), alternation `|`, and `(...)` / `(?:...)` groups with compile-time bounds (`8 KiB` pattern, depth `64`, `64` captures, `4096` NFA states).
  * Integrated `regex` into `cdt.validation` (`ValOpKind::Regex`, `CompiledValidationRule::Regex`, `@validation.regex("...")` compile-time checking, `validation.regex(val, pattern)`, `.cdtb` bundle serialization tag `14`, and OpenAPI JSON Schema `"pattern"` emission).
* **`.env` Loader (`cdt.env`) & File Utilities (`cdt.fs`)**:
  * Added `env.load_dotenv(path?: String, override_existing?: Bool) -> Map<String, String> | EnvError` (`EXT_ENV_LOAD_DOTENV = 54`) supporting `#` comments, `export KEY=VAL`, single/double quotes (`\n`, `\r`, `\t`), `Permissions::check_read`, and `override_existing = false` default policy.
  * Added `fs.glob(pattern)`, `fs.walk(dir, max_depth?)`, `fs.temp_dir()`, `fs.create_temp_file(prefix?)`, and `fs.create_temp_dir(prefix?)` (`FS_GLOB`, `FS_WALK`, `FS_TEMP_DIR`, `FS_CREATE_TEMP_FILE`, `FS_CREATE_TEMP_DIR`) with deterministic sorted traversal, `(dev, ino)` symlink cycle detection, safe prefix validation, and runtime sandbox enforcement (`Permissions`).
  * Added ReDoS stress tests, parser/matcher fuzz tests, E2E + `.cdtb` bundle tests, sandbox permission tests, `docs/src/library/regex.md`, updated `docs/src/library/{index,env,fs,validation}.md`, `docs/src/SUMMARY.md`, and `src/lsp_docs.rs`.

### Changed

* **Consolidated Multi-Module Examples (`examples/`)**:
  * Reorganized `examples/` into 3 multi-module application projects (`examples/web_app`, `examples/worker_queue`, `examples/cli_tool`) covering `0.3.6`–`0.3.7` capabilities (`http.Cookie`, `req.form()`, `req.multipart()`, `cdt.regex`, `@validation.regex`, `env.load_dotenv`, `fs.glob`/`fs.walk`/`fs.copy`/`fs.create_temp_dir`, `app` lifecycle, `cdt.db`, `cdt.redis`, `worker` pools, and `cli` DSL) plus a dedicated `examples/testing/` project demonstrating `conduit test` patterns, and updated `tests/cli_e2e.rs` and `docs/src/library/app.md` references.

### Performance

* **Regex Validation, NFA Matching & HTTP Request/Response Hot Paths**:
  * Precompiled `@validation.regex` into `CompiledValidationRule::Regex` (including `.cdtb` reload) and added an 8-slot thread-local LRU cache for dynamic `validation.regex(...)`.
  * Optimized `cdt.regex` Thompson NFA matching with start-anchor early exit (`^`), literal-prefix scan jump, reusable `SpanThread`/`SpanScratch` buffers for span/`find_all`, and a 2-char `(cur_char, peek_after)` window eliminating per-character iterator cloning.
  * Replaced boxed `DeferredField::Init` closures in `RawHttpRequest::into_request_obj` with typed zero-box `DeferredField` variants (`LossyUtf8`, `HttpHeaders`, `HttpQuery`), shared empty body/string singletons, allocation-free raw lookups for `req.header`, `req.query_param`, `req.cookie`/`cookies`, and `req.form`/`multipart` (`Content-Type` + zero-copy body slice).
  * Added `HEADERS_JSON_UTF8` static header singleton and zero-`std::fmt` HTTP response header formatting (`static_ct_wire_bytes` pointer fast path into a stack buffer).

## [0.3.6] - 2026-12-02

### Added

* **HTTP Cookies, Forms & Multipart Uploads (`cdt.http`, zero external dependencies)**:
  * Added `src/native/http_forms.rs` and new VM types `http.Cookie`, `http.UploadedFile { name, filename, content_type, data, size }`, and `http.MultipartForm { fields, files }` (`SCHEMA_HTTP_COOKIE`, `SCHEMA_HTTP_UPLOADED_FILE`, `SCHEMA_HTTP_MULTIPART_FORM`).
  * Added `http.cookie(name, value) -> Cookie` fluent builder (`.path`, `.domain`, `.max_age`, `.http_only`, `.secure`, `.same_site`; secure defaults `path="/"`, `http_only=true`, `secure=false`, `same_site="Lax"`), `Response.set_cookie(cookie) -> Response | HttpError`, and `Response.clear_cookie(name, path?) -> Response | HttpError` with strict RFC 6265 token/cookie-value validation and mandatory `Secure=true` when `SameSite=None`.
  * Added multi-header `Set-Cookie` emission on `Response` (`write_http_response_head_with_cookies`, preserving separate `Set-Cookie` lines for both regular responses and static-file passthroughs), client `Response.cookies()` / `Response.cookie(name)` extraction, duplicate incoming `Cookie:` header joining (`"; "`) in `build_request_headers`, and `Request.cookies()` / `Request.cookie(name)`.
  * Added `Request.form() -> Map<String, String> | HttpError` and `Request.form_all() -> Map<String, [String]> | HttpError` (`application/x-www-form-urlencoded`, `%XX` + `+` decoding, strict UTF-8 validation, `MAX_FORM_FIELDS = 1024`).
  * Added `Request.multipart(max_bytes?: Int, max_parts?: Int) -> MultipartForm | HttpError` and `MultipartForm.fields_all(name)` (`10 MiB` / `64` part defaults, in-memory binary part extraction with zero implicit disk writes, quoted boundary support, and basename + control-character sanitization of uploaded filenames).
  * Updated LSP hover/completions (`src/lsp_docs.rs`), `docs/src/library/http.md`, unit/fuzz tests (`src/native/http_forms.rs`), `.cdtb` bundle E2E test (`cdt_http_cookies_forms_multipart_and_bundle_e2e`), and TCP loopback E2E test (`http_cookies_forms_and_multipart_loopback_e2e`).

## [0.3.5] - 2026-11-22

### Added

* **Capability-Based Runtime Sandbox (`--sandbox`, `--allow-*`, `--deny-*`)**:
  * Added opt-in runtime permissions policy (`src/vm/permissions.rs`) enforced across filesystem I/O, environment variables, subprocesses, outbound HTTP/HTTPS/redirects, inbound server listeners & static directories, DB, Redis, file locks, file caches, and inherited by child VMs (`spawn`, HTTP workers, `cron`, `app`).
  * Resolves relative paths and symlink chains/loops against startup cwd with deny precedence and macOS/Windows case + Unicode NFD folding for `--deny-read`, `--deny-write`, and `--deny-run`.
* **Non-Blocking `kqueue`/`epoll` HTTP/1.1 Reactor & Password Hashing Backpressure**:
  * Added zero-dependency `kqueue`/`epoll` HTTP reactor (`src/native/http_reactor.rs`) with indexed `DeadlineQueue` heap, static-file streaming & metadata `HEAD`, indexed HTTP route lookup, `http.Client.deny_private_addrs`, and `Router` / `CONDUIT_HTTP_*` configuration controls (`workers`, `timeouts`, `max_conns`, `max_conns_per_ip`, `trusted_proxies`).
  * Added RFC 9106 Argon2id (`19 MiB / t=2 / p=1`) password hashing + `password_needs_rehash`, plus a bounded concurrency gate (`CONDUIT_PASSWORD_HASH_CONCURRENCY`, `CONDUIT_PASSWORD_HASH_MAX_QUEUE`, `CONDUIT_PASSWORD_HASH_QUEUE_TIMEOUT_MS`) returning `CryptoError { kind: "overloaded" }` and automatic HTTP `503 Service Unavailable` + `Retry-After` shedding.
* **TLS 1.3 Session Resumption, Asymmetric JWT & `path.safe_join`**:
  * Added TLS 1.3 session resumption ticket cache (`src/native/tls/session.rs`) scoped by host, port, ALPN, verification mode, and root CA hash.
  * Added asymmetric JWT verification (`RS`/`PS`/`ES` algorithms, `iss`/`aud` claims) and `path.safe_join`.
* **Unified Declarative `app` Lifecycle (`cdt.app`, `app`)**:
  * Added top-level `app Name { config, http <Router> on "<addr>", schedule, shutdown <duration>, on start, on stop }` declarations (`src/frontend/parser_cli.rs`, `src/frontend/check_sys.rs`, `src/frontend/reachability.rs`, `src/ir/{mod,bundle,lower_native}.rs`) coordinating validated configuration loading, HTTP serving, background `cron` scheduling, OS signal handling (`SIGINT`/`SIGTERM`), active `spawn` / `worker` task draining (`shutdown`, default `5s`), and ordered startup / reverse-order (`LIFO`) shutdown hooks.
  * Added `cdt.app` runtime coordinator (`src/vm/exec_app.rs`) exposing `app.run<T>() -> Void | AppError`, `app.start<T>() -> App | AppError`, `App` (`.stop()`, `.is_running()`), and `AppError { kind, message }` (`"config_error"`, `"startup_error"`, `"bind_error"`, `"schedule_error"`, `"shutdown_error"`), plus LSP docs, TextMate/VitePress syntax highlighting, `docs/src/library/app.md`, and `examples/app_service/`.
* **Declarative Channel `worker` Pools (`worker`, `cdt.chan`)**:
  * Added top-level `[export] worker Name[<T, ...>](msg: MsgType, ...) [concurrency N] [retry R] [backoff D<ms|s|m|h>] [-> Void | Error] { ... }` declarations (`src/frontend/{parser_cli,check,check_sys,monomorph_reg,reachability}.rs`, `src/ir/{lower,lower_call,lower_native}.rs`) that consume `Chan<MsgType>` across `concurrency` worker threads with per-item retries, `backoff` sleeps, `?` / `defer` support, returning the completed item count (`Int`).
  * Updated LSP docs, TextMate/VitePress highlighting, `docs/src/library/chan.md`, and `examples/redis_worker/`.
* **Typed Channels (`cdt.chan` / `Chan<T>`), Background Tasks (`spawn`), Process Pipelines (`process.pipe`), Lifecycle Hooks & Range Loops**:
  * Added Go-style bounded and unbounded typed channels (`cdt.chan` / `Chan<T>`, `chan.open<T>`, `.send`, `.try_send`, `.recv`, `.try_recv`, `.recv_timeout`, `.close`, `.len`, `.cap`, `.is_empty`, `.is_closed`, `for item in ch`) in `src/native/chan.rs` and `src/vm/exec_chan.rs`.
  * Added `spawn { ... }` / `spawn expr` background tasks with thread-safe handle sharing and graceful task draining, `process.pipe(cmds)` multi-stage subprocess pipelines (`src/native/process.rs`), router/top-level `on start` / `on stop` lifecycle hooks (`src/vm/exec_http.rs`), Go-style integer range loops (`for i in N`, `for in N`, `for range N`), and empty list constructors (`[T]()`, `List<T>()`).

### Security

* Hardened HTTP accept loop backoff (`503 + Retry-After`), IPv6 `/64` connection limiter + `CONDUIT_HTTP_TRUSTED_PROXIES`, and strict bare CR/LF & `MAX_HEADER_BYTES` (64 KiB) header framing.
* Enforced JWT `weak_secret` (<32 bytes), duplicate JSON key rejection, and token size limits; added one-time non-loopback DB/Redis plaintext TLS deprecation warnings (`rediss://` defaults to `VerifyFull`).
* Enabled `overflow-checks = true` in release profile and randomized `FxHasher` seed; fixed VM `unsafe` Stacked Borrows & panic-safety issues, added Miri CI job, zero-dep Wycheproof crypto vectors, and deterministic parser, HTTP reactor timeout/abort/fd-leak, and TLS ticket fuzz/stress tests.
* Discard caller-supplied HTTP headers for the rest of a redirect chain when the scheme, host, or port changes. This includes `http.Client` defaults, authentication headers, cookies, and custom headers.
* Reject bytecode before execution when an explicit value return or an early return through `?` uses a different register bank from the function's declared result.

### Fixed

* Fixed Windows HTTP read timeouts (`WSAECONNRESET`) using `WSAPoll` and graceful write shutdown, fixed `cron` shutdown race, and resolved `aarch64` `clippy::needless_bool` in `b64_simd::available`.
* Limit retries after sending or parsing errors on pooled HTTP requests to known idempotent methods. `POST`, `PATCH`, and custom methods return the original error to the caller.

### Changed

* Made `:=` variable bindings immutable by default (`var` required for mutable bindings).
* Removed `panic = "abort"`, isolated `spawn` and HTTP worker panics via `catch_unwind`, and documented VM `// SAFETY:` invariants.
* Optimized `ForRangeStep` modular arithmetic kernel, allocation-free `Cache.set`, lazy `req.params` / HTTP leaf dispatch, and `SwitchScalarTag` jump threading (`src/vm/exec.rs`, `src/vm/pipeline*.rs`, `src/native/cache.rs`).
* Use the VM's record-map fast path for eligible `NewRecord` instructions emitted by the compiler. On macOS arm64, the median of three release runs of `collections.map_records` on 4,096 records fell from 161.1 µs to 97.7 µs.

## [0.3.4] - 2026-11-21

### Added

* **Pooled HTTP/1.1 Keep-Alive Client (`http.Client`)**:
  * Added `http.client(base_url?: String) -> http.Client` (`src/native/http.rs`, `src/vm/exec_http.rs`) with an `HttpConnPool` (up to 8 idle TCP/TLS connections per `(host, port, tls)`, 60s idle TTL, and automatic stale-socket retry).
  * Added fluent builder methods (`.header`, `.bearer`, `.timeout_ms`, `.base_url`), pooled request methods (`.get`, `.post`, `.put`, `.patch`, `.delete`, `.get_json<T>`, `.post_json`, `.request`), and pool management (`.pool_stats`, `.close`).
* **Typed HTTP Query/Path Binding & Declarative Return/Error Responses**:
  * Added `@http.query` struct annotation (`src/frontend/{monomorph_reg,check_sys}.rs`, `src/ir/lower_native.rs`, `src/vm/exec_http.rs`) to automatically bind, default, and `@validation.*`-check `:param` path and `?key=val` query parameters (`400 invalid_query` / `422 validation_failed`), combinable with typed JSON body structs and `guard` contexts.
  * Added `@http.status(code)` annotation on `struct` and `error` types and automatic HTTP response serialization for route handlers returning `T`, `Void` (`204`), `T?` (`200`/`404`), or unions `T | AppError` (`src/frontend/check_sys.rs`, `src/vm/exec_http.rs`, `src/openapi.rs`).
* **Declarative `config`, `job`, and Typed Router `guard` Blocks**:
  * Added top-level `config Name { ... }` blocks (`src/frontend/parser.rs`) with automatic `@env` mapping and `conduit env example <file.cdt> [-o <file>]` CLI command (`src/native/env.rs`, `src/main.rs`) to generate `.env.example` templates.
  * Added top-level `job Name every "<cron>"` / `job Name interval <duration>` blocks (`src/frontend/parser_cli.rs`, `src/frontend/check.rs`) with compile-time cron validation and automatic registration for `conduit cron list/print/run`.
  * Added typed `guard <fn> { ... }` blocks inside `router { ... }` (`src/frontend/parser_cli.rs`, `src/frontend/check_sys.rs`, `src/vm/exec_http.rs`), enforcing `(http.Request) -> Ctx | http.Response` and passing the typed `Ctx` directly into guarded route handlers.
* **HTTP Server Hardening & Runtime Optimizations**:
  * Replaced the 20ms non-blocking `accept()` polling loop in `router.serve()` with blocking `accept()` + wake-on-stop, hardened HTTP request parsing against request smuggling (`Transfer-Encoding`, duplicate/non-digit `Content-Length`, whitespace in header names), bounded line reads (`read_crlf_line`), and tightened keep-alive idle/header timeouts.
  * Switched `cdt.cache` and DB statement caches to `FxBuildHasher` with automatic `key_locks` cleanup, and added Montgomery modular exponentiation for RSA verification.
* **Built-in Zero-Dependency TLS 1.2 / 1.3 Client (`src/native/tls/`)**:
  * Implemented pure-Rust TLS 1.3 (RFC 8446) and TLS 1.2 (ECDHE + AEAD with mandatory `extended_master_secret`, RFC 7627) client with AES-128/256-GCM (AES-NI / ARMv8 AES + PCLMULQDQ / PMULL + constant-time fallback), ChaCha20-Poly1305, X25519, NIST P-256, P-384, RSA PKCS#1 v1.5 / RSASSA-PSS, X.509 v3 / SAN / RFC 6125 verification, and OS trust store loading (`Security.framework` on macOS, `crypt32.dll` on Windows, system PEM bundles on Linux/BSD).
  * Integrated native TLS into PostgreSQL (`sslmode=disable|allow|prefer|require|verify-ca|verify-full`, `sslrootcert`, `SCRAM-SHA-256-PLUS`), MySQL (`ssl-mode=disabled|preferred|required|verify_ca|verify_identity`, `sslrootcert`, `caching_sha2_password` full auth over TLS), Redis (`rediss://`, `tls_verify`, `ca_file`), and HTTPS (`http.get` / `http.request`, removing the external `curl` subprocess dependency).

* **`cdt.cache` O(1) Slab-LRU & VM Call Fast-Path**:
  * Replaced `BTreeMap` + `String`-keyed `HashMap` in `src/native/cache.rs` with a flat `CacheSlot` slab, intrusive doubly-linked LRU list (`O(1)` promotion/eviction with zero `get` allocations), `HashMap<Arc<str>, u32>`, and `BTreeSet<(i64, u32)>` TTL index (`O(K log N)` expiration pruning instead of full cache scans).
  * Inlined fast-path stack capacity checks in `Op::CallDirect` and scalar-frame return pops in `Op::ReturnScalar` / `Op::ReturnVoid` (`src/vm/exec.rs`).
* **Database Driver Performance, Prepared Statement Cache & Batch Insert (`conn.insert_all<T>()`)**:
  * Added per-connection LRU prepared statement caches (128 entries) in `src/native/pg.rs` (skipping `Parse` and `Describe` on cache hit) and `src/native/mysql.rs` (keeping `stmt_id` open across `COM_STMT_EXECUTE` calls to eliminate extra round-trips), plus `?prepare=off` URL parameter support (e.g. for PgBouncer transaction pooling).
  * Added `conn.insert_all<T>(rows: [T]) -> Int | DbError` (`build_insert_all_and_cells` in `src/native/db.rs`, `DB_INSERT_ALL` in `src/vm/exec_db.rs`) for chunked multi-row `INSERT INTO ... VALUES (...), (...)` batches.
  * Eliminated `host.db_queries` and `host.db_conns`/`host.db_pools` slot leaks (`Obj::DbQuery` with `Arc::make_mut` in-place chaining, generation-tagged free-lists in `src/vm/mod.rs`), moved `db.Pool` ping/close I/O outside `Mutex` (`src/native/db_pool.rs`), raised `BufReader` to 64 KB with reusable read/write buffers, and reduced syscalls/copies in `is_alive()`, `translate_placeholders`, and result decoding.
* **Thread-Safe Database Connection Pool (`db.pool()`, `db.Pool`)**:
  * Added `src/native/db_pool.rs` (`DbPoolState`, `make_db_pool`), `SqlConn::ping()`, and `DB_POOL_*` VM sub-ops (`src/vm/exec_db.rs`, `SCHEMA_DB_POOL`) supporting configurable `max_conns` (default `16`) and `idle_timeout_ms` (default `300000`), idle connection health-checking/expiry, `Condvar` backpressure waiting, and automatic pool return on `conn.close()`.
  * Added `db.pool(url, max_conns?, idle_timeout_ms?) -> Pool | DbError` and `Pool` methods `.acquire() -> Connection | DbError`, `.with(cb) -> R | DbError`, `.stats() -> Map<String, Int>`, and `.close() -> Void` (`src/frontend/{check_native,check_sys}.rs`, `src/ir/{mod,lower_native}.rs`, `src/lsp_docs.rs`, `docs/src/library/db.md`).
* **Fluent & Declarative SQL Query Builders (`conn.from<T>()`, `query ...`)**:
  * Added `src/native/db_query.rs` (`DbQueryBuilder`, `WhereNode`, `WhereOp`, `OrderDir`, `QueryMode`, `build_query_sql`) and `DB_QUERY_*` VM sub-ops (`src/vm/exec_db.rs`, `SCHEMA_DB_QUERY`) supporting dialect-aware PostgreSQL/MySQL SQL generation with model column validation and parameterized bindings.
  * Added Fluent `conn.from<T>() -> Query<T>` chainable API (`.select`, `.where_eq`, `.or_where_eq`, `.where`, `.or_where`, `.where_in`, `.or_where_in`, `.where_null`, `.where_not_null`, `.or_where_null`, `.or_where_not_null`, `.and_query`, `.or_query`, `.order_by`, `.limit`, `.offset`, `.paginate`, `.to_sql`, `.all`, `.first`, `.count`, `.exists`, `.delete`, `.rows`).
  * Added top-level declarative `query Name(conn: db.Connection, ...) -> Ret { from Model; select ...; where ...; order_by ...; limit ...; offset ...; [first|count|exists|delete] }` syntax (`src/frontend/{ast,parser,parser_cli,linker,monomorph_reg,check,check_query,reachability}.rs`) with compile-time field/type checking and desugaring to typed functions, plus updated `docs/src/library/db.md` and `src/lsp_docs.rs`.

## [0.3.3] - 2026-11-20

### Added

* **Multi-Error Snippet Diagnostics (`conduit check`, `conduit run`, `conduit test`, `conduit lsp`)**:
  * Added `src/diagnostics.rs` (`parse_diagnostic`, `tag_file_error`, `render_diagnostic`, `render_diagnostics`) rendering Rust/Elm-style source snippets with line/column gutters, `^` caret indicators, multi-file attribution (`--> path/to/file.cdt:line:col`), and summary footers (`error: aborting due to N previous errors`).
  * Updated the typechecker and linker (`src/frontend/{check,check_sys,check_call,monomorph,linker,mod}.rs`) to accumulate multiple errors across functions, statements, DSL blocks, and imported modules in a single pass with `Type::Any` recovery, and updated `conduit lsp` (`src/lsp.rs`) to publish the full diagnostic array.
* **HTTP Route Table & OpenAPI 3.0.3 Specification Generator (`conduit routes`, `conduit openapi`)**:
  * Added `src/openapi.rs` and CLI commands `conduit routes <file.cdt> [--router <name>]` and `conduit openapi <file.cdt> [--router <name>] [--title <str>] [--version <str>] [--server <url>] [-o <file>]` (`src/main.rs`, `docs/src/getting-started/cli.md`, `cli_routes_and_openapi_commands`).
  * Automatically extracts declarative `router` tables (`METHOD`, `PATH`, `HANDLER`, `BODY`, `before`/`after` middleware, `cors`, `static`), converts `:param` / `*wildcard` path segments, maps `@validation.*` rules to OpenAPI 3.0.3 JSON Schema constraints (`minLength`, `maxLength`, `minimum`, `maximum`, `format`, `enum`), and infers handler response status codes and payload schemas (`200`, `201`, `204`, `302`, `400`, `422`, custom statuses).
* **Deferred Cleanup (`defer`)**:
  * Added `defer <expr>` and `defer { ... }` statements (`TokenKind::KwDefer`, `StmtKind::Defer(Block)`) executing in LIFO order when the enclosing function or closure exits via normal fallthrough, early `return` (after evaluating the return value), or `?` error propagation—implemented with zero new VM opcodes (`src/frontend/{lexer,ast,parser_stmt,check}.rs`, `src/ir/{lower,lower_expr,lower_prealloc,lower_loops}.rs`, `docs/src/language/control-flow.md`).
  * Enforced compile-time rejection of `return`, `?`, and nested `defer` inside a `defer` body (`defer_lifo_early_return_try_propagation_loops_closures_and_bundle_e2e`).
* **Tagged-Union Data Enums (`enum` with Named Payload Fields)**:
  * Extended `enum` declarations (`src/frontend/{ast,parser,types,monomorph_reg,check,linker}.rs`, `src/ir/lower*.rs`, `docs/src/language/types.md`) to support variants with named payload fields and default values (`enum Event { Ping, Message(user: String, text: String, room: Int = 1) }`, `Type::DataEnum`), while preserving zero-allocation scalar `i64` representation for unit-only enums (`Type::Enum`).
  * Added positional and named variant destructuring in `switch` (`case Event.Message(u, t):`, `case Event.Message(text: t):`, `case Event.Message(_):`, `case Event.Ping:`), union type matching (`Event | Error`), and compile-time `switch` exhaustiveness checking for data enums.
  * Added RFC 8259 JSON serialization and key-order-independent deserialization with `"type"` discriminator (`JsonType::TaggedEnum`, `PlanNode::TaggedEnum`, `StructSchema.enum_tag`, binary bundle roundtrip in `src/ir/bundle.rs`), OpenAPI 3.0.3 `oneOf` + `discriminator` schema generation (`src/openapi.rs`), typed `router` body contract support (`src/frontend/check_sys.rs`, `src/ir/lower_native.rs`), and LSP hover/completion (`src/lsp.rs`, `src/lsp_docs.rs`, `data_enum_tagged_union_switch_json_cross_module_openapi_and_bundle_e2e`).
* **Built-in `.cdt` Test Runner (`conduit test`, `test "..." { ... }`)**:
  * Added top-level `test "<name>" { ... }` declarations across AST, parser, linker (stripping tests from imported modules), reachability tree-shaking, typechecker (with duplicate test name rejection and `?` propagation without error return annotations), IR lowering (`TestSpec`), and LSP document symbols (`src/frontend/{ast,parser,linker,reachability,check}.rs`, `src/ir/{mod,lower}.rs`, `src/lsp.rs`).
  * Added prelude assertion builtins `assert(cond, msg?)`, `assert_eq(actual, expected, msg?)`, `assert_ne(actual, unexpected, msg?)`, and `fail(msg)` backed by `EXT_ASSERT` (`src/frontend/check_call.rs`, `src/ir/lower_call.rs`, `src/vm/opcode.rs`, `src/vm/exec_map.rs`), plus LSP docs and TextMate / VitePress Shiki highlighting.
  * Added `conduit test [file_or_dir] [--filter <pat>] [--fail-fast]` CLI test runner (`src/test_runner.rs`, `src/main.rs`) with unit and CLI integration tests (`cdt_test_blocks_assertions_try_and_tree_shaking`, `cli_test_runner_pass_fail_filter_and_dir_discovery`).
* **`cdt.validation`, `cdt.db`, and `cdt.time` Enhancements**:
  * Extended `cdt.validation` with `not_empty`, `min_len`, `max_len`, `range`, `one_of`, `url`, and `uuid` (both `@validation.*` annotations including negative bounds and direct `validation.*()` calls, with bundle roundtrip support in `src/ir/bundle.rs`).
  * Extended `cdt.db` `Connection` with `update<T>(row)`, `count<T>()`, `find_by<T>(column, value)` (schema-validated column lookup), `query_one<T>(sql, params?)`, and optional boxed scalar field support in `insert<T>`/`update<T>`.
  * Extended `cdt.time` with `time.sleep(ms)`, `from_unix`, `from_unix_millis`, `parse_iso`, `format_iso`, and UTC calendar/arithmetic `Timestamp` methods (`.to_iso()`, `.add()`, `.sub()`, `.diff()`, `.year()`, `.month()`, `.day()`, `.hour()`, `.minute()`, `.second()`, `.weekday()`).
* **Zero-Dependency `cdt.jwt`, `cdt.lock`, `cdt.cache`, and `cdt.redis` Standard Library Modules**:
  * Added `cdt.jwt` (`src/native/jwt.rs`, `src/vm/exec_jwt.rs`, `EXT_JWT_OP`) with pure-Rust FIPS 180-4 SHA-512/HMAC-SHA512 & HMAC-SHA256, strict unpadded Base64URL, constant-time verification (`sign`, `sign_alg`, `verify<T>`, `verify_alg<T>`, `decode_unverified<T>`), `alg: none` rejection, and `iat`/`exp`/`nbf` validation.
  * Added `cdt.lock` (`src/native/lock.rs`, `src/vm/exec_lock.rs`, `EXT_LOCK_OP`) with process-wide named mutexes (`with`, `try_with`, `acquire`, `try_acquire`), writer-fair RWLocks (`read`, `write`), inter-process OS advisory file locks (`file`, `file_try`, `file_shared`, `file_acquire`, `file_try_acquire`), and `Guard` (`.release()`, `.is_held()`).
  * Added `cdt.cache` (`src/native/cache.rs`, `src/vm/exec_cache.rs`, `EXT_CACHE_OP`) with process-wide thread-safe TTL + O(log N) LRU stores (`open`, `open_file`, `drop`), stampede-safe `get_or_set`, atomic `incr` rate limiting, JSON helpers, atomic Snapshot `save`/`load`, and WAL/AOL persistence with `compact()`.
  * Added `cdt.redis` (`src/native/redis.rs`, `src/vm/exec_redis.rs`, `EXT_REDIS_OP`) with zero-dependency RESP2 TCP wire protocol (`redis://[:pass@]host[:port][/db]`), KV/JSON/Hash/List/Set/raw `cmd` operations, and Lua-verified distributed locks (`lock`, `unlock`, `extend`, `with_lock`).

### Changed

* **Cross-Language Benchmarks (`scripts/bench/`) & `cdt.cache` LRU Fast-Path**:
  * Added `adt_switch_1m` (1M tagged-union variant switches), `jwt_hs256_10k` (10k HS256 sign + verify cycles), and `cache_lru_100k` (100k LRU cache set + get operations with eviction) across `scripts/bench/run_all.py` and `scripts/bench/bench.{cdt,go,swift,kt,mjs,php,py}`.
  * Optimized `CacheInner` in `src/native/cache.rs` by tracking active `ttl_entries` so non-TTL LRU caches skip $O(N)$ expiration scans and `SystemTime::now()` syscalls on eviction/read and perform a single `HashMap::get_mut` lookup (~22x speedup on `cache_lru_100k`).
* **Documentation Site (VitePress)**:
  * Migrated the documentation build and GitHub Pages artifact from mdBook to VitePress while keeping Markdown pages under `docs/src`; added a home page, sidebar navigation, local search, and Conduit syntax highlighting through the existing TextMate grammar.
  * Added npm scripts for local development, production builds, and previewing the built site; documented the workflow in `README.md`.

## [0.3.2] - 2026-11-19

### Added

* **`cdt.db` Table & Model Schemas (`@db.*`)**:
  * Added `@db.table("name")` struct annotation and field annotations (`@db.pk`, `@db.auto`, `@db.unique`, `@db.index`, `@db.col`, `@db.default`, `@db.fk`, supporting both leading and trailing field placement in `src/frontend/parser.rs`) with `DbModelMeta` bundle serialization (`src/ir/bundle.rs`).
  * Added `db.ddl<T>(dialect)`, `Connection` model methods (`.create_table<T>()`, `.drop_table<T>()`, `.insert<T>(row)`, `.all<T>()`, `.find<T>(id)`, `.delete<T>(id)`), and corresponding `db.*` helpers for `migration` blocks (`db.create_table<T>()`, `db.drop_table<T>()`, `db.insert<T>()`, `db.all<T>()`, `db.find<T>()`, `db.delete<T>()`) (`src/native/db.rs`, `src/vm/exec_db.rs`, `cdt_db_model_schemas_ddl_and_bundle_e2e`), and updated `examples/db_service/main.cdt`.
* **`cdt.cron` Declarative `schedule` & Scheduler**:
  * Added top-level `schedule Name { every "*/5 * * * *" => fn; interval 10s => fn }` syntax (`src/frontend/parser_cli.rs`, `src/frontend/check_sys.rs`, `src/frontend/reachability.rs`), compile-time 5-field UTC cron validation, isolated per-job VM execution with overlap protection (`src/native/cron.rs`, `src/vm/exec_cron.rs`, `EXT_CRON_OP`), `cron.run<T>()`, `cron.start<T>()`, `cron.run_once<T>()`, `cron.validate()`, `Scheduler` (`.stop()`, `.is_running()`), `conduit cron <list|print|run>` CLI commands, `docs/src/library/cron.md`, LSP docs, and TextMate highlighting (`cdt_cron_schedule_interval_and_bundle_e2e`).
* **Typed HTTP Router Contracts (`router` + `struct` + `@validation.*`) & HTTP Ergonomics**:
  * Route handlers in `router Name { ... }` now accept `(http.Request, BodyStruct) -> http.Response` in addition to `(http.Request) -> http.Response` (`src/frontend/check_sys.rs`, `src/frontend/reachability.rs`, `src/ir/lower_native.rs`, `src/vm/exec_http.rs`). The router automatically decodes JSON (`400 Bad Request` on invalid JSON) and runs all `@validation.*` / `[#validator]` rules (`422 Unprocessable Entity` with `issues` JSON) before invoking the handler (`cdt_http_typed_contract_validation_e2e`).
  * Added `group "/prefix" { before ...; after ...; ... }` scoped middleware, `static "/prefix" => "./dir"` static file serving (with path-traversal protection and `Content-Type` detection), and `cors "<origin>"` (preflight `OPTIONS` + `access-control-allow-origin`) inside `router` blocks (`cdt_http_groups_static_cors_helpers_e2e`).
  * Added `http.ok_json(val)`, `http.status_json(status, val)`, `http.redirect(url, status?)`, `http.no_content()`, `req.header(name)` (case-insensitive), `req.param(name)`, `req.query_param(name)`, `http.get_json<T>(url, query?)`, and `http.post_json(url, body)`.
* **Editor Support & JetBrains PhpStorm Dark Theme**:
  * Upgraded `editors/textmate/conduit.tmLanguage.json` to a modular repository-based TextMate grammar (fixing `func` declarations, separating DSL/HTTP/annotation/property/constant scopes, restricting string interpolation highlighting to `{ident.field}`, and supporting backtick field tags) and added `editors/textmate/language-configuration.json`.
  * Added the bundled **Conduit PhpStorm Dark** VS Code / Antigravity color theme (`editors/textmate/themes/conduit-phpstorm-dark.json`) and standalone `.cdt`-only preset (`editors/textmate/phpstorm-token-colors.json`).
* **CLI Integration Test Suite (`tests/cli_e2e.rs`)**:
  * Added end-to-end binary tests covering `conduit check` (`[line:col]` error coordinates & SQL identifier validation), `conduit run` (`cdt.db` + `cdt.crypto`), `conduit cron list|print|run`, and `conduit build` standalone executables.

### Changed

* **Unified Native Module Registry & Compile-Time Safety**:
  * Replaced ~35 per-module `*_aliases`/`*_direct_fns`/`*_direct_types` maps in `CheckedProgram` and duplicate `is_native_module` lists with a single `NATIVE_MODULES` table (`src/frontend/check_native.rs`, `src/frontend/check.rs`, `src/frontend/check_call.rs`, `src/ir/lower_call.rs`).
  * Attached `[line:col]` spans to typechecker statement/expression errors (`src/frontend/check.rs`), enabling exact diagnostic positions in both CLI and `conduit lsp`.
  * Added strict `[a-zA-Z_][a-zA-Z0-9_]*` SQL identifier validation for `@db.table`, `@db.col`, `@db.fk`, and unsafe-token checks for `@db.default`, and removed non-test `.unwrap()` calls in `src/ir/bundle.rs`, `src/native/pg.rs`, and `src/native/mysql.rs`.
* **VM Memory Layout (`Box<VmHostState>`)**:
  * Boxed cold host-resource tables (`fs_readers`, `fs_writers`, `routers`, `db_conns`, `cron_schedulers`) inside `Box<VmHostState>` (`src/vm/mod.rs`) to keep the `Vm` struct compact in cache.
* **Documentation & Release Metadata**:
  * Updated `README.md`, `docs/src/getting-started/{installation,editors}.md`, `docs/src/library/{db,http,cron}.md`, `docs/theme/conduit-highlight.js`, `editors/README.md`, and bumped crate/editor versions to `0.3.2`.

## [0.3.1] - 2026-11-18

### Added

* **`cdt.db` Zero-Dependency PostgreSQL & MySQL Drivers**:
  * Added native PostgreSQL v3.0 wire-protocol driver (`src/native/pg.rs` — `SCRAM-SHA-256`, MD5, cleartext, `?` to `$1..$N` placeholder translation, `Parse/Bind/Describe/Execute/Sync`) and native MySQL v10 wire-protocol driver (`src/native/mysql.rs` — `mysql_native_password`, `caching_sha2_password` fast auth, `COM_QUERY`, prepared statements `COM_STMT_PREPARE`/`EXECUTE`/`CLOSE`).
  * Exposed unified `cdt.db` API (`db.connect`, `null`, `int`, `float`, `bool`, `text`, `Connection` methods `.exec`, `.query<T>`, `.query_rows`, `.begin`, `.commit`, `.rollback`, `.migrate`, `.dialect`, `.last_insert_id`, `.close`, and `DbError { kind, message, code }`) in `src/native/db.rs`, `src/vm/exec_db.rs`, `EXT_DB_OP`, and `docs/src/library/db.md`.
* **Declarative `migration` Syntax & `conduit db` CLI**:
  * Added top-level `migration <version> "<name>" { up { ... } down { ... } }` (and shorthand `up "..."` / `down "..."`) declarations across parser, linker, reachability, typechecker, IR lowering, and binary bundle serialization (`src/ir/bundle.rs`), tracking applied versions in `schema_migrations`.
  * Added `conduit db <migrate|rollback|status> <file.cdt> --url <dsn> [--steps <n>] [--dry-run]` CLI commands (`src/main.rs`, `docs/src/getting-started/cli.md`).
* **Password Hashing in `cdt.crypto`**:
  * Added `crypto.hash_password(password)` (PBKDF2-HMAC-SHA256 with random 16-byte salt, `$pbkdf2-sha256$600000$...`), `crypto.verify_password(password, encoded)`, and `crypto.constant_time_eq(a, b)` (`src/native/crypto.rs`, `src/vm/exec_sys.rs`, `docs/src/library/crypto.md`).
* **Examples Reorganization**:
  * Renamed `examples/http_client` to `examples/cli_http` and added `examples/db_service` with `docker-compose.yml` for PostgreSQL 16 and MariaDB 11.8 (`cdt_db_migrations_bundle_and_crypto_passwords_e2e`).

### Fixed

* **Hoisted Loop Constants Before Loop Entry**:
  * Fixed `FnLowerer` (`src/ir/lower.rs`) by calling `flush_hoisted_constants_if_outer()` at function entry so constants hoisted from a loop are initialized before any code outside the loop reads them.
* **Native Module Resolution in File Loader**:
  * Registered `"cdt.db"` in `is_native_module` (`src/frontend/mod.rs`, `src/frontend/linker.rs`) and `is_error_type` (`src/frontend/check_native.rs`) for `conduit run`/`check` and `?` error propagation.

### Changed

* **Documentation & Editor Support**:
  * Updated `README.md`, `docs/src/SUMMARY.md`, `docs/src/library/index.md`, `docs/src/library/{db,crypto}.md`, `docs/src/getting-started/{cli,installation}.md`, `src/lsp_docs.rs`, `editors/textmate/conduit.tmLanguage.json`, and bumped crate/editor versions to `0.3.1`.

## [0.3.0] - 2026-11-18

### Added

* **Declarative `router Name { ... }` DSL (`http.build<T>()`, `http.serve<T>()`)**:
  * Added top-level `router Name { before fn; after fn; get "/path/:id" => fn; ... }` syntax (`src/frontend/parser.rs`, `src/frontend/parser_cli.rs`, `src/frontend/check_sys.rs`, `src/frontend/reachability.rs`, `src/ir/lower_native.rs`) that validates handler signatures at compile time and builds or serves an `http.Router` via `http.build<T>()` and `http.serve<T>(addr)`.
* **`cdt.cli` Command Handler Binding (`=> handler`) & `cli.dispatch<T>()`**:
  * Added `=> handler` syntax on `cmd` declarations in `cli` blocks (`src/frontend/parser_cli.rs`) and `cli.dispatch<T>()` / `cli.dispatch_args<T>(args)` (`src/frontend/check_cli.rs`, `src/frontend/reachability.rs`, `src/ir/lower_native.rs`) supporting `(App, Cmd) -> R` and `(Cmd) -> R` handlers (`cdt_cli_dispatch_e2e`, `examples/http_client`).
* **`cdt.http` HTTP/1.1 Client, Server & Router**:
  * Added zero-dependency `cdt.http` server/router (`http.router()`, `http.build<T>()`, `http.serve<T>()`, `http.text()`, `http.html()`, `http.json()`, `http.response()`, `http.response_with()`, `Request`, `Response`, `BinaryResponse`, `HttpError`, `Router` methods `.get`, `.post`, `.put`, `.delete`, `.patch`, `.options`, `.head`, `.any`, `.before`, `.after`, `.dispatch`, concurrent worker-pool `.serve` with 30s socket timeouts and `HEAD` handling, and graceful `.stop()`) with `:param` / `*wildcard` segment routing, `keep-alive`, `Content-Length`, and automatic `400`/`404`/`405`/`413`/`500` handling (`src/native/http.rs`, `src/vm/exec_http.rs`, `EXT_HTTP_OP`, `docs/src/library/http.md`, `cdt_http_router_e2e`, `cdt_http_server_graceful_shutdown_e2e`).
  * Added zero-dependency outbound HTTP client (`http.get()`, `http.post()`, `http.request()`, `http.request_timeout()`, `http.get_bytes()`, `http.request_bytes()`) with automatic redirect following (up to 10 hops), configurable timeout, binary `[Int]` bodies, `http://` over `std::net::TcpStream` (`Content-Length`, `Transfer-Encoding: chunked`), and `https://` via system `curl` fallback (`cdt_http_client_loopback_e2e`).
* **Unified `examples/http_client` Showcase**:
  * Renamed `example/` to `examples/` and consolidated the full CLI, HTTP client/server, config/env, JSON pipeline, streaming FS, and Docker `FROM scratch` example inside `examples/http_client/`.

### Changed

* **HTTP Hot-Path & Documentation Updates**:
  * Pre-cached static `content-type` response header `OrderedMap`s via `LazyLock` (`HEADERS_EMPTY`, `HEADERS_TEXT`, `HEADERS_HTML`, `HEADERS_JSON`), added O(1) non-wildcard route length rejection + single-split path matching in `lookup_route`, eliminated per-request hook `Vec` cloning and intermediate response `HashMap` allocations (`src/native/http.rs`, `src/vm/exec_http.rs`).
  * Updated LSP hover/completions (`src/lsp_docs.rs`), TextMate grammar (`editors/textmate/`), `README.md`, `docs/src/library/index.md`, `docs/src/library/cli.md`, `docs/src/library/http.md`, and bumped crate/editor versions to `0.3.0`.

## [0.2.7] - 2026-11-18

### Added

* **Enums (`enum` / `export enum`)**:
  * Added scalar-backed nominal `enum` declarations (`enum Role { Admin, User, Guest }` and `export enum ...`) with `Role.Admin` expressions, `==`/`!=`, `switch` variant matching (`case Role.Admin:`), cross-module linking, TextMate highlighting, and `enum_and_const_interp_cross_module` tests.
* **LSP Rename, Formatting & `const`/`enum` Hover/Completion**:
  * Added `"renameProvider":true` (`textDocument/rename` via `handle_rename`), `"documentFormattingProvider":true` (`textDocument/formatting`), `const` and `enum` hover/completion (`Enum.` variants), and `enum` support in `textDocument/definition` and `textDocument/documentSymbol` (`src/lsp.rs`), plus updated `docs/src/getting-started/editors.md`.
* **`conduit fmt` Formatter**:
  * Added `conduit fmt <file_or_dir> [--check]` (`src/fmt.rs`, `src/main.rs`) for 4-space indentation and `switch`/`case` formatting while preserving comments and strings, plus docs in `docs/src/getting-started/cli.md`.
* **`List` Aggregate Methods & Cross `Obj <-> Scalar` Pipeline `map`**:
  * Added native `.sum() -> Int | Float`, `.min() -> T?`, and `.max() -> T?` on `[Int]` and `[Float]` (`EXT_LIST_AGG`, `list_sum_min_max_methods`), plus docs in `docs/src/language/collections.md` and `enum` docs in `docs/src/language/types.md`.
  * Added `PipelineStage::MapObjToScalar` and `PipelineStage::MapScalarToObj` (`run_mixed_pipeline` in `src/vm/pipeline.rs`, `src/ir/lower_call.rs`, `src/ir/bundle.rs`), enabling pipelines like `[Event] |> filter(...) |> map(e => e.score)` and `[Int] |> map(x => "n={x}")` (`cross_scalar_obj_pipeline_map`).

### Fixed

* **Linker String Interpolation Rewriting**:
  * Added `rewrite_interp_string` in `src/frontend/linker.rs` so colliding `const` / namespace-imported identifiers inside `{...}` string interpolation are safely rewritten across modules.

## [0.2.6] - 2026-11-17

### Added

* **`cdt.url` Standard Library Module**:
  * Added `cdt.url` (`parse`, `encode`, `decode`, `encode_query`, `decode_query`) with `Url { scheme, host, port, path, query, fragment }` and `UrlError { kind, message }` (`src/native/url.rs`, `src/vm/exec_sys.rs`, `EXT_URL_OP`), plus LSP hover/completion docs (`src/lsp_docs.rs`), TextMate highlighting (`editors/textmate/conduit.tmLanguage.json`), library docs (`docs/src/library/url.md`), and end-to-end tests (`cdt_url_e2e`).
* **`cdt.csv` Standard Library Module**:
  * Added RFC 4180 `cdt.csv` (`parse`, `parse_with`, `parse_records`, `stringify`, `stringify_with`) with `CsvError { kind, line, message }` (`src/native/csv.rs`, `src/vm/exec_sys.rs`, `EXT_CSV_OP`), LSP hover/completion docs, TextMate highlighting, library docs (`docs/src/library/csv.md`), and end-to-end tests (`cdt_csv_e2e`).
* **`cdt.math` & `cdt.log` Standard Library Modules**:
  * Added `cdt.math` (`pi`, `e`, `tau`, `sqrt`, `pow`, `hypot`, `sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2`, `exp`, `ln`, `log10`, `floor`, `ceil`, `round`, `trunc`) (`src/native/math.rs`, `EXT_MATH_OP`) and `cdt.log` (`debug`, `info`, `warn`, `error`, `set_level`, `get_level`, `set_json`) (`src/native/log.rs`, `EXT_LOG_OP`), with LSP docs, library docs (`docs/src/library/{math,log}.md`), and tests (`cdt_math_and_log_e2e`).
* **Module-Level Constants (`const` / `export const`)**:
  * Added compile-time evaluated module constants (`const NAME [: Type] = expr` and `export const ...`) for `Int`, `Float`, `Bool`, and `String` (arithmetic/boolean constant folding, cross-module `import`, default parameter/field values, string interpolation `{CONST}`, TextMate highlighting, and docs in `docs/src/language/variables.md`).
* **LSP Go-to-Definition (`textDocument/definition`) & Document Symbols (`textDocument/documentSymbol`)**:
  * Added `"definitionProvider":true` (`handle_definition`) and `"documentSymbolProvider":true` (`handle_document_symbol`) in `src/lsp.rs` supporting jumps to `func`/`struct`/`type`/`const` declarations, imported symbols, relative import paths, and IDE Outline symbols, plus updated `docs/src/getting-started/editors.md`.
* **Starter Example & Benchmarks**:
  * Updated `example/` (`config.cdt`, `main.cdt`, `README.md`) to showcase `const` / `export const`, `cdt.log`, and `cdt.url` (`inspect` subcommand).
  * Added `pipeline_float_1m`, `csv_parse_20k`, and `url_parse_50k` to `scripts/bench/` (`run_all.py` and language benchmark scripts).

### Fixed & Optimized

* **Zero-Copy Slicing, Pipeline Kernels & Buffered `print`**:
  * Added `Storage::Slice` / `VmString::slice_arc` in `src/vm/string.rs` for zero-copy substring views over `Owned` strings, byte-scanning + zero-copy `csv.parse` (`src/native/csv.rs`), zero-copy `url.parse` / `decode_query` (`src/native/url.rs`), direct `BufReader`-bypassing `Reader.read_chunk` (`src/native/fs.rs`), and 64 KiB buffered `print` when `stdout` is not a TTY (`src/vm/exec_map.rs`) with automatic flushing in `Vm::call`, `process.*`, and `log.*`.
  * Extended `src/vm/pipeline.rs` (`try_run_int_reduce_fast` and new `try_run_float_reduce_fast`) to natively execute `filter` comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=` on `Int`, and `==`, `<`, `<=`, `>`, `>=` on `Float`), `reduce` for `min`/`max` alongside `sum`, `Float` affine `map(a * x + b)` (including `Op::FmaFloat`), `filter |> reduce` / `map |> reduce` combinations, `const M` divisor specialization + `overflowing_*` overflow-flag loops for `Int`, and branchless `-0.0` accumulation for `Float` sum while preserving exact overflow and IEEE-754 `NaN`/`-0.0` semantics.

## [0.2.5] - 2026-11-16

### Added

* **`cdt.fs` Standard Library Module (Basic & Streaming File I/O)**:
  * Added basic file and directory operations: `read_text`, `write_text`, `append_text`, `write_atomic` (temp-file + rename), `read_lines`, `exists`, `is_file`, `is_dir`, `size`, `list_dir`, `mkdir_all`, `remove`, `copy`, and `rename`, returning `FsError { kind, path, message }` on I/O failures.
  * Added high-throughput streaming operations backed by 64 KB `BufReader`/`BufWriter` VM handles: `open_read` -> `Reader` (`read_line`, `read_chunk`, `close`), `open_write` / `open_append` -> `Writer` (`write`, `write_line`, `flush`, `close`), and `each_line(path, cb)` for zero-list-allocation line streaming.
  * Added `cdt.fs` type-checking (`src/frontend/check_fs.rs`), IR lowering (`EXT_FS_UNARY`, `EXT_FS_BINARY`), VM execution (`src/native/fs.rs`, `src/vm/exec_fs.rs`), LSP hover/completion docs (`src/lsp_docs.rs`), and end-to-end tests (`cdt_fs_basic_and_streaming`).
* **`cdt.path`, `cdt.process`, and `cdt.crypto` Standard Library Modules**:
  * Added `cdt.path` (`join`, `join_all`, `dirname`, `basename`, `ext`, `stem`, `normalize`, `is_abs`, `with_ext`) for cross-platform lexical path handling (`EXT_PATH_OP`).
  * Added `cdt.process` (`run`, `status`, `cwd`, `set_cwd`, `pid`, `exit`, `Output`, `ProcessError`) for spawning external processes (`EXT_PROCESS_OP`).
  * Added zero-dependency `cdt.crypto` (`sha256`, `hmac_sha256`, `base64_encode`, `base64_decode`, `hex_encode`, `hex_decode`, `uuid_v4`, `random_bytes_hex`, `random_int`, `CryptoError`) (`EXT_CRYPTO_OP`), with LSP hover/completion, TextMate highlighting, and library docs (`docs/src/library/{path,process,crypto}.md`).
* **Cross-OS Benchmarks & Starter Example Updates**:
  * Added `.github/workflows/bench.yml` and `scripts/bench/` (`run_all.py`, `bench.{cdt,go,swift,kt,mjs,php,py}`) for cross-language benchmarking on Linux, macOS, and Windows.
  * Updated `example/` (`events.json`, `notes.txt`, `main.cdt`, `Dockerfile`, `README.md`) to demonstrate `cdt.fs` reading and streaming.

### Fixed & Optimized

* **Pipeline `reduce` Fusion (`filter |> map |> reduce`)**:
  * Added `PipelineStage::ReduceScalar` and `EXT_PIPELINE_REDUCE` (`src/ir/lower_call.rs`, `src/vm/pipeline.rs`) to execute scalar `map`/`filter`/`reduce` chains in a single fused `exec_scalar_leaf` pass with zero intermediate list allocations and no per-element `CallFrame`.
* **Crypto, Path & FS Performance & Safety**:
  * Replaced the insecure non-Unix RNG fallback with Windows `BCryptGenRandom` (`bcrypt.dll`) and `/dev/urandom` behind a 4 KiB thread-local `RNG_BUF` (`src/native/crypto.rs`).
  * Added hardware SHA-256 acceleration for both `aarch64` (`sha2`) and `x86_64` (`sha`, `sse4.1`, `ssse3`) with zero-allocation tail padding, plus zero-dependency SIMD Base64 (`src/native/b64_simd.rs` — ARM64 NEON & x86_64 AVX2) and `from_utf8_unchecked` for `base64_encode`.
  * Eliminated input string copies in `src/vm/exec_sys.rs` (`Arc<VmString>`), added Windows fast-paths in `src/native/path.rs`, combined `Writer.write_line` into a single `BufWriter` write using `MaybeUninit` (no per-call 4 KiB stack zeroing), and enabled `lto = "fat"` + `panic = "abort"` in `Cargo.toml`.
  * Reused `Arc<String>` line buffers across `fs.each_line` iterations, pre-sized `Vec` capacity in `fs.read_lines`, added zero-zeroing `BufRead::fill_buf()` fast-paths with safe UTF-8 boundary handling in `Reader.read_chunk`, and added `sync_frame_ptrs!()` after `Op::ExtOp`.
* **Struct Constructor Loop Fix**:
  * Fixed `lower_struct_ctor` (`src/ir/lower_call.rs`) to emit `Op::NewRecord` instead of `Op::NewRecordMove` so string literals or outer variables in loop-constructed structs are not moved out on the first iteration.

## [0.2.4] - 2026-11-15

### Added & Improved

* **Language Server (`conduit lsp`)**:
  * Reintroduced `conduit lsp` over stdio JSON-RPC (`src/lsp.rs`, `src/lsp_docs.rs`) with `check_file_with_overrides` (`src/frontend/mod.rs`) for real-time diagnostics across unsaved buffers and relative imports.
  * Added `textDocument/hover` showing parameter names/types, return union types, and leading `//` comments for user `func` / `struct` declarations, all 5 `cdt.*` modules, and built-in methods/keywords, plus `\uXXXX` JSON unescaping for JetBrains LSP4IJ (Gson).
  * Added `textDocument/completion` for `cli.`, `env.`, `json.`, `time.`, `validation.`, user symbols, and keywords.
* **Editor & Docs**:
  * Enhanced `editors/textmate/conduit.tmLanguage.json` (stdlib errors/types, `PascalCase` user types, function calls, `reduce`, floats, and `{...}` string interpolation) and added `"publisher": "resoul"` in `editors/textmate/package.json`.
  * Updated [Editor Setup](docs/src/getting-started/editors.md), [editors/README.md](editors/README.md), and [CLI docs](docs/src/getting-started/cli.md) with `conduit lsp` and JetBrains LSP4IJ instructions.

## [0.2.3] - 2026-11-15

### Added

* **`cdt.cli` Command-Line Parser & DSL**:
  * Added the `cdt.cli` standard library module (`cli.parse<T>()`, `cli.parse_args<T>()`, `cli.help<T>()`, `CliError`) with support for flags, options, positional arguments, `rest` arguments, nested subcommands, command groups, and automatic `-h`/`--help` generation.
  * Added **both** the declarative `cli Name { flag, opt, arg, rest, cmd, group }` DSL (desugaring to structs at parse time) and `@cli.flag` / `@cli.opt` / `@cli.arg` / `@cli.rest` / `@cli.cmd` / `@cli.group` struct field annotations on a single shared native `CliPlan` engine (`EXT_CLI_*` opcodes + `.cdtb` bundle serialization).
  * Added [cdt.cli documentation](docs/src/library/cli.md) and updated TextMate syntax highlighting (`editors/textmate/conduit.tmLanguage.json`).
* **`conduit watch` & Docker**:
  * Added `conduit watch <file.cdt> [args...]` for automatic recompilation and restart when `.cdt` files change.
  * Added multi-stage Alpine/musl `Dockerfile`, `.dockerignore`, and `.github/workflows/docker.yml` for multi-arch (`linux/amd64`, `linux/arm64`) publishing to `ghcr.io` and Docker Hub.

## [0.2.2] - 2026-11-15

### Added

* **`conduit build` Standalone Executables**:
  * Added `conduit build <file.cdt> [-o <output>]` to bundle a compiled `Module` (`CDTB0001` trailer) into a self-contained native executable with zero external dependencies, including automatic Mach-O `__LINKEDIT` extension and ad-hoc `codesign` on macOS.
  * Standalone binaries skip frontend parsing/type-checking on startup and forward CLI arguments directly to `env.args()`.
* **Multi-File CLI Resolution**:
  * Added filesystem relative `import` resolution (`import ... from "./..."`) across `conduit build`, `conduit run`, `conduit check`, and `conduit disasm`.

## [0.2.1] - 2026-11-15

### Added

* **Standard Methods & Numeric Helpers**:
  * Added `String` methods: `.is_empty()`, `.contains(sub)`, `.starts_with(prefix)`, `.ends_with(suffix)`, `.split(sep)`, and `.replace(from, to)`.
  * Added `List` (`[T]`) methods: `.is_empty()`, `.first()`, `.last()`, `.sort()` (for `[Int]`, `[Float]`, `[String]`), `.find(pred)`, `.any(pred)`, `.all(pred)`, and global `reduce(list, init, fn)` with `|>` pipeline support.
  * Added `Int` / `Float` numeric methods: `.abs()`, `.min(other)`, `.max(other)`, and `.clamp(lo, hi)`.
  * Added `cdt.env` standard library module (`env.load<T>()`, `env.get()`, `env.require()`, `env.args()`, `EnvError`) with `@env` / `@env("VAR")` field annotations and default-value fallbacks.
* **Language Features**:
  * Added default values (`= expr`) for `struct` fields and `func` parameters.
  * Completed optional chaining (`?.`) type-checking and VM lowering across program, builtin, and native structs without double-wrapping `T?`.
* **CLI & Documentation**:
  * Added `conduit --version` / `-V` and updated `conduit --help` / `-h` usage output.
  * Aligned documentation, TextMate grammar, and Highlight.js syntax with `struct` declarations and verified runnable stdlib examples with `conduit check`.

## [0.2.0] - 2026-11-14

### Added & Changed

* **Register Bytecode VM & Compiler Architecture**:
  * Replaced the tree-walking AST interpreter with a register-based bytecode VM (`Op`, `Module`, `Vm`) using split scalar (`u64`) and object (`Obj`) register files (`size_of::<Obj>() <= 16`, `size_of::<Op>() <= 16`).
  * Added IR lowering (`FnLowerer`) with preallocated local slots, copy-on-write (`Arc`) semantics for collections/records/strings, fused `RunPipeline` execution for `|>` / `map` / `filter` chains, and `Op::ExtOp` compact dispatch.
  * Preserved zero external dependencies (pure Rust `std` only) and kept all source files under 700 lines.

* **Language Features, Generics & Module System**:
  * Added TypeScript-style named and namespace imports (`import { a, b } from "..."`, `import * as ns from "..."`) with reachability tree-shaking of unused functions.
  * Added compile-time monomorphization for generic structs and functions (`struct Box<T>`, `func f<T>`), string interpolation (`"hello {x}"`), and tuple destructuring (`(a, b) := expr`).
  * Added `print(msg)` builtin, `Float.ceil()`, prelude error constructors (`IndexError`, `KeyError`, `ParseError`), `String.to_int()` / `String.to_float()`, and full `Map<K, V>` support (`.set`, `.get`, `.contains_key`, `.remove`, `.keys`, `.values`, `.entries`, `Map.from`, `map[k] -> V | KeyError`, `for (k, v) in map`).

* **Native Standard Libraries & Benchmarks**:
  * Rebuilt native `cdt.json` (`decode`, `encode`, `parse`, `stringify`), `cdt.time` (`now`, `monotonic`, `elapsed`, `seconds`, `milliseconds`, `Timestamp`, `Duration`), and `cdt.validation` (`min`, `max`, `email`, `check`, custom `[#validator]` attributes) on top of the VM.
  * Added built-in `conduit bench [--strict]` suite covering 34 compute, call, closure, collection, pipeline, and JSON workloads.

## [0.1.11] - 2026-11-11

### Added & Changed

* **JSON Field Tags (`` `json:"..."` ``)**:
  * Added Go-style `` `json:"..."` `` raw-string field tags on `type` record declarations to customize serialized and deserialized JSON key names independently of Conduit field identifiers and `@validation` rules.
  * Added compile-time validation of field tag syntax and duplicate JSON key names within a struct, plus LSP hover rendering of field tags.
  * Formatted non-identifier JSON field names in `DecodeError.path` and `EncodeError.path` using quoted bracket segments (e.g., `["a.b"]`, `items[0]["display name"]`).

* **`cdt.json` & Interpreter Performance**:
  * Added a borrowed JSON parser (`BorrowedJsonNode<'a>`) using `Cow<'a, str>` for unescaped strings and object keys, `&'a str` number slices, slice-based string scanning, and lazy error-path construction on failure only.
  * Replaced per-instance `HashMap<String, Value>` storage in `Value::Struct` and `Value::Error` with shared `Arc<StructSchema>` metadata and indexed `Vec<Value>` slots, with `OnceLock` static schemas for builtin/native types, preserved lexicographical `Display` ordering, cursor-guided key matching in `JsonDecodePlan`, and inline cached `"\"key\":"` prefixes for zero-lookup encoding.
  * Updated `Interpreter` to share function AST bodies (`Arc<(Vec<Param>, Block)>`) and closure captured environments (`Arc<HashMap<String, Value>>`), update variables in place via `get_mut`, and borrow place/member chains in `json.decode`, `json.encode`, and zero-arg methods without intermediate clones.
  * Removed legacy DOM decoding (`decode_node_to_conduit*`) and resolver-based encoding wrappers (`encode_conduit_value*` / `JsonEncodeSchema`) in favor of `JsonDecodePlan` and `encode_with_struct_schemas`.
  * Added a cross-language JSON benchmark suite under `benchmarks/json/` (supporting configurable `--records N`) and an allocation/microbenchmark profiler crate under `benchmarks/profile/`.

* **JetBrains & TextMate Editor Setup**:
  * Added a VS Code-compatible TextMate manifest (`editors/textmate/package.json`) for `.cdt` files so RustRover and other JetBrains IDEs can load the Conduit grammar bundle.
  * Updated JetBrains editor setup documentation (`docs/src/getting-started/editors.md`, `editors/README.md`) to use LSP4IJ for configuring `conduit lsp`.

## [0.1.10] - 2026-11-11

### Added & Changed

* **Type System Soundness**:
  * Disallowed mutating captured outer `var` bindings inside closures (`Cannot mutate captured variable '...' inside a closure`), preventing silent updates lost to environment snapshotting.
  * Aligned function call resolution between `TypeChecker` and `Interpreter` so local bindings shadow top-level functions of the same name.
  * Disallowed multiple instantiations of the same generic record in a single union (`Box<Int> | Box<String>`), both in direct union annotations and after generic type parameter substitution (`Cannot combine different generic instantiations of '...' in the same union`), preventing runtime type-erasure collisions in `switch`.
  * Added contextual typing for empty list literals `[]` (`[T]` inferred from annotations, assignments, return types, function/method arguments, struct fields, `??`, and sibling list elements) while rejecting ambiguous standalone `[]` (`Cannot infer element type for empty list literal '[]'; add an explicit type annotation`).

* **String Interpolation & Syntax Fixes**:
  * Added compile-time verification of `{...}` string interpolation expressions (including dotted field paths like `{u.name}` and `{err.message}`) and support for escaped braces `\{` and `\}`.
  * Raised the precedence of `??` above comparison operators (`==`, `!=`, `<`, `<=`, `>`, `>=`) so `a ?? 0 > 5` parses as `(a ?? 0) > 5`.
  * Allowed bare `return` statements immediately before `case` inside `switch` blocks.
  * Added exact lexer/parser support for the minimum 64-bit signed integer literal `-9223372036854775808` (`i64::MIN`).

* **Runtime Safety, Performance & Hardening**:
  * Replaced unchecked `i64` arithmetic (`+`, `-`, `*`, `/`, `%`, unary `-`) and `Float` rounding conversions (`.floor()`, `.ceil()`, `.round()`, `.trunc()`) with checked operations that raise descriptive `RuntimeError`s on overflow or `NaN`/`Infinity`.
  * Enforced `MAX_CALL_DEPTH = 256` in the interpreter to prevent native stack overflow on unbounded recursion.
  * Updated mutating collection methods (`List.append`, `Map.set`, `Map.remove`) to mutate target bindings and struct fields in place without cloning the collection on each call.
  * Hardened `cdt.json`: fixed UTF-8 slicing in `\uXXXX` escape parsing, added `MAX_JSON_DEPTH = 128`, preserved `.0` on whole-number `Float` encoding (`3.0` -> `"3.0"`), and respected integer vs float syntax when decoding `Int | Float` unions.
  * Removed the `file_name()` fallback in `ReachabilityAnalyzer::paths_match` and made `Display` formatting for structs/errors and multi-module type-checking order deterministic.

## [0.1.9] - 2026-11-11

### Added & Changed

* **Optional Chaining (`?.`) & Flow-Sensitive Type Narrowing**:
  * Added `?.` optional chaining for field access (`user?.profile?.city`) and non-`Void`, non-error-union method calls (`s?.trim()?.upper()`), flattening nested optionals to `U?` without double-wrapping (`U??`) and short-circuiting argument and tail evaluation on `nil`.
  * Added flow-sensitive narrowing of `T?` to `T` via `guard x != nil else { ... }`, `if x != nil { ... } else { ... }`, `if x == nil { ... } else { ... }`, `while x != nil { ... }`, and short-circuit boolean expressions (`x != nil && ...`, `x == nil || ...`), with automatic reset back to `T?` upon assigning `nil` / `T?` / `Any` to mutable `var` bindings.
  * Updated the interpreter to short-circuit `&&` and `||` right-hand operands so guards like `x == nil || x.field == 0` never dereference `nil`.

* **Extended Loops, Destructuring, and Safe Mutation**:
  * Added `while cond { ... }` precondition loops requiring strict `Bool` conditions, supporting `break` and `continue` isolated across closure boundaries.
  * Extended `for` loops with tuple pattern destructuring (`for (idx, item) in items.enumerate()`, wildcard `_` with error-discard checks) and direct insertion-order iteration over `Map<K, V>` (`for (k, v) in map`, `for entry in map`).
  * Enabled `m[key] = value` index assignment on mutable `var` maps, nested struct field assignment (`order.meta.updated = true`), and mutating method calls on fields of `var` structs (`order.items.append(x)`), while enforcing immutability on `:=` bindings (`Cannot mutate immutable variable '...'`).
  * Added list methods `.slice(start, end)`, `.reverse()`, `.enumerate()`, and `[String].join(sep)`, plus Unicode-scalar-indexed string methods `.index_of(sub) -> Int?` and `.slice(start, end) -> String`.

* **Strict String Number Parsing & Prelude `ParseError`**:
  * Added prelude error `ParseError { value: String, message: String }` (shadowable by local user definitions) and methods `String.to_int() -> Int | ParseError` and `String.to_float() -> Float | ParseError` (rejecting whitespace without `.trim()`, `i64` overflow, and non-finite floats such as `"NaN"` / `"Infinity"`).
  * Updated LSP hover/completion entries, TextMate syntax highlighting, and language documentation.

## [0.1.8] - 2026-11-11

### Added & Changed

* **User-Defined Generic Functions & Records**:
  * Added generic record declarations `type Name<T, ...> { ... }` and generic function declarations `func name<T, ...>(...) -> ...` with validation rejecting empty (`<>`) and duplicate (`<T, T>`) type parameter lists.
  * Added explicit generic type arguments on type annotations (`Page<User>`, `alias.Page<Int>`, nested `Box<[Pair<String, Int>]>`) and function calls (`first_or_default<Int>([], 0)`), alongside type argument inference from call arguments with conflict detection (`Conflicting types inferred for type parameter 'T'`).
  * Added `Type::TypeParam` and canonical `Type::Generic { type_id, type_args }` identity so `Box<Int>` and `Box<String>` are strictly distinct, generic `switch` branches bind concrete field types, and `export` privacy recursively inspects generic type arguments.
  * Updated `ReachabilityAnalyzer` and LSP hover/completions to traverse generic type arguments.

* **Ordered Dictionary Type (`Map<K, V>`)**:
  * Added built-in `Map<K, V>` constrained to `String`, `Int`, or `Bool` keys (`"Map key type must be 'String', 'Int', or 'Bool', got '...'"`), with deterministic insertion ordering (`set` overwrites preserve original key position; `remove` then re-`set` appends to end).
  * Added `Map<K, V>()` and `Map.from([(k, v), ...])` constructors, safe `map[key] -> V | KeyError` indexing with prelude `KeyError { key: String, message: String }`, and `.set`, `.get`, `.remove`, `.contains_key`, `.len`, `.keys`, `.values`, and `.entries` methods.
  * Integrated `Map<K, V>` and generic structs with `cdt.validation` (`min`/`max` on map entry counts and recursive `validation.check` producing formatted paths such as `users_by_id["alice"].email` and `items[42].title`).

* **Floating-Point Type (`Float`) & Strict Conversions**:
  * Added `Float` (`f64`, IEEE 754) literals (`0.0`, `3.14`, `-42.5`), arithmetic (`+`, `-`, `*`, `/`), unary `-`, comparisons (`<`, `<=`, `>`, `>=`, `==`, `!=`), and runtime `Division by zero` checks to prevent silent `NaN`/`Infinity` propagation.
  * Preserved strict separation from `Int` (no implicit mixing), with explicit `Int.to_float()` and `Float` methods `.floor()`, `.ceil()`, `.round()`, `.trunc()`, `.to_string()`, `.is_nan()`, `.is_infinite()`, and `.is_finite()`.
  * Extended `cdt.validation` `min` / `max` bounds and custom `[#validator]` literal arguments (including negative floats) to support `Float`, rejecting non-finite `NaN` and `Infinity` values.

* **Standard Library `cdt.json`**:
  * Implemented zero-dependency RFC 8259 JSON parser and serializer in pure Rust `std`, exporting `json.Value`, `json.DecodeError { path, message }`, and `json.EncodeError { path, message }`.
  * Added typed `json.decode<T>(raw)` enforcing strict field presence, `null` rules, unknown field rejection, exact 64-bit integer bounds (rejecting fractions, exponents, and overflows), non-ambiguous union checking, and exact violation paths without implicitly triggering `@`-validators.
  * Added deterministic `json.encode(value)` preserving struct declaration field order and `Map` insertion order, plus unstructured `json.parse`, `json.stringify`, and `.is_null()` / `.as_*()` navigation helpers on `json.Value`.

## [0.1.7] - 2026-11-11

### Added & Changed

* **Anonymous Functions & Lexical Closures**:
  * Added `func(param: Type, ...) -> ReturnType { ... }` expression syntax (omitted return type defaults to `Void`) usable in assignments, direct calls, `map`/`filter`, pipes (`|>`), and higher-order returns.
  * Closures capture enclosing lexical bindings by value snapshot at creation time and preserve their defining module context so cross-module closures continue resolving private helpers and module types accurately.
  * Type checker isolates closure `current_return_type` (`return` and `?` apply to the closure itself) and resets `loop_depth` (`break`/`continue` cannot cross closure boundaries), enforces `block_always_returns` for non-`Void` closures, and rejects unhandled error variables inside closures.
  * Updated `ReachabilityAnalyzer` to scan parameter types, return types, and bodies of closure expressions.

* **String Methods & Explicit `.to_string()`**:
  * Added `String` methods: `.split(sep: String) -> [String]`, `.starts_with(prefix: String) -> Bool`, `.ends_with(suffix: String) -> Bool`, `.replace(from: String, to: String) -> String` (returning the original string unchanged when `from == ""`), and `.char_count() -> Int` (Unicode scalar count).
  * Documented `String.len()` as UTF-8 byte length (`O(1)`) in contrast with `.char_count()` and `cdt.validation` `min`/`max` character-count bounds (Unicode scalar values).
  * Added explicit `.to_string() -> String` on `Int`, `Bool`, and `String` while preserving strict non-coercion for `+`.
  * Updated LSP hover/completion and documentation examples for closures, strings, and `.to_string()`.

## [0.1.6] - 2026-11-11

### Added & Changed

* **Canonical Type Identity Across Compiler & Runtime**:
  * Replaced suffix and short-name matching with canonical `TypeId` (`ModuleId` + type name) distinguishing `Builtin`, `Program`, canonical `Local(PathBuf)`, and `Native(String)` modules.
  * Updated `TypeChecker`, `Value::Struct` / `Value::Error`, `NativeValue`, `switch` pattern matching, native method lookup, and validation schema resolution (`module_struct_fields`) to use canonical `TypeId`.
  * Two types with identical names declared in different modules (e.g. `a.User` vs `b.User`) are now strictly distinct and incompatible across compile-time checks, runtime `switch`, and `cdt.validation.check`.
  * Importing the same module under different aliases consistently resolves to the exact same canonical type.

* **Safe List Indexing & Prelude `IndexError`**:
  * Added list index operator `list[index]` returning `T | IndexError` for `[T]` with `Int` index.
  * Added prelude error `IndexError { index: Int, length: Int, message: String }` (available without imports). Both `index < 0` and `index >= list.len()` produce `IndexError`.
  * Added `list.get(index: Int) -> T?` returning `nil` for out-of-bounds or negative indices without double-wrapping `U?` elements.
  * Updated `ReachabilityAnalyzer` and parser postfix chaining to support indexed expressions (such as `err.issues[0]?` and `matrix[r]?[c]?`).

## [0.1.5] - 2026-11-10

### Added

* **Custom Validators and Field Annotations**:
  * Function marker `[#validator]` (case-insensitive) to declare validator functions directly preceding `func` or `export func`.
  * Strict validator function contract: `func rule(value: T, extra_params...) -> Void | validation.Issue`.
  * Struct field annotations: `@rule` or `@module.rule(args...)` executed in declaration order.
  * Parameterized validator annotations supporting positional literals, including negative integer literals (e.g. `@range(-10, 100)`).
  * Optional field skipping: fields of type `T?` validate `T` when present and automatically skip validation when `nil`.
  * Preserved first-class function semantics: validators can be passed as callbacks or invoked directly.

* **Standard Validation Library (`cdt.validation`)**:
  * Public types:
    * `error Issue { code: String, message: String }`: Single rule violation.
    * `type Violation { path: String, code: String, message: String }`: Attributed field violation with path (e.g. `user.profile.email` or `items[0].code`).
    * `error ValidationError { issues: [Violation] }`: Aggregated errors for `switch` and `?` handling.
  * Standard rules:
    * `min(value, min_val)` and `max(value, max_val)`: bounds checking for `Int`, Unicode scalar count for `String`, and element count for `List`.
    * `email(value: String)`: format validation for email addresses.
    * `check(value: T) -> T | validation.ValidationError`: explicit recursive validation preserving value and types on success without mutation.
  * Reachability analysis integration: struct field annotations are traced as function references, ensuring referenced validators and their transitive dependencies are preserved.

* **Official Documentation on mdBook**:
  * Complete documentation site structure in `docs/` written entirely in English.
  * Verified runnable documentation examples under `examples/docs/` covering getting started, core language, standard library, and practical recipes.
  * Negative example tests (`examples/docs/negative/`) verifying diagnostics for discarded errors, private type leakage, and invalid `?` on optionals.
  * Automated documentation example verification test suite (`tests/doc_examples_test.rs`).
  * Deterministic API markdown documentation generator from `NativeRegistry` (`conduit doc [module]`).
  * Custom syntax highlighting script for mdBook (`docs/theme/conduit-highlight.js`) supporting `conduit` and `cdt` code blocks.
  * Dedicated GitHub Actions workflow (`.github/workflows/docs.yml`) for building, verifying, and publishing documentation to GitHub Pages.

## [0.1.4] - 2026-11-10

### Added

* **Explicit Exports (`export func`, `export type`, `export error`)**:
  * Top-level declarations are private to the defining module by default.
  * Explicit `export` keyword exposes functions, types, and errors to importing modules. Case does not determine visibility.
  * Strict private type leakage check: exported functions, structs, or errors cannot expose private types in parameters, return types, fields, or nested in collections, tuples, unions, or function signatures.

* **Module Imports & Canonical Path Resolution**:
  * Standard library imports: `import cdt.time` (default alias `time`) and `import cdt.time as clock`.
  * Local file imports: `import "./users" as users` and `import "../shared/validation" as validation`.
  * Canonical path normalization ensures a file loaded via different relative paths creates a single module identity.
  * Cyclic import detection with clear error chains (e.g., `a.cdt -> b.cdt -> a.cdt`).

* **First-Class Functions and Callbacks Across Modules**:
  * Imported and native functions can be passed as first-class values (`op := users.find; op(42)`).
  * Seamless integration with `map(list, callback)` and `filter(list, callback)`.

* **Unified Native Registry & `cdt.time` Standard Library**:
  * Shared registry architecture (`NativeRegistry`) for native modules, functions, opaque types, and methods.
  * First standard library `cdt.time`:
    * Opaque types: `time.Timestamp`, `time.Instant`, `time.Duration`.
    * Typed error: `time.TimeError { message: String }`.
    * Functions: `time.now()`, `time.monotonic()`, `time.elapsed(start)`, `time.seconds(val)`, `time.milliseconds(val)`.
    * Methods: `Timestamp.unix_seconds()`, `Timestamp.unix_milliseconds()`, `Duration.seconds()`, `Duration.milliseconds()`, `Duration.nanoseconds()`.
    * Negative Unix timestamp flooring towards negative infinity (half a second before epoch produces `-1` Unix second).
    * `elapsed()` validates monotonic clock progression, safely handling non-negative durations and reporting invalid/reversed order as `TimeError`.

* **Reachability Analysis Tool (`conduit reachability`)**:
  * Static dead-code and dependency analyzer tracing functions and native dependencies reachable from `main`.
  * Generates summary reports showing reachable vs unused functions count and active native dependencies.

* **LSP & TextMate Grammar Support**:
  * Added `export`, `import`, and `as` keywords to syntax grammar and LSP completion.
  * Context-aware autocompletion on module dot triggers (`time.`, `<alias>.`), exposing only exported items.
  * LSP hover integrated with `NativeRegistry` documentation and function/method signatures.

* **Examples (`examples/modules/`)**:
  * Added runnable multi-module demo `users.cdt` and `main.cdt`.
  * Added `time_demo.cdt` demonstrating `cdt.time` operations with propagation and switch pattern matching.

---

## [0.1.3] - 2026-11-10

### Added

* **Typed Errors as Return Values (`error Name { ... }`)**:
  * Errors are regular typed values declared via `error Name { fields }` and returned via `return`.
  * Zero exceptions (`throw`/`try`/`catch`) and no implicit inheritance.
  * Static diagnostics prohibiting discarded error expressions at statement level and requiring all local error variables to be handled.
  * Static validation of constructor fields, types, and named arguments.

* **Union Types (`A | B`)**:
  * First-class union types supporting order independence, deduplication, and nested union flattening (`Type::union`).
  * Full static subtyping: `A` is assignable to `A | B`, and union `A | B` is assignable if every source variant satisfies a target variant.
  * Support in variable declarations, parameters, return types, and collections.
  * Direct field access on union types is disallowed without narrowing.

* **Exhaustive Pattern Matching (`switch`)**:
  * Pattern matching statement over typed values, primitives (`Int`, `String`, `Bool`), tuples, and `nil`.
  * Binding syntax: `case User(user):` binds `user` with narrowed type.
  * Static exhaustiveness check requiring all union variants to be covered.
  * Rejection of redundant, shadowed, or impossible branches.
  * Control flow analysis: if all branches of an exhaustive `switch` return, the statement is treated as guaranteed return.

* **Error Propagation Operator (`?`)**:
  * Postfix `?` evaluating expression once, immediately returning any error variant from the enclosing function, and narrowing expression to success variants.
  * Static return type validation ensuring all error variants are assignable to current function's return type.
  * Preserves `nil` when propagating from optional unions `(User?) | InvalidUserName -> User?`.
  * Strictly rejects propagation on pure optionals without error variants.

* **Tuples & Destructuring (`(A, B)`)**:
  * Multi-element tuples (2+ elements) with positional access and static type checking.
  * Tuple destructuring definition `(a, b) := expr` and `(a, _) := expr`.
  * Static check prohibiting wildcard `_` from discarding error-carrying elements.
  * Tuple patterns inside `switch` cases with automatic union type inference for matched positions.

* **Higher-Order Functions & Collection Pipelines**:
  * `map(list, callback)` and `filter(list, callback)` support function values and preserve error elements as values.

* **Language Server Protocol & TextMate Grammar**:
  * LSP hover and autocompletion for `error`, `switch`, and `case`.
  * TextMate syntax grammar updated for `error`, `switch`, `case`, and union operator `|`.

* **Examples (`examples/functions/`)**:
  * [08_errors_and_unions.cdt](examples/functions/08_errors_and_unions.cdt): Demonstrates error declarations, union return types, `?` operator, and exhaustive `switch`.
  * [09_tuples_and_guards.cdt](examples/functions/09_tuples_and_guards.cdt): Demonstrates tuples, destructuring, guard validation, and pattern matching.

---

## [0.1.2] - 2026-11-10

### Added

* **Loop Control Statements (`break` and `continue`)**:
  * Added `break` and `continue` keywords to lexer, AST, and parser.
  * Static control flow analysis in `check.rs` preventing `break` or `continue` outside of `for` loops.
  * Runtime loop flow termination and step progression in `interp.rs`.
  * LSP hover information and autocompletion snippets for loop keywords.

* **Pipeline Operator (`|>`)**:
  * Pipe operator `|>` allowing sequential data processing chains (e.g. `data |> filter() |> double() |> print()`).
  * Elegant compile-time AST desugaring in `parser.rs`: `left |> right_call(args...)` desugars into `right_call(left, args...)`, and `left |> right_ident` desugars into `right_ident(left)`.
  * Zero runtime overhead with full static type safety.

* **Examples (`examples/functions/`)**:
  * [07_loops_and_pipes.cdt](examples/functions/07_loops_and_pipes.cdt): Demonstrates `break`, `continue`, and data processing pipelines using `|>`.

---

## [0.1.1] - 2026-11-10

### Added

* **Guard Statements (`guard <cond> else { ... }`)**:
  * Added `guard` keyword for early exit precondition validation to eliminate deeply nested `if` blocks.
  * Static Control Flow analysis in `check.rs` ensuring the `else` block strictly terminates with a `return` statement (`block_always_returns`).
  * Runtime execution with early return in `interp.rs`.

* **Null-Coalescing Operator (`??`)**:
  * Binary operator `??` for safe unpacking of optional types (`custom_port ?? 8080`).
  * Static type checking verifying default value matches optional inner type (`T? ?? T -> T`).
  * Runtime short-circuit evaluation: if the left operand is not `nil`, the right operand is not evaluated.

* **Examples (`examples/functions/`)**:
  * [06_guard_and_coalesce.cdt](examples/functions/06_guard_and_coalesce.cdt): Demonstrates `guard` statements and `??` operator.

* **Language Server Protocol (`lsp.rs`) & Editor Integration**:
  * Built-in zero-dependency LSP server responding to `conduit lsp`.
  * Real-time live error diagnostics (`textDocument/publishDiagnostics`) running Lexer, Parser, and Type Checker on open and change events.
  * Context-aware hover information (`textDocument/hover`).
  * Autocompletion suggestions and snippet triggers (`textDocument/completion`).
  * TextMate syntax grammar (`editors/textmate/conduit.tmLanguage.json`) for instant syntax highlighting in JetBrains (RustRover) and VS Code.

---

## [0.1.0] - 2026-11-10

Initial release of the Conduit programming language core.

### Added

* **Lexer (`lexer.rs`)**:
  * Pure Rust zero-dependency tokenizer with line and column tracking (`Span`).
  * Literal tokens: integers (`Int`), strings (`String`), booleans (`true`, `false`, `nil`).
  * Operator tokens: `:=`, `->`, `..`, `==`, `!=`, `<=`, `>=`, `&&`, `||`, `+`, `-`, `*`, `/`, `%`.
  * Support for single-line comments (`//`).
  * CLI command: `conduit tokens <file.cdt>`.

* **Parser & AST (`parser.rs`, `ast.rs`)**:
  * Abstract Syntax Tree definitions: `Item`, `Stmt`, `Expr`, `TypeExpr`.
  * Handcrafted Recursive Descent parser with precedence climbing for binary expressions.
  * Declarations: `func name(params) -> ReturnType { body }` and `type Name { fields }`.
  * Statements: `if / else`, `for in`, `return`, `var`, variable definition `:=`, assignment `=`.
  * Method chaining (e.g. `item.name.trim().lower()`) and struct constructor calls with named arguments.
  * CLI command: `conduit ast <file.cdt>`.

* **Type Checker (`check.rs`, `types.rs`)**:
  * Static type analysis before code execution.
  * Two-pass symbol registration allowing forward references for functions and types.
  * Lexical scope stack with `Vec<HashMap<String, Type>>`.
  * Return type validation for `return` statements.
  * Argument type validation for function and method calls.
  * CLI command: `conduit check <file.cdt>`.

* **Runtime & Interpreter (`interp.rs`, `value.rs`)**:
  * Tree-walking AST interpreter.
  * Runtime values (`Value::Int`, `String`, `Bool`, `Nil`, `Void`, `List`, `Struct`).
  * Flow control with early returns (`ControlFlow::Return`).
  * String interpolation: `"{var}"` evaluated from the runtime environment.
  * Built-in functions: `print(...)`.
  * Built-in methods for strings (`trim`, `lower`, `upper`, `len`, `contains`) and lists (`len`, `append`, `contains`).
  * CLI command: `conduit run <file.cdt>` (runs static type-checking prior to execution).

