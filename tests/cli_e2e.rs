use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_cdt(name: &str, content: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("conduit_cli_e2e_{}_{}", std::process::id(), n));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    fs::write(&path, content).unwrap();
    path
}

fn conduit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_conduit")
}

#[test]
fn cli_check_reports_line_col_and_rejects_bad_sql_ident() {
    let bad_type = temp_cdt(
        "bad_type.cdt",
        "export func main() -> Int {\n    x := \"hello\" + 1\n    return 0\n}\n",
    );
    let out = Command::new(conduit_bin())
        .args(["check", bad_type.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[2:"),
        "expected [line:col] in check error, got: {stderr}"
    );

    let bad_sql = temp_cdt(
        "bad_sql.cdt",
        "import * as db from \"cdt.db\"\n@db.table(\"users; DROP TABLE x\")\nstruct Bad { id: Int }\nexport func main() -> Void {}\n",
    );
    let out2 = Command::new(conduit_bin())
        .args(["check", bad_sql.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out2.status.success());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("Invalid SQL identifier"),
        "expected SQL identifier rejection, got: {stderr2}"
    );
}

#[test]
fn cli_run_db_ddl_and_crypto_passwords() {
    let src = r#"
import * as db from "cdt.db"
import * as crypto from "cdt.crypto"

@db.table("accounts")
struct Account {
    id: Int @db.pk @db.auto
    email: String @db.unique
}

export func main() -> Void | crypto.CryptoError {
    ddl := db.ddl<Account>("postgres")
    h := crypto.hash_password("s3cr3t")?
    ok := crypto.verify_password("s3cr3t", h)?
    print("{ok}:{ddl}")
}
"#;
    let file = temp_cdt("db_ddl.cdt", src);
    let out = Command::new(conduit_bin())
        .args(["run", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(r#"true:CREATE TABLE IF NOT EXISTS "accounts" ("id" BIGSERIAL PRIMARY KEY, "email" TEXT NOT NULL UNIQUE)"#));
}

#[test]
fn cli_cron_list_print_and_run() {
    let src = r#"
import * as cron from "cdt.cron"

schedule Jobs {
    every "*/5 * * * *" => ping
    interval 1s => beat
}

func ping() -> Void {
    print("pong-from-cron")
}

func beat() -> Void {
    return
}

export func main() -> Void {
    return
}
"#;
    let file = temp_cdt("jobs.cdt", src);

    let list_out = Command::new(conduit_bin())
        .args(["cron", "list", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_str.contains("schedule Jobs:"));
    assert!(list_str.contains("ping -> every \"*/5 * * * *\""));
    assert!(list_str.contains("beat -> interval 1000ms"));

    let print_out = Command::new(conduit_bin())
        .args(["cron", "print", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(print_out.status.success());
    let print_str = String::from_utf8_lossy(&print_out.stdout);
    assert!(print_str.contains("*/5 * * * * conduit cron run"));
    assert!(print_str.contains(" ping"));

    let run_out = Command::new(conduit_bin())
        .args(["cron", "run", file.to_str().unwrap(), "ping"])
        .output()
        .unwrap();
    assert!(run_out.status.success());
    let run_str = String::from_utf8_lossy(&run_out.stdout);
    assert!(run_str.contains("pong-from-cron"));
}

#[test]
fn cli_build_and_exec_standalone_binary() {
    let src = "export func main() -> Void {\n    print(\"standalone-ok\")\n}\n";
    let file = temp_cdt("standalone.cdt", src);
    let bin_path = file.with_file_name(format!("standalone_bin{}", std::env::consts::EXE_SUFFIX));

    let build_out = Command::new(conduit_bin())
        .args([
            "build",
            file.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    let run_out = Command::new(&bin_path).output().unwrap();
    assert!(
        run_out.status.success(),
        "standalone failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(stdout.contains("standalone-ok"));
}

#[test]
fn cli_test_runner_pass_fail_filter_and_dir_discovery() {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("conduit_test_suite_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let helper_path = dir.join("helper.cdt");
    fs::write(
        &helper_path,
        r#"
export func triple(x: Int) -> Int {
    return x * 3
}
test "helper passes" {
    assert_eq(triple(4), 12)
}
"#,
    )
    .unwrap();

    let app_test_path = dir.join("app_test.cdt");
    fs::write(
        &app_test_path,
        r#"
import { triple } from "./helper"

test "alpha math" {
    assert_eq(triple(5), 15)
}

test "beta fail" {
    assert_eq(1 + 1, 3)
}

test "gamma after fail" {
    assert(true)
}
"#,
    )
    .unwrap();

    // 1. Single file with --filter passes when failing test is filtered out.
    let filter_out = Command::new(conduit_bin())
        .args(["test", app_test_path.to_str().unwrap(), "--filter", "alpha"])
        .output()
        .unwrap();
    assert!(
        filter_out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&filter_out.stdout),
        String::from_utf8_lossy(&filter_out.stderr)
    );
    let filter_stdout = String::from_utf8_lossy(&filter_out.stdout);
    assert!(filter_stdout.contains("PASS  alpha math"), "{filter_stdout}");
    assert!(filter_stdout.contains("1 passed; 0 failed; 2 filtered out"), "{filter_stdout}");

    // 2. Single failing file without filter exits 1 and runs all tests.
    let fail_out = Command::new(conduit_bin())
        .args(["test", app_test_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!fail_out.status.success());
    let fail_stdout = String::from_utf8_lossy(&fail_out.stdout);
    assert!(fail_stdout.contains("FAIL  beta fail"), "{fail_stdout}");
    assert!(fail_stdout.contains("actual:   2"), "{fail_stdout}");
    assert!(fail_stdout.contains("expected: 3"), "{fail_stdout}");
    assert!(fail_stdout.contains("PASS  gamma after fail"), "{fail_stdout}");
    assert!(fail_stdout.contains("2 passed; 1 failed"), "{fail_stdout}");

    // 3. --fail-fast stops after first failure before running gamma.
    let ff_out = Command::new(conduit_bin())
        .args(["test", app_test_path.to_str().unwrap(), "--fail-fast"])
        .output()
        .unwrap();
    assert!(!ff_out.status.success());
    let ff_stdout = String::from_utf8_lossy(&ff_out.stdout);
    assert!(ff_stdout.contains("FAIL  beta fail"), "{ff_stdout}");
    assert!(!ff_stdout.contains("gamma after fail"), "{ff_stdout}");
    assert!(ff_stdout.contains("1 passed; 1 failed"), "{ff_stdout}");

    // 4. Directory discovery finds both files cleanly when passing.
    fs::write(
        &app_test_path,
        "import { triple } from \"./helper\"\ntest \"app ok\" { assert_eq(triple(5), 15) }\n",
    )
    .unwrap();
    let dir_out = Command::new(conduit_bin())
        .args(["test", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        dir_out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dir_out.stdout),
        String::from_utf8_lossy(&dir_out.stderr)
    );
    let dir_stdout = String::from_utf8_lossy(&dir_out.stdout);
    assert!(dir_stdout.contains("PASS  app ok"), "{dir_stdout}");
    assert!(dir_stdout.contains("PASS  helper passes"), "{dir_stdout}");
    assert!(dir_stdout.contains("2 passed; 0 failed; 0 filtered out"), "{dir_stdout}");

    // 5. Importing ./helper from a single test file does NOT execute helper's inline test.
    let solo_out = Command::new(conduit_bin())
        .args(["test", app_test_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(solo_out.status.success());
    let solo_stdout = String::from_utf8_lossy(&solo_out.stdout);
    assert!(!solo_stdout.contains("helper passes"), "{solo_stdout}");
    assert!(solo_stdout.contains("1 passed; 0 failed"), "{solo_stdout}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_check_pretty_multi_error_and_imported_file_diagnostics() {
    let multi_err = temp_cdt(
        "multi_err.cdt",
        "func a() -> Int {\n    x := \"hello\" + 1\n    return x\n}\nexport func main() -> Void {\n    y := missing_ident\n}\n",
    );
    let out = Command::new(conduit_bin())
        .args(["check", multi_err.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error[2:"), "{stderr}");
    assert!(stderr.contains("error[6:"), "{stderr}");
    assert!(stderr.contains("-->"), "{stderr}");
    assert!(stderr.contains(" | "), "{stderr}");
    assert!(stderr.contains("^"), "{stderr}");
    assert!(stderr.contains("aborting due to 2 previous errors"), "{stderr}");
    let _ = fs::remove_dir_all(multi_err.parent().unwrap());

    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("conduit_cli_diag_mod_{}_{}", std::process::id(), n));
    fs::create_dir_all(&dir).unwrap();
    let mod_file = dir.join("bad_mod.cdt");
    fs::write(
        &mod_file,
        "export func broken() -> Int {\n    bad := \"abc\" + 2\n    return bad\n}\n",
    )
    .unwrap();
    let main_file = dir.join("main.cdt");
    fs::write(
        &main_file,
        "import { broken } from \"./bad_mod\"\nexport func main() -> Void {\n    broken()\n}\n",
    )
    .unwrap();
    let imp_out = Command::new(conduit_bin())
        .args(["check", main_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!imp_out.status.success());
    let imp_stderr = String::from_utf8_lossy(&imp_out.stderr);
    assert!(imp_stderr.contains("bad_mod.cdt"), "{imp_stderr}");
    assert!(imp_stderr.contains("bad := \"abc\" + 2"), "{imp_stderr}");
    assert!(imp_stderr.contains("^"), "{imp_stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn auth_api_serve_requires_a_strong_configured_jwt_secret() {
    let main = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/web_app/main.cdt");
    for secret in [None, Some(""), Some("short")] {
        let mut cmd = Command::new(conduit_bin());
        cmd.arg("run").arg(&main).args(["--", "serve"])
            .env("AUTH_EMAIL", "alice@conduit.dev")
            .env("AUTH_PASSWORD_HASH", "unused-in-this-test")
            .env_remove("AUTH_ROLE")
            .env_remove("JWT_SECRET")
            .env("BIND_ADDR", "invalid-bind-address");
        if let Some(secret) = secret {
            cmd.env("JWT_SECRET", secret);
        }
        let out = cmd.output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.to_ascii_lowercase().contains("jwt_secret"), "{stderr}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("listening"));
    }
}

#[test]
fn cli_routes_and_openapi_commands() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let auth_main = manifest_dir.join("examples/web_app/main.cdt");
    let cli_http_main = manifest_dir.join("examples/cli_tool/main.cdt");

    let routes_auth = Command::new(conduit_bin())
        .args(["routes", auth_main.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        routes_auth.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&routes_auth.stderr)
    );
    let routes_auth_out = String::from_utf8_lossy(&routes_auth.stdout);
    assert!(routes_auth_out.contains("router AuthApi"), "{routes_auth_out}");
    assert!(routes_auth_out.contains("POST"), "{routes_auth_out}");
    assert!(routes_auth_out.contains("/auth/login"), "{routes_auth_out}");
    assert!(routes_auth_out.contains("LoginRequest"), "{routes_auth_out}");
    assert!(routes_auth_out.contains("/api/me"), "{routes_auth_out}");
    assert!(routes_auth_out.contains("guard: require_jwt"), "{routes_auth_out}");

    let routes_cli = Command::new(conduit_bin())
        .args(["routes", cli_http_main.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        routes_cli.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&routes_cli.stderr)
    );
    let routes_cli_out = String::from_utf8_lossy(&routes_cli.stdout);
    assert!(routes_cli_out.contains("router DemoApi"), "{routes_cli_out}");
    assert!(routes_cli_out.contains("cors: *"), "{routes_cli_out}");
    assert!(routes_cli_out.contains("/admin/stats"), "{routes_cli_out}");
    assert!(routes_cli_out.contains("before: check_admin_auth"), "{routes_cli_out}");

    let openapi_out = Command::new(conduit_bin())
        .args([
            "openapi",
            auth_main.to_str().unwrap(),
            "--server",
            "http://127.0.0.1:8080",
        ])
        .output()
        .unwrap();
    assert!(
        openapi_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&openapi_out.stderr)
    );
    let spec = String::from_utf8_lossy(&openapi_out.stdout);
    assert!(spec.contains(r#""openapi": "3.0.3""#), "{spec}");
    assert!(spec.contains(r#""http://127.0.0.1:8080""#), "{spec}");
    assert!(spec.contains(r#""/auth/login""#), "{spec}");
    assert!(spec.contains(r#""/api/me""#), "{spec}");
    assert!(spec.contains("LoginRequest"), "{spec}");
    assert!(spec.contains(r#""format": "email""#), "{spec}");
    assert!(spec.contains(r#""minLength": 6"#), "{spec}");
    let (_, login_schema) = spec.split_once(r#""LoginRequest": {"#).unwrap();
    let (login_fields, _) = login_schema.split_once(r#""required""#).unwrap();
    assert!(login_fields.contains(r#""password""#), "{login_fields}");
    assert!(!login_fields.contains(r#""role""#), "{login_fields}");
    assert!(spec.contains("TokenReply"), "{spec}");
    assert!(spec.contains("ValidationErrorResponse"), "{spec}");

    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let out_dir = std::env::temp_dir().join(format!("conduit_openapi_out_{}_{}", std::process::id(), n));
    fs::create_dir_all(&out_dir).unwrap();
    let spec_file = out_dir.join("openapi.json");
    let write_out = Command::new(conduit_bin())
        .args([
            "openapi",
            auth_main.to_str().unwrap(),
            "-o",
            spec_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(write_out.status.success());
    let written = fs::read_to_string(&spec_file).unwrap();
    assert!(written.contains(r#""openapi": "3.0.3""#));
    let _ = fs::remove_dir_all(&out_dir);

    let bad_router = Command::new(conduit_bin())
        .args(["routes", auth_main.to_str().unwrap(), "--router", "Unknown"])
        .output()
        .unwrap();
    assert!(!bad_router.status.success());
}

#[test]
fn cli_env_example_and_config_block() {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir_path = std::env::temp_dir().join(format!("conduit_env_ex_{}_{}", std::process::id(), n));
    fs::create_dir_all(&dir_path).unwrap();
    let main_cdt = dir_path.join("app.cdt");
    fs::write(
        &main_cdt,
        r#"
import * as env from "cdt.env"

config AppConfig {
    port: Int = 8080
    debug: Bool @env("APP_DEBUG") = false
    api_key: String
    region: String? @env("APP_REGION")
}

func main() -> Void {
    switch env.load<AppConfig>() {
        case AppConfig(c): print("{c.port}:{c.debug}:{c.api_key}")
        case env.EnvError(e): print("err:{e.name}")
    }
}
"#,
    )
    .unwrap();

    let ex_out = Command::new(conduit_bin())
        .args(["env", "example", main_cdt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        ex_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ex_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ex_out.stdout);
    assert!(stdout.contains("# AppConfig"), "{stdout}");
    assert!(stdout.contains("PORT=8080"), "{stdout}");
    assert!(stdout.contains("APP_DEBUG=false"), "{stdout}");
    assert!(stdout.contains("API_KEY= # required (String)"), "{stdout}");
    assert!(stdout.contains("# APP_REGION= # optional (String?)"), "{stdout}");

    let run_out = Command::new(conduit_bin())
        .args(["run", main_cdt.to_str().unwrap()])
        .env("API_KEY", "secret123")
        .env("APP_DEBUG", "true")
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "8080:true:secret123");
    let _ = fs::remove_dir_all(&dir_path);
}

#[test]
fn cli_top_level_job_blocks() {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir_path = std::env::temp_dir().join(format!("conduit_job_e2e_{}_{}", std::process::id(), n));
    fs::create_dir_all(&dir_path).unwrap();
    let main_cdt = dir_path.join("jobs.cdt");
    fs::write(
        &main_cdt,
        r#"
job CleanupSessions every "*/5 * * * *" {
    print("cleanup_ok")
}

job Heartbeat interval 10s -> Void {
    print("beat_ok")
}

func main() -> Void {}
"#,
    )
    .unwrap();

    let list_out = Command::new(conduit_bin())
        .args(["cron", "list", main_cdt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(list_out.status.success(), "stderr: {}", String::from_utf8_lossy(&list_out.stderr));
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_str.contains("CleanupSessions -> every \"*/5 * * * *\""), "{list_str}");
    assert!(list_str.contains("Heartbeat -> interval 10000ms"), "{list_str}");

    let run_out = Command::new(conduit_bin())
        .args(["cron", "run", main_cdt.to_str().unwrap(), "CleanupSessions"])
        .output()
        .unwrap();
    assert!(run_out.status.success(), "stderr: {}", String::from_utf8_lossy(&run_out.stderr));
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "cleanup_ok");
    let _ = fs::remove_dir_all(&dir_path);
}

#[test]
fn cli_router_guard_typed_context() {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir_path = std::env::temp_dir().join(format!("conduit_guard_e2e_{}_{}", std::process::id(), n));
    fs::create_dir_all(&dir_path).unwrap();
    let main_cdt = dir_path.join("api.cdt");
    fs::write(
        &main_cdt,
        r#"
import * as http from "cdt.http"

struct AuthUser {
    name: String
    role: String
}

func require_user(req: http.Request) -> AuthUser | http.Response {
    tok := req.header("authorization")
    if tok == "Bearer secret" {
        return AuthUser(name: "alice", role: "admin")
    }
    return http.status_json(401, AuthUser(name: "anon", role: "none"))
}

func get_me(req: http.Request, user: AuthUser) -> http.Response {
    return http.text("{user.name}:{user.role}")
}

func health(req: http.Request) -> http.Response {
    return http.text("ok")
}

router Api {
    guard require_user {
        get "/me" => get_me
    }
    get "/health" => health
}

func main() -> Void {
    r := http.build<Api>()
    empty_m := Map<String, String>()
    auth_m := Map.from([("authorization", "Bearer secret")])
    r1 := r.dispatch(http.Request(method: "GET", path: "/me", body: "", headers: empty_m, query: empty_m, params: empty_m))
    r2 := r.dispatch(http.Request(method: "GET", path: "/me", body: "", headers: auth_m, query: empty_m, params: empty_m))
    r3 := r.dispatch(http.Request(method: "GET", path: "/health", body: "", headers: empty_m, query: empty_m, params: empty_m))
    print("{r1.status}:{r2.status}:{r2.body}:{r3.status}:{r3.body}")
}
"#,
    )
    .unwrap();

    let run_out = Command::new(conduit_bin())
        .args(["run", main_cdt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(run_out.status.success(), "stderr: {}", String::from_utf8_lossy(&run_out.stderr));
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout).trim(),
        "401:200:alice:admin:200:ok"
    );

    // Mismatched handler signature inside guard must fail check
    let bad_cdt = dir_path.join("bad_guard.cdt");
    fs::write(
        &bad_cdt,
        r#"
import * as http from "cdt.http"
struct AuthUser { name: String }
func require_user(req: http.Request) -> AuthUser | http.Response { return http.text(401, "no") }
func bad_handler(req: http.Request) -> http.Response { return http.text(200, "ok") }
router Api {
    guard require_user {
        get "/me" => bad_handler
    }
}
func main() -> Void { _ := http.build<Api>() }
"#,
    )
    .unwrap();
    let bad_out = Command::new(conduit_bin())
        .args(["check", bad_cdt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    let _ = fs::remove_dir_all(&dir_path);
}

#[test]
fn cli_http_typed_query_and_auto_responses() {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir_path = std::env::temp_dir().join(format!("conduit_http_q_{}_{}", std::process::id(), n));
    fs::create_dir_all(&dir_path).unwrap();
    let main_cdt = dir_path.join("app.cdt");
    fs::write(
        &main_cdt,
        r#"
import * as http from "cdt.http"
import * as validation from "cdt.validation"

@http.status(404)
error NotFoundError {
    message: String,
}

@http.query
struct UserQuery {
    id: Int,
    page: Int = 1,
    @validation.range(1, 50)
    limit: Int = 10,
    q: String?,
}

struct UpdateBody {
    @validation.min_len(2)
    name: String,
}

struct UserOut {
    id: Int,
    page: Int,
    limit: Int,
    name: String,
}

func get_user(_req: http.Request, q: UserQuery) -> UserOut | NotFoundError {
    if q.id == 999 {
        return NotFoundError(message: "user not found")
    }
    label := q.q ?? "none"
    return UserOut(id: q.id, page: q.page, limit: q.limit, name: label)
}

func update_user(_req: http.Request, q: UserQuery, body: UpdateBody) -> UserOut | NotFoundError {
    if q.id == 999 {
        return NotFoundError(message: "user not found")
    }
    return UserOut(id: q.id, page: q.page, limit: q.limit, name: body.name)
}

func delete_user(req: http.Request) -> Void | NotFoundError {
    if (req.param("id") ?? "") == "999" {
        return NotFoundError(message: "user not found")
    }
    return
}

router Api {
    get "/users/:id" => get_user
    post "/users/:id" => update_user
    delete "/users/:id" => delete_user
}

func main() -> Void {
    r := http.build<Api>()
    empty_m := Map<String, String>()

    // 1. Defaults + path param -> 200 JSON
    r1 := r.dispatch(http.Request(method: "GET", path: "/users/42", body: "", headers: empty_m, query: empty_m, params: empty_m))
    // 2. Explicit query params -> 200 JSON
    q2 := Map.from([("page", "3"), ("limit", "25"), ("q", "alice")])
    r2 := r.dispatch(http.Request(method: "GET", path: "/users/42", body: "", headers: empty_m, query: q2, params: empty_m))
    // 3. Domain error -> 404 JSON
    r3 := r.dispatch(http.Request(method: "GET", path: "/users/999", body: "", headers: empty_m, query: empty_m, params: empty_m))
    // 4. Validation failure on query -> 422
    q4 := Map.from([("limit", "99")])
    r4 := r.dispatch(http.Request(method: "GET", path: "/users/42", body: "", headers: empty_m, query: q4, params: empty_m))
    // 5. Invalid int in path param -> 400
    r5 := r.dispatch(http.Request(method: "GET", path: "/users/abc", body: "", headers: empty_m, query: empty_m, params: empty_m))
    // 6. Query + Body together -> 200
    q6 := Map.from([("limit", "5")])
    r6 := r.dispatch(http.Request(method: "POST", path: "/users/7", body: "{\"name\":\"bob\"}", headers: empty_m, query: q6, params: empty_m))
    // 7. Void | Error -> 204
    r7 := r.dispatch(http.Request(method: "DELETE", path: "/users/7", body: "", headers: empty_m, query: empty_m, params: empty_m))

    print("{r1.status}|{r1.body}|{r2.status}|{r2.body}|{r3.status}|{r3.body}|{r4.status}|{r5.status}|{r6.status}|{r6.body}|{r7.status}")
}
"#,
    )
    .unwrap();

    let run_out = Command::new(conduit_bin())
        .args(["run", main_cdt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let out = stdout.trim();
    assert_eq!(
        out,
        r#"200|{"id":42,"page":1,"limit":10,"name":"none"}|200|{"id":42,"page":3,"limit":25,"name":"alice"}|404|{"message":"user not found"}|422|400|200|{"id":7,"page":1,"limit":5,"name":"bob"}|204"#
    );

    let openapi_out = Command::new(conduit_bin())
        .args(["openapi", main_cdt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        openapi_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&openapi_out.stderr)
    );
    let spec = String::from_utf8_lossy(&openapi_out.stdout);
    assert!(spec.contains(r#""in": "query""#), "{spec}");
    assert!(spec.contains(r#""in": "path""#), "{spec}");
    assert!(spec.contains(r#""type": "integer""#), "{spec}");
    assert!(spec.contains(r#""404""#), "{spec}");
    assert!(spec.contains(r#""204""#), "{spec}");
    let _ = fs::remove_dir_all(&dir_path);
}

#[test]
fn cli_http_client_pool_builder_e2e() {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir_path = std::env::temp_dir().join(format!("conduit_http_cli_{}_{}", std::process::id(), n));
    fs::create_dir_all(&dir_path).unwrap();
    let main_cdt = dir_path.join("client.cdt");
    fs::write(
        &main_cdt,
        r#"
import * as http from "cdt.http"

func main() -> Void {
    c := http.client("http://127.0.0.1:1")
        .bearer("tok_123")
        .header("X-App", "conduit")
        .timeout_ms(200)
        .base_url("invalid://bad")

    stats := c.pool_stats()
    idle_before := stats.get("idle") ?? -1
    res := c.get("/health")
    var err_kind = ""
    switch res {
        case http.HttpError(e): err_kind = e.kind
        case http.Response(_): err_kind = "ok"
    }
    c.close()
    print("{idle_before}:{err_kind}")
}
"#,
    )
    .unwrap();

    let run_out = Command::new(conduit_bin())
        .args(["run", main_cdt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "0:invalid_url");
    let _ = fs::remove_dir_all(&dir_path);
}

#[cfg(unix)]
#[test]
fn cli_http_signal_graceful_shutdown_and_lifecycle_e2e() {
    use std::net::{TcpListener, TcpStream};
    use std::io::{Read, Write};
    use std::process::Stdio;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir_path = std::env::temp_dir().join(format!("conduit_sig_srv_{}_{}", std::process::id(), n));
    fs::create_dir_all(&dir_path).unwrap();
    let main_cdt = dir_path.join("srv.cdt");
    fs::write(
        &main_cdt,
        format!(
            r#"
import * as http from "cdt.http"
import * as time from "cdt.time"

on start {{
    print("top_start")
}}

on stop {{
    print("top_stop")
}}

func r_start() -> Void {{
    print("router_start")
}}

func r_stop() -> Void {{
    print("router_stop")
}}

func ping(_req: http.Request) -> http.Response {{
    spawn {{
        _s := time.sleep(30)
        print("spawn_done")
    }}
    return http.text("pong")
}}

router Api {{
    on start => r_start
    on stop => r_stop
    get "/ping" => ping
}}

func main() -> Void {{
    _srv := http.serve<Api>("127.0.0.1:{port}")
}}
"#
        ),
    )
    .unwrap();

    let child = Command::new(conduit_bin())
        .args(["run", main_cdt.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let addr = format!("127.0.0.1:{port}");
    let mut got_pong = false;
    for _ in 0..50 {
        if let Ok(mut stream) = TcpStream::connect(&addr) {
            let _ = stream.write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            if resp.contains("pong") {
                got_pong = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(got_pong, "server did not respond with pong on {addr}");

    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill_status.success());

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        vec![
            "top_start",
            "router_start",
            "spawn_done",
            "router_stop",
            "top_stop",
        ],
        "stdout was:\n{stdout}"
    );
    let _ = fs::remove_dir_all(&dir_path);
}

#[test]
fn cli_lint_reports_warnings_json_ignore_and_deny_warnings() {
    let exe = env!("CARGO_BIN_EXE_conduit");
    let dir_path = std::env::temp_dir().join(format!("cdt_cli_lint_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir_path);
    fs::create_dir_all(&dir_path).unwrap();
    let sample = dir_path.join("sample.cdt");
    fs::write(
        &sample,
        "func demo(a: Int) -> Int {\n    dead := 10\n    return a\n}\n",
    )
    .unwrap();

    // Default run exits 0 and prints warning + summary
    let out_ok = Command::new(exe)
        .args(["lint", sample.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_ok.status.success());
    let stdout_ok = String::from_utf8_lossy(&out_ok.stdout);
    assert!(stdout_ok.contains("warning[unused-var]"), "stdout: {stdout_ok}");
    assert!(stdout_ok.contains("1 warning(s)"), "stdout: {stdout_ok}");

    // --deny-warnings exits 1
    let out_deny = Command::new(exe)
        .args(["lint", sample.to_str().unwrap(), "--deny-warnings"])
        .output()
        .unwrap();
    assert!(!out_deny.status.success());

    // --ignore unused-var --deny-warnings exits 0
    let out_ign = Command::new(exe)
        .args([
            "lint",
            sample.to_str().unwrap(),
            "--ignore",
            "unused-var",
            "--deny-warnings",
        ])
        .output()
        .unwrap();
    assert!(out_ign.status.success());

    // --json outputs structured array
    let out_json = Command::new(exe)
        .args(["lint", sample.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out_json.status.success());
    let stdout_json = String::from_utf8_lossy(&out_json.stdout);
    assert!(stdout_json.contains(r#""code":"unused-var""#), "json: {stdout_json}");

    let _ = fs::remove_dir_all(&dir_path);
}

#[test]
fn cli_test_ws_spawn_cancel_and_shutdown_e2e() {
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir_path =
        std::env::temp_dir().join(format!("conduit_ws_cancel_e2e_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&dir_path);
    fs::create_dir_all(&dir_path).unwrap();
    let test_cdt = dir_path.join("ws_cancel_test.cdt");
    fs::write(
        &test_cdt,
        format!(
            r#"
import * as app from "cdt.app"
import * as cache from "cdt.cache"
import * as http from "cdt.http"
import * as time from "cdt.time"
import * as ws from "cdt.ws"

const CACHE_NAME = "ws_cancel_e2e_{port}"

func on_ws(conn: ws.WsConn) -> Void {{
    c := cache.open(CACHE_NAME)
    spawn {{
        _st := c.incr("started", 1)
        while !conn.is_closed() {{
            _s := time.sleep(30000)
        }}
        _ex := c.incr("exited", 1)
    }}
    while true {{
        switch conn.recv() {{
            case ws.WsMessage(_m):
            case Nil: return
            case ws.WsError(_e): return
        }}
    }}
}}

router Api {{
    ws "/ws" => on_ws
}}

app Service {{
    http Api on "127.0.0.1:{port}"
    shutdown 2s
}}

test "ws spawn tasks wake immediately on client close and app stop" {{
    _drop := cache.drop(CACHE_NAME)
    store := cache.open(CACHE_NAME)
    handle := app.start<Service>()?

    var i = 0
    while i < 5 {{
        i += 1
        expected := "{{i}}"
        client := ws.connect("ws://127.0.0.1:{port}/ws")?
        // Wait briefly for the spawned task to enter its sleep loop
        var waited_start = 0
        while (store.get("started") ?? "0") != expected && waited_start < 100 {{
            time.sleep(5)?
            waited_start += 1
        }}
        assert_eq(store.get("started") ?? "", expected)
        client.close()?
        var waited_exit = 0
        while (store.get("exited") ?? "0") != expected && waited_exit < 200 {{
            time.sleep(5)?
            waited_exit += 1
        }}
        assert_eq(store.get("exited") ?? "", expected)
    }}

    // Leave 1 client open across app.stop(); its spawn task must wake and exit during shutdown.
    _open_client := ws.connect("ws://127.0.0.1:{port}/ws")?
    var w_open = 0
    while (store.get("started") ?? "0") != "6" && w_open < 100 {{
        time.sleep(5)?
        w_open += 1
    }}
    assert_eq(store.get("started") ?? "", "6")

    handle.stop()?
    assert_eq(store.get("exited") ?? "", "6")
}}
"#
        ),
    )
    .unwrap();

    let t0 = Instant::now();
    let out = Command::new(conduit_bin())
        .args(["test", test_cdt.to_str().unwrap()])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("1 passed; 0 failed"), "stdout:\n{stdout}");
    assert!(
        elapsed < Duration::from_secs(5),
        "conduit test took {:?}, expected fast cancel wakeup",
        elapsed
    );

    let _ = fs::remove_dir_all(&dir_path);
}

#[test]
fn cli_pkg_new_init_add_update_and_lockfile_verification() {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("conduit_pkg_e2e_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    // 1. conduit init in a library directory
    let lib_dir = root.join("mathlib");
    fs::create_dir_all(lib_dir.join("src")).unwrap();
    fs::write(
        lib_dir.join("src/lib.cdt"),
        "export func square(x: Int) -> Int {\n    return x * x\n}\n",
    )
    .unwrap();
    fs::write(
        lib_dir.join("src/extra.cdt"),
        "export func cube(x: Int) -> Int {\n    return x * x * x\n}\n",
    )
    .unwrap();
    let init_out = Command::new(conduit_bin())
        .args(["init", lib_dir.to_str().unwrap(), "--name", "mathlib"])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(lib_dir.join("conduit.toml").is_file());
    assert!(lib_dir.join("conduit.lock").is_file());

    // 2. conduit new myapp
    let new_out = Command::new(conduit_bin())
        .current_dir(&root)
        .args(["new", "myapp"])
        .output()
        .unwrap();
    assert!(
        new_out.status.success(),
        "new failed: {}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    let app_dir = root.join("myapp");
    assert!(app_dir.join("conduit.toml").is_file());
    assert!(app_dir.join("src/main.cdt").is_file());
    assert!(app_dir.join("tests/main_test.cdt").is_file());

    // Run scaffolded tests first
    let test_init = Command::new(conduit_bin())
        .current_dir(&app_dir)
        .args(["test"])
        .output()
        .unwrap();
    assert!(
        test_init.status.success(),
        "scaffold test failed: {}",
        String::from_utf8_lossy(&test_init.stdout)
    );

    // 3. conduit add mathlib --path ../mathlib
    let add_out = Command::new(conduit_bin())
        .current_dir(&app_dir)
        .args(["add", "mathlib", "--path", "../mathlib"])
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // Use both bare package entry ("mathlib") and subpath ("mathlib/extra")
    fs::write(
        app_dir.join("src/main.cdt"),
        "import { square } from \"mathlib\"\nimport { cube } from \"mathlib/extra\"\nexport func main() -> Void {\n    s := square(4)\n    c := cube(3)\n    print(\"{s}:{c}\")\n}\n",
    )
    .unwrap();

    let run_out = Command::new(conduit_bin())
        .current_dir(&app_dir)
        .args(["run", "src/main.cdt"])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "16:27");

    // 4. Modify dependency -> lockfile detects drift until `conduit update`
    fs::write(
        lib_dir.join("src/lib.cdt"),
        "export func square(x: Int) -> Int {\n    return x * x + 1\n}\n",
    )
    .unwrap();
    let check_fail = Command::new(conduit_bin())
        .current_dir(&app_dir)
        .args(["check", "src/main.cdt"])
        .output()
        .unwrap();
    assert!(!check_fail.status.success());
    assert!(
        String::from_utf8_lossy(&check_fail.stderr).contains("checksum mismatch"),
        "expected lockfile checksum mismatch, got: {}",
        String::from_utf8_lossy(&check_fail.stderr)
    );

    let upd_out = Command::new(conduit_bin())
        .current_dir(&app_dir)
        .args(["update"])
        .output()
        .unwrap();
    assert!(
        upd_out.status.success(),
        "update failed: {}",
        String::from_utf8_lossy(&upd_out.stderr)
    );

    let run_out2 = Command::new(conduit_bin())
        .current_dir(&app_dir)
        .args(["run", "src/main.cdt"])
        .output()
        .unwrap();
    assert!(run_out2.status.success());
    assert_eq!(String::from_utf8_lossy(&run_out2.stdout).trim(), "17:27");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_test_hooks_table_mock_and_coverage() {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("conduit_cov_e2e_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let marker_file = dir.join("hooks.log");
    let pass_cdt = dir.join("math_test.cdt");
    fs::write(
        &pass_cdt,
        format!(
            r#"
import * as fs from "cdt.fs"

func helper_rate() -> Int {{
    return 10
}}

func covered_calc(x: Int) -> Int {{
    y := x + helper_rate()
    return y
}}

func unused_branch(x: Int) -> Int {{
    a := x * 2
    b := a + 1
    return b
}}

fixture seed_val() -> Int {{
    return 5
}}

before_each {{
    stub(helper_rate, () => 20)
    _b := fs.append_text("{marker}", "B\n")
}}

after_each {{
    unstub(helper_rate)
    _a := fs.append_text("{marker}", "A\n")
}}

test "table calc"(seed_val) for (input, expected) in [(1, 26), (3, 28)] {{
    assert_eq(covered_calc(seed_val + input), expected)
}}

test "calls tracked" {{
    assert_eq(covered_calc(0), 20)
    assert_eq(mock_calls(helper_rate), 1)
}}
"#,
            marker = marker_file.to_string_lossy().replace('\\', "\\\\")
        ),
    )
    .unwrap();

    let out = Command::new(conduit_bin())
        .args(["test", pass_cdt.to_str().unwrap(), "--coverage", "--allow-write"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("2 passed; 0 failed"), "stdout:\n{stdout}");
    assert!(stdout.contains("Coverage summary:"), "stdout:\n{stdout}");
    assert!(stdout.contains("TOTAL  lines:"), "stdout:\n{stdout}");
    // helper_rate stubbed + unused_branch not called, so covered_calc is hit (funcs >= 1, < total)
    assert!(stdout.contains("funcs: 1/3"), "stdout:\n{stdout}");

    let log_content = fs::read_to_string(&marker_file).unwrap();
    assert_eq!(log_content, "B\nA\nB\nA\n");

    // Verify after_each runs even when a test assertion fails
    let fail_marker = dir.join("fail_after.log");
    let fail_cdt = dir.join("fail_hook_test.cdt");
    fs::write(
        &fail_cdt,
        format!(
            r#"
import * as fs from "cdt.fs"

after_each {{
    _c := fs.append_text("{marker}", "CLEANED\n")
}}

test "intentional failure" {{
    assert_eq(1, 2)
}}
"#,
            marker = fail_marker.to_string_lossy().replace('\\', "\\\\")
        ),
    )
    .unwrap();
    let fail_out = Command::new(conduit_bin())
        .args(["test", fail_cdt.to_str().unwrap(), "--allow-write"])
        .output()
        .unwrap();
    assert!(!fail_out.status.success());
    assert_eq!(fs::read_to_string(&fail_marker).unwrap(), "CLEANED\n");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_max_tasks_nested_spawn_limit_and_child_cancellation() {
    use std::time::{Duration, Instant};
    let dir = std::env::temp_dir().join(format!("conduit_max_tasks_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Nested spawn with CONDUIT_MAX_TASKS=1 must fail fast with controlled VM error without waiting,
    //    and release the outer slot cleanly so a follow-up spawn succeeds.
    let nested_cdt = dir.join("nested_limit.cdt");
    fs::write(
        &nested_cdt,
        r#"
import * as chan from "cdt.chan"
import * as time from "cdt.time"
import * as metrics from "cdt.metrics"

export func main() -> Void {
    done := chan.open<Int>(1)
    reused := chan.open<Int>(1)
    spawn {
        // Signal outer slot is held, then try nested spawn (must fail immediately with task limit reached).
        _b := done.send(1)
        spawn {
            _a := done.send(2)
        }
    }
    _d := done.recv()
    var attempts = 0
    while !metrics.render().contains("conduit_tasks_active 0\n") && attempts < 500 {
        _s := time.sleep(2)
        attempts += 1
    }
    // Outer slot must now be released and usable again.
    spawn {
        _f := reused.send(42)
    }
    v := reused.recv()
    print("reused={v}\n")
}
"#,
    )
    .unwrap();

    let t0 = Instant::now();
    let nested_out = Command::new(conduit_bin())
        .args(["run", nested_cdt.to_str().unwrap()])
        .env("CONDUIT_MAX_TASKS", "1")
        .output()
        .unwrap();
    let elapsed = t0.elapsed();
    let nested_stdout = String::from_utf8_lossy(&nested_out.stdout);
    let nested_stderr = String::from_utf8_lossy(&nested_out.stderr);
    assert!(nested_out.status.success(), "{nested_stderr}");
    assert!(nested_stdout.contains("reused=42"), "{nested_stdout}");
    assert!(
        nested_stderr.contains("task limit reached (1/1)"),
        "expected controlled task limit error, got:\n{nested_stderr}"
    );
    assert!(elapsed < Duration::from_secs(3), "nested spawn blocked: {elapsed:?}");

    // 2. App stop enforces one shutdown deadline, interrupts blocked spawn loop + channel recv, and emits task metrics.
    let app_cdt = dir.join("app_cancel.cdt");
    fs::write(
        &app_cdt,
        r#"
import * as app from "cdt.app"
import * as chan from "cdt.chan"
import * as metrics from "cdt.metrics"
import * as time from "cdt.time"

func noop() -> Void {}

schedule Idle {
    interval 10s => noop
}

func start_worker() -> Void {
    spawn { _sleep := time.sleep(10000) }
}

app Worker {
    schedule Idle
    on start => start_worker
    shutdown 300ms
}

export func main() -> Void | app.AppError {
    shared := chan.open<Int>(1)
    h := app.start<Worker>()?
    spawn {
        // Blocked in recv() until app shutdown deadline cancels parent tasks.
        _v := shared.recv()
    }
    spawn {
        var i = 0
        while i < 100000000 {
            i += 1
        }
    }
    other := app.start<Worker>()?
    wake := chan.open<Int>(1)
    ack := chan.open<Int>(1)
    spawn {
        _v := wake.recv()
        _ok := ack.send(42)
    }
    _s := time.sleep(25)
    h.stop()?
    _ok := wake.send(1)
    print(ack.recv_timeout(1000) ?? -1)
    other.stop()?
    fresh := chan.open<Int>(1)
    print(fresh.send(42))
    print(metrics.render())
    spawn { fresh.close() }
}
"#,
    )
    .unwrap();
    let t1 = Instant::now();
    let run_app = Command::new(conduit_bin())
        .args(["run", app_cdt.to_str().unwrap()])
        .output()
        .unwrap();
    let stop_elapsed = t1.elapsed();
    let run_stdout = String::from_utf8_lossy(&run_app.stdout);
    let run_stderr = String::from_utf8_lossy(&run_app.stderr);
    assert!(run_app.status.success(), "{run_stderr}");
    assert!(run_stdout.lines().any(|line| line == "42"), "{run_stdout}");
    assert!(run_stdout.lines().any(|line| line == "true"), "{run_stdout}");
    assert!(
        run_stdout.lines().any(|line| line == "conduit_tasks_active 0")
            && run_stdout.contains("conduit_tasks_cancelled_total"),
        "stdout:\n{run_stdout}\nstderr:\n{run_stderr}"
    );
    assert!(stop_elapsed < Duration::from_secs(3), "app shutdown stalled: {stop_elapsed:?}");

    // A hook can launch work before the app even has a handle. On failure it
    // must release the shared slot and leave the caller able to spawn again.
    let failed_cdt = dir.join("failed_start.cdt");
    fs::write(&failed_cdt, r#"
import * as app from "cdt.app"
import * as time from "cdt.time"
import * as metrics from "cdt.metrics"
import * as chan from "cdt.chan"

error Broken { message: String }
func noop() -> Void {}
func boot() -> Void | Broken {
    spawn { _sleep := time.sleep(10000) }
    return Broken(message: "deliberate startup failure")
}
schedule Idle {
    interval 10s => noop
}
app Worker {
    schedule Idle
    on start => boot
    shutdown 100ms
}
export func main() -> Void {
    switch app.start<Worker>() {
        case app.AppError(e): print(e.kind)
        case _: print("unexpected success")
    }
    var steps = 0
    while !metrics.render().contains("conduit_tasks_active 0\n") && steps < 500 {
        _s := time.sleep(2)
        steps += 1
    }
    print(metrics.render())
    fresh := chan.open<Int>(1)
    spawn { _ok := fresh.send(42) }
    print(fresh.recv_timeout(1000) ?? -1)
}
"#).unwrap();
    let failed_start = Command::new(conduit_bin())
        .args(["run", failed_cdt.to_str().unwrap()])
        .env("CONDUIT_MAX_TASKS", "1")
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&failed_start.stdout);
    assert!(failed_start.status.success(), "{}", String::from_utf8_lossy(&failed_start.stderr));
    for expected in ["startup_error", "conduit_tasks_active 0", "conduit_tasks_cancelled_total 1", "42"] {
        assert!(out.lines().any(|line| line == expected), "{out}");
    }

    // Sequential 1000-iteration spawn + await at CONDUIT_MAX_TASKS=1 must never hit pool_exhausted.
    let seq_cdt = dir.join("seq_max_tasks_1.cdt");
    fs::write(
        &seq_cdt,
        r#"
export func main() -> Void {
    var i = 0
    while i < 1000 {
        t := spawn { return 1 }
        switch await t {
            case Int(v):
                if v != 1 {
                    print("bad_val")
                    return
                }
            case TaskError(e):
                print("err:{e.kind}:{i}")
                return
        }
        i += 1
    }
    print("seq_ok")
}
"#,
    )
    .unwrap();
    let seq_out = Command::new(conduit_bin())
        .args(["run", seq_cdt.to_str().unwrap()])
        .env("CONDUIT_MAX_TASKS", "1")
        .output()
        .unwrap();
    let seq_stdout = String::from_utf8_lossy(&seq_out.stdout);
    assert!(seq_out.status.success(), "{}", String::from_utf8_lossy(&seq_out.stderr));
    assert_eq!(seq_stdout.trim(), "seq_ok", "{seq_stdout}");

    let _ = fs::remove_dir_all(&dir);
}
