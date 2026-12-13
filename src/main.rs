#![warn(clippy::undocumented_unsafe_blocks)]

use std::env;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process;

mod test_runner;
mod watch;

use conduit::benchmarks;
use conduit::frontend;
use conduit::frontend::types::Type;
use conduit::ir::bundle::{
    RET_BOOL, RET_FLOAT, RET_INT, RET_OBJ, RET_VOID, decode_bundle, encode_bundle,
    extract_bundle_from_exe, write_standalone_binary,
};
use conduit::ir::lower::compile_program;
use conduit::vm::{ExecResult, PermissionsBuilder, Vm};

fn print_exec_result(res: ExecResult, ret_tag: u8) {
    match res {
        ExecResult::Void => {}
        ExecResult::Scalar(v) => match ret_tag {
            RET_FLOAT => println!("{}", f64::from_bits(v)),
            RET_BOOL => println!("{}", v != 0),
            _ => println!("{}", v as i64),
        },
        ExecResult::Obj(obj) => println!("{:?}", obj),
    }
}

fn type_to_ret_tag(ty: &Type) -> u8 {
    match ty {
        Type::Void => RET_VOID,
        Type::Float => RET_FLOAT,
        Type::Bool => RET_BOOL,
        Type::Int => RET_INT,
        _ => RET_OBJ,
    }
}

fn main() {
    if let Ok(exe) = env::current_exe()
        && let Ok(Some(bundle)) = extract_bundle_from_exe(&exe)
    {
        let (module, main_fid, main_ret_tag) = match decode_bundle(&bundle) {
            Ok(res) => res,
            Err(e) => {
                eprintln!("Bundle error: {}", e);
                process::exit(1);
            }
        };
        let mut vm = Vm::new();
        match vm.call(&module, main_fid, &[], &[]) {
            Ok(res) => print_exec_result(res, main_ret_tag),
            Err(e) => {
                eprintln!("Runtime error: {}", e);
                process::exit(1);
            }
        }
        return;
    }

    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("bench") | None => {
            let mut filter: Option<&str> = None;
            let mut strict = false;
            let mut op_pairs = false;
            let mut i = usize::from(args.first().map(|s| s.as_str()) == Some("bench"));
            while i < args.len() {
                match args[i].as_str() {
                    "--filter" => {
                        i += 1;
                        if i < args.len() {
                            filter = Some(args[i].as_str());
                        } else {
                            eprintln!("Missing pattern after --filter");
                            process::exit(2);
                        }
                    }
                    "--strict" => strict = true,
                    "--op-pairs" => op_pairs = true,
                    other => {
                        eprintln!("Unknown argument: {}", other);
                        process::exit(2);
                    }
                }
                i += 1;
            }
            match benchmarks::run_all_with_options(filter, op_pairs) {
                Ok(all_passed) => {
                    if !all_passed {
                        eprintln!("\nOne or more benchmark target gates FAILED.");
                        if strict {
                            process::exit(1);
                        }
                    } else {
                        println!("\nAll benchmark target gates PASSED.");
                    }
                }
                Err(err) => {
                    eprintln!("Benchmark error: {}", err);
                    process::exit(1);
                }
            }
        }
        Some("init") => run_init_cmd(&args[1..]),
        Some("new") => run_new_cmd(&args[1..]),
        Some("add") => run_add_cmd(&args[1..]),
        Some("update") => run_update_cmd(&args[1..]),
        Some("build") => run_build_cmd(&args[1..]),
        Some("check") => run_check_cmd(args.get(1)),
        Some("disasm") => run_disasm_cmd(args.get(1)),
        Some("run") => run_exec_cmd(&args[1..]),
        Some("routes") => run_routes_cmd(&args[1..]),
        Some("openapi") => run_openapi_cmd(&args[1..]),
        Some("proto") => run_proto_cmd(&args[1..]),
        Some("test") => test_runner::run_test_cmd(&args[1..]),
        Some("watch") => watch::run_watch_cmd(&args[1..]),
        Some("fmt") => run_fmt_cmd(&args[1..]),
        Some("lint") => run_lint_cmd(&args[1..]),
        Some("db") => run_db_cmd(&args[1..]),
        Some("env") => run_env_cmd(&args[1..]),
        Some("cron") => run_cron_cmd(&args[1..]),
        Some("lsp") => {
            if let Err(e) = conduit::lsp::run_lsp_server() {
                eprintln!("LSP error: {}", e);
                process::exit(1);
            }
        }
        Some("--version" | "-V" | "version") => {
            println!("Conduit v{}", env!("CARGO_PKG_VERSION"));
        }
        Some("--help" | "-h" | "help") => {
            println!(
                "Conduit v{}\n\nUsage:\n  conduit init [dir] [--name <pkg>]\n  conduit new <name>\n  conduit add <pkg> <--path <dir> | --git <url> [--rev <r> | --tag <t>]>\n  conduit update\n  conduit bench [--filter <pat>] [--strict] [--op-pairs]\n  conduit build <file.cdt> [-o <output>]\n  conduit check <file.cdt>\n  conduit cron <list|print|run> [perm-flags...] <file.cdt> [job]\n  conduit db <migrate|rollback|status> <file.cdt> [--url <dsn>] [--steps <n>] [--dry-run]\n  conduit disasm <file.cdt>\n  conduit env example <file.cdt> [-o <file>]\n  conduit fmt <file_or_dir> [--check]\n  conduit lint [file_or_dir] [--deny-warnings] [--json] [--ignore <rules>]\n  conduit openapi <file.cdt> [--router <name>] [--title <str>] [--version <str>] [--server <url>] [-o <file>]\n  conduit proto <file.cdt> [-o <file.proto> | --out-dir <dir>]\n  conduit routes <file.cdt> [--router <name>]\n  conduit run [perm-flags...] <file.cdt|file.cdtb> [-- args...]\n  conduit test [file_or_dir] [perm-flags...] [--filter <pat>] [--fail-fast] [--coverage]\n  conduit watch [perm-flags...] <file.cdt> [args...]\n  conduit lsp\n  conduit --version, -V\n  conduit --help, -h\n\nPermission flags (opt-in sandbox; bare invocations allow all):\n  --sandbox, --deny-all, --no-permissions\n  --allow-all, -A\n  --allow-read[=paths]   --deny-read[=paths]\n  --allow-write[=paths]  --deny-write[=paths]\n  --allow-net[=hosts]    --deny-net[=hosts]\n  --allow-run[=cmds]     --deny-run[=cmds]\n  --allow-env[=vars]     --deny-env[=vars]",
                env!("CARGO_PKG_VERSION")
            );
        }
        Some(cmd) => {
            eprintln!("Unknown command '{}'. Usage: conduit <init|new|add|update|bench|build|check|cron|db|disasm|env|fmt|lint|openapi|proto|routes|run|test|watch|lsp> ...", cmd);
            process::exit(2);
        }
    }
}

fn run_fmt_cmd(args: &[String]) {
    let mut check_only = false;
    let mut target: Option<&String> = None;
    for arg in args {
        if arg == "--check" {
            check_only = true;
        } else if target.is_none() {
            target = Some(arg);
        }
    }
    let path = target.map(|s| Path::new(s.as_str())).unwrap_or_else(|| Path::new("."));
    match conduit::fmt::format_path(path, check_only) {
        Ok(changed) => {
            if check_only && changed > 0 {
                eprintln!("{} file(s) need formatting", changed);
                process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("Format error: {}", e);
            process::exit(1);
        }
    }
}

fn run_lint_cmd(args: &[String]) {
    let mut deny_warnings = false;
    let mut json_output = false;
    let mut ignore_items = Vec::new();
    let mut target: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--deny-warnings" => deny_warnings = true,
            "--json" => json_output = true,
            "--ignore" => {
                i += 1;
                if i < args.len() {
                    ignore_items.push(args[i].clone());
                } else {
                    eprintln!("Missing rules after --ignore");
                    process::exit(2);
                }
            }
            _ if arg.starts_with("--ignore=") => {
                ignore_items.push(arg.trim_start_matches("--ignore=").to_string());
            }
            _ if !arg.starts_with('-') && target.is_none() => {
                target = Some(args[i].clone());
            }
            other => {
                eprintln!("Unknown argument '{}' in conduit lint", other);
                process::exit(2);
            }
        }
        i += 1;
    }

    let path = target.as_deref().map(Path::new).unwrap_or_else(|| Path::new("."));
    let config = conduit::lint::LintConfig::from_ignored_csv(ignore_items);
    match conduit::lint::lint_path(path, &config) {
        Ok((files_checked, diags)) => {
            if json_output {
                println!("{}", conduit::lint::render_lint_json(&diags));
            } else {
                if !diags.is_empty() {
                    let use_color = std::io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none();
                    println!("{}", conduit::lint::render_lint_diagnostics(&diags, use_color));
                    println!("\nChecked {} file(s): {} warning(s)", files_checked, diags.len());
                } else {
                    println!("OK: {} file(s), 0 warnings", files_checked);
                }
            }
            if deny_warnings && !diags.is_empty() {
                process::exit(1);
            }
        }
        Err(e) => {
            print_check_error(path, &e);
            process::exit(1);
        }
    }
}

fn run_db_cmd(args: &[String]) {
    use conduit::vm::exec_db::{
        EitherMigErr, db_migration_status_at, rollback_db_migrations_at, run_db_migrations_at,
    };
    let Some(sub) = args.first().map(|s| s.as_str()) else {
        eprintln!("Usage: conduit db <migrate|rollback|status> <file.cdt> [--url <dsn>] [--steps <n>] [--dry-run]");
        process::exit(2);
    };
    if !matches!(sub, "migrate" | "rollback" | "status") {
        eprintln!("Unknown db subcommand '{}'. Expected: migrate, rollback, or status", sub);
        process::exit(2);
    }
    let mut file: Option<String> = None;
    let mut url: Option<String> = None;
    let mut steps: usize = 1;
    let mut dry_run = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--url" => {
                i += 1;
                if i < args.len() {
                    url = Some(args[i].clone());
                } else {
                    eprintln!("Missing DSN after --url");
                    process::exit(2);
                }
            }
            "--steps" => {
                i += 1;
                if i < args.len() {
                    steps = args[i].parse().unwrap_or_else(|_| {
                        eprintln!("Invalid --steps '{}'", args[i]);
                        process::exit(2);
                    });
                } else {
                    eprintln!("Missing number after --steps");
                    process::exit(2);
                }
            }
            "--dry-run" => dry_run = true,
            arg if !arg.starts_with('-') && file.is_none() => file = Some(arg.to_string()),
            other => {
                eprintln!("Unknown argument '{}' in conduit db {}", other, sub);
                process::exit(2);
            }
        }
        i += 1;
    }
    let Some(file_str) = file else {
        eprintln!("Usage: conduit db {} <file.cdt> [--url <dsn>] [--steps <n>] [--dry-run]", sub);
        process::exit(2);
    };
    let dsn = url.or_else(|| env::var("DATABASE_URL").ok()).unwrap_or_else(|| {
        eprintln!("Missing database URL: pass --url <dsn> or set DATABASE_URL");
        process::exit(2);
    });
    let (program, checked) = match frontend::check_file(Path::new(&file_str)) {
        Ok(res) => res,
        Err(e) => {
            print_check_error(Path::new(&file_str), &e);
            process::exit(1);
        }
    };
    let module = match compile_program(&program, &checked) {
        Ok(m) => {
            if let Err(e) = m.validate() {
                eprintln!("Validation error: {}", e);
                process::exit(1);
            }
            m
        }
        Err(e) => {
            eprintln!("Compile error: {}", e);
            process::exit(1);
        }
    };
    let mut vm = Vm::new();
    let cid = match vm.open_db(&dsn) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("Database connection error: {}", e.message);
            process::exit(1);
        }
    };
    let format_mig_err = |e: EitherMigErr| -> String {
        match e {
            EitherMigErr::Db(d) => d.message,
            EitherMigErr::Vm(v) => v.message,
        }
    };
    match sub {
        "migrate" => match run_db_migrations_at(&mut vm, &module, cid, 0, 0, dry_run) {
            Ok(list) if list.is_empty() => println!("No pending migrations."),
            Ok(list) => {
                for (ver, name) in &list {
                    if dry_run {
                        println!("[dry-run] would apply {} '{}'", ver, name);
                    } else {
                        println!("Applied {} '{}'", ver, name);
                    }
                }
            }
            Err(e) => {
                eprintln!("Migration error: {}", format_mig_err(e));
                process::exit(1);
            }
        },
        "rollback" => match rollback_db_migrations_at(&mut vm, &module, cid, steps, dry_run) {
            Ok(list) if list.is_empty() => println!("No applied migrations to rollback."),
            Ok(list) => {
                for (ver, name) in &list {
                    if dry_run {
                        println!("[dry-run] would rollback {} '{}'", ver, name);
                    } else {
                        println!("Rolled back {} '{}'", ver, name);
                    }
                }
            }
            Err(e) => {
                eprintln!("Rollback error: {}", format_mig_err(e));
                process::exit(1);
            }
        },
        "status" => match db_migration_status_at(&vm, &module, cid) {
            Ok(rows) if rows.is_empty() => println!("No migrations defined."),
            Ok(rows) => {
                for (ver, name, applied_at) in rows {
                    match applied_at {
                        Some(ts) => println!("[applied @ {}] {} '{}'", ts, ver, name),
                        None => println!("[pending] {} '{}'", ver, name),
                    }
                }
            }
            Err(e) => {
                eprintln!("Status error: {}", e.message);
                process::exit(1);
            }
        },
        _ => unreachable!(),
    }
}

fn print_check_error(path: &Path, err: &str) {
    let rendered = conduit::diagnostics::render_diagnostics(
        err,
        Some(path),
        std::io::stderr().is_terminal(),
    );
    eprintln!("{}", rendered);
}

fn require_path_arg<'a>(arg: Option<&'a String>, cmd: &str) -> &'a Path {
    let Some(path) = arg else {
        eprintln!("Usage: conduit {} <file.cdt>", cmd);
        process::exit(2);
    };
    Path::new(path)
}

fn run_check_cmd(arg: Option<&String>) {
    let path = require_path_arg(arg, "check");
    match frontend::check_file(path) {
        Ok((_, checked)) => {
            println!(
                "OK: {} type(s), {} function(s)",
                checked.structs.len(),
                checked.funcs.len()
            );
        }
        Err(e) => {
            print_check_error(path, &e);
            process::exit(1);
        }
    }
}

fn run_disasm_cmd(arg: Option<&String>) {
    let path = require_path_arg(arg, "disasm");
    match frontend::compile_file(path) {
        Ok(module) => print!("{}", module.disassemble()),
        Err(e) => {
            print_check_error(path, &e);
            process::exit(1);
        }
    }
}

fn parse_exec_args(args: &[String]) -> Result<(conduit::vm::Permissions, PathBuf, Vec<String>), String> {
    let mut perms_builder = PermissionsBuilder::new();
    let mut file_idx = None;
    for (idx, arg) in args.iter().enumerate() {
        if perms_builder.apply_flag(arg)? {
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!(
                "Unknown option '{}' in conduit run.\nUsage: conduit run [perm-flags...] <file.cdt|file.cdtb> [-- args...]",
                arg
            ));
        }
        file_idx = Some(idx);
        break;
    }
    let Some(idx) = file_idx else {
        return Err("Usage: conduit run [perm-flags...] <file.cdt|file.cdtb> [-- args...]".to_string());
    };
    let path = PathBuf::from(&args[idx]);
    let extra = &args[idx + 1..];
    let script_args = if extra.first().map(|s| s.as_str()) == Some("--") {
        extra[1..].to_vec()
    } else {
        extra.to_vec()
    };
    Ok((perms_builder.build(), path, script_args))
}

fn is_cdtb_bundle(path: &Path) -> bool {
    if path.extension().and_then(|e| e.to_str()) == Some("cdtb") {
        return true;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    std::io::Read::read_exact(&mut f, &mut magic).is_ok() && &magic == b"CDTB"
}

fn run_exec_cmd(args: &[String]) {
    let (perms, path_buf, script_args) = match parse_exec_args(args) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("{}", msg);
            process::exit(2);
        }
    };
    let path = path_buf.as_path();
    let (module, fid, ret_tag) = if is_cdtb_bundle(path) {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("Failed to read bundle '{}': {}", path.display(), e);
                process::exit(1);
            }
        };
        let (module, fid, ret_tag) = match decode_bundle(&bytes) {
            Ok(res) => res,
            Err(e) => {
                eprintln!("Bundle error: {}", e);
                process::exit(1);
            }
        };
        if let Err(e) = module.validate() {
            eprintln!("Validation error: {}", e);
            process::exit(1);
        }
        (module, fid, ret_tag)
    } else {
        let (program, checked) = match frontend::check_file(path) {
            Ok(res) => res,
            Err(e) => {
                print_check_error(path, &e);
                process::exit(1);
            }
        };
        let module = match compile_program(&program, &checked) {
            Ok(m) => {
                if let Err(e) = m.validate() {
                    eprintln!("Validation error: {}", e);
                    process::exit(1);
                }
                m
            }
            Err(e) => {
                eprintln!("Compile error: {}", e);
                process::exit(1);
            }
        };
        let Some(fid) = checked.func_by_name.get("main").copied() else {
            eprintln!("No 'main' function found");
            process::exit(1);
        };
        let sig = &checked.funcs[fid as usize];
        if !sig.params.is_empty() {
            eprintln!("'main' must take 0 parameters for CLI run");
            process::exit(1);
        }
        (module, fid, type_to_ret_tag(&sig.return_type))
    };
    let mut vm = Vm::with_permissions(perms);
    vm.script_args = Some(script_args);
    match vm.call(&module, fid, &[], &[]) {
        Ok(res) => print_exec_result(res, ret_tag),
        Err(e) => {
            eprintln!("Runtime error: {}", e);
            process::exit(1);
        }
    }
}

fn run_build_cmd(args: &[String]) {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                if i < args.len() {
                    output = Some(args[i].clone());
                } else {
                    eprintln!("Missing path after {}", args[i - 1]);
                    process::exit(2);
                }
            }
            arg if !arg.starts_with('-') && input.is_none() => {
                input = Some(arg.to_string());
            }
            other => {
                eprintln!("Usage: conduit build <file.cdt> [-o <output>] (unexpected '{}')", other);
                process::exit(2);
            }
        }
        i += 1;
    }

    let Some(in_str) = input else {
        eprintln!("Usage: conduit build <file.cdt> [-o <output>]");
        process::exit(2);
    };
    let in_path = Path::new(&in_str);
    let out_path: PathBuf = match output {
        Some(o) => PathBuf::from(o),
        None => {
            let stem = in_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("app");
            PathBuf::from(stem)
        }
    };
    let same_file = in_path == out_path
        || (in_path.canonicalize().ok().is_some()
            && in_path.canonicalize().ok() == out_path.canonicalize().ok());
    if same_file {
        eprintln!("Refusing to overwrite input source file '{}'", in_path.display());
        process::exit(2);
    }

    let (program, checked) = match frontend::check_file(in_path) {
        Ok(res) => res,
        Err(e) => {
            print_check_error(in_path, &e);
            process::exit(1);
        }
    };
    let Some(fid) = checked.func_by_name.get("main").copied() else {
        eprintln!("No 'main' function found");
        process::exit(1);
    };
    let sig = &checked.funcs[fid as usize];
    if !sig.params.is_empty() {
        eprintln!("'main' must take 0 parameters for conduit build");
        process::exit(1);
    }
    let ret_tag = type_to_ret_tag(&sig.return_type);

    let module = match compile_program(&program, &checked) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Compile error: {}", e);
            process::exit(1);
        }
    };
    if let Err(e) = module.validate() {
        eprintln!("Validation error: {}", e);
        process::exit(1);
    }
    let bundle = match encode_bundle(&module, fid, ret_tag) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Bundle error: {}", e);
            process::exit(1);
        }
    };
    let base_exe = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to locate conduit executable: {}", e);
            process::exit(1);
        }
    };
    if let Err(e) = write_standalone_binary(&base_exe, &out_path, &bundle) {
        eprintln!("Build error: {}", e);
        process::exit(1);
    }
    println!(
        "Built standalone binary '{}' ({} bytes bytecode)",
        out_path.display(),
        bundle.len()
    );
}

fn parse_cron_run_tail(args: &[String]) -> Result<(conduit::vm::Permissions, String, String), String> {
    let mut perms_builder = PermissionsBuilder::new();
    let mut positional: Vec<String> = Vec::new();
    for arg in args {
        if positional.is_empty() {
            if perms_builder.apply_flag(arg)? {
                continue;
            }
            if arg.starts_with('-') {
                return Err(format!(
                    "Unknown option '{}' in conduit cron run.\nUsage: conduit cron run [perm-flags...] <file.cdt> <job_name>",
                    arg
                ));
            }
        }
        positional.push(arg.clone());
    }
    if positional.len() != 2 {
        return Err("Usage: conduit cron run [perm-flags...] <file.cdt> <job_name>".to_string());
    }
    let job_name = positional.pop().unwrap();
    let file = positional.pop().unwrap();
    Ok((perms_builder.build(), file, job_name))
}

fn run_cron_cmd(args: &[String]) {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("Usage: conduit cron <list|print|run> [perm-flags...] <file.cdt> [job_name]");
        process::exit(2);
    };
    let (perms, file, job_name_opt) = if sub == "run" {
        match parse_cron_run_tail(&args[1..]) {
            Ok((perms, f, job_name)) => (perms, f, Some(job_name)),
            Err(msg) => {
                eprintln!("{}", msg);
                process::exit(2);
            }
        }
    } else {
        let Some(f) = args.get(1) else {
            eprintln!("Usage: conduit cron {} <file.cdt> [job_name]", sub);
            process::exit(2);
        };
        (conduit::vm::Permissions::allow_all(), f.clone(), args.get(2).cloned())
    };
    let (program, checked) = match frontend::check_file(Path::new(&file)) {
        Ok(res) => res,
        Err(e) => {
            print_check_error(Path::new(&file), &e);
            process::exit(1);
        }
    };
    let module = match compile_program(&program, &checked) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Compile error: {}", e);
            process::exit(1);
        }
    };
    match sub {
        "list" => {
            for sched in &module.schedules {
                println!("schedule {}:", sched.name);
                for job in &sched.jobs {
                    if let Some(expr) = &job.cron_expr {
                        println!("  {} -> every \"{}\"", job.name, expr);
                    } else if let Some(ms) = job.interval_ms {
                        println!("  {} -> interval {}ms", job.name, ms);
                    }
                }
            }
        }
        "print" => {
            let abs = std::fs::canonicalize(&file).unwrap_or_else(|_| PathBuf::from(&file));
            for sched in &module.schedules {
                for job in &sched.jobs {
                    if let Some(expr) = &job.cron_expr {
                        println!("{} conduit cron run {} {}", expr, abs.display(), job.name);
                    }
                }
            }
        }
        "run" => {
            let job_name = job_name_opt.expect("validated above");
            let Some(job) = module
                .schedules
                .iter()
                .flat_map(|s| s.jobs.iter())
                .find(|j| j.name == job_name)
            else {
                eprintln!("Unknown cron job '{}'", job_name);
                process::exit(1);
            };
            let mut vm = Vm::with_permissions(perms);
            match vm.call(&module, job.func_id, &[], &[]) {
                Ok(ExecResult::Obj(obj))
                    if conduit::native::validation::is_err_or_nil_obj(&module, &obj)
                        && !matches!(obj, conduit::vm::value::Obj::Empty) =>
                {
                    eprintln!("Job '{}' failed: {}", job_name, obj.format_obj());
                    process::exit(1);
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("{}", e);
                    process::exit(1);
                }
            }
        }
        other => {
            eprintln!("Unknown cron subcommand '{}'. Expected list, print, or run", other);
            process::exit(2);
        }
    }
}

fn run_routes_cmd(args: &[String]) {
    let mut file: Option<String> = None;
    let mut router: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--router" | "-r" => {
                i += 1;
                if i < args.len() {
                    router = Some(args[i].clone());
                } else {
                    eprintln!("Missing router name after {}", args[i - 1]);
                    process::exit(2);
                }
            }
            arg if !arg.starts_with('-') && file.is_none() => {
                file = Some(arg.to_string());
            }
            other => {
                eprintln!(
                    "Usage: conduit routes <file.cdt> [--router <name>] (unexpected '{}')",
                    other
                );
                process::exit(2);
            }
        }
        i += 1;
    }
    let Some(file_str) = file else {
        eprintln!("Usage: conduit routes <file.cdt> [--router <name>]");
        process::exit(2);
    };
    let path = Path::new(&file_str);
    let (_, checked) = match frontend::check_file(path) {
        Ok(res) => res,
        Err(e) => {
            print_check_error(path, &e);
            process::exit(1);
        }
    };
    match conduit::openapi::format_routes(&checked, router.as_deref()) {
        Ok(table) => println!("{}", table),
        Err(e) => {
            eprintln!("Routes error: {}", e);
            process::exit(1);
        }
    }
}

fn run_proto_cmd(args: &[String]) {
    let mut file: Option<String> = None;
    let mut output: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                if i < args.len() {
                    output = Some(args[i].clone());
                } else {
                    eprintln!("Missing output path after {}", args[i - 1]);
                    process::exit(2);
                }
            }
            "--out-dir" | "-d" => {
                i += 1;
                if i < args.len() {
                    out_dir = Some(args[i].clone());
                } else {
                    eprintln!("Missing directory path after {}", args[i - 1]);
                    process::exit(2);
                }
            }
            arg if !arg.starts_with('-') && file.is_none() => {
                file = Some(arg.to_string());
            }
            other => {
                eprintln!(
                    "Usage: conduit proto <file.cdt> [-o <file.proto> | --out-dir <dir>] (unexpected '{}')",
                    other
                );
                process::exit(2);
            }
        }
        i += 1;
    }
    if output.is_some() && out_dir.is_some() {
        eprintln!("Cannot specify both -o/--output and --out-dir");
        process::exit(2);
    }
    let Some(file_str) = file else {
        eprintln!("Usage: conduit proto <file.cdt> [-o <file.proto> | --out-dir <dir>]");
        process::exit(2);
    };
    let path = Path::new(&file_str);
    let (_, checked) = match frontend::check_file(path) {
        Ok(res) => res,
        Err(e) => {
            print_check_error(path, &e);
            process::exit(1);
        }
    };
    if checked.grpc_services.is_empty() {
        eprintln!("No 'service' declarations found in {}", path.display());
        process::exit(1);
    }
    let plans: Vec<conduit::proto::schema::GrpcServicePlan> = checked
        .grpc_services
        .iter()
        .map(|s| conduit::proto::schema::GrpcServicePlan {
            name: s.name.clone(),
            package: s.package.clone(),
            methods: s
                .methods
                .iter()
                .map(|m| conduit::proto::schema::GrpcMethodPlan {
                    name: m.name.clone(),
                    full_path: m.full_path.clone(),
                    func_id: 0,
                    mode: m.mode,
                    req_msg_id: m.req_msg_id,
                    resp_msg_id: m.resp_msg_id,
                    has_ctx: m.has_ctx,
                    req_type_name: m.req_type_name.clone(),
                    resp_type_name: m.resp_type_name.clone(),
                })
                .collect(),
            schema: s.schema.clone(),
            error_statuses: s.error_statuses.clone(),
        })
        .collect();
    let packages = conduit::proto::render::render_proto_packages(&plans);
    if let Some(dir_path) = out_dir {
        let dir = Path::new(&dir_path);
        if let Err(e) = std::fs::create_dir_all(dir) {
            eprintln!("Failed to create directory '{}': {}", dir.display(), e);
            process::exit(1);
        }
        // Dotted basenames generate inconsistent Python module paths. Validate
        // every target before writing, including on case-insensitive filesystems.
        let mut targets = std::collections::HashSet::new();
        let mut outputs = Vec::new();
        for (pkg, text) in &packages {
            let safe_pkg = if pkg.is_empty() { "service" } else { pkg.as_str() };
            if safe_pkg.contains(['/', '\\']) || safe_pkg.contains("..") {
                eprintln!("Invalid protobuf package name '{}' for output filename", safe_pkg);
                process::exit(1);
            }
            let filename = format!("{}.proto", safe_pkg.replace('.', "_"));
            if !targets.insert(filename.to_ascii_lowercase()) {
                eprintln!("Protobuf packages collide on output filename '{filename}'");
                process::exit(1);
            }
            outputs.push((dir.join(filename), text));
        }
        for (target, text) in outputs {
            if let Err(e) = std::fs::write(&target, text) {
                eprintln!("Failed to write '{}': {}", target.display(), e);
                process::exit(1);
            }
        }
    } else if let Some(out_path) = output {
        if packages.len() > 1 {
            eprintln!(
                "File '{}' declares {} protobuf packages; use `--out-dir <dir>` to write one .proto file per package.",
                path.display(),
                packages.len()
            );
            process::exit(2);
        }
        let proto_text = &packages[0].1;
        if let Err(e) = std::fs::write(&out_path, proto_text) {
            eprintln!("Failed to write '{}': {}", out_path, e);
            process::exit(1);
        }
    } else {
        let proto_text = conduit::proto::render::render_proto_files(&plans);
        print!("{}", proto_text);
    }
}

fn run_openapi_cmd(args: &[String]) {
    let mut file: Option<String> = None;
    let mut router: Option<String> = None;
    let mut title: Option<String> = None;
    let mut version: Option<String> = None;
    let mut server: Option<String> = None;
    let mut output: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--router" | "-r" => {
                i += 1;
                if i < args.len() {
                    router = Some(args[i].clone());
                } else {
                    eprintln!("Missing router name after {}", args[i - 1]);
                    process::exit(2);
                }
            }
            "--title" => {
                i += 1;
                if i < args.len() {
                    title = Some(args[i].clone());
                } else {
                    eprintln!("Missing title after --title");
                    process::exit(2);
                }
            }
            "--version" => {
                i += 1;
                if i < args.len() {
                    version = Some(args[i].clone());
                } else {
                    eprintln!("Missing version after --version");
                    process::exit(2);
                }
            }
            "--server" | "-s" => {
                i += 1;
                if i < args.len() {
                    server = Some(args[i].clone());
                } else {
                    eprintln!("Missing URL after {}", args[i - 1]);
                    process::exit(2);
                }
            }
            "-o" | "--output" => {
                i += 1;
                if i < args.len() {
                    output = Some(args[i].clone());
                } else {
                    eprintln!("Missing output path after {}", args[i - 1]);
                    process::exit(2);
                }
            }
            arg if !arg.starts_with('-') && file.is_none() => {
                file = Some(arg.to_string());
            }
            other => {
                eprintln!(
                    "Usage: conduit openapi <file.cdt> [--router <name>] [--title <str>] [--version <str>] [--server <url>] [-o <file>] (unexpected '{}')",
                    other
                );
                process::exit(2);
            }
        }
        i += 1;
    }

    let Some(file_str) = file else {
        eprintln!(
            "Usage: conduit openapi <file.cdt> [--router <name>] [--title <str>] [--version <str>] [--server <url>] [-o <file>]"
        );
        process::exit(2);
    };
    let path = Path::new(&file_str);
    let (program, checked) = match frontend::check_file(path) {
        Ok(res) => res,
        Err(e) => {
            print_check_error(path, &e);
            process::exit(1);
        }
    };

    let resolved_title = title.unwrap_or_else(|| {
        if let Some(r) = &router {
            r.clone()
        } else if checked.http_router_plans.len() == 1 {
            conduit::openapi::clean_symbol_name(&checked.http_router_plans[0].0).to_string()
        } else {
            path.file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("Conduit API")
                .to_string()
        }
    });
    let resolved_version = version.as_deref().unwrap_or("0.1.0");

    let spec = match conduit::openapi::generate_openapi_json(
        &program,
        &checked,
        &resolved_title,
        resolved_version,
        router.as_deref(),
        server.as_deref(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("OpenAPI error: {}", e);
            process::exit(1);
        }
    };

    if let Some(out_file) = output {
        if let Err(e) = std::fs::write(&out_file, format!("{}\n", spec)) {
            eprintln!("Failed to write '{}': {}", out_file, e);
            process::exit(1);
        }
    } else {
        println!("{}", spec);
    }
}

fn run_env_cmd(args: &[String]) {
    if args.first().map(|s| s.as_str()) != Some("example") {
        eprintln!("Usage: conduit env example <file.cdt> [-o <file>]");
        process::exit(2);
    }
    let mut file: Option<String> = None;
    let mut output: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                if i < args.len() {
                    output = Some(args[i].clone());
                } else {
                    eprintln!("Missing path after {}", args[i - 1]);
                    process::exit(2);
                }
            }
            arg if !arg.starts_with('-') && file.is_none() => {
                file = Some(arg.to_string());
            }
            other => {
                eprintln!("Usage: conduit env example <file.cdt> [-o <file>] (unexpected '{}')", other);
                process::exit(2);
            }
        }
        i += 1;
    }

    let Some(file_str) = file else {
        eprintln!("Usage: conduit env example <file.cdt> [-o <file>]");
        process::exit(2);
    };
    let path = Path::new(&file_str);
    let (_program, checked) = match frontend::check_file(path) {
        Ok(res) => res,
        Err(e) => {
            print_check_error(path, &e);
            process::exit(1);
        }
    };
    let content = match conduit::native::env::generate_env_example(&checked) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Env example error: {}", e);
            process::exit(1);
        }
    };
    if let Some(out_file) = output {
        if let Err(e) = std::fs::write(&out_file, format!("{}\n", content)) {
            eprintln!("Failed to write '{}': {}", out_file, e);
            process::exit(1);
        }
    } else {
        println!("{}", content);
    }
}

fn run_init_cmd(args: &[String]) {
    let mut dir: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                i += 1;
                if i < args.len() {
                    name = Some(args[i].clone());
                } else {
                    eprintln!("Missing value after --name");
                    process::exit(2);
                }
            }
            arg if !arg.starts_with('-') && dir.is_none() => {
                dir = Some(PathBuf::from(arg));
            }
            other => {
                eprintln!("Usage: conduit init [dir] [--name <pkg>] (unexpected '{}')", other);
                process::exit(2);
            }
        }
        i += 1;
    }
    let target_dir = dir.unwrap_or_else(|| PathBuf::from("."));
    if !target_dir.exists()
        && let Err(e) = std::fs::create_dir_all(&target_dir)
    {
        eprintln!("Failed to create '{}': {}", target_dir.display(), e);
        process::exit(1);
    }
    if let Err(e) = conduit::pkg::cmd_init(&target_dir, name.as_deref()) {
        eprintln!("Package init error: {}", e);
        process::exit(1);
    }
    println!("Initialized Conduit package in {}", target_dir.display());
}

fn run_new_cmd(args: &[String]) {
    if args.len() != 1 || args[0].starts_with('-') {
        eprintln!("Usage: conduit new <name>");
        process::exit(2);
    }
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match conduit::pkg::cmd_new(&args[0], &cwd) {
        Ok(dir) => println!("Created Conduit package '{}'", dir.display()),
        Err(e) => {
            eprintln!("Package creation error: {}", e);
            process::exit(1);
        }
    }
}

fn run_add_cmd(args: &[String]) {
    if args.is_empty() {
        eprintln!("Usage: conduit add <pkg> <--path <dir> | --git <url> [--rev <r> | --tag <t>]>");
        process::exit(2);
    }
    let mut pkg_name: Option<String> = None;
    let mut path: Option<String> = None;
    let mut git: Option<String> = None;
    let mut rev: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" => {
                i += 1;
                if i < args.len() {
                    path = Some(args[i].clone());
                } else {
                    eprintln!("Missing value after --path");
                    process::exit(2);
                }
            }
            "--git" => {
                i += 1;
                if i < args.len() {
                    git = Some(args[i].clone());
                } else {
                    eprintln!("Missing value after --git");
                    process::exit(2);
                }
            }
            "--rev" => {
                i += 1;
                if i < args.len() {
                    rev = Some(args[i].clone());
                } else {
                    eprintln!("Missing value after --rev");
                    process::exit(2);
                }
            }
            "--tag" => {
                i += 1;
                if i < args.len() {
                    tag = Some(args[i].clone());
                } else {
                    eprintln!("Missing value after --tag");
                    process::exit(2);
                }
            }
            arg if !arg.starts_with('-') && pkg_name.is_none() => {
                pkg_name = Some(arg.to_string());
            }
            other => {
                eprintln!(
                    "Usage: conduit add <pkg> <--path <dir> | --git <url> [--rev <r> | --tag <t>]> (unexpected '{}')",
                    other
                );
                process::exit(2);
            }
        }
        i += 1;
    }
    let Some(pkg) = pkg_name else {
        eprintln!("Usage: conduit add <pkg> <--path <dir> | --git <url> [--rev <r> | --tag <t>]>");
        process::exit(2);
    };
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if let Err(e) = conduit::pkg::cmd_add(
        &cwd,
        &pkg,
        path.as_deref(),
        git.as_deref(),
        rev.as_deref(),
        tag.as_deref(),
    ) {
        eprintln!("Package add error: {}", e);
        process::exit(1);
    }
    println!("Added dependency '{}' and updated conduit.lock", pkg);
}

fn run_update_cmd(args: &[String]) {
    if !args.is_empty() {
        eprintln!("Usage: conduit update");
        process::exit(2);
    }
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match conduit::pkg::cmd_update(&cwd) {
        Ok(lock) => println!(
            "Updated conduit.lock ({} dependency package(s))",
            lock.packages.len()
        ),
        Err(e) => {
            eprintln!("Package update error: {}", e);
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_exec_args_keeps_script_flags_after_file_and_rejects_unknown_cli_flags() {
        let bare = ["app.cdt", "--port", "8080"].map(str::to_string);
        let (perms, file, extra) = parse_exec_args(&bare).unwrap();
        assert_eq!(file, PathBuf::from("app.cdt"));
        assert_eq!(extra, vec!["--port", "8080"]);
        assert_eq!(perms, conduit::vm::Permissions::allow_all());

        let scoped = [
            "--allow-net=127.0.0.1:8080",
            "--deny-env=SECRET",
            "app.cdtb",
            "--",
            "--verbose",
        ]
        .map(str::to_string);
        let (perms, file, extra) = parse_exec_args(&scoped).unwrap();
        assert_eq!(file, PathBuf::from("app.cdtb"));
        assert_eq!(extra, vec!["--verbose"]);
        assert!(perms.check_net("127.0.0.1", 8080).is_ok());
        assert!(perms.check_env("SECRET").is_err());

        let unknown = ["--bogus-flag", "app.cdt"].map(str::to_string);
        assert!(parse_exec_args(&unknown).is_err());
    }

    #[test]
    fn parse_cron_run_tail_parses_permissions_and_positionals() {
        let args = ["--sandbox", "--allow-read=.", "jobs.cdt", "nightly"].map(str::to_string);
        let (perms, file, job) = parse_cron_run_tail(&args).unwrap();
        assert_eq!(file, "jobs.cdt");
        assert_eq!(job, "nightly");
        assert!(perms.check_read(".").is_ok());
        assert!(perms.check_write("out.txt").is_err());

        let unknown = ["--bogus", "jobs.cdt", "nightly"].map(str::to_string);
        assert!(parse_cron_run_tail(&unknown).is_err());
    }
}
