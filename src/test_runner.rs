use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use conduit::frontend;
use conduit::frontend::ast::ItemKind;
use conduit::ir::Module;
use conduit::vm::{CoverageCollector, Vm};

#[derive(Default)]
struct FileCovStats {
    total_lines: BTreeSet<u32>,
    hit_lines: BTreeSet<u32>,
    total_funcs: BTreeSet<String>,
    hit_funcs: BTreeSet<String>,
}

#[derive(Default)]
struct CoverageReport {
    files: BTreeMap<String, FileCovStats>,
}

impl CoverageReport {
    fn register_module(&mut self, module: &Module) {
        for &(fidx, line) in &module.coverage_lines {
            if let Some(fname) = module.coverage_files.get(fidx as usize) {
                self.files
                    .entry(fname.clone())
                    .or_default()
                    .total_lines
                    .insert(line);
            }
        }
        for (_, fidx, func_name) in &module.coverage_funcs {
            if let Some(fname) = module.coverage_files.get(*fidx as usize) {
                self.files
                    .entry(fname.clone())
                    .or_default()
                    .total_funcs
                    .insert(func_name.clone());
            }
        }
    }

    fn merge(&mut self, module: &Module, col: CoverageCollector) {
        self.register_module(module);
        for (fidx, line) in col.hit_lines {
            if let Some(fname) = module.coverage_files.get(fidx as usize) {
                self.files
                    .entry(fname.clone())
                    .or_default()
                    .hit_lines
                    .insert(line);
            }
        }
        for (fid, fidx, func_name) in &module.coverage_funcs {
            if col.hit_funcs.contains(fid)
                && let Some(fname) = module.coverage_files.get(*fidx as usize)
            {
                self.files
                    .entry(fname.clone())
                    .or_default()
                    .hit_funcs
                    .insert(func_name.clone());
            }
        }
    }

    fn print_summary(&self) {
        println!("\nCoverage summary:");
        let mut tot_lines = 0usize;
        let mut hit_lines = 0usize;
        let mut tot_funcs = 0usize;
        let mut hit_funcs = 0usize;
        for (file, st) in &self.files {
            let tl = st.total_lines.len();
            let hl = st.hit_lines.len();
            let tf = st.total_funcs.len();
            let hf = st.hit_funcs.len();
            tot_lines += tl;
            hit_lines += hl;
            tot_funcs += tf;
            hit_funcs += hf;
            let lp = if tl == 0 {
                100.0
            } else {
                (hl as f64 / tl as f64) * 100.0
            };
            let fp = if tf == 0 {
                100.0
            } else {
                (hf as f64 / tf as f64) * 100.0
            };
            println!(
                "  {}  lines: {}/{} ({:.1}%)  funcs: {}/{} ({:.1}%)",
                file, hl, tl, lp, hf, tf, fp
            );
        }
        let tlp = if tot_lines == 0 {
            100.0
        } else {
            (hit_lines as f64 / tot_lines as f64) * 100.0
        };
        let tfp = if tot_funcs == 0 {
            100.0
        } else {
            (hit_funcs as f64 / tot_funcs as f64) * 100.0
        };
        println!(
            "  TOTAL  lines: {}/{} ({:.1}%)  funcs: {}/{} ({:.1}%)",
            hit_lines, tot_lines, tlp, hit_funcs, tot_funcs, tfp
        );
    }
}

pub fn run_test_cmd(args: &[String]) {
    let mut target: Option<String> = None;
    let mut filter: Option<String> = None;
    let mut fail_fast = false;
    let mut coverage = false;
    let mut perms_builder = conduit::vm::PermissionsBuilder::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--filter" | "-f" => {
                i += 1;
                if i < args.len() {
                    filter = Some(args[i].clone());
                } else {
                    eprintln!("Missing pattern after --filter");
                    process::exit(2);
                }
            }
            "--fail-fast" => fail_fast = true,
            "--coverage" => coverage = true,
            arg => match perms_builder.apply_flag(arg) {
                Ok(true) => {}
                Ok(false) => {
                    if !arg.starts_with('-') && target.is_none() {
                        target = Some(arg.to_string());
                    } else {
                        eprintln!(
                            "Usage: conduit test [file_or_dir] [perm-flags...] [--filter <pat>] [--fail-fast] [--coverage] (unexpected '{}')",
                            arg
                        );
                        process::exit(2);
                    }
                }
                Err(e) => {
                    eprintln!("Permission flag error: {}", e);
                    process::exit(2);
                }
            },
        }
        i += 1;
    }

    let perms = perms_builder.build();

    let target_path = PathBuf::from(target.as_deref().unwrap_or("."));
    let files = match discover_test_files(&target_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Test discovery error: {}", e);
            process::exit(2);
        }
    };

    if files.is_empty() {
        println!("No .cdt test files found in '{}'.", target_path.display());
        println!("test result: ok. 0 passed; 0 failed; 0 filtered out (0.00 ms)");
        return;
    }

    let total_start = Instant::now();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut filtered_out = 0usize;
    let mut cov_report = CoverageReport::default();

    'files: for file in &files {
        println!("running {}", file.display());
        let module = match frontend::compile_file_with_coverage(file, coverage) {
            Ok(m) => m,
            Err(e) => {
                println!("  FAIL  {} (compile error)", file.display());
                let rendered = conduit::diagnostics::render_diagnostics(
                    &e,
                    Some(file),
                    std::io::stdout().is_terminal(),
                );
                for line in rendered.lines() {
                    println!("        {}", line);
                }
                failed += 1;
                if fail_fast {
                    break;
                }
                continue;
            }
        };
        if coverage {
            cov_report.register_module(&module);
        }

        for spec in &module.tests {
            if let Some(pat) = filter.as_deref()
                && !spec.name.contains(pat)
            {
                filtered_out += 1;
                continue;
            }
            let t0 = Instant::now();
            let mut vm = Vm::with_permissions(perms.clone());
            if coverage {
                vm.enable_coverage();
            }
            let mut before_err: Option<String> = None;
            for &bh_fid in &module.test_before_each {
                if let Err(e) = vm.call(&module, bh_fid, &[], &[]) {
                    before_err = Some(format!("before_each hook error: {}", e));
                    break;
                }
            }
            let test_res = if let Some(be) = before_err {
                Err(be)
            } else {
                vm.call(&module, spec.func_id, &[], &[])
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            };
            let mut after_err: Option<String> = None;
            for &ah_fid in &module.test_after_each {
                if let Err(e) = vm.call(&module, ah_fid, &[], &[])
                    && after_err.is_none()
                {
                    after_err = Some(format!("after_each hook error: {}", e));
                }
            }
            if let Some(col) = vm.take_coverage() {
                cov_report.merge(&module, col);
            }
            let final_res = match (test_res, after_err) {
                (Ok(()), None) => Ok(()),
                (Ok(()), Some(ae)) => Err(ae),
                (Err(te), None) => Err(te),
                (Err(te), Some(ae)) => Err(format!("{}\n{}", te, ae)),
            };
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            match final_res {
                Ok(()) => {
                    println!("  PASS  {} ({:.2} ms)", spec.name, ms);
                    passed += 1;
                }
                Err(e) => {
                    println!("  FAIL  {} ({:.2} ms)", spec.name, ms);
                    for line in e.lines() {
                        println!("        {}", line);
                    }
                    failed += 1;
                    if fail_fast {
                        break 'files;
                    }
                }
            }
        }
    }

    let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;
    let status = if failed == 0 { "ok" } else { "FAILED" };
    println!(
        "\ntest result: {}. {} passed; {} failed; {} filtered out ({:.2} ms)",
        status, passed, failed, filtered_out, total_ms
    );
    if coverage {
        cov_report.print_summary();
    }
    if failed > 0 {
        process::exit(1);
    }
}

fn discover_test_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if !path.exists() {
        return Err(format!("Path does not exist: '{}'", path.display()));
    }
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }

    let mut candidates = Vec::new();
    collect_cdt_recursive(path, &mut candidates)?;
    candidates.sort();

    let mut selected = Vec::new();
    for file in candidates {
        let name = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let is_named_test = name.ends_with("_test.cdt") || name.starts_with("test_");
        let Ok(src) = fs::read_to_string(&file) else {
            if is_named_test {
                selected.push(file);
            }
            continue;
        };
        match frontend::parse_source(&src) {
            Ok(prog) => {
                if prog
                    .items
                    .iter()
                    .any(|it| matches!(it.kind, ItemKind::Test { .. }))
                {
                    selected.push(file);
                }
            }
            Err(_) if is_named_test => selected.push(file),
            Err(_) => {}
        }
    }
    Ok(selected)
}

fn collect_cdt_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory '{}': {}", dir.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Directory entry error: {}", e))?;
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.starts_with('.')
                || matches!(name, "target" | "node_modules" | "dist" | "book")
            {
                continue;
            }
            collect_cdt_recursive(&p, out)?;
        } else if p.extension().and_then(|e| e.to_str()) == Some("cdt") {
            out.push(p);
        }
    }
    Ok(())
}
