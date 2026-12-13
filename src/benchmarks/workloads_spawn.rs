use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::benchmarks::workloads_grpc::{
    BenchStat, print_machine_header, print_stat, print_stat_header, summarize_samples,
};
use crate::frontend::compile_source;
use crate::native::chan::open_channel_arc;
use crate::vm::value::Obj;
use crate::vm::{CancelToken, SpawnTracker, Vm};

fn bench_spawn_roundtrip() -> Result<BenchStat, String> {
    let mod_src = r#"
import * as chan from "cdt.chan"
export func spawn_once() -> Int {
    ch := chan.open<Int>(1)
    spawn {
        _ok := ch.send(1)
    }
    switch ch.recv() {
        case Int(v): return v
        case Nil: return 0
    }
}
"#;
    let module = compile_source(mod_src)?;
    let fid = module.func_id("spawn_once").ok_or("missing spawn_once")?;
    let mut vm = Vm::new();
    // Warmup
    for _ in 0..10 {
        let _ = vm.call(&module, fid, &[], &[]).map_err(|e| e.message)?;
    }

    let iters = 400usize;
    let mut samples = Vec::with_capacity(iters);
    let t_wall = Instant::now();
    for _ in 0..iters {
        let t0 = Instant::now();
        let res = vm
            .call_scalar(&module, fid, &[], &[])
            .map_err(|e| e.message)?;
        if res != 1 {
            return Err(format!("unexpected spawn_once result {res}"));
        }
        samples.push(t0.elapsed().as_nanos() as f64);
    }
    Ok(summarize_samples(
        "spawn_vm_task_roundtrip",
        samples,
        t_wall.elapsed(),
        0,
    ))
}

fn bench_spawn_1k_bounded() -> BenchStat {
    let tracker = Arc::new(SpawnTracker::with_max_tasks(64));
    let total = 1000usize;
    let mut samples = Vec::with_capacity(total);
    let t_wall = Instant::now();
    for chunk_start in (0..total).step_by(64) {
        let chunk_end = (chunk_start + 64).min(total);
        for _ in chunk_start..chunk_end {
            let t0 = Instant::now();
            tracker
                .spawn_task("bench-batch", |_| {})
                .expect("reserve within 64 limit");
            samples.push(t0.elapsed().as_nanos() as f64);
        }
        let rem = tracker.wait_idle(Duration::from_secs(5));
        assert_eq!(rem, 0);
    }
    summarize_samples("spawn_tracker_1k_bounded64", samples, t_wall.elapsed(), 0)
}

fn bench_channel_throughput(payload_bytes: usize, label: &str) -> BenchStat {
    let ch = open_channel_arc(1024);
    let total = if payload_bytes <= 64 {
        100_000usize
    } else {
        40_000
    };
    let msg = Obj::str("x".repeat(payload_bytes));
    let ch_prod = Arc::clone(&ch);
    let prod_msg = msg.clone();
    let t_wall = Instant::now();
    let prod = std::thread::spawn(move || {
        for _ in 0..total {
            assert!(ch_prod.send(prod_msg.clone()));
        }
        ch_prod.close();
    });

    let mut samples = Vec::with_capacity(total);
    loop {
        let t0 = Instant::now();
        match ch.recv() {
            Some(v) => {
                std::hint::black_box(v);
                samples.push(t0.elapsed().as_nanos() as f64);
            }
            None => break,
        }
    }
    prod.join().unwrap();
    assert_eq!(samples.len(), total);
    summarize_samples(
        format!("chan_throughput_{label}"),
        samples,
        t_wall.elapsed(),
        payload_bytes,
    )
}

fn bench_cancel_latency_sleep() -> BenchStat {
    let rounds = 100usize;
    let mut samples = Vec::with_capacity(rounds);
    let t_wall = Instant::now();
    for _ in 0..rounds {
        let tok = CancelToken::new();
        let tok_bg = tok.clone();
        let started = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let started_bg = Arc::clone(&started);
        let h = std::thread::spawn(move || {
            {
                let (m, cv) = &*started_bg;
                *m.lock().unwrap() = true;
                cv.notify_one();
            }
            tok_bg.sleep_interruptible(Duration::from_secs(10))
        });
        {
            let (m, cv) = &*started;
            let mut g = m.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
        }
        std::thread::sleep(Duration::from_micros(200));
        let t0 = Instant::now();
        tok.cancel();
        let interrupted = h.join().unwrap();
        let dt = t0.elapsed().as_nanos() as f64;
        assert!(interrupted);
        samples.push(dt);
    }
    summarize_samples("cancel_latency_sleep", samples, t_wall.elapsed(), 0)
}

fn bench_cancel_latency_chan_recv() -> BenchStat {
    let rounds = 100usize;
    let mut samples = Vec::with_capacity(rounds);
    let t_wall = Instant::now();
    for _ in 0..rounds {
        let ch = open_channel_arc(1);
        let tok = CancelToken::new();
        let ch_bg = Arc::clone(&ch);
        let tok_bg = tok.clone();
        let h = std::thread::spawn(move || ch_bg.recv_with_cancel(None, None, &tok_bg, None));
        std::thread::sleep(Duration::from_micros(250));
        let t0 = Instant::now();
        tok.cancel();
        let res = h.join().unwrap();
        let dt = t0.elapsed().as_nanos() as f64;
        assert!(matches!(
            res,
            crate::native::chan::ChanRecvOutcome::Cancelled(_)
        ));
        samples.push(dt);
    }
    summarize_samples("cancel_latency_chan_recv", samples, t_wall.elapsed(), 0)
}

pub(crate) fn run_spawn_benchmarks(filter: &str) -> Result<bool, String> {
    print_machine_header(filter);
    print_stat_header();
    print_stat(&bench_spawn_roundtrip()?);
    print_stat(&bench_spawn_1k_bounded());
    print_stat(&bench_channel_throughput(64, "64b"));
    print_stat(&bench_channel_throughput(1024, "1kib"));
    print_stat(&bench_cancel_latency_sleep());
    print_stat(&bench_cancel_latency_chan_recv());
    Ok(true)
}
