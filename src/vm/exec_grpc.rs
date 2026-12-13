use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::ir::Module;
use crate::native::chan::{
    ChanTryRecv, ChannelState, extract_chan, make_chan_handle, open_channel_arc,
};
use crate::native::crypto::PasswordHashGate;
use crate::native::grpc::{
    CANCELLED, DEADLINE_EXCEEDED, DEFAULT_MAX_MESSAGE_SIZE, GrpcDispatchReject, GrpcStatus,
    INTERNAL, INVALID_ARGUMENT, MessageReader, RESOURCE_EXHAUSTED, UNAVAILABLE, UNIMPLEMENTED,
    code_for_http, frame_message, send_initial_headers, send_trailers, send_trailers_only,
    send_unary_ok_payload, validate_grpc_request,
};
use crate::native::http::{HttpClientState, RouterState};
use crate::native::http2::{
    BodyEvent, H2Body, H2Call, H2CallHandler, H2Config, H2ConnectionTracker, H2Response,
    PREFACE, serve_connection,
};
use crate::native::validation::is_err_or_nil_obj;
use crate::proto::codec::{decode_obj, encode_obj};
use crate::proto::schema::{
    GrpcMethodPlan, GrpcServicePlan, ProtoFieldType, ProtoMessage, ProtoScalarKind, RpcMode,
};
use crate::vm::exec_cold::err_msg;
use crate::vm::exec_http::{
    IpConnLimiter, SIGNAL_STOP, install_signal_handlers, is_fatal_accept_error,
    send_503_nonblocking, wake_socket_addr,
};
use crate::vm::exec_union::{format_try_error, unbox_scalar_val};
use crate::vm::value::{FxBuildHasher, Obj, SCHEMA_VALIDATION_ERROR};
use crate::vm::{
    CancelToken, DbPoolSlot, ExecResult, Permissions, RuntimeError, SpawnTracker, Vm,
};

pub const GRPC_CTX_METADATA: u8 = 0;
pub const GRPC_CTX_DEADLINE_MS: u8 = 1;
pub const GRPC_CTX_CANCELLED: u8 = 2;
pub const GRPC_CTX_PEER: u8 = 3;

const DEFAULT_MAX_STREAMS_PER_CONN: usize = 64;

/// Per-call immutable gRPC context passed to handlers as `ctx: grpc.Context`.
#[derive(Debug, Clone)]
pub struct GrpcContextData {
    pub metadata: HashMap<String, String>,
    pub deadline: Option<Instant>,
    pub(crate) cancel: CancelToken,
    pub peer: String,
    pub(crate) h2_reset: Option<Arc<AtomicBool>>,
}

impl GrpcContextData {
    pub fn metadata_value(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.metadata.get(&lower).map(String::as_str)
    }

    pub fn deadline_ms(&self) -> Option<i64> {
        let dl = self.deadline?;
        let now = Instant::now();
        let ms = if dl <= now {
            0
        } else {
            dl.duration_since(now).as_millis().min(i64::MAX as u128) as i64
        };
        Some(ms)
    }

    pub fn is_cancelled(&self) -> bool {
        if self.cancel.is_cancelled() {
            return true;
        }
        if self
            .h2_reset
            .as_ref()
            .is_some_and(|r| r.load(Ordering::Acquire))
        {
            self.cancel.cancel();
            return true;
        }
        if self.deadline.is_some_and(|dl| Instant::now() >= dl) {
            self.cancel.cancel();
            return true;
        }
        false
    }
}

impl Vm {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_grpc_op(
        &mut self,
        s_base: usize,
        o_base: usize,
        aux: u8,
        a: u16,
        b: u16,
        c: u16,
    ) -> Result<(), RuntimeError> {
        let Obj::GrpcContext(ctx) = self.objs[o_base + b as usize].resolved() else {
            return Err(err_msg("Expected grpc.Context"));
        };
        let ctx = Arc::clone(ctx);
        match aux {
            GRPC_CTX_METADATA => {
                let name = self.sys_str(o_base, c, "grpc.Context.metadata()")?;
                self.objs[o_base + a as usize] = match ctx.metadata_value(name.as_str()) {
                    Some(v) => Obj::str(v),
                    None => Obj::Empty,
                };
            }
            GRPC_CTX_DEADLINE_MS => {
                self.objs[o_base + a as usize] = match ctx.deadline_ms() {
                    Some(ms) => Obj::boxed_int(ms),
                    None => Obj::Empty,
                };
            }
            GRPC_CTX_CANCELLED => {
                let cancelled = ctx.is_cancelled() || self.host.cancel_token.is_cancelled();
                self.scalars[s_base + a as usize] = u64::from(cancelled);
            }
            GRPC_CTX_PEER => {
                self.objs[o_base + a as usize] = Obj::str(ctx.peer.as_str());
            }
            _ => return Err(err_msg(&format!("Unknown cdt.grpc op {}", aux))),
        }
        Ok(())
    }
}

pub(crate) const MIN_GRPC_MESSAGE_BYTES: usize = 128;
pub(crate) const MAX_GRPC_MESSAGE_BYTES: usize = 67_108_864;

#[derive(Debug, Clone)]
pub(crate) struct GrpcRuntimeConfig {
    pub grpc_workers: usize,
    pub max_h2_connections: usize,
    pub max_concurrent_rpcs: usize,
    pub max_streams_per_connection: usize,
    pub max_conns_per_ip: usize,
    pub max_message_bytes: usize,
    pub stop_grace: Duration,
}

impl GrpcRuntimeConfig {
    pub(crate) fn resolve(permissions: &Permissions, stop_grace: Duration) -> Self {
        Self::resolve_with_env(stop_grace, |name| {
            if permissions.is_env_allowed(name) {
                std::env::var(name).ok()
            } else {
                None
            }
        })
    }

    pub(crate) fn resolve_with_env<F: Fn(&str) -> Option<String>>(
        stop_grace: Duration,
        get_env: F,
    ) -> Self {
        let env_usize = |name: &str| -> Option<usize> {
            let raw = get_env(name)?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            match trimmed.parse::<usize>() {
                Ok(v) => Some(v),
                Err(_) => {
                    crate::native::log::emit_log(
                        crate::native::log::LOG_WARN,
                        &format!("Invalid {}='{}'; using default", name, trimmed),
                    );
                    None
                }
            }
        };
        let default_workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 16))
            .unwrap_or(8);
        let grpc_workers = env_usize("CONDUIT_GRPC_WORKERS")
            .unwrap_or(default_workers)
            .clamp(1, 256);
        let max_h2_connections = env_usize("CONDUIT_GRPC_MAX_CONNS")
            .unwrap_or(grpc_workers * 128)
            .clamp(1, 65_536);
        let max_concurrent_rpcs = env_usize("CONDUIT_GRPC_MAX_CONCURRENT_RPCS")
            .unwrap_or(grpc_workers * 64)
            .clamp(1, 65_536);
        let max_conns_per_ip = env_usize("CONDUIT_GRPC_MAX_CONNS_PER_IP")
            .or_else(|| env_usize("CONDUIT_HTTP_MAX_CONNS_PER_IP"))
            .unwrap_or_else(|| (grpc_workers / 2).max(4));
        let max_message_bytes = env_usize("CONDUIT_GRPC_MAX_MESSAGE_BYTES")
            .map(|v| {
                if !(MIN_GRPC_MESSAGE_BYTES..=MAX_GRPC_MESSAGE_BYTES).contains(&v) {
                    let clamped = v.clamp(MIN_GRPC_MESSAGE_BYTES, MAX_GRPC_MESSAGE_BYTES);
                    crate::native::log::emit_log(
                        crate::native::log::LOG_WARN,
                        &format!(
                            "CONDUIT_GRPC_MAX_MESSAGE_BYTES={} out of range ({}..={}); clamped to {}",
                            v, MIN_GRPC_MESSAGE_BYTES, MAX_GRPC_MESSAGE_BYTES, clamped
                        ),
                    );
                    clamped
                } else {
                    v
                }
            })
            .unwrap_or(DEFAULT_MAX_MESSAGE_SIZE);
        Self {
            grpc_workers,
            max_h2_connections,
            max_concurrent_rpcs,
            max_streams_per_connection: DEFAULT_MAX_STREAMS_PER_CONN,
            max_conns_per_ip,
            max_message_bytes,
            stop_grace,
        }
    }
}

#[derive(Clone)]
pub(crate) struct GrpcVmTemplate {
    pub module: Arc<Module>,
    pub routers: Vec<RouterState>,
    pub http_clients: Vec<HttpClientState>,
    pub db_pools: Vec<DbPoolSlot>,
    pub db_pool_free: Vec<usize>,
    pub spawn_tracker: Arc<SpawnTracker>,
    pub script_args: Option<Vec<String>>,
    pub permissions: Arc<Permissions>,
    pub password_hash_gate: Option<Arc<PasswordHashGate>>,
}

impl GrpcVmTemplate {
    pub(crate) fn from_vm(vm: &Vm, module: &Module) -> Self {
        let mod_arc = vm
            .host
            .shared_module
            .clone()
            .unwrap_or_else(|| Arc::new(module.clone()));
        Self {
            module: mod_arc,
            routers: vm.host.routers.clone(),
            http_clients: vm.host.http_clients.clone(),
            db_pools: vm.host.db_pools.clone(),
            db_pool_free: vm.host.db_pool_free.clone(),
            spawn_tracker: Arc::clone(&vm.host.spawn_tracker),
            script_args: vm.script_args.clone(),
            permissions: Arc::clone(&vm.host.permissions),
            password_hash_gate: vm.host.password_hash_gate.clone(),
        }
    }

    fn build_vm(&self, cancel: CancelToken) -> Vm {
        let mut child_vm = Vm::new();
        child_vm.script_args = self.script_args.clone();
        child_vm.host.routers = self.routers.clone();
        child_vm.host.http_clients = self.http_clients.clone();
        child_vm.host.db_pools = self.db_pools.clone();
        child_vm.host.db_pool_free = self.db_pool_free.clone();
        child_vm.host.spawn_tracker = Arc::clone(&self.spawn_tracker);
        child_vm.host.cancel_token = cancel;
        child_vm.host.shared_module = Some(Arc::clone(&self.module));
        child_vm.host.permissions = Arc::clone(&self.permissions);
        child_vm.host.password_hash_gate = self.password_hash_gate.clone();
        child_vm
    }
}

struct SemaphoreCounter {
    count: AtomicUsize,
    limit: usize,
}

impl SemaphoreCounter {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            count: AtomicUsize::new(0),
            limit,
        })
    }

    fn try_acquire(self: &Arc<Self>) -> Option<SemaphorePermit> {
        loop {
            let cur = self.count.load(Ordering::Acquire);
            if cur >= self.limit {
                return None;
            }
            if self
                .count
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(SemaphorePermit {
                    counter: Arc::clone(self),
                });
            }
        }
    }
}

struct SemaphorePermit {
    counter: Arc<SemaphoreCounter>,
}

impl Drop for SemaphorePermit {
    fn drop(&mut self) {
        self.counter.count.fetch_sub(1, Ordering::AcqRel);
    }
}

struct GrpcWorkItem {
    call: H2Call,
    received_at: Instant,
    _rpc_permit: SemaphorePermit,
}

struct WorkerExitGuard {
    active: Arc<(Mutex<usize>, Condvar)>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let (lock, cv) = &*self.active;
        let mut count = lock.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
        if *count == 0 {
            cv.notify_all();
        }
    }
}

pub(crate) struct GrpcServerState {
    template: GrpcVmTemplate,
    services: Vec<GrpcServicePlan>,
    method_table: HashMap<String, (usize, usize), FxBuildHasher>,
    config: GrpcRuntimeConfig,
    h2_permits: Arc<SemaphoreCounter>,
    rpc_permits: Arc<SemaphoreCounter>,
    tracker: Arc<H2ConnectionTracker>,
    stop_flag: Arc<AtomicBool>,
    server_cancel: CancelToken,
    listen_addr: Arc<Mutex<Option<SocketAddr>>>,
    work_tx: Mutex<Option<SyncSender<GrpcWorkItem>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    active_workers: Arc<(Mutex<usize>, Condvar)>,
}

pub(crate) struct GrpcServerHandle {
    state: Arc<GrpcServerState>,
}

impl GrpcServerState {
    pub(crate) fn new(
        template: GrpcVmTemplate,
        service_indices: &[usize],
        stop_grace: Duration,
    ) -> Result<(Arc<Self>, GrpcServerHandle), String> {
        let config = GrpcRuntimeConfig::resolve(&template.permissions, stop_grace);
        let mut services = Vec::with_capacity(service_indices.len());
        let mut method_table = HashMap::with_hasher(FxBuildHasher);
        for &idx in service_indices {
            let Some(svc) = template.module.grpc_services.get(idx) else {
                return Err(format!("gRPC service index {} out of bounds", idx));
            };
            let local_svc_idx = services.len();
            for (m_idx, m) in svc.methods.iter().enumerate() {
                if method_table
                    .insert(m.full_path.clone(), (local_svc_idx, m_idx))
                    .is_some()
                {
                    return Err(format!(
                        "Duplicate gRPC method path '{}' on shared port",
                        m.full_path
                    ));
                }
            }
            services.push(svc.clone());
        }

        let queue_cap = config
            .max_concurrent_rpcs
            .max(config.grpc_workers.saturating_mul(8))
            .clamp(8, 8192);
        let (work_tx, work_rx) = mpsc::sync_channel::<GrpcWorkItem>(queue_cap);
        let shared_rx = Arc::new(Mutex::new(work_rx));

        let state = Arc::new(Self {
            template: template.clone(),
            services,
            method_table,
            h2_permits: SemaphoreCounter::new(config.max_h2_connections),
            rpc_permits: SemaphoreCounter::new(config.max_concurrent_rpcs),
            tracker: Arc::new(H2ConnectionTracker::new()),
            stop_flag: Arc::new(AtomicBool::new(false)),
            server_cancel: CancelToken::new(),
            listen_addr: Arc::new(Mutex::new(None)),
            // Keep the only sender local until all workers start. An early
            // spawn error then disconnects recv() in the workers already running.
            work_tx: Mutex::new(None),
            workers: Mutex::new(Vec::with_capacity(config.grpc_workers)),
            active_workers: Arc::new((Mutex::new(config.grpc_workers), Condvar::new())),
            config,
        });

        let mut handles = Vec::with_capacity(state.config.grpc_workers);
        for idx in 0..state.config.grpc_workers {
            let rx = Arc::clone(&shared_rx);
            let srv = Arc::clone(&state);
            let worker_template = template.clone();
            let active_workers = Arc::clone(&state.active_workers);
            let h = std::thread::Builder::new()
                .name(format!("conduit-grpc-worker-{}", idx))
                .spawn(move || {
                    let _exit_guard = WorkerExitGuard {
                        active: active_workers,
                    };
                    let mut vm = worker_template.build_vm(srv.server_cancel.clone());
                    loop {
                        let item = {
                            let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                            guard.recv()
                        };
                        let Ok(item) = item else {
                            break;
                        };
                        let _permit = item._rpc_permit;
                        execute_grpc_call(&srv, &mut vm, item.call, item.received_at);
                        crate::vm::exec_map::flush_stdout();
                    }
                })
                .map_err(|e| format!("Failed to spawn gRPC worker thread: {}", e))?;
            handles.push(h);
        }
        *state.workers.lock().unwrap_or_else(|e| e.into_inner()) = handles;
        *state.work_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(work_tx);

        let handle = GrpcServerHandle {
            state: Arc::clone(&state),
        };
        Ok((state, handle))
    }

    pub(crate) fn handoff_h2_connection<P: Send + 'static>(
        self: &Arc<Self>,
        stream: TcpStream,
        trailing: Vec<u8>,
        peer_ip: IpAddr,
        permit: P,
    ) {
        if self.stop_flag.load(Ordering::Acquire) {
            return;
        }
        let Some(h2_permit) = self.h2_permits.try_acquire() else {
            return;
        };
        let srv = Arc::clone(self);
        let h2_cfg = H2Config {
            max_concurrent_streams: self.config.max_streams_per_connection,
            stop_grace: self.config.stop_grace,
            ..H2Config::default()
        };
        let stop_flag = Arc::clone(&self.stop_flag);
        let tracker = Arc::clone(&self.tracker);
        let _ = std::thread::Builder::new()
            .name("conduit-grpc-conn".to_string())
            .spawn(move || {
                let _ip_permit = permit;
                let _h2_permit = h2_permit;
                let _conn_metric = GrpcConnMetricGuard::new();
                serve_connection(
                    stream,
                    true,
                    trailing,
                    peer_ip.to_string(),
                    srv,
                    h2_cfg,
                    Arc::new(move || stop_flag.load(Ordering::Acquire)),
                    Some(tracker),
                );
            });
    }

    fn spawn_unparsed_h2_or_404<P: Send + 'static>(
        self: &Arc<Self>,
        mut stream: TcpStream,
        peer_ip: IpAddr,
        header_timeout: Duration,
        permit: P,
    ) {
        if self.stop_flag.load(Ordering::Acquire) {
            return;
        }
        let Some(h2_permit) = self.h2_permits.try_acquire() else {
            return;
        };
        let srv = Arc::clone(self);
        let h2_cfg = H2Config {
            max_concurrent_streams: self.config.max_streams_per_connection,
            stop_grace: self.config.stop_grace,
            ..H2Config::default()
        };
        let stop_flag = Arc::clone(&self.stop_flag);
        let tracker = Arc::clone(&self.tracker);
        let _ = std::thread::Builder::new()
            .name("conduit-grpc-conn".to_string())
            .spawn(move || {
                let _ip_permit = permit;
                let _h2_permit = h2_permit;
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(header_timeout));
                let _ = stream.set_write_timeout(Some(h2_cfg.write_timeout));

                let mut buf = [0u8; 24];
                let mut filled = 0usize;
                while filled < PREFACE.len() {
                    if stop_flag.load(Ordering::Acquire) {
                        return;
                    }
                    match stream.read(&mut buf[filled..]) {
                        Ok(0) => return,
                        Ok(n) => {
                            let next_end = filled + n;
                            if buf[filled..next_end] != PREFACE[filled..next_end] {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found",
                                );
                                let _ = stream.flush();
                                let _ = stream.shutdown(std::net::Shutdown::Write);
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                                let mut discard = [0u8; 512];
                                let mut drained = 0usize;
                                while drained < 4096 {
                                    match stream.read(&mut discard) {
                                        Ok(0) | Err(_) => break,
                                        Ok(m) => drained += m,
                                    }
                                }
                                return;
                            }
                            filled = next_end;
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                            ) =>
                        {
                            return;
                        }
                        Err(_) => return,
                    }
                }

                let _conn_metric = GrpcConnMetricGuard::new();
                serve_connection(
                    stream,
                    true,
                    Vec::new(),
                    peer_ip.to_string(),
                    srv,
                    h2_cfg,
                    Arc::new(move || stop_flag.load(Ordering::Acquire)),
                    Some(tracker),
                );
            });
    }
}

impl H2CallHandler for GrpcServerState {
    fn dispatch(&self, call: H2Call) -> bool {
        if self.stop_flag.load(Ordering::Acquire) {
            return false;
        }
        let Some(rpc_permit) = self.rpc_permits.try_acquire() else {
            return false;
        };
        let tx_guard = self.work_tx.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref tx) = *tx_guard else {
            return false;
        };
        match tx.try_send(GrpcWorkItem {
            call,
            received_at: Instant::now(),
            _rpc_permit: rpc_permit,
        }) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => false,
        }
    }
}

impl GrpcServerHandle {
    pub(crate) fn shutdown(&self, grace: Duration) {
        self.shutdown_until(Instant::now() + grace);
    }

    pub(crate) fn shutdown_until(&self, grace_deadline: Instant) {
        self.state.stop_flag.store(true, Ordering::Release);
        if let Ok(guard) = self.state.listen_addr.lock()
            && let Some(addr) = *guard
        {
            wake_socket_addr(addr);
        }
        let cleanup_reserve = crate::vm::exec_app::APP_SHUTDOWN_CLEANUP_RESERVE;
        let grace = grace_deadline.saturating_duration_since(Instant::now());
        let worker_wait_dl = grace_deadline + cleanup_reserve;
        let _ = self.state.tracker.wait_for_idle(grace);
        self.state.server_cancel.cancel();
        {
            let mut tx_guard = self.state.work_tx.lock().unwrap_or_else(|e| e.into_inner());
            let _ = tx_guard.take();
        }
        let remaining_workers = {
            let (lock, cv) = &*self.state.active_workers;
            let mut count = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let now = Instant::now();
                if *count == 0 || now >= worker_wait_dl {
                    break *count;
                }
                count = cv
                    .wait_timeout(count, worker_wait_dl - now)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        };
        let handles = {
            let mut w = self.state.workers.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *w)
        };
        if remaining_workers > 0 {
            crate::native::metrics::grpc_shutdown_unfinished_add(remaining_workers);
            crate::native::log::emit_log(
                crate::native::log::LOG_WARN,
                &format!(
                    "gRPC shutdown timed out after {grace:?} (+{cleanup_reserve:?} cleanup reserve), {remaining_workers} worker(s) still active"
                ),
            );
        }
        for h in handles {
            if remaining_workers == 0 || h.is_finished() {
                let _ = h.join();
            }
        }
    }
}

struct GrpcConnMetricGuard;

impl GrpcConnMetricGuard {
    fn new() -> Self {
        crate::native::metrics::grpc_connections_add(1.0);
        Self
    }
}

impl Drop for GrpcConnMetricGuard {
    fn drop(&mut self) {
        crate::native::metrics::grpc_connections_add(-1.0);
    }
}

struct GrpcCallMetricGuard<'a> {
    service: &'a str,
    method: &'a str,
    started_at: Instant,
    status_code: i32,
}

impl<'a> GrpcCallMetricGuard<'a> {
    fn new() -> Self {
        crate::native::metrics::grpc_streams_add(1.0);
        Self {
            service: "unknown",
            method: "unknown",
            started_at: Instant::now(),
            status_code: crate::native::grpc::UNKNOWN,
        }
    }

    fn set_target(&mut self, service: &'a str, method: &'a str) {
        self.service = service;
        self.method = method;
    }

    fn set_status(&mut self, code: i32) {
        self.status_code = code;
    }
}

impl Drop for GrpcCallMetricGuard<'_> {
    fn drop(&mut self) {
        crate::native::metrics::grpc_streams_add(-1.0);
        crate::native::metrics::record_grpc_rpc(
            self.service,
            self.method,
            crate::native::grpc::code_name(self.status_code),
            self.started_at.elapsed().as_secs_f64(),
        );
    }
}

pub(crate) fn serve_grpc_only_listener(
    listener: TcpListener,
    grpc: Arc<GrpcServerState>,
    watch_signals: bool,
) {
    let bound_addr = listener.local_addr().ok();
    if let Ok(mut guard) = grpc.listen_addr.lock() {
        *guard = bound_addr;
    }
    if watch_signals {
        SIGNAL_STOP.store(false, Ordering::Release);
        install_signal_handlers();
    }

    let ip_limiter = IpConnLimiter::with_config(
        grpc.config.grpc_workers,
        grpc.config.max_conns_per_ip,
        Vec::new(),
    );
    let header_timeout = Duration::from_secs(10);
    let watch_done = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&grpc.stop_flag);

    std::thread::scope(|scope| {
        let watcher = if watch_signals {
            let watch_stop = Arc::clone(&stop_flag);
            let watch_done_flag = Arc::clone(&watch_done);
            Some(scope.spawn(move || {
                while !watch_done_flag.load(Ordering::Acquire)
                    && !watch_stop.load(Ordering::Acquire)
                {
                    if SIGNAL_STOP.load(Ordering::Acquire) {
                        watch_stop.store(true, Ordering::Release);
                        if let Some(wake_addr) = bound_addr {
                            wake_socket_addr(wake_addr);
                        }
                        break;
                    }
                    std::thread::park_timeout(Duration::from_millis(50));
                }
            }))
        } else {
            None
        };

        let mut backoff_ms = 5u64;
        while !stop_flag.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    backoff_ms = 5;
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(permit) = ip_limiter.try_acquire(peer_addr.ip()) else {
                        send_503_nonblocking(stream);
                        continue;
                    };
                    grpc.spawn_unparsed_h2_or_404(
                        stream,
                        peer_addr.ip(),
                        header_timeout,
                        permit,
                    );
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    if stop_flag.load(Ordering::Acquire) || is_fatal_accept_error(&e) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(50);
                }
            }
        }

        if let Some(w) = watcher {
            watch_done.store(true, Ordering::Release);
            w.thread().unpark();
        }
    });

    if let Ok(mut guard) = grpc.listen_addr.lock() {
        *guard = None;
    }
}

fn execute_grpc_call(srv: &Arc<GrpcServerState>, vm: &mut Vm, mut call: H2Call, received_at: Instant) {
    let mut call_metric = GrpcCallMetricGuard::new();
    let head = match validate_grpc_request(&call.headers) {
        Ok(h) => h,
        Err(GrpcDispatchReject::HttpStatus(code, msg)) => {
            if call
                .response
                .send_headers(&[(":status", code), ("content-type", "text/plain")], false)
                .is_ok()
            {
                let _ = call.response.send_data(msg.as_bytes());
                let _ = call.response.send_headers(&[], true);
            }
            call.response.finish();
            call_metric.set_status(code_for_http(code.parse::<i64>().unwrap_or(500)));
            return;
        }
        Err(GrpcDispatchReject::Grpc(st)) => {
            let _ = send_trailers_only(&call.response, &st);
            call.response.finish();
            call_metric.set_status(st.code);
            return;
        }
    };

    let Some(&(svc_idx, method_idx)) = srv.method_table.get(&head.path) else {
        let _ = send_trailers_only(
            &call.response,
            &GrpcStatus::new(UNIMPLEMENTED, format!("unknown gRPC method '{}'", head.path)),
        );
        call.response.finish();
        call_metric.set_status(UNIMPLEMENTED);
        return;
    };

    let service = &srv.services[svc_idx];
    let method = &service.methods[method_idx];
    call_metric.set_target(service.name.as_str(), method.name.as_str());
    let module = Arc::clone(&srv.template.module);

    let deadline = head.timeout.map(|d| received_at + d);
    let call_cancel = srv.server_cancel.child();
    if let Some(dl) = deadline
        && Instant::now() >= dl
    {
        let _ = send_trailers_only(
            &call.response,
            &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
        );
        call.response.finish();
        call_metric.set_status(DEADLINE_EXCEEDED);
        return;
    }

    let ctx_obj = if method.has_ctx {
        let h2_reset = Arc::clone(&call.reset);
        Obj::GrpcContext(Arc::new(GrpcContextData {
            metadata: head.metadata,
            deadline,
            cancel: call_cancel.clone(),
            peer: call.peer.clone(),
            h2_reset: Some(h2_reset),
        }))
    } else {
        Obj::Empty
    };

    vm.host.cancel_token = call_cancel.clone();
    vm.frame_depth = 0;

    let final_code = match method.mode {
        RpcMode::Unary => {
            run_unary_rpc(srv, vm, &module, service, method, &mut call, ctx_obj, deadline, &call_cancel)
        }
        RpcMode::ServerStream => {
            run_server_stream_rpc(srv, vm, &module, service, method, &mut call, ctx_obj, deadline, &call_cancel)
        }
        RpcMode::ClientStream => {
            run_client_stream_rpc(srv, vm, &module, service, method, call, ctx_obj, deadline, &call_cancel)
        }
        RpcMode::Bidi => {
            run_bidi_rpc(srv, vm, &module, service, method, call, ctx_obj, deadline, &call_cancel)
        }
    };
    call_metric.set_status(final_code);
}

fn check_call_abort(
    call_reset: &AtomicBool,
    stream_shutdown: Option<&AtomicBool>,
    deadline: Option<Instant>,
    cancel: &CancelToken,
) -> Option<GrpcStatus> {
    if call_reset.load(Ordering::Acquire) {
        cancel.cancel();
        return Some(GrpcStatus::new(CANCELLED, "client cancelled stream"));
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        cancel.cancel();
        return Some(GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"));
    }
    if stream_shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) || cancel.is_cancelled() {
        cancel.cancel();
        return Some(GrpcStatus::new(UNAVAILABLE, "server shutting down"));
    }
    None
}

fn read_single_grpc_message(
    body: &mut H2Body,
    max_message_bytes: usize,
    call_reset: &AtomicBool,
    stream_shutdown: Option<&AtomicBool>,
    deadline: Option<Instant>,
    cancel: &CancelToken,
) -> Result<Vec<u8>, GrpcStatus> {
    let mut reader = MessageReader::new(max_message_bytes);
    let mut msg: Option<Vec<u8>> = None;
    loop {
        if let Some(st) = check_call_abort(call_reset, stream_shutdown, deadline, cancel) {
            return Err(st);
        }
        let wait = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    cancel.cancel();
                    return Err(GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"));
                }
                (dl - now).min(Duration::from_millis(20))
            }
            None => Duration::from_millis(20),
        };
        match body.read(wait) {
            BodyEvent::Data(chunk) => {
                reader.push(&chunk);
                while let Some(frame) = reader.next_message()? {
                    if msg.is_some() {
                        return Err(GrpcStatus::new(
                            UNIMPLEMENTED,
                            "unary endpoint received multiple request messages",
                        ));
                    }
                    msg = Some(frame);
                }
            }
            BodyEvent::End => {
                while let Some(frame) = reader.next_message()? {
                    if msg.is_some() {
                        return Err(GrpcStatus::new(
                            UNIMPLEMENTED,
                            "unary endpoint received multiple request messages",
                        ));
                    }
                    msg = Some(frame);
                }
                if !reader.is_empty() {
                    return Err(GrpcStatus::new(
                        INVALID_ARGUMENT,
                        "truncated gRPC request message",
                    ));
                }
                return msg.ok_or_else(|| {
                    GrpcStatus::new(INVALID_ARGUMENT, "missing gRPC request message")
                });
            }
            BodyEvent::Timeout => continue,
            BodyEvent::Reset => {
                cancel.cancel();
                return Err(GrpcStatus::new(CANCELLED, "stream reset by client"));
            }
        }
    }
}

fn validate_decoded_request(
    vm: &mut Vm,
    module: &Module,
    msg: &ProtoMessage,
    val: &Obj,
) -> Result<(), GrpcStatus> {
    if msg.is_empty {
        return Ok(());
    }
    let mut violations = Vec::new();
    if let Err(e) = vm.validate_dyn_val(module, 0, 0, val, "", &mut violations, 0) {
        return Err(GrpcStatus::new(INTERNAL, e.message));
    }
    if violations.is_empty() {
        return Ok(());
    }
    let mut parts = Vec::with_capacity(violations.len());
    for v in &violations {
        if let Obj::Record(rec) = v
            && rec.obj_len >= 3
        {
            let path = rec.get_obj(0).format_obj();
            let msg_txt = rec.get_obj(2).format_obj();
            if path.is_empty() {
                parts.push(msg_txt);
            } else {
                parts.push(format!("{}: {}", path, msg_txt));
            }
        }
    }
    let detail = if parts.is_empty() {
        format!("validation failed ({} issue(s))", violations.len())
    } else {
        parts.join("; ")
    };
    Err(GrpcStatus::new(INVALID_ARGUMENT, detail))
}

fn invoke_grpc_vm_method(
    vm: &mut Vm,
    module: &Module,
    func_id: u32,
    scalar_args: &[u64],
    obj_args: &[Obj],
    deadline: Option<Instant>,
    reset_flag: Option<&Arc<AtomicBool>>,
) -> Result<ExecResult, RuntimeError> {
    let func = module
        .functions
        .get(func_id as usize)
        .ok_or_else(|| err_msg(&format!("gRPC handler function {} not found", func_id)))?;
    if scalar_args.len() != func.scalar_params as usize
        || obj_args.len() != func.obj_params as usize
    {
        return Err(err_msg(&format!(
            "Arity mismatch calling gRPC handler '{}': expected ({}, {}), got ({}, {})",
            func.name,
            func.scalar_params,
            func.obj_params,
            scalar_args.len(),
            obj_args.len()
        )));
    }
    let used_scalars = (func.num_scalars as usize).max(scalar_args.len()).max(1);
    let used_objs = (func.num_objs as usize).max(obj_args.len()).max(1);
    vm.frame_depth = 0;
    vm.ensure_capacity(used_scalars, used_objs);
    if !scalar_args.is_empty() {
        vm.scalars[..scalar_args.len()].copy_from_slice(scalar_args);
    }
    for (i, obj) in obj_args.iter().enumerate() {
        vm.objs[i] = obj.clone();
    }
    vm.set_call_cancellation(deadline, reset_flag.cloned());
    let created_scope = if vm.host.task_scope.is_none() {
        let scope = crate::native::task::TaskScope::new(vm.host.cancel_token.child());
        vm.host.task_scope = Some(Arc::clone(&scope));
        Some(scope)
    } else {
        None
    };
    let res = vm.exec_from(module, func_id, 0, 0, usize::MAX);
    if let Some(scope) = created_scope {
        let _ = scope.close_and_drain(Duration::from_millis(250));
        vm.host.task_scope = None;
    }
    vm.clear_call_cancellation();
    vm.clear_obj_range(0, used_objs);
    vm.frame_depth = 0;
    res
}

fn prepare_unary_req_args(
    module: &Module,
    method: &GrpcMethodPlan,
    req_msg: &ProtoMessage,
    decoded_req: Obj,
    ctx_obj: Obj,
) -> Result<(Vec<u64>, Vec<Obj>), GrpcStatus> {
    let func = module
        .functions
        .get(method.func_id as usize)
        .ok_or_else(|| GrpcStatus::new(INTERNAL, "missing gRPC handler function"))?;
    let mut scalar_args = Vec::new();
    let mut obj_args = Vec::new();
    if func.scalar_params == 1 {
        if req_msg.is_empty {
            scalar_args.push(0);
        } else {
            let bits = unbox_scalar_val(&decoded_req)
                .map_err(|e| GrpcStatus::new(INTERNAL, e.message))?;
            scalar_args.push(bits);
        }
    } else if !req_msg.is_empty
        || func.obj_params as usize > usize::from(method.has_ctx)
    {
        obj_args.push(decoded_req);
    }
    if method.has_ctx {
        obj_args.push(ctx_obj);
    }
    Ok((scalar_args, obj_args))
}

fn scalar_result_to_proto_obj(resp_msg: &ProtoMessage, scalar_bits: u64) -> Obj {
    if resp_msg.is_empty {
        return Obj::Empty;
    }
    let Some(first) = resp_msg.fields.first() else {
        return Obj::Empty;
    };
    match &first.ty {
        ProtoFieldType::Scalar(ProtoScalarKind::Double) => Obj::boxed_float(scalar_bits),
        ProtoFieldType::Scalar(ProtoScalarKind::Bool) => Obj::boxed_bool(scalar_bits != 0),
        _ => Obj::boxed_int(scalar_bits as i64),
    }
}

fn map_vm_error_to_grpc(
    module: &Module,
    service: &GrpcServicePlan,
    err_obj: &Obj,
) -> GrpcStatus {
    let Obj::Record(rec) = err_obj.resolved() else {
        return GrpcStatus::new(INTERNAL, err_obj.format_obj());
    };
    let schema = crate::native::find_schema(&module.struct_schemas, rec.schema_id);
    let code = service
        .error_statuses
        .iter()
        .find(|&&(sid, _)| sid == rec.schema_id)
        .map(|&(_, c)| c)
        .or_else(|| schema.and_then(|s| s.http_status.map(|st| code_for_http(i64::from(st)))))
        .unwrap_or_else(|| {
            if rec.schema_id == SCHEMA_VALIDATION_ERROR {
                INVALID_ARGUMENT
            } else {
                INTERNAL
            }
        });
    let try_msg = format_try_error(err_obj).message;
    let msg = if try_msg != "Error value unwrapped with '?'" {
        try_msg
    } else if let Some(s) = schema {
        let mut found: Option<String> = None;
        for f in s.fields.iter() {
            if matches!(f.name.as_str(), "message" | "msg" | "reason")
                && let crate::native::FieldSlot::Obj { slot, .. } = f.slot
                && let Obj::Str(text) = rec.get_obj(slot as usize)
            {
                found = Some(text.as_str().to_string());
                break;
            }
        }
        found.unwrap_or_else(|| s.type_name.clone())
    } else {
        "handler error".to_string()
    };
    GrpcStatus::new(code, msg)
}

fn encode_and_frame_response(
    service: &GrpcServicePlan,
    resp_msg_id: u32,
    val: &Obj,
) -> Result<Vec<u8>, GrpcStatus> {
    let payload = encode_obj(&service.schema, resp_msg_id, val)
        .map_err(|e| GrpcStatus::new(INTERNAL, e.0))?;
    frame_message(&payload)
}

fn vm_runtime_err_to_grpc(
    e: RuntimeError,
    deadline: Option<Instant>,
    cancel: &CancelToken,
    reset: &AtomicBool,
) -> GrpcStatus {
    if e.message.contains("deadline exceeded")
        || deadline.is_some_and(|dl| Instant::now() >= dl)
    {
        GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded")
    } else if reset.load(Ordering::Acquire)
        || (cancel.is_cancelled() && e.message.contains("cancelled"))
    {
        GrpcStatus::new(CANCELLED, "call cancelled")
    } else {
        GrpcStatus::new(INTERNAL, e.message)
    }
}

fn send_unary_payload_response(
    response: &H2Response,
    call_reset: &AtomicBool,
    deadline: Option<Instant>,
    cancel: &CancelToken,
    payload: &[u8],
) -> i32 {
    if payload.len() > DEFAULT_MAX_MESSAGE_SIZE {
        let _ = send_trailers_only(
            response,
            &GrpcStatus::new(
                RESOURCE_EXHAUSTED,
                format!(
                    "outgoing message size {} exceeds limit {}",
                    payload.len(),
                    DEFAULT_MAX_MESSAGE_SIZE
                ),
            ),
        );
        response.finish();
        return RESOURCE_EXHAUSTED;
    }
    match send_unary_ok_payload(response, payload, deadline) {
        Ok(()) => {
            response.finish();
            crate::native::grpc::OK
        }
        Err(headers_sent) => {
            let code = if !call_reset.load(Ordering::Acquire)
                && deadline.is_some_and(|dl| Instant::now() >= dl)
            {
                cancel.cancel();
                let st = GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded");
                if headers_sent {
                    let _ = send_trailers(response, &st);
                } else {
                    let _ = send_trailers_only(response, &st);
                }
                DEADLINE_EXCEEDED
            } else {
                CANCELLED
            };
            response.finish();
            code
        }
    }
}

fn exec_result_to_unary_obj(
    module: &Module,
    service: &GrpcServicePlan,
    resp_msg: &ProtoMessage,
    exec_res: Result<ExecResult, RuntimeError>,
    deadline: Option<Instant>,
    cancel: &CancelToken,
    reset: &AtomicBool,
) -> Result<Obj, GrpcStatus> {
    match exec_res {
        Ok(ExecResult::Void) => {
            if resp_msg.is_empty {
                Ok(Obj::Empty)
            } else {
                Err(GrpcStatus::new(INTERNAL, "handler returned Void for non-Void RPC"))
            }
        }
        Ok(ExecResult::Scalar(bits)) => Ok(scalar_result_to_proto_obj(resp_msg, bits)),
        Ok(ExecResult::Obj(obj)) => {
            if matches!(obj, Obj::Empty) && resp_msg.is_empty {
                Ok(Obj::Empty)
            } else if is_err_or_nil_obj(module, &obj) {
                Err(map_vm_error_to_grpc(module, service, &obj))
            } else {
                Ok(obj)
            }
        }
        Err(e) => Err(vm_runtime_err_to_grpc(e, deadline, cancel, reset)),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_unary_rpc(
    srv: &Arc<GrpcServerState>,
    vm: &mut Vm,
    module: &Module,
    service: &GrpcServicePlan,
    method: &GrpcMethodPlan,
    call: &mut H2Call,
    ctx_obj: Obj,
    deadline: Option<Instant>,
    cancel: &CancelToken,
) -> i32 {
    // Accepted unary calls may finish during GOAWAY. The transport resets
    // outstanding calls when the grace period expires.
    let req_bytes = match read_single_grpc_message(
        &mut call.body,
        srv.config.max_message_bytes,
        &call.reset,
        None,
        deadline,
        cancel,
    ) {
        Ok(b) => b,
        Err(st) => {
            let code = st.code;
            let _ = send_trailers_only(&call.response, &st);
            call.response.finish();
            return code;
        }
    };
    let req_msg = &service.schema.messages[method.req_msg_id as usize];
    let decoded_req = match decode_obj(&service.schema, method.req_msg_id, &req_bytes) {
        Ok(v) => v,
        Err(e) => {
            let _ = send_trailers_only(
                &call.response,
                &GrpcStatus::new(INVALID_ARGUMENT, e.0),
            );
            call.response.finish();
            return INVALID_ARGUMENT;
        }
    };
    if let Err(st) = validate_decoded_request(vm, module, req_msg, &decoded_req) {
        let code = st.code;
        let _ = send_trailers_only(&call.response, &st);
        call.response.finish();
        return code;
    }

    let (scalar_args, obj_args) =
        match prepare_unary_req_args(module, method, req_msg, decoded_req, ctx_obj) {
            Ok(args) => args,
            Err(st) => {
                let code = st.code;
                let _ = send_trailers_only(&call.response, &st);
                call.response.finish();
                return code;
            }
        };

    let rpc_scope = crate::native::task::TaskScope::new(cancel.child());
    let _rpc_scope_guard =
        crate::native::task::TaskScopeGuard::new(Arc::clone(&rpc_scope), Duration::from_millis(250));
    vm.host.task_scope = Some(rpc_scope);
    let exec_res = invoke_grpc_vm_method(
        vm,
        module,
        method.func_id,
        &scalar_args,
        &obj_args,
        deadline,
        Some(&call.reset),
    );
    vm.host.task_scope = None;
    if let Some(st) = check_call_abort(&call.reset, None, deadline, cancel)
        && matches!(st.code, DEADLINE_EXCEEDED | CANCELLED)
    {
        let code = st.code;
        let _ = send_trailers_only(&call.response, &st);
        call.response.finish();
        return code;
    }

    let resp_msg = &service.schema.messages[method.resp_msg_id as usize];
    let resp_obj = match exec_result_to_unary_obj(
        module,
        service,
        resp_msg,
        exec_res,
        deadline,
        cancel,
        &call.reset,
    ) {
        Ok(o) => o,
        Err(st) => {
            let code = st.code;
            let _ = send_trailers_only(&call.response, &st);
            call.response.finish();
            return code;
        }
    };

    let payload = match encode_obj(&service.schema, method.resp_msg_id, &resp_obj) {
        Ok(p) => p,
        Err(e) => {
            let _ = send_trailers_only(&call.response, &GrpcStatus::new(INTERNAL, e.0));
            call.response.finish();
            return INTERNAL;
        }
    };

    send_unary_payload_response(&call.response, &call.reset, deadline, cancel, &payload)
}

fn extract_chan_from_obj(obj: &Obj) -> Option<Arc<ChannelState>> {
    extract_chan(obj)
}

#[allow(clippy::too_many_arguments)]
fn drain_reader_into_chan(
    reader: &mut MessageReader,
    schema: &crate::proto::schema::ProtoSchema,
    req_msg_id: u32,
    req_chan: &Arc<ChannelState>,
    validator_vm: &mut Option<Vm>,
    template: &GrpcVmTemplate,
    module: &Module,
    cancel: &CancelToken,
    pump_err: &Arc<Mutex<Option<GrpcStatus>>>,
    next_wait: impl Fn() -> Result<Option<Duration>, GrpcStatus>,
) -> Result<(), ()> {
    let req_msg = &schema.messages[req_msg_id as usize];
    loop {
        match reader.next_message() {
            Ok(Some(frame)) => {
                let obj = match decode_obj(schema, req_msg_id, &frame) {
                    Ok(o) => o,
                    Err(e) => {
                        *pump_err.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(GrpcStatus::new(INVALID_ARGUMENT, e.0));
                        cancel.cancel();
                        req_chan.close();
                        return Err(());
                    }
                };
                if !req_msg.is_empty {
                    let vvm =
                        validator_vm.get_or_insert_with(|| template.build_vm(cancel.clone()));
                    if let Err(st) = validate_decoded_request(vvm, module, req_msg, &obj) {
                        *pump_err.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
                        cancel.cancel();
                        req_chan.close();
                        return Err(());
                    }
                }
                match req_chan.send_with_wait(obj, &next_wait) {
                    Ok(true) => {}
                    Ok(false) => return Err(()),
                    Err(st) => {
                        *pump_err.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
                        req_chan.close();
                        return Err(());
                    }
                }
            }
            Ok(None) => return Ok(()),
            Err(st) => {
                *pump_err.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
                cancel.cancel();
                req_chan.close();
                return Err(());
            }
        }
    }
}

type PumpErrCell = Arc<Mutex<Option<GrpcStatus>>>;

#[allow(clippy::too_many_arguments)]
fn spawn_request_pump(
    srv: &Arc<GrpcServerState>,
    service: &GrpcServicePlan,
    method: &GrpcMethodPlan,
    mut body: H2Body,
    req_chan: Arc<ChannelState>,
    call_reset: Arc<AtomicBool>,
    call_shutdown: Arc<AtomicBool>,
    deadline: Option<Instant>,
    cancel: CancelToken,
) -> (PumpErrCell, Result<JoinHandle<()>, ()>) {
    let pump_err = Arc::new(Mutex::new(None));
    let pump_err_out = Arc::clone(&pump_err);
    let schema = service.schema.clone();
    let req_msg_id = method.req_msg_id;
    let module = Arc::clone(&srv.template.module);
    let template = srv.template.clone();

    let max_message_bytes = srv.config.max_message_bytes;

    let handle = std::thread::Builder::new()
        .name("conduit-grpc-pump".to_string())
        .spawn(move || {
            let mut reader = MessageReader::new(max_message_bytes);
            let mut validator_vm: Option<Vm> = None;

            let finish_err = |st: GrpcStatus| {
                *pump_err.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
                cancel.cancel();
                req_chan.close();
            };

            let next_wait = || {
                if let Some(st) =
                    check_call_abort(&call_reset, Some(&call_shutdown), deadline, &cancel)
                {
                    return Err(st);
                }
                let poll = Duration::from_millis(20);
                Ok(deadline
                    .map_or(poll, |dl| dl.saturating_duration_since(Instant::now()).min(poll)))
            };
            loop {
                if req_chan.is_closed() {
                    return;
                }
                let wait = match next_wait() {
                    Ok(wait) => wait,
                    Err(st) => {
                        finish_err(st);
                        return;
                    }
                };
                match body.read(wait) {
                    BodyEvent::Data(chunk) => {
                        reader.push(&chunk);
                        if drain_reader_into_chan(
                            &mut reader,
                            &schema,
                            req_msg_id,
                            &req_chan,
                            &mut validator_vm,
                            &template,
                            &module,
                            &cancel,
                            &pump_err,
                            || next_wait().map(Some),
                        )
                        .is_err()
                        {
                            return;
                        }
                    }
                    BodyEvent::End => {
                        if drain_reader_into_chan(
                            &mut reader,
                            &schema,
                            req_msg_id,
                            &req_chan,
                            &mut validator_vm,
                            &template,
                            &module,
                            &cancel,
                            &pump_err,
                            || next_wait().map(Some),
                        )
                        .is_err()
                        {
                            return;
                        }
                        if !reader.is_empty() {
                            finish_err(GrpcStatus::new(
                                INVALID_ARGUMENT,
                                "truncated gRPC request stream",
                            ));
                            return;
                        }
                        req_chan.close();
                        return;
                    }
                    BodyEvent::Timeout => continue,
                    BodyEvent::Reset => {
                        finish_err(GrpcStatus::new(CANCELLED, "stream reset by client"));
                        return;
                    }
                }
            }
        })
        .map_err(|_| ());

    (pump_err_out, handle)
}

#[allow(clippy::too_many_arguments)]
fn run_server_stream_rpc(
    srv: &Arc<GrpcServerState>,
    vm: &mut Vm,
    module: &Module,
    service: &GrpcServicePlan,
    method: &GrpcMethodPlan,
    call: &mut H2Call,
    ctx_obj: Obj,
    deadline: Option<Instant>,
    cancel: &CancelToken,
) -> i32 {
    let req_bytes = match read_single_grpc_message(
        &mut call.body,
        srv.config.max_message_bytes,
        &call.reset,
        Some(&call.shutdown),
        deadline,
        cancel,
    ) {
        Ok(b) => b,
        Err(st) => {
            let code = st.code;
            let _ = send_trailers_only(&call.response, &st);
            call.response.finish();
            return code;
        }
    };
    let req_msg = &service.schema.messages[method.req_msg_id as usize];
    let decoded_req = match decode_obj(&service.schema, method.req_msg_id, &req_bytes) {
        Ok(v) => v,
        Err(e) => {
            let _ = send_trailers_only(
                &call.response,
                &GrpcStatus::new(INVALID_ARGUMENT, e.0),
            );
            call.response.finish();
            return INVALID_ARGUMENT;
        }
    };
    if let Err(st) = validate_decoded_request(vm, module, req_msg, &decoded_req) {
        let code = st.code;
        let _ = send_trailers_only(&call.response, &st);
        call.response.finish();
        return code;
    }

    let (scalar_args, obj_args) =
        match prepare_unary_req_args(module, method, req_msg, decoded_req, ctx_obj) {
            Ok(args) => args,
            Err(st) => {
                let code = st.code;
                let _ = send_trailers_only(&call.response, &st);
                call.response.finish();
                return code;
            }
        };

    let rpc_scope = crate::native::task::TaskScope::new(cancel.child());
    let _rpc_scope_guard =
        crate::native::task::TaskScopeGuard::new(Arc::clone(&rpc_scope), Duration::from_millis(250));
    vm.host.task_scope = Some(rpc_scope);
    let exec_res = invoke_grpc_vm_method(
        vm,
        module,
        method.func_id,
        &scalar_args,
        &obj_args,
        deadline,
        Some(&call.reset),
    );
    vm.host.task_scope = None;
    let out_chan = match exec_res {
        Ok(ExecResult::Obj(obj)) => {
            if let Some(ch) = extract_chan_from_obj(&obj) {
                ch
            } else if is_err_or_nil_obj(module, &obj) {
                let st = map_vm_error_to_grpc(module, service, &obj);
                let code = st.code;
                let _ = send_trailers_only(&call.response, &st);
                call.response.finish();
                return code;
            } else {
                let _ = send_trailers_only(
                    &call.response,
                    &GrpcStatus::new(INTERNAL, "server-stream handler did not return Chan"),
                );
                call.response.finish();
                return INTERNAL;
            }
        }
        Ok(ExecResult::Void) | Ok(ExecResult::Scalar(_)) => {
            let _ = send_trailers_only(
                &call.response,
                &GrpcStatus::new(INTERNAL, "server-stream handler did not return Chan"),
            );
            call.response.finish();
            return INTERNAL;
        }
        Err(e) => {
            let st = vm_runtime_err_to_grpc(e, deadline, cancel, &call.reset);
            let code = st.code;
            let _ = send_trailers_only(&call.response, &st);
            call.response.finish();
            return code;
        }
    };

    stream_chan_responses_parts(
        module,
        service,
        method.resp_msg_id,
        &out_chan,
        &call.response,
        &call.reset,
        &call.shutdown,
        deadline,
        cancel,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_client_stream_rpc(
    srv: &Arc<GrpcServerState>,
    vm: &mut Vm,
    module: &Module,
    service: &GrpcServicePlan,
    method: &GrpcMethodPlan,
    call: H2Call,
    ctx_obj: Obj,
    deadline: Option<Instant>,
    cancel: &CancelToken,
) -> i32 {
    let H2Call {
        body,
        response,
        reset,
        shutdown,
        ..
    } = call;

    let req_chan = open_channel_arc(64);
    let req_chan_obj = make_chan_handle(Arc::clone(&req_chan));
    let mut obj_args = Vec::with_capacity(2);
    obj_args.push(req_chan_obj);
    if method.has_ctx {
        obj_args.push(ctx_obj);
    }

    let (pump_err, pump_handle) = spawn_request_pump(
        srv,
        service,
        method,
        body,
        Arc::clone(&req_chan),
        Arc::clone(&reset),
        Arc::clone(&shutdown),
        deadline,
        cancel.clone(),
    );
    let Ok(pump_handle) = pump_handle else {
        cancel.cancel();
        req_chan.close();
        let _ = send_trailers_only(
            &response,
            &GrpcStatus::new(UNAVAILABLE, "failed to spawn gRPC request pump thread"),
        );
        response.finish();
        return UNAVAILABLE;
    };

    let rpc_scope = crate::native::task::TaskScope::new(cancel.child());
    let _rpc_scope_guard =
        crate::native::task::TaskScopeGuard::new(Arc::clone(&rpc_scope), Duration::from_millis(250));
    vm.host.task_scope = Some(rpc_scope);
    let exec_res = invoke_grpc_vm_method(
        vm,
        module,
        method.func_id,
        &[],
        &obj_args,
        deadline,
        Some(&reset),
    );
    vm.host.task_scope = None;
    req_chan.close();
    let _ = pump_handle.join();

    if let Some(st) = pump_err.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        let code = st.code;
        let _ = send_trailers_only(&response, &st);
        response.finish();
        return code;
    }
    if let Some(st) = check_call_abort(&reset, Some(&shutdown), deadline, cancel)
        && matches!(st.code, DEADLINE_EXCEEDED | CANCELLED)
    {
        let code = st.code;
        let _ = send_trailers_only(&response, &st);
        response.finish();
        return code;
    }

    let resp_msg = &service.schema.messages[method.resp_msg_id as usize];
    let resp_obj = match exec_result_to_unary_obj(
        module,
        service,
        resp_msg,
        exec_res,
        deadline,
        cancel,
        &reset,
    ) {
        Ok(o) => o,
        Err(st) => {
            let code = st.code;
            let _ = send_trailers_only(&response, &st);
            response.finish();
            return code;
        }
    };

    let payload = match encode_obj(&service.schema, method.resp_msg_id, &resp_obj) {
        Ok(p) => p,
        Err(e) => {
            let _ = send_trailers_only(&response, &GrpcStatus::new(INTERNAL, e.0));
            response.finish();
            return INTERNAL;
        }
    };
    send_unary_payload_response(&response, &reset, deadline, cancel, &payload)
}

#[allow(clippy::too_many_arguments)]
fn run_bidi_rpc(
    srv: &Arc<GrpcServerState>,
    vm: &mut Vm,
    module: &Module,
    service: &GrpcServicePlan,
    method: &GrpcMethodPlan,
    call: H2Call,
    ctx_obj: Obj,
    deadline: Option<Instant>,
    cancel: &CancelToken,
) -> i32 {
    let H2Call {
        stream_id,
        headers,
        body,
        response,
        reset,
        shutdown,
        peer,
    } = call;

    let req_chan = open_channel_arc(64);
    let req_chan_obj = make_chan_handle(Arc::clone(&req_chan));
    let mut obj_args = Vec::with_capacity(2);
    obj_args.push(req_chan_obj);
    if method.has_ctx {
        obj_args.push(ctx_obj);
    }

    let (pump_err, pump_handle) = spawn_request_pump(
        srv,
        service,
        method,
        body,
        Arc::clone(&req_chan),
        Arc::clone(&reset),
        Arc::clone(&shutdown),
        deadline,
        cancel.clone(),
    );
    let Ok(pump_handle) = pump_handle else {
        cancel.cancel();
        req_chan.close();
        let _ = send_trailers_only(
            &response,
            &GrpcStatus::new(UNAVAILABLE, "failed to spawn gRPC request pump thread"),
        );
        response.finish();
        return UNAVAILABLE;
    };

    let rpc_scope = crate::native::task::TaskScope::new(cancel.child());
    let _rpc_scope_guard =
        crate::native::task::TaskScopeGuard::new(Arc::clone(&rpc_scope), Duration::from_millis(250));
    vm.host.task_scope = Some(rpc_scope);
    let exec_res = invoke_grpc_vm_method(
        vm,
        module,
        method.func_id,
        &[],
        &obj_args,
        deadline,
        Some(&reset),
    );
    vm.host.task_scope = None;
    let out_chan = match exec_res {
        Ok(ExecResult::Obj(obj)) => {
            if let Some(ch) = extract_chan_from_obj(&obj) {
                ch
            } else if is_err_or_nil_obj(module, &obj) {
                req_chan.close();
                let _ = pump_handle.join();
                let st = pump_err
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                    .unwrap_or_else(|| map_vm_error_to_grpc(module, service, &obj));
                let code = st.code;
                let _ = send_trailers_only(&response, &st);
                response.finish();
                return code;
            } else {
                req_chan.close();
                let _ = pump_handle.join();
                let _ = send_trailers_only(
                    &response,
                    &GrpcStatus::new(INTERNAL, "bidi handler did not return Chan"),
                );
                response.finish();
                return INTERNAL;
            }
        }
        Ok(ExecResult::Void) | Ok(ExecResult::Scalar(_)) => {
            req_chan.close();
            let _ = pump_handle.join();
            let _ = send_trailers_only(
                &response,
                &GrpcStatus::new(INTERNAL, "bidi handler did not return Chan"),
            );
            response.finish();
            return INTERNAL;
        }
        Err(e) => {
            req_chan.close();
            let _ = pump_handle.join();
            let st = pump_err
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .unwrap_or_else(|| vm_runtime_err_to_grpc(e, deadline, cancel, &reset));
            let code = st.code;
            let _ = send_trailers_only(&response, &st);
            response.finish();
            return code;
        }
    };

    let _ = (stream_id, headers, peer);
    let code = stream_chan_responses_parts(
        module,
        service,
        method.resp_msg_id,
        &out_chan,
        &response,
        &reset,
        &shutdown,
        deadline,
        cancel,
        Some(&pump_err),
    );
    cancel.cancel();
    req_chan.close();
    let _ = pump_handle.join();
    code
}

#[allow(clippy::too_many_arguments)]
fn send_stream_item(
    service: &GrpcServicePlan,
    resp_msg_id: u32,
    item: &Obj,
    out_chan: &Arc<ChannelState>,
    response: &H2Response,
    call_reset: &AtomicBool,
    deadline: Option<Instant>,
    cancel: &CancelToken,
    headers_sent: &mut bool,
) -> Result<(), i32> {
    let framed = match encode_and_frame_response(service, resp_msg_id, item) {
        Ok(f) => f,
        Err(st) => {
            let code = st.code;
            out_chan.close();
            if *headers_sent {
                let _ = send_trailers(response, &st);
            } else {
                let _ = send_trailers_only(response, &st);
            }
            response.finish();
            return Err(code);
        }
    };
    if !*headers_sent {
        if send_initial_headers(response).is_err() {
            cancel.cancel();
            out_chan.close();
            response.finish();
            return Err(CANCELLED);
        }
        *headers_sent = true;
    }
    if response.send_data_with_deadline(&framed, deadline).is_err() {
        cancel.cancel();
        out_chan.close();
        let code = if !call_reset.load(Ordering::Acquire)
            && deadline.is_some_and(|dl| Instant::now() >= dl)
        {
            let _ = send_trailers(
                response,
                &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
            );
            DEADLINE_EXCEEDED
        } else {
            CANCELLED
        };
        response.finish();
        return Err(code);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_chan_responses_parts(
    module: &Module,
    service: &GrpcServicePlan,
    resp_msg_id: u32,
    out_chan: &Arc<ChannelState>,
    response: &H2Response,
    call_reset: &AtomicBool,
    call_shutdown: &AtomicBool,
    deadline: Option<Instant>,
    cancel: &CancelToken,
    pump_err: Option<&PumpErrCell>,
) -> i32 {
    let mut headers_sent = false;
    loop {
        if let Some(pe) = pump_err
            && let Some(st) = pe.lock().unwrap_or_else(|e| e.into_inner()).clone()
        {
            let code = st.code;
            out_chan.close();
            if headers_sent {
                let _ = send_trailers(response, &st);
            } else {
                let _ = send_trailers_only(response, &st);
            }
            response.finish();
            return code;
        }
        if let Some(st) = check_call_abort(call_reset, Some(call_shutdown), deadline, cancel) {
            let code = st.code;
            out_chan.close();
            if headers_sent {
                let _ = send_trailers(response, &st);
            } else {
                let _ = send_trailers_only(response, &st);
            }
            response.finish();
            return code;
        }

        match out_chan.try_recv_stream() {
            ChanTryRecv::Item(item) => {
                if let Err(code) = send_stream_item(
                    service,
                    resp_msg_id,
                    &item,
                    out_chan,
                    response,
                    call_reset,
                    deadline,
                    cancel,
                    &mut headers_sent,
                ) {
                    return code;
                }
            }
            ChanTryRecv::Closed => {
                let err_status = pump_err
                    .and_then(|pe| pe.lock().unwrap_or_else(|e| e.into_inner()).clone())
                    .or_else(|| {
                        out_chan
                            .error()
                            .map(|err_obj| map_vm_error_to_grpc(module, service, &err_obj))
                    });
                let code = if let Some(st) = err_status {
                    let c = st.code;
                    if headers_sent {
                        let _ = send_trailers(response, &st);
                    } else {
                        let _ = send_trailers_only(response, &st);
                    }
                    c
                } else {
                    if !headers_sent {
                        let _ = send_initial_headers(response);
                    }
                    let _ = send_trailers(response, &GrpcStatus::ok());
                    crate::native::grpc::OK
                };
                response.finish();
                return code;
            }
            ChanTryRecv::Empty => {
                let wait = match deadline {
                    Some(dl) => {
                        let now = Instant::now();
                        if now >= dl {
                            cancel.cancel();
                            out_chan.close();
                            let st = GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded");
                            if headers_sent {
                                let _ = send_trailers(response, &st);
                            } else {
                                let _ = send_trailers_only(response, &st);
                            }
                            response.finish();
                            return DEADLINE_EXCEEDED;
                        }
                        (dl - now).min(Duration::from_millis(20))
                    }
                    None => Duration::from_millis(20),
                };
                if let Some(item) = out_chan.recv_timeout(wait.as_millis().max(1) as i64)
                    && let Err(code) = send_stream_item(
                        service,
                        resp_msg_id,
                        &item,
                        out_chan,
                        response,
                        call_reset,
                        deadline,
                        cancel,
                        &mut headers_sent,
                    )
                {
                    return code;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::metrics;

    #[test]
    fn shutdown_counts_workers_still_active_at_deadline() {
        let _lock = metrics::TEST_METRICS_RESET_LOCK.lock().unwrap();
        let template = GrpcVmTemplate::from_vm(&Vm::new(), &Module::default());
        let (state, handle) = GrpcServerState::new(template, &[], Duration::ZERO).unwrap();
        // Keep one worker registered without blocking an actual thread.
        let guard = WorkerExitGuard {
            active: Arc::clone(&state.active_workers),
        };
        *guard.active.0.lock().unwrap() += 1;
        handle.shutdown(Duration::ZERO);
        assert!(metrics::render_prometheus().lines().any(|line| {
            line == "conduit_grpc_shutdown_workers_unfinished_total 1"
        }));
        drop(guard);
        assert_eq!(*state.active_workers.0.lock().unwrap(), 0);
    }

    #[test]
    fn grpc_runtime_config_parses_and_clamps_max_message_bytes() {
        let default_cfg = GrpcRuntimeConfig::resolve_with_env(Duration::from_secs(1), |_| None);
        assert_eq!(default_cfg.max_message_bytes, DEFAULT_MAX_MESSAGE_SIZE);

        let custom = GrpcRuntimeConfig::resolve_with_env(Duration::from_secs(1), |k| {
            (k == "CONDUIT_GRPC_MAX_MESSAGE_BYTES").then(|| "4096".into())
        });
        assert_eq!(custom.max_message_bytes, 4096);

        let low = GrpcRuntimeConfig::resolve_with_env(Duration::from_secs(1), |k| {
            (k == "CONDUIT_GRPC_MAX_MESSAGE_BYTES").then(|| "8".into())
        });
        assert_eq!(low.max_message_bytes, MIN_GRPC_MESSAGE_BYTES);

        let invalid = GrpcRuntimeConfig::resolve_with_env(Duration::from_secs(1), |k| {
            (k == "CONDUIT_GRPC_MAX_MESSAGE_BYTES").then(|| "not-a-num".into())
        });
        assert_eq!(invalid.max_message_bytes, DEFAULT_MAX_MESSAGE_SIZE);
    }
}
