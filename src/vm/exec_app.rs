use std::net::TcpListener;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use crate::ir::{AppPlan, Module};
use crate::native::cron::CronSchedulerState;
use crate::native::env::exec_env_load_checked;
use crate::native::validation::is_err_or_nil_obj;
use crate::vm::exec_cold::err_msg;
use crate::vm::exec_cron::{start_cron_scheduler, stop_cron_scheduler};
use crate::vm::exec_grpc::{
    GrpcServerHandle, GrpcServerState, GrpcVmTemplate, serve_grpc_only_listener,
};
use crate::vm::exec_http::{
    SIGNAL_STOP, install_signal_handlers, serve_http_listener_with_grpc,
};
use crate::vm::value::{
    Obj, SCHEMA_APP_ERROR, SCHEMA_APP_HANDLE, SCHEMA_ENV_ERROR, SCHEMA_HTTP_ROUTER, StructData,
};
use crate::vm::{BoundedJoinHandle, CancelToken, RuntimeError, SpawnTracker, Vm};

pub const APP_RUN: u8 = 0;
pub const APP_START: u8 = 1;
pub const APP_STOP: u8 = 2;
pub const APP_IS_RUNNING: u8 = 3;

/// Grace cleanup reserve appended after the app shutdown deadline so remaining tasks and
/// workers have a bounded window to observe cancellation before unfinished counts are recorded.
pub(crate) const APP_SHUTDOWN_CLEANUP_RESERVE: Duration = Duration::from_millis(200);

// A failed hook, bind or permission check must also cancel tasks started by earlier hooks.
struct PendingAppTasks(Option<Arc<SpawnTracker>>);

impl Drop for PendingAppTasks {
    fn drop(&mut self) {
        if let Some(tasks) = &self.0 {
            tasks.trigger_force_abort();
        }
    }
}

pub(crate) struct AppHandleState {
    pub http_stop: Option<(usize, Arc<AtomicBool>, Option<BoundedJoinHandle>)>,
    pub grpc_stop: Option<(Arc<GrpcServerHandle>, Option<BoundedJoinHandle>)>,
    pub cron: Option<CronSchedulerState>,
    pub shutdown_ms: u64,
    pub on_stop_funcs: Vec<u32>,
    pub running: Arc<AtomicBool>,
    pub cancel_token: CancelToken,
    pub tasks: Arc<SpawnTracker>,
}

pub fn make_app_error(kind: &str, message: &str) -> Obj {
    let mut s = StructData::new(SCHEMA_APP_ERROR, 0, 2);
    s.set_obj(0, Obj::str(kind));
    s.set_obj(1, Obj::str(message));
    Obj::Record(Arc::new(s))
}

pub fn make_app_handle(id: i64) -> Obj {
    let mut s = StructData::new(SCHEMA_APP_HANDLE, 1, 0);
    s.set_scalar(0, id as u64);
    Obj::Record(Arc::new(s))
}

fn format_config_violations(violations: &[Obj]) -> String {
    let mut parts = Vec::with_capacity(violations.len());
    for v in violations {
        if let Obj::Record(rec) = v
            && rec.obj_len >= 3
        {
            let path = rec.get_obj(0).format_obj();
            let msg = rec.get_obj(2).format_obj();
            if path.is_empty() {
                parts.push(msg);
            } else {
                parts.push(format!("{}: {}", path, msg));
            }
        }
    }
    if parts.is_empty() {
        format!("Config validation failed ({} issue(s))", violations.len())
    } else {
        format!("Config validation failed: {}", parts.join("; "))
    }
}

impl Vm {
    fn extract_app_handle_id(&self, obj: &Obj) -> Result<usize, RuntimeError> {
        let Obj::Record(rec) = obj else {
            return Err(err_msg("Expected app.App handle"));
        };
        if rec.schema_id != SCHEMA_APP_HANDLE {
            return Err(err_msg("Expected app.App handle"));
        }
        Ok(rec.get_scalar(0) as usize)
    }

    fn extract_optional_router_id(&self, obj: &Obj) -> Result<Option<usize>, RuntimeError> {
        match obj {
            Obj::Empty => Ok(None),
            Obj::Record(rec) if rec.schema_id == SCHEMA_HTTP_ROUTER => {
                Ok(Some(rec.get_scalar(0) as usize))
            }
            _ => Err(err_msg("Expected http.Router or Empty in cdt.app")),
        }
    }

    fn validate_app_config(
        &mut self,
        module: &Module,
        plan: &AppPlan,
        s_top: usize,
        o_top: usize,
    ) -> Result<Option<String>, RuntimeError> {
        let Some(env_idx) = plan.env_plan_idx else {
            return Ok(None);
        };
        let env_plan = module
            .env_plans
            .get(env_idx as usize)
            .ok_or_else(|| err_msg("Missing EnvLoadPlan in app"))?;
        let cfg_obj = exec_env_load_checked(env_plan, &self.host.permissions)
            .map_err(|e| err_msg(&e))?;
        if let Obj::Record(rec) = &cfg_obj
            && rec.schema_id == SCHEMA_ENV_ERROR
        {
            let name = rec.get_obj(0).format_obj();
            let msg = rec.get_obj(1).format_obj();
            return Ok(Some(format!("{}: {}", name, msg)));
        }
        let mut violations = Vec::new();
        self.validate_dyn_val(module, s_top, o_top, &cfg_obj, "", &mut violations, 0)?;
        if !violations.is_empty() {
            return Ok(Some(format_config_violations(&violations)));
        }
        Ok(None)
    }

    fn run_app_hook_list(
        &mut self,
        module: &Module,
        func_ids: &[u32],
        reverse: bool,
        s_top: usize,
        o_top: usize,
        label: &str,
    ) -> Option<String> {
        let mut first_err: Option<String> = None;
        let iter: Box<dyn Iterator<Item = &u32>> = if reverse {
            Box::new(func_ids.iter().rev())
        } else {
            Box::new(func_ids.iter())
        };
        for &fid in iter {
            match self.invoke_zero_arg_cb(module, s_top, o_top, &Obj::Func(fid), 0) {
                Ok(obj) if is_err_or_nil_obj(module, &obj) && !matches!(obj, Obj::Empty) => {
                    let msg = format!("{} hook failed: {}", label, obj.format_obj());
                    if !reverse {
                        return Some(msg);
                    }
                    if first_err.is_none() {
                        first_err = Some(msg);
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    if !reverse {
                        return Some(e.message);
                    }
                    if first_err.is_none() {
                        first_err = Some(e.message);
                    }
                }
            }
        }
        crate::vm::exec_map::flush_stdout();
        first_err
    }

    fn run_app_startup_hooks(
        &mut self,
        module: &Module,
        plan: &AppPlan,
        rid: Option<usize>,
        s_top: usize,
        o_top: usize,
    ) -> Option<String> {
        if !module.on_start_funcs.is_empty()
            && !self.host.lifecycle_started
            && let Err(msg) = self.run_module_on_start(module, s_top, o_top)
        {
            return Some(msg);
        }
        if let Some(msg) = self.run_app_hook_list(
            module,
            &plan.on_start_funcs,
            false,
            s_top,
            o_top,
            "app on start",
        ) {
            return Some(msg);
        }
        if let Some(r_id) = rid {
            let router_hooks = self.host.routers[r_id].on_start.clone();
            for hook in router_hooks {
                match self.invoke_zero_arg_cb(module, s_top, o_top, &hook, 0) {
                    Ok(obj) if is_err_or_nil_obj(module, &obj) && !matches!(obj, Obj::Empty) => {
                        return Some(format!("router on_start hook failed: {}", obj.format_obj()));
                    }
                    Ok(_) => {}
                    Err(e) => return Some(e.message),
                }
            }
        }
        crate::vm::exec_map::flush_stdout();
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_app_shutdown(
        &mut self,
        module: &Module,
        rid: Option<usize>,
        shutdown_deadline: Instant,
        tasks: &SpawnTracker,
        on_stop_funcs: &[u32],
        s_top: usize,
        o_top: usize,
    ) -> Option<String> {
        let rem = shutdown_deadline.saturating_duration_since(Instant::now());
        if tasks.wait_idle(rem) > 0 {
            tasks.trigger_force_abort();
            let cleanup = shutdown_deadline + APP_SHUTDOWN_CLEANUP_RESERVE;
            let remaining_tasks = tasks.wait_idle(cleanup.saturating_duration_since(Instant::now()));
            if remaining_tasks > 0 {
                crate::native::metrics::app_shutdown_unfinished_add(remaining_tasks);
                crate::native::log::emit_log(
                    crate::native::log::LOG_WARN,
                    &format!(
                        "App shutdown deadline exceeded (+{:?} cleanup reserve); {} background task(s) still active",
                        APP_SHUTDOWN_CLEANUP_RESERVE, remaining_tasks
                    ),
                );
            }
        }
        let mut stop_err: Option<String> = None;
        if let Some(r_id) = rid {
            let router_hooks = self.host.routers[r_id].on_stop.clone();
            for hook in router_hooks {
                match self.invoke_zero_arg_cb(module, s_top, o_top, &hook, 0) {
                    Ok(obj) if is_err_or_nil_obj(module, &obj) && !matches!(obj, Obj::Empty) => {
                        if stop_err.is_none() {
                            stop_err = Some(format!(
                                "router on_stop hook failed: {}",
                                obj.format_obj()
                            ));
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        if stop_err.is_none() {
                            stop_err = Some(e.message);
                        }
                    }
                }
            }
        }
        if let Some(msg) =
            self.run_app_hook_list(module, on_stop_funcs, true, s_top, o_top, "app on stop")
            && stop_err.is_none()
        {
            stop_err = Some(msg);
        }
        if !module.on_stop_funcs.is_empty()
            && !self.host.lifecycle_stopped
            && let Err(msg) = self.run_module_on_stop(module, s_top, o_top)
            && stop_err.is_none()
        {
            stop_err = Some(msg);
        }
        crate::vm::exec_map::flush_stdout();
        stop_err
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_app_op(
        &mut self,
        module: &Module,
        s_base: usize,
        o_base: usize,
        s_top: usize,
        o_top: usize,
        aux: u8,
        a: u16,
        b: u16,
        c: u16,
    ) -> Result<(), RuntimeError> {
        match aux {
            APP_RUN | APP_START => {
                let plan = module
                    .apps
                    .get(b as usize)
                    .ok_or_else(|| err_msg("Missing AppPlan in module"))?
                    .clone();
                let rid = self.extract_optional_router_id(&self.objs[o_base + c as usize])?;
                if let (Some(r_id), Some(mpath)) = (rid, &plan.metrics_path)
                    && self.host.routers[r_id].metrics_path.is_none()
                {
                    self.host.routers[r_id].metrics_path = Some(mpath.as_str().into());
                }
                if let Some(msg) = self.validate_app_config(module, &plan, s_top, o_top)? {
                    self.objs[o_base + a as usize] = make_app_error("config_error", &msg);
                    return Ok(());
                }
                let tasks = self.host.spawn_tracker.app_scope();
                let mut pending = PendingAppTasks(Some(Arc::clone(&tasks)));
                let previous = self.host.startup_tasks.replace(Arc::clone(&tasks));
                let startup_error = self.run_app_startup_hooks(module, &plan, rid, s_top, o_top);
                self.host.startup_tasks = previous;
                if let Some(msg) = startup_error {
                    self.objs[o_base + a as usize] = make_app_error("startup_error", &msg);
                    return Ok(());
                }

                let shared_mod = self
                    .host
                    .shared_module
                    .get_or_insert_with(|| Arc::new(module.clone()))
                    .clone();
                let perms = Arc::clone(&self.host.permissions);

                if let (Some(_), Some(addr)) = (rid, &plan.http_addr) {
                    self.host
                        .permissions
                        .check_net_addr(addr.as_str())
                        .map_err(|e| err_msg(&e))?;
                }
                if let Some(ref gaddr) = plan.grpc_addr
                    && Some(gaddr.as_str()) != plan.http_addr.as_deref()
                {
                    self.host
                        .permissions
                        .check_net_addr(gaddr.as_str())
                        .map_err(|e| err_msg(&e))?;
                }

                let app_cancel = self.host.cancel_token.child();

                let cron_state = if let Some(sched_idx) = plan.schedule_idx {
                    let sched = &module.schedules[sched_idx as usize];
                    match start_cron_scheduler(
                        Arc::clone(&shared_mod),
                        sched,
                        Some(Arc::clone(&tasks)),
                        app_cancel.child(),
                        Arc::clone(&perms),
                    ) {
                        Ok(st) => Some(st),
                        Err(msg) => {
                            self.objs[o_base + a as usize] =
                                make_app_error("schedule_error", &msg);
                            return Ok(());
                        }
                    }
                } else {
                    None
                };

                let listener = match (rid, &plan.http_addr) {
                    (Some(_), Some(addr)) => match TcpListener::bind(addr.as_str()) {
                        Ok(l) => Some(l),
                        Err(e) => {
                            if let Some(st) = cron_state {
                                let _ = stop_cron_scheduler(
                                    st,
                                    Instant::now() + APP_SHUTDOWN_CLEANUP_RESERVE,
                                );
                            }
                            self.objs[o_base + a as usize] =
                                make_app_error("bind_error", &e.to_string());
                            return Ok(());
                        }
                    },
                    _ => None,
                };

                let grpc_setup = if !plan.grpc_service_indices.is_empty() {
                    let svc_indices: Vec<usize> =
                        plan.grpc_service_indices.iter().map(|&i| i as usize).collect();
                    let mut template = GrpcVmTemplate::from_vm(self, module);
                    template.spawn_tracker = Arc::clone(&tasks);
                    let (grpc_state, grpc_handle) = match GrpcServerState::new(
                        template,
                        &svc_indices,
                        Duration::from_millis(plan.shutdown_ms),
                    ) {
                        Ok(pair) => pair,
                        Err(msg) => {
                            if let Some(st) = cron_state {
                                let _ = stop_cron_scheduler(
                                    st,
                                    Instant::now() + APP_SHUTDOWN_CLEANUP_RESERVE,
                                );
                            }
                            self.objs[o_base + a as usize] = make_app_error("config_error", &msg);
                            return Ok(());
                        }
                    };
                    let grpc_handle = Arc::new(grpc_handle);
                    let shared_with_http = listener.is_some()
                        && (plan.grpc_addr.is_none() || plan.grpc_addr == plan.http_addr);
                    let separate_listener = if !shared_with_http {
                        if let Some(ref gaddr) = plan.grpc_addr {
                            match TcpListener::bind(gaddr.as_str()) {
                                Ok(gl) => Some(gl),
                                Err(e) => {
                                    grpc_handle.shutdown(Duration::from_millis(100));
                                    if let Some(st) = cron_state {
                                        let _ = stop_cron_scheduler(
                                            st,
                                            Instant::now() + APP_SHUTDOWN_CLEANUP_RESERVE,
                                        );
                                    }
                                    self.objs[o_base + a as usize] =
                                        make_app_error("bind_error", &e.to_string());
                                    return Ok(());
                                }
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    Some((grpc_state, grpc_handle, shared_with_http, separate_listener))
                } else {
                    None
                };

                let (http_grpc_state, mut separate_grpc) = match grpc_setup {
                    Some((state, handle, true, _)) => (Some((state, handle)), None),
                    Some((state, handle, false, sep)) => (None, sep.map(|l| (state, handle, l))),
                    None => (None, None),
                };
                // A gRPC-only app.run serves on this thread. All other separate
                // listeners must start successfully before we publish an app handle.
                let mut grpc_background = None;
                if (aux == APP_START || listener.is_some())
                    && let Some((state, handle, socket)) = separate_grpc.take()
                {
                    match BoundedJoinHandle::spawn("conduit-grpc-accept", move || {
                        serve_grpc_only_listener(socket, state, false);
                    }) {
                        Ok(join) => grpc_background = Some((handle, Some(join))),
                        Err(err) => {
                            handle.shutdown(Duration::ZERO);
                            if let Some(st) = cron_state {
                                let _ = stop_cron_scheduler(st, Instant::now() + APP_SHUTDOWN_CLEANUP_RESERVE);
                            }
                            self.objs[o_base + a as usize] = make_app_error("startup_error", &err.to_string());
                            return Ok(());
                        }
                    }
                }
                if aux == APP_RUN {
                    pending.0 = None;
                    if let (Some(r_id), Some(l)) = (rid, listener) {
                        let _ = self.host.routers[r_id].reset_cancel_token();
                        let stop_flag = Arc::clone(&self.host.routers[r_id].stop_flag);
                        serve_http_listener_with_grpc(
                            Arc::clone(&shared_mod),
                            self.host.routers.clone(),
                            self.host.http_clients.clone(),
                            self.host.db_pools.clone(),
                            self.host.db_pool_free.clone(),
                            Arc::clone(&tasks),
                            self.script_args.clone(),
                            Arc::clone(&perms),
                            self.host.password_hash_gate.clone(),
                            r_id,
                            l,
                            stop_flag,
                            true,
                            http_grpc_state.as_ref().map(|(s, _)| Arc::clone(s)),
                        );
                        let shutdown_deadline =
                            Instant::now() + Duration::from_millis(plan.shutdown_ms);
                        self.host.routers[r_id].cancel_active();
                        if let Some((_, ghandle)) = http_grpc_state {
                            ghandle.shutdown_until(shutdown_deadline);
                        }
                        if let Some((ghandle, Some(mut join))) = grpc_background {
                            ghandle.shutdown_until(shutdown_deadline);
                            let _ = join.join_until(shutdown_deadline + APP_SHUTDOWN_CLEANUP_RESERVE);
                        }
                        app_cancel.cancel();
                        if let Some(st) = cron_state {
                            let _ = stop_cron_scheduler(
                                st,
                                shutdown_deadline + APP_SHUTDOWN_CLEANUP_RESERVE,
                            );
                        }
                        let stop_err = self.finish_app_shutdown(
                            module,
                            rid,
                            shutdown_deadline,
                            &tasks,
                            &plan.on_stop_funcs,
                            s_top,
                            o_top,
                        );
                        self.objs[o_base + a as usize] = match stop_err {
                            Some(msg) => make_app_error("shutdown_error", &msg),
                            None => Obj::Empty,
                        };
                    } else if let Some((gstate, ghandle, gl)) = separate_grpc {
                        serve_grpc_only_listener(gl, Arc::clone(&gstate), true);
                        let shutdown_deadline =
                            Instant::now() + Duration::from_millis(plan.shutdown_ms);
                        ghandle.shutdown_until(shutdown_deadline);
                        app_cancel.cancel();
                        if let Some(st) = cron_state {
                            let _ = stop_cron_scheduler(
                                st,
                                shutdown_deadline + APP_SHUTDOWN_CLEANUP_RESERVE,
                            );
                        }
                        let stop_err = self.finish_app_shutdown(
                            module,
                            rid,
                            shutdown_deadline,
                            &tasks,
                            &plan.on_stop_funcs,
                            s_top,
                            o_top,
                        );
                        self.objs[o_base + a as usize] = match stop_err {
                            Some(msg) => make_app_error("shutdown_error", &msg),
                            None => Obj::Empty,
                        };
                    } else {
                        SIGNAL_STOP.store(false, Ordering::Release);
                        install_signal_handlers();
                        while !SIGNAL_STOP.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        let shutdown_deadline =
                            Instant::now() + Duration::from_millis(plan.shutdown_ms);
                        app_cancel.cancel();
                        if let Some(st) = cron_state {
                            let _ = stop_cron_scheduler(
                                st,
                                shutdown_deadline + APP_SHUTDOWN_CLEANUP_RESERVE,
                            );
                        }
                        let stop_err = self.finish_app_shutdown(
                            module,
                            rid,
                            shutdown_deadline,
                            &tasks,
                            &plan.on_stop_funcs,
                            s_top,
                            o_top,
                        );
                        self.objs[o_base + a as usize] = match stop_err {
                            Some(msg) => make_app_error("shutdown_error", &msg),
                            None => Obj::Empty,
                        };
                    }
                } else {
                    let grpc_stop = http_grpc_state.as_ref()
                        .map(|(_, handle)| (Arc::clone(handle), None))
                        .or(grpc_background);
                    let http_stop = if let (Some(r_id), Some(l)) = (rid, listener) {
                        let _ = self.host.routers[r_id].reset_cancel_token();
                        let stop_flag = Arc::clone(&self.host.routers[r_id].stop_flag);
                        let stop_bg = Arc::clone(&stop_flag);
                        let routers = self.host.routers.clone();
                        let http_clients = self.host.http_clients.clone();
                        let db_pools = self.host.db_pools.clone();
                        let db_pool_free = self.host.db_pool_free.clone();
                        let spawn_tracker = Arc::clone(&tasks);
                        let script_args = self.script_args.clone();
                        let perms_bg = Arc::clone(&perms);
                        let password_gate_bg = self.host.password_hash_gate.clone();
                        let mod_bg = Arc::clone(&shared_mod);
                        let grpc_bg = http_grpc_state.as_ref().map(|(s, _)| Arc::clone(s));
                        let handle = BoundedJoinHandle::spawn("conduit-http-accept", move || {
                            serve_http_listener_with_grpc(
                                mod_bg,
                                routers,
                                http_clients,
                                db_pools,
                                db_pool_free,
                                spawn_tracker,
                                script_args,
                                perms_bg,
                                password_gate_bg,
                                r_id,
                                l,
                                stop_bg,
                                false,
                                grpc_bg,
                            );
                        });
                        match handle {
                            Ok(join) => Some((r_id, stop_flag, Some(join))),
                            Err(err) => {
                                let deadline = Instant::now() + APP_SHUTDOWN_CLEANUP_RESERVE;
                                if let Some((ghandle, join)) = grpc_stop {
                                    ghandle.shutdown(Duration::ZERO);
                                    if let Some(mut join) = join {
                                        let _ = join.join_until(deadline);
                                    }
                                }
                                if let Some(st) = cron_state {
                                    let _ = stop_cron_scheduler(st, deadline);
                                }
                                self.objs[o_base + a as usize] = make_app_error("startup_error", &err.to_string());
                                return Ok(());
                            }
                        }
                    } else {
                        None
                    };

                    pending.0 = None;
                    let id = self.host.app_handles.len();
                    self.host.app_handles.push(Some(AppHandleState {
                        http_stop,
                        grpc_stop,
                        cron: cron_state,
                        shutdown_ms: plan.shutdown_ms,
                        on_stop_funcs: plan.on_stop_funcs,
                        running: Arc::new(AtomicBool::new(true)),
                        cancel_token: app_cancel,
                        tasks,
                    }));
                    self.objs[o_base + a as usize] = make_app_handle(id as i64);
                }
            }
            APP_STOP => {
                let id = self.extract_app_handle_id(&self.objs[o_base + b as usize])?;
                let stop_plan = if let Some(Some(state)) = self.host.app_handles.get_mut(id) {
                    if !state.running.swap(false, Ordering::AcqRel) {
                        None
                    } else {
                        let http_stop = state.http_stop.take();
                        let grpc_stop = state.grpc_stop.take();
                        let cron = state.cron.take();
                        let shutdown_ms = state.shutdown_ms;
                        let on_stop_funcs = state.on_stop_funcs.clone();
                        let cancel_token = state.cancel_token.clone();
                        Some((http_stop, grpc_stop, cron, shutdown_ms, on_stop_funcs, cancel_token, Arc::clone(&state.tasks)))
                    }
                } else {
                    None
                };

                let stop_err = if let Some((
                    http_stop,
                    grpc_stop,
                    cron,
                    shutdown_ms,
                    on_stop_funcs,
                    cancel_token,
                    tasks,
                )) = stop_plan
                {
                    let shutdown_deadline =
                        Instant::now() + Duration::from_millis(shutdown_ms);
                    cancel_token.cancel();
                    let mut rid_opt = None;
                    let mut http_handle = None;
                    if let Some((rid, stop_flag, handle)) = http_stop {
                        rid_opt = Some(rid);
                        self.host.routers[rid].cancel_active();
                        stop_flag.store(true, Ordering::Release);
                        self.wake_router_listener(rid);
                        http_handle = handle;
                    }
                    if let Some((ghandle, gthread)) = grpc_stop {
                        ghandle.shutdown_until(shutdown_deadline);
                        if let Some(mut gh) = gthread {
                            let _ = gh.join_until(shutdown_deadline + APP_SHUTDOWN_CLEANUP_RESERVE);
                        }
                    }
                    if let Some(mut h) = http_handle {
                        let _ = h.join_until(shutdown_deadline + APP_SHUTDOWN_CLEANUP_RESERVE);
                    }
                    if let Some(st) = cron {
                        let _ = stop_cron_scheduler(
                            st,
                            shutdown_deadline + APP_SHUTDOWN_CLEANUP_RESERVE,
                        );
                    }
                    self.finish_app_shutdown(
                        module,
                        rid_opt,
                        shutdown_deadline,
                        &tasks,
                        &on_stop_funcs,
                        s_top,
                        o_top,
                    )
                } else {
                    None
                };
                self.objs[o_base + a as usize] = match stop_err {
                    Some(msg) => make_app_error("shutdown_error", &msg),
                    None => Obj::Empty,
                };
            }
            APP_IS_RUNNING => {
                let id = self.extract_app_handle_id(&self.objs[o_base + b as usize])?;
                let is_running = self
                    .host
                    .app_handles
                    .get(id)
                    .and_then(|slot| slot.as_ref())
                    .is_some_and(|st| st.running.load(Ordering::Acquire));
                self.scalars[s_base + a as usize] = u64::from(is_running);
            }
            _ => return Err(err_msg("Unknown app sub-op")),
        }
        Ok(())
    }
}
