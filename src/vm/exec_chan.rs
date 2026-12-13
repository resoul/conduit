use std::sync::Arc;
use std::time::Duration;

use crate::native::chan::{
    CHAN_CAP, CHAN_CLOSE, CHAN_FAIL, CHAN_IS_CLOSED, CHAN_IS_EMPTY, CHAN_LEN, CHAN_OPEN, CHAN_RECV,
    CHAN_RECV_TIMEOUT, CHAN_SELECT, CHAN_SEND, CHAN_TRY_RECV, CHAN_TRY_SEND, ChanRecvOutcome,
    ChannelState, extract_chan, make_chan_handle, make_select_result_obj, open_channel_arc,
    select_channels_with_cancel,
};
use crate::vm::exec_cold::err_msg;
use crate::vm::value::Obj;
use crate::vm::{RuntimeError, Vm};

impl Vm {
    fn extract_channel(
        &self,
        o_base: usize,
        reg: u16,
        ctx: &str,
    ) -> Result<Arc<ChannelState>, RuntimeError> {
        extract_chan(&self.objs[o_base + reg as usize])
            .ok_or_else(|| err_msg(&format!("Expected Chan in {}", ctx)))
    }

    fn recv_cancellable(
        &self,
        ch: &Arc<ChannelState>,
        timeout: Option<Duration>,
    ) -> Result<Obj, RuntimeError> {
        match ch.recv_with_cancel(
            timeout,
            self.host.exec_deadline,
            &self.host.cancel_token,
            self.host.exec_reset_flag.as_deref(),
        ) {
            ChanRecvOutcome::Item(val) => Ok(val),
            ChanRecvOutcome::Closed | ChanRecvOutcome::TimedOut => Ok(Obj::Empty),
            ChanRecvOutcome::Cancelled(fallback) => {
                Err(err_msg(self.check_call_cancelled().unwrap_or(fallback)))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_chan_op(
        &mut self,
        s_base: usize,
        o_base: usize,
        aux: u8,
        a: u16,
        b: u16,
        c: u16,
    ) -> Result<(), RuntimeError> {
        match aux {
            CHAN_OPEN => {
                let cap = self.scalars[s_base + b as usize] as i64;
                self.objs[o_base + a as usize] = make_chan_handle(open_channel_arc(cap));
            }
            CHAN_SEND => {
                let ch = self.extract_channel(o_base, b, "Chan.send()")?;
                let val = self.objs[o_base + c as usize].clone();
                let sent = if (self.exec_hooks & 16) != 0
                    || self.host.exec_deadline.is_some()
                    || self.host.exec_reset_flag.is_some()
                    || self.host.cancel_token.is_cancelled()
                {
                    ch.send_with_cancel(
                        val,
                        self.host.exec_deadline,
                        &self.host.cancel_token,
                        self.host.exec_reset_flag.as_deref(),
                    )
                    .map_err(|fallback| err_msg(self.check_call_cancelled().unwrap_or(fallback)))?
                } else {
                    ch.send(val)
                };
                self.scalars[s_base + a as usize] = u64::from(sent);
            }
            CHAN_TRY_SEND => {
                let ch = self.extract_channel(o_base, b, "Chan.try_send()")?;
                let val = self.objs[o_base + c as usize].clone();
                let sent = ch.try_send(val);
                self.scalars[s_base + a as usize] = u64::from(sent);
            }
            CHAN_RECV => {
                let ch = self.extract_channel(o_base, b, "Chan.recv()")?;
                self.objs[o_base + a as usize] = if (self.exec_hooks & 16) != 0
                    || self.host.exec_deadline.is_some()
                    || self.host.exec_reset_flag.is_some()
                    || self.host.cancel_token.is_cancelled()
                {
                    self.recv_cancellable(&ch, None)?
                } else {
                    ch.recv().unwrap_or(Obj::Empty)
                };
            }
            CHAN_TRY_RECV => {
                let ch = self.extract_channel(o_base, b, "Chan.try_recv()")?;
                self.objs[o_base + a as usize] = ch.try_recv().unwrap_or(Obj::Empty);
            }
            CHAN_RECV_TIMEOUT => {
                let ch = self.extract_channel(o_base, b, "Chan.recv_timeout()")?;
                let timeout_ms = self.scalars[s_base + c as usize] as i64;
                self.objs[o_base + a as usize] = if (self.exec_hooks & 16) != 0
                    || self.host.exec_deadline.is_some()
                    || self.host.exec_reset_flag.is_some()
                    || self.host.cancel_token.is_cancelled()
                {
                    self.recv_cancellable(
                        &ch,
                        Some(Duration::from_millis(timeout_ms.max(0) as u64)),
                    )?
                } else {
                    ch.recv_timeout(timeout_ms).unwrap_or(Obj::Empty)
                };
            }
            CHAN_CLOSE => {
                let ch = self.extract_channel(o_base, b, "Chan.close()")?;
                ch.close();
            }
            CHAN_FAIL => {
                let ch = self.extract_channel(o_base, b, "Chan.fail()")?;
                let err_obj = self.objs[o_base + c as usize].clone();
                let _ = ch.fail(err_obj);
            }
            CHAN_LEN => {
                let ch = self.extract_channel(o_base, b, "Chan.len()")?;
                self.scalars[s_base + a as usize] = ch.len() as u64;
            }
            CHAN_CAP => {
                let ch = self.extract_channel(o_base, b, "Chan.cap()")?;
                self.scalars[s_base + a as usize] = ch.cap() as u64;
            }
            CHAN_IS_EMPTY => {
                let ch = self.extract_channel(o_base, b, "Chan.is_empty()")?;
                self.scalars[s_base + a as usize] = u64::from(ch.is_empty());
            }
            CHAN_IS_CLOSED => {
                let ch = self.extract_channel(o_base, b, "Chan.is_closed()")?;
                self.scalars[s_base + a as usize] = u64::from(ch.is_closed());
            }
            CHAN_SELECT => {
                let Obj::List(crate::vm::value::ListStorage::Obj(items)) =
                    self.objs[o_base + b as usize].resolved()
                else {
                    return Err(err_msg("Expected [Chan] in chan.select()"));
                };
                let mut channels = Vec::with_capacity(items.len());
                for item in items.iter() {
                    let ch = crate::native::chan::extract_chan(item)
                        .ok_or_else(|| err_msg("Expected Chan element in chan.select()"))?;
                    channels.push(ch);
                }
                let timeout_ms = if c == u16::MAX {
                    None
                } else {
                    Some(self.scalars[s_base + c as usize] as i64)
                };
                let outcome = select_channels_with_cancel(
                    &channels,
                    timeout_ms,
                    &self.host.cancel_token,
                    self.host.exec_deadline,
                    self.host.exec_reset_flag.as_deref(),
                )
                .map_err(|fallback| err_msg(self.check_call_cancelled().unwrap_or(fallback)))?;
                self.objs[o_base + a as usize] = make_select_result_obj(outcome);
            }
            _ => return Err(err_msg(&format!("Unknown cdt.chan op {}", aux))),
        }
        Ok(())
    }

    fn extract_task(
        &self,
        o_base: usize,
        reg: u16,
        ctx: &str,
    ) -> Result<Arc<crate::native::task::TaskState>, RuntimeError> {
        crate::native::task::extract_task(&self.objs[o_base + reg as usize])
            .ok_or_else(|| err_msg(&format!("Expected Task in {}", ctx)))
    }

    fn extract_task_list(
        &self,
        o_base: usize,
        reg: u16,
        ctx: &str,
    ) -> Result<Vec<Arc<crate::native::task::TaskState>>, RuntimeError> {
        let Obj::List(crate::vm::value::ListStorage::Obj(items)) =
            self.objs[o_base + reg as usize].resolved()
        else {
            return Err(err_msg(&format!("Expected [Task] in {}", ctx)));
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items.iter() {
            let st = crate::native::task::extract_task(item)
                .ok_or_else(|| err_msg(&format!("Expected Task element in {}", ctx)))?;
            out.push(st);
        }
        Ok(out)
    }

    pub(crate) fn exec_task_op(
        &mut self,
        s_base: usize,
        o_base: usize,
        aux: u8,
        a: u16,
        b: u16,
        c: u16,
    ) -> Result<(), RuntimeError> {
        const TASK_JOIN: u8 = 0;
        const TASK_JOIN_TIMEOUT: u8 = 1;
        const TASK_IS_DONE: u8 = 2;
        const TASK_CANCEL: u8 = 3;
        const TASK_JOIN_ALL: u8 = 4;
        const TASK_JOIN_ALL_TIMEOUT: u8 = 5;

        match aux {
            TASK_JOIN => {
                let t = self.extract_task(o_base, b, "Task.join()")?;
                let res = t
                    .join_with_cancel(
                        &self.host.cancel_token,
                        self.host.exec_deadline,
                        self.host.exec_reset_flag.as_deref(),
                    )
                    .map_err(|fallback| err_msg(self.check_call_cancelled().unwrap_or(fallback)))?;
                self.objs[o_base + a as usize] = res;
            }
            TASK_JOIN_TIMEOUT => {
                let t = self.extract_task(o_base, b, "Task.join_timeout()")?;
                let timeout_ms = self.scalars[s_base + c as usize] as i64;
                let res = t
                    .join_timeout_with_cancel(
                        timeout_ms,
                        &self.host.cancel_token,
                        self.host.exec_deadline,
                        self.host.exec_reset_flag.as_deref(),
                    )
                    .map_err(|fallback| err_msg(self.check_call_cancelled().unwrap_or(fallback)))?;
                self.objs[o_base + a as usize] = res;
            }
            TASK_IS_DONE => {
                let t = self.extract_task(o_base, b, "Task.is_done()")?;
                self.scalars[s_base + a as usize] = u64::from(t.is_done());
            }
            TASK_CANCEL => {
                let t = self.extract_task(o_base, b, "Task.cancel()")?;
                t.cancel();
            }
            TASK_JOIN_ALL => {
                let tasks = self.extract_task_list(o_base, b, "join_all()")?;
                let out = crate::native::task::join_all_with_cancel(
                    &tasks,
                    None,
                    &self.host.cancel_token,
                    self.host.exec_deadline,
                    self.host.exec_reset_flag.as_deref(),
                )
                .map_err(|fallback| err_msg(self.check_call_cancelled().unwrap_or(fallback)))?;
                self.objs[o_base + a as usize] =
                    Obj::List(crate::vm::value::ListStorage::Obj(Arc::new(out)));
            }
            TASK_JOIN_ALL_TIMEOUT => {
                let tasks = self.extract_task_list(o_base, b, "join_all_timeout()")?;
                let timeout_ms = self.scalars[s_base + c as usize] as i64;
                let out = crate::native::task::join_all_with_cancel(
                    &tasks,
                    Some(timeout_ms),
                    &self.host.cancel_token,
                    self.host.exec_deadline,
                    self.host.exec_reset_flag.as_deref(),
                )
                .map_err(|fallback| err_msg(self.check_call_cancelled().unwrap_or(fallback)))?;
                self.objs[o_base + a as usize] =
                    Obj::List(crate::vm::value::ListStorage::Obj(Arc::new(out)));
            }
            _ => return Err(err_msg(&format!("Unknown task op {}", aux))),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn rpc_deadline_interrupts_full_send_and_long_receive() {
        let mut vm = Vm::new();
        let ch = open_channel_arc(1);
        vm.objs[0] = make_chan_handle(Arc::clone(&ch));
        vm.objs[1] = Obj::str("blocked");
        assert!(ch.send(Obj::str("first")));
        let fallback = Arc::clone(&ch);
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let release = std::thread::spawn(move || {
            // Bound the test even if send stops observing the deadline.
            if matches!(
                wait.recv_timeout(Duration::from_secs(2)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                fallback.close();
            }
        });
        vm.set_call_cancellation(Some(Instant::now() + Duration::from_millis(20)), None);
        let result = vm.exec_chan_op(0, 0, CHAN_SEND, 2, 0, 1);
        drop(done);
        release.join().unwrap();
        assert_eq!(result.unwrap_err().message, "RPC deadline exceeded");
        assert_eq!(ch.len(), 1);
        assert!(matches!(ch.try_recv(), Some(Obj::Str(s)) if s.as_str() == "first"));

        let mut vm = Vm::new();
        vm.objs[0] = make_chan_handle(ch);
        vm.scalars[1] = 2000;
        vm.set_call_cancellation(Some(Instant::now() + Duration::from_millis(20)), None);
        let err = vm
            .exec_chan_op(0, 0, CHAN_RECV_TIMEOUT, 2, 0, 1)
            .unwrap_err();
        assert_eq!(err.message, "RPC deadline exceeded");
    }

    #[test]
    fn channel_timeout_can_expire_before_rpc_deadline() {
        let mut vm = Vm::new();
        vm.set_call_cancellation(Some(Instant::now() + Duration::from_secs(2)), None);
        vm.objs[0] = make_chan_handle(open_channel_arc(1));
        vm.objs[2] = Obj::str("previous");
        vm.scalars[1] = 5;
        vm.exec_chan_op(0, 0, CHAN_RECV_TIMEOUT, 2, 0, 1).unwrap();
        assert!(matches!(vm.objs[2], Obj::Empty));
        assert!(!vm.host.cancel_token.is_cancelled());
    }

    #[test]
    fn cancellable_recv_drains_last_message_before_reporting_close() {
        let mut vm = Vm::new();
        vm.set_call_cancellation(None, None);
        let ch = open_channel_arc(1);
        vm.objs[0] = make_chan_handle(Arc::clone(&ch));

        assert!(ch.send(Obj::str("last")));
        ch.close();

        vm.exec_chan_op(0, 0, CHAN_RECV, 1, 0, 0).unwrap();
        assert!(matches!(&vm.objs[1], Obj::Str(s) if s.as_str() == "last"));
        vm.exec_chan_op(0, 0, CHAN_RECV, 1, 0, 0).unwrap();
        assert!(matches!(vm.objs[1], Obj::Empty));
    }
}
