use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::native::chan::{
    CHAN_CAP, CHAN_CLOSE, CHAN_FAIL, CHAN_IS_CLOSED, CHAN_IS_EMPTY, CHAN_LEN, CHAN_OPEN, CHAN_RECV,
    CHAN_RECV_TIMEOUT, CHAN_SEND, CHAN_TRY_RECV, CHAN_TRY_SEND, ChanTryRecv, ChannelState,
    extract_chan, make_chan_handle, open_channel_arc,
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

    fn channel_wait(&self) -> Result<Duration, RuntimeError> {
        if let Some(reason) = self.check_call_cancelled() {
            return Err(err_msg(reason));
        }
        let poll = Duration::from_millis(20);
        Ok(self.host.exec_deadline.map_or(poll, |dl| {
            dl.saturating_duration_since(Instant::now()).min(poll)
        }))
    }

    fn recv_cancellable(
        &self,
        ch: &ChannelState,
        timeout: Option<Duration>,
    ) -> Result<Obj, RuntimeError> {
        let start = Instant::now();
        loop {
            let mut wait = self.channel_wait()?;
            match ch.try_recv_stream() {
                ChanTryRecv::Item(val) => return Ok(val),
                ChanTryRecv::Closed => return Ok(Obj::Empty),
                ChanTryRecv::Empty => {}
            }
            if let Some(limit) = timeout {
                let remaining = limit.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Ok(Obj::Empty);
                }
                wait = wait.min(remaining);
            }
            if let Some(val) = ch.recv_timeout(wait.as_millis().max(1) as i64) {
                return Ok(val);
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
                let sent = if (self.exec_hooks & 16) != 0 {
                    ch.send_with_wait(val, || self.channel_wait().map(Some))?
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
                self.objs[o_base + a as usize] = if (self.exec_hooks & 16) != 0 {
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
                self.objs[o_base + a as usize] = if (self.exec_hooks & 16) != 0 {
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
            _ => return Err(err_msg(&format!("Unknown cdt.chan op {}", aux))),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
