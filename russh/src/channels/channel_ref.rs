use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::mpsc::{self, Sender};
use tokio::sync::{Notify, oneshot};

use super::{ChannelInboundReceiver, ChannelReadHalf, ReceiveSender, WindowSizeRef, receive_queue};
use crate::{ChannelId, ChannelMsg};

#[derive(Debug, Default)]
pub(crate) struct DirtyChannels {
    ids: Mutex<Vec<ChannelId>>,
    notify: Notify,
}

impl DirtyChannels {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn push(&self, id: ChannelId) {
        self.ids.lock().unwrap_or_else(|e| e.into_inner()).push(id);
        self.notify.notify_one();
    }

    pub(crate) fn take_all(&self) -> Vec<ChannelId> {
        let mut ids = self.ids.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *ids)
    }

    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

#[derive(Debug)]
pub(crate) struct ReceiveCredit {
    channel_id: OnceLock<ChannelId>,
    pub(crate) consumed: AtomicU32,
    threshold: u32,
    scheduled: AtomicBool,
    dirty: Arc<DirtyChannels>,
}

impl ReceiveCredit {
    pub(crate) fn new(
        channel_id: Option<ChannelId>,
        dirty: Arc<DirtyChannels>,
        window_size: u32,
    ) -> Arc<Self> {
        let bound_id = OnceLock::new();
        if let Some(id) = channel_id {
            let _ = bound_id.set(id);
        }
        Arc::new(Self {
            channel_id: bound_id,
            consumed: AtomicU32::new(0),
            threshold: (window_size / 2).max(1),
            scheduled: AtomicBool::new(false),
            dirty,
        })
    }

    pub(crate) fn bind_channel_id(&self, id: ChannelId) {
        let _ = self.channel_id.set(id);
        if self.consumed.load(Ordering::SeqCst) >= self.threshold {
            self.schedule();
        }
    }

    fn schedule(&self) {
        if let Some(&id) = self.channel_id.get()
            && !self.scheduled.swap(true, Ordering::SeqCst)
        {
            self.dirty.push(id);
        }
    }

    pub(crate) fn consume(&self, length: usize) {
        let Ok(length) = u32::try_from(length) else {
            return;
        };
        if length == 0 {
            return;
        }
        // The peer's receive-window debit bounds outstanding credit to u32.
        let previous = self.consumed.fetch_add(length, Ordering::SeqCst);
        if previous.saturating_add(length) >= self.threshold {
            self.schedule();
        }
    }

    pub(crate) fn consume_force(&self, length: usize) {
        if let Ok(length) = u32::try_from(length)
            && length > 0
        {
            self.consumed.fetch_add(length, Ordering::SeqCst);
        }
        if self.consumed.load(Ordering::SeqCst) > 0 {
            self.schedule();
        }
    }

    pub(crate) fn take_flush(&self) -> u32 {
        // Reset before swapping credit: concurrent consumption either belongs to
        // this flush or schedules another one, so there is no lost wakeup.
        self.scheduled.store(false, Ordering::SeqCst);
        self.consumed.swap(0, Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenReplyOutcome {
    Delivered,
    Cancelled,
    Unmanaged,
}

#[derive(Debug)]
pub(crate) enum ChannelInboundSender {
    Mpsc(Sender<ChannelMsg>),
    Consumption(ReceiveSender),
}

/// A handle to the [`super::Channel`]'s to be able to transmit messages
/// to it and update it's `window_size`.
#[derive(Debug)]
pub struct ChannelRef {
    inbound: ChannelInboundSender,
    pub(super) window_size: WindowSizeRef,
    open_reply: Mutex<Option<oneshot::Sender<ChannelMsg>>>,
    pub(crate) receive: Option<Arc<ReceiveCredit>>,
}

impl ChannelRef {
    pub fn new(sender: Sender<ChannelMsg>) -> Self {
        Self {
            inbound: ChannelInboundSender::Mpsc(sender),
            window_size: WindowSizeRef::new(0),
            open_reply: Mutex::new(None),
            receive: None,
        }
    }

    pub(crate) fn pending(
        buffer_size: usize,
        consumption: Option<(&Arc<DirtyChannels>, u32)>,
    ) -> (Self, ChannelReadHalf, oneshot::Receiver<ChannelMsg>) {
        let (open_tx, open_rx) = oneshot::channel();
        let (inbound, read_half, receive) = if let Some((dirty, window_size)) = consumption {
            let credit = ReceiveCredit::new(None, dirty.clone(), window_size);
            let (sender, queue) = receive_queue(credit.clone());
            (
                ChannelInboundSender::Consumption(sender),
                ChannelReadHalf {
                    inbound: ChannelInboundReceiver::Consumption(queue),
                    receive: Some(credit.clone()),
                    eof_seen: false,
                },
                Some(credit),
            )
        } else {
            let (sender, receiver) = mpsc::channel(buffer_size);
            (
                ChannelInboundSender::Mpsc(sender),
                ChannelReadHalf {
                    inbound: ChannelInboundReceiver::Mpsc(receiver),
                    receive: None,
                    eof_seen: false,
                },
                None,
            )
        };
        (
            Self {
                inbound,
                window_size: WindowSizeRef::new(0),
                open_reply: Mutex::new(Some(open_tx)),
                receive,
            },
            read_half,
            open_rx,
        )
    }

    pub(crate) fn inbound_consumption(
        id: ChannelId,
        dirty: &Arc<DirtyChannels>,
        local_window_size: u32,
        remote_window_size: u32,
    ) -> (Self, ChannelReadHalf, WindowSizeRef) {
        let credit = ReceiveCredit::new(Some(id), dirty.clone(), local_window_size);
        let (sender, queue) = receive_queue(credit.clone());
        let window_size = WindowSizeRef::new(remote_window_size);
        (
            Self {
                inbound: ChannelInboundSender::Consumption(sender),
                window_size: window_size.clone(),
                open_reply: Mutex::new(None),
                receive: Some(credit.clone()),
            },
            ChannelReadHalf {
                inbound: ChannelInboundReceiver::Consumption(queue),
                receive: Some(credit),
                eof_seen: false,
            },
            window_size,
        )
    }

    pub(crate) fn bind_channel_id(&self, id: ChannelId) {
        if let Some(receive) = &self.receive {
            receive.bind_channel_id(id);
        }
    }

    pub(crate) fn is_open_cancelled(&self) -> bool {
        let open_reply = self.open_reply.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = open_reply.as_ref() {
            tx.is_closed()
        } else {
            match &self.inbound {
                ChannelInboundSender::Mpsc(sender) => sender.is_closed(),
                ChannelInboundSender::Consumption(sender) => sender.is_closed(),
            }
        }
    }

    pub(crate) async fn send_open_reply(&self, message: ChannelMsg) -> OpenReplyOutcome {
        let open_reply = self
            .open_reply
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(tx) = open_reply {
            if tx.send(message).is_ok() {
                OpenReplyOutcome::Delivered
            } else {
                OpenReplyOutcome::Cancelled
            }
        } else {
            let _ = self.deliver(message).await;
            OpenReplyOutcome::Unmanaged
        }
    }

    pub(crate) async fn deliver(&self, message: ChannelMsg) -> Result<(), crate::Error> {
        match &self.inbound {
            ChannelInboundSender::Consumption(sender) => sender.send(message),
            ChannelInboundSender::Mpsc(sender) => {
                if matches!(message, ChannelMsg::WindowAdjusted { .. }) {
                    // WindowSizeRef already wakes writers; this event is informational.
                    let _ = sender.try_send(message);
                } else {
                    let _ = sender.send(message).await;
                }
                Ok(())
            }
        }
    }

    pub(crate) fn window_size(&self) -> &WindowSizeRef {
        &self.window_size
    }
}

impl Drop for ChannelRef {
    fn drop(&mut self) {
        self.window_size.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_schedules_consumption_accumulated_before_channel_id_assignment() {
        let dirty = DirtyChannels::new();
        let credit = ReceiveCredit::new(None, dirty.clone(), 1024);
        credit.consume(512);
        assert!(dirty.take_all().is_empty());

        credit.bind_channel_id(ChannelId(7));

        assert_eq!(dirty.take_all(), vec![ChannelId(7)]);
        assert_eq!(credit.take_flush(), 512);
    }

    #[test]
    fn full_u32_channel_id_and_window_credit_are_preserved() {
        let dirty = DirtyChannels::new();
        let credit = ReceiveCredit::new(Some(ChannelId(u32::MAX)), dirty.clone(), u32::MAX);
        credit.consume(u32::MAX as usize);
        credit.consume(0);
        credit.bind_channel_id(ChannelId(7));
        assert_eq!(dirty.take_all(), vec![ChannelId(u32::MAX)]);
        assert_eq!(credit.take_flush(), u32::MAX);
        assert_eq!(credit.take_flush(), 0);
    }

    #[tokio::test]
    async fn pending_open_reply_is_independent_of_the_read_queue_in_both_modes() {
        for consumption in [false, true] {
            let dirty = DirtyChannels::new();
            let (reference, reader, open_rx) =
                ChannelRef::pending(1, consumption.then_some((&dirty, 1024)));
            drop(reader);
            assert!(!reference.is_open_cancelled());
            reference.bind_channel_id(ChannelId(7));
            assert!(dirty.take_all().is_empty());
            assert_eq!(
                reference
                    .send_open_reply(ChannelMsg::OpenFailure(
                        crate::ChannelOpenFailure::AdministrativelyProhibited
                    ))
                    .await,
                OpenReplyOutcome::Delivered,
            );
            assert!(matches!(open_rx.await, Ok(ChannelMsg::OpenFailure(_))));
        }
    }

    #[test]
    fn concurrent_consumption_and_flush_do_not_lose_credit_or_wakeups() {
        for _ in 0..32 {
            let dirty = DirtyChannels::new();
            let credit = ReceiveCredit::new(Some(ChannelId(7)), dirty.clone(), 2);
            let finished = Arc::new(AtomicBool::new(false));
            let worker = {
                let credit = credit.clone();
                let finished = finished.clone();
                std::thread::spawn(move || {
                    for _ in 0..1024 {
                        credit.consume(1);
                        std::thread::yield_now();
                    }
                    finished.store(true, Ordering::Release);
                })
            };
            let mut flushed = 0;
            while !finished.load(Ordering::Acquire) {
                for _ in dirty.take_all() {
                    flushed += credit.take_flush();
                }
                std::thread::yield_now();
            }
            assert!(worker.join().is_ok());
            for _ in dirty.take_all() {
                flushed += credit.take_flush();
            }
            assert_eq!(flushed, 1024);
            assert_eq!(credit.consumed.load(Ordering::SeqCst), 0);
        }
    }
}
