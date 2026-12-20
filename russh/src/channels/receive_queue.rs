use super::{ChannelMsg, ReceiveCredit};
use bytes::{Bytes, BytesMut};
use futures::task::AtomicWaker;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

const COALESCE_THRESHOLD: usize = 8 * 1024;
const COALESCE_CHUNK_CAP: usize = 32 * 1024;
const MAX_CONTROLS: usize = 64;
// The SSH window bounds payload bytes, not the per-packet queue metadata and
// allocations. Interleaved tiny packets cannot coalesce and need a separate cap.
const MAX_DATA_ITEMS: usize = 8192;

enum DataChunk {
    Shared(Bytes),
    Coalesced(BytesMut),
}

impl DataChunk {
    fn len(&self) -> usize {
        match self {
            Self::Shared(data) => data.len(),
            Self::Coalesced(data) => data.len(),
        }
    }

    fn into_bytes(self) -> Bytes {
        match self {
            Self::Shared(data) => data,
            Self::Coalesced(data) => data.freeze(),
        }
    }
}

enum Item {
    Data {
        chunk: DataChunk,
        extension: Option<u32>,
    },
    Control(ChannelMsg),
}

struct State {
    items: VecDeque<Item>,
    controls: usize,
    pending_window_adjust: Option<u32>,
    eof_seen: bool,
    close_seen: bool,
    closed: bool,
}

struct Shared {
    state: Mutex<State>,
    waker: AtomicWaker,
    credit: Arc<ReceiveCredit>,
}

pub(crate) struct ReceiveSender(Arc<Shared>);

pub(crate) struct ReceiveQueue {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for ReceiveSender {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ReceiveSender")
    }
}

pub(crate) fn receive_queue(credit: Arc<ReceiveCredit>) -> (ReceiveSender, ReceiveQueue) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            items: VecDeque::new(),
            controls: 0,
            pending_window_adjust: None,
            eof_seen: false,
            close_seen: false,
            closed: false,
        }),
        waker: AtomicWaker::new(),
        credit,
    });
    (ReceiveSender(shared.clone()), ReceiveQueue { shared })
}

impl ReceiveSender {
    pub(crate) fn is_closed(&self) -> bool {
        self.0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .closed
    }

    pub(crate) fn send(&self, message: ChannelMsg) -> Result<(), crate::Error> {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if state.closed {
            if let ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } = message {
                self.0.credit.consume(data.len());
            }
            return Ok(());
        }

        match message {
            ChannelMsg::Data { data } => self.push_data(&mut state, data, None)?,
            ChannelMsg::ExtendedData { data, ext } => {
                self.push_data(&mut state, data, Some(ext))?
            }
            ChannelMsg::WindowAdjusted { new_size } => {
                // Keep only the latest informational window size in O(1).
                state.pending_window_adjust = Some(new_size);
                drop(state);
                self.0.waker.wake();
                return Ok(());
            }
            ChannelMsg::Eof => {
                if !state.eof_seen {
                    state.eof_seen = true;
                    state.items.push_back(Item::Control(ChannelMsg::Eof));
                }
            }
            ChannelMsg::Close => {
                if !state.close_seen {
                    state.close_seen = true;
                    state.items.push_back(Item::Control(ChannelMsg::Close));
                }
            }
            control => {
                if state.controls >= MAX_CONTROLS {
                    return Err(crate::Error::Pending);
                }
                state.controls += 1;
                state.items.push_back(Item::Control(control));
            }
        }
        drop(state);
        self.0.waker.wake();
        Ok(())
    }

    fn push_data(
        &self,
        state: &mut State,
        data: Bytes,
        extension: Option<u32>,
    ) -> Result<(), crate::Error> {
        if data.is_empty() {
            return Ok(());
        }
        if let Some(Item::Data {
            chunk: DataChunk::Coalesced(tail),
            extension: previous,
        }) = state.items.back_mut()
            && *previous == extension
            && tail.len() + data.len() <= COALESCE_CHUNK_CAP
        {
            tail.extend_from_slice(&data);
            return Ok(());
        }
        // Count controls too, but reserve their existing independent budget and
        // unconditional EOF/Close delivery. Coalescing above needs no new item.
        if state.items.len() >= MAX_DATA_ITEMS {
            return Err(crate::Error::Pending);
        }
        if data.len() >= COALESCE_THRESHOLD {
            state.items.push_back(Item::Data {
                chunk: DataChunk::Shared(data),
                extension,
            });
            return Ok(());
        }
        // Adjacent packets can grow this buffer as needed. Interleaved streams
        // cannot coalesce, so reserving extra space here amplifies their memory use.
        let mut buf = BytesMut::with_capacity(data.len());
        buf.extend_from_slice(&data);
        state.items.push_back(Item::Data {
            chunk: DataChunk::Coalesced(buf),
            extension,
        });
        Ok(())
    }
}

impl Drop for ReceiveSender {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .closed = true;
        self.0.waker.wake();
    }
}

impl ReceiveQueue {
    pub(crate) async fn recv(&mut self) -> Option<ChannelMsg> {
        futures::future::poll_fn(|context| self.poll_recv(context)).await
    }

    pub(crate) fn poll_recv(&mut self, context: &mut Context<'_>) -> Poll<Option<ChannelMsg>> {
        self.shared.waker.register(context.waker());
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let at_boundary = state.items.is_empty()
            || matches!(
                state.items.front(),
                Some(Item::Control(ChannelMsg::Eof | ChannelMsg::Close))
            );
        if at_boundary && let Some(new_size) = state.pending_window_adjust.take() {
            return Poll::Ready(Some(ChannelMsg::WindowAdjusted { new_size }));
        }
        match state.items.pop_front() {
            Some(Item::Data {
                chunk,
                extension: None,
            }) => Poll::Ready(Some(ChannelMsg::Data {
                data: chunk.into_bytes(),
            })),
            Some(Item::Data {
                chunk,
                extension: Some(ext),
            }) => Poll::Ready(Some(ChannelMsg::ExtendedData {
                data: chunk.into_bytes(),
                ext,
            })),
            Some(Item::Control(message)) => {
                if !matches!(message, ChannelMsg::Eof | ChannelMsg::Close) {
                    state.controls = state.controls.saturating_sub(1);
                }
                Poll::Ready(Some(message))
            }
            None if state.closed => Poll::Ready(None),
            None => Poll::Pending,
        }
    }
}

impl ReceiveQueue {
    pub(crate) fn close(&mut self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if state.closed {
            return;
        }
        state.closed = true;
        state.controls = 0;
        state.pending_window_adjust = None;
        let mut bytes = 0;
        for item in state.items.drain(..) {
            if let Item::Data { chunk, .. } = item {
                bytes += chunk.len();
            }
        }
        drop(state);
        self.shared.credit.consume_force(bytes);
    }
}

impl Drop for ReceiveQueue {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::ChannelId;
    use crate::channels::{ChannelInboundReceiver, ChannelReadHalf, DirtyChannels, ReceiveCredit};
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncReadExt;

    fn test_credit(window_size: u32) -> (Arc<ReceiveCredit>, Arc<DirtyChannels>) {
        let dirty = DirtyChannels::new();
        let credit = ReceiveCredit::new(Some(ChannelId(1)), dirty.clone(), window_size);
        (credit, dirty)
    }

    fn test_reader(credit: Arc<ReceiveCredit>, queue: ReceiveQueue) -> ChannelReadHalf {
        ChannelReadHalf {
            inbound: ChannelInboundReceiver::Consumption(queue),
            receive: Some(credit),
            eof_seen: false,
        }
    }

    #[tokio::test]
    async fn repeated_window_updates_keep_latest_size_without_consuming_control_budget() {
        let (credit, _) = test_credit(32 * 1024);
        let (sender, queue) = receive_queue(credit.clone());
        for new_size in 1..=4096 {
            sender
                .send(ChannelMsg::WindowAdjusted { new_size })
                .unwrap();
        }
        sender.send(ChannelMsg::Success).unwrap();
        assert_eq!(sender.0.state.lock().unwrap().controls, 1);
        let mut channel = test_reader(credit.clone(), queue);
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
        assert!(matches!(
            channel.wait().await,
            Some(ChannelMsg::WindowAdjusted { new_size: 4096 })
        ));
        assert_eq!(sender.0.state.lock().unwrap().controls, 0);
    }

    #[tokio::test]
    async fn large_packets_are_zero_copy_and_small_packets_coalesce() {
        let (credit, _) = test_credit(256 * 1024);
        let (sender, queue) = receive_queue(credit.clone());

        let big = Bytes::from(vec![b'a'; 16 * 1024]);
        let ptr = big.as_ptr();
        sender.send(ChannelMsg::Data { data: big }).unwrap();
        for _ in 0..10 {
            sender
                .send(ChannelMsg::Data {
                    data: Bytes::from_static(b"xyz"),
                })
                .unwrap();
        }
        assert_eq!(sender.0.state.lock().unwrap().items.len(), 2);

        let mut channel = test_reader(credit.clone(), queue);
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                assert_eq!(data.len(), 16 * 1024);
                assert_eq!(data.as_ptr(), ptr);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => assert_eq!(data.len(), 30),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn interleaved_small_packets_do_not_preallocate_large_buffers() {
        let (credit, _) = test_credit(240 * 1024);
        let (sender, _queue) = receive_queue(credit);
        for _ in 0..2000 {
            sender
                .send(ChannelMsg::Data {
                    data: Bytes::from_static(b"o"),
                })
                .unwrap();
            sender
                .send(ChannelMsg::ExtendedData {
                    data: Bytes::from_static(b"e"),
                    ext: 1,
                })
                .unwrap();
        }

        let state = sender.0.state.lock().unwrap();
        let allocated: usize = state
            .items
            .iter()
            .map(|item| match item {
                Item::Data {
                    chunk: DataChunk::Coalesced(data),
                    ..
                } => data.capacity(),
                _ => 0,
            })
            .sum();
        assert!(
            allocated <= 8000,
            "4000 bytes of interleaved data allocated {allocated} bytes"
        );
    }

    fn interleaved_message(index: usize) -> ChannelMsg {
        if index.is_multiple_of(2) {
            ChannelMsg::Data {
                data: Bytes::from_static(b"o"),
            }
        } else {
            ChannelMsg::ExtendedData {
                data: Bytes::from_static(b"e"),
                ext: 1,
            }
        }
    }

    #[test]
    fn interleaved_data_metadata_is_bounded_before_allocating_another_item() {
        let (credit, _) = test_credit(240 * 1024);
        let (sender, _queue) = receive_queue(credit);
        for index in 0..MAX_DATA_ITEMS {
            sender.send(interleaved_message(index)).unwrap();
        }
        let capacity = sender.0.state.lock().unwrap().items.capacity();
        assert!(matches!(
            sender.send(interleaved_message(MAX_DATA_ITEMS)),
            Err(crate::Error::Pending)
        ));
        assert!(matches!(
            sender.send(ChannelMsg::Data {
                data: Bytes::from(vec![b'o'; 16 * 1024]),
            }),
            Err(crate::Error::Pending)
        ));
        sender
            .send(ChannelMsg::Data { data: Bytes::new() })
            .unwrap();
        let state = sender.0.state.lock().unwrap();
        assert_eq!(state.items.len(), MAX_DATA_ITEMS);
        assert_eq!(state.items.capacity(), capacity);
    }

    #[tokio::test]
    async fn receiving_data_releases_item_budget_without_reordering_streams() {
        let (credit, _) = test_credit(240 * 1024);
        let (sender, mut queue) = receive_queue(credit);
        for index in 0..MAX_DATA_ITEMS {
            sender.send(interleaved_message(index)).unwrap();
        }
        assert!(matches!(queue.recv().await, Some(ChannelMsg::Data { data }) if data == b"o"[..]));
        sender
            .send(ChannelMsg::Data {
                data: Bytes::from_static(b"next"),
            })
            .unwrap();
        assert_eq!(sender.0.state.lock().unwrap().items.len(), MAX_DATA_ITEMS);
        for index in 1..MAX_DATA_ITEMS {
            match queue.recv().await.unwrap() {
                ChannelMsg::Data { data } if index.is_multiple_of(2) => assert_eq!(data, b"o"[..]),
                ChannelMsg::ExtendedData { data, ext: 1 } if !index.is_multiple_of(2) => {
                    assert_eq!(data, b"e"[..]);
                }
                other => panic!("unexpected item {index}: {other:?}"),
            }
        }
        assert!(
            matches!(queue.recv().await, Some(ChannelMsg::Data { data }) if data == b"next"[..])
        );
        drop(sender);
        assert!(queue.recv().await.is_none());
    }

    #[tokio::test]
    async fn saturated_metadata_allows_tail_coalescing_controls_and_close() {
        let (credit, _) = test_credit(240 * 1024);
        let (sender, mut queue) = receive_queue(credit);
        for index in 0..MAX_DATA_ITEMS {
            sender.send(interleaved_message(index)).unwrap();
        }
        // The last item is extended data, so this uses its existing allocation.
        sender
            .send(ChannelMsg::ExtendedData {
                data: Bytes::from_static(b"e"),
                ext: 1,
            })
            .unwrap();
        assert_eq!(sender.0.state.lock().unwrap().items.len(), MAX_DATA_ITEMS);
        for _ in 0..MAX_CONTROLS {
            sender.send(ChannelMsg::Success).unwrap();
        }
        assert!(matches!(
            sender.send(ChannelMsg::Success),
            Err(crate::Error::Pending)
        ));
        for _ in 0..2 {
            sender.send(ChannelMsg::Eof).unwrap();
            sender.send(ChannelMsg::Close).unwrap();
        }
        assert_eq!(
            sender.0.state.lock().unwrap().items.len(),
            MAX_DATA_ITEMS + MAX_CONTROLS + 2
        );
        for _ in 0..MAX_DATA_ITEMS {
            assert!(matches!(
                queue.recv().await,
                Some(ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. })
            ));
        }
        for _ in 0..MAX_CONTROLS {
            assert!(matches!(queue.recv().await, Some(ChannelMsg::Success)));
        }
        assert!(matches!(queue.recv().await, Some(ChannelMsg::Eof)));
        assert!(matches!(queue.recv().await, Some(ChannelMsg::Close)));
    }

    #[tokio::test]
    async fn threshold_batches_wakeups_until_half_window_is_consumed() {
        let (credit, dirty) = test_credit(32 * 1024);
        let (sender, queue) = receive_queue(credit.clone());
        for _ in 0..4 {
            sender
                .send(ChannelMsg::Data {
                    data: Bytes::from(vec![b'x'; 8 * 1024]),
                })
                .unwrap();
        }
        drop(sender);
        let mut channel = test_reader(credit.clone(), queue);
        let mut reader = channel.make_reader();

        let mut buf = vec![0u8; 8 * 1024];
        reader.read_exact(&mut buf).await.unwrap();
        assert!(dirty.take_all().is_empty());
        assert_eq!(credit.consumed.load(Ordering::Relaxed), 8 * 1024);

        reader.read_exact(&mut buf).await.unwrap();
        assert_eq!(dirty.take_all(), vec![ChannelId(1)]);
        assert_eq!(credit.take_flush(), 16 * 1024);
    }

    #[tokio::test]
    async fn interleaved_stdout_stderr_and_post_eof_exit_status_never_disconnect() {
        let (credit, _) = test_credit(64 * 1024);
        let (sender, queue) = receive_queue(credit.clone());
        for i in 0usize..2000 {
            if i.is_multiple_of(2) {
                sender
                    .send(ChannelMsg::Data {
                        data: Bytes::from_static(b"o"),
                    })
                    .unwrap();
            } else {
                sender
                    .send(ChannelMsg::ExtendedData {
                        data: Bytes::from_static(b"e"),
                        ext: 1,
                    })
                    .unwrap();
            }
        }
        sender.send(ChannelMsg::Eof).unwrap();
        sender
            .send(ChannelMsg::ExitStatus { exit_status: 42 })
            .unwrap();
        sender.send(ChannelMsg::Close).unwrap();
        drop(sender);

        let mut channel = test_reader(credit.clone(), queue);
        let mut stdout = Vec::new();
        channel
            .make_reader()
            .read_to_end(&mut stdout)
            .await
            .unwrap();
        assert_eq!(stdout.len(), 1000);
        assert!(matches!(
            channel.wait().await,
            Some(ChannelMsg::ExitStatus { exit_status: 42 })
        ));
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Close)));
        assert!(channel.wait().await.is_none());
    }

    #[tokio::test]
    async fn dropping_a_partial_async_reader_releases_its_unread_data_credit() {
        let (credit, _) = test_credit(32 * 1024);
        let (sender, queue) = receive_queue(credit.clone());
        sender
            .send(ChannelMsg::Data {
                data: Bytes::from_static(b"complete"),
            })
            .unwrap();
        let mut channel = test_reader(credit.clone(), queue);
        let mut reader = channel.make_reader();
        let mut first = [0; 3];
        reader.read_exact(&mut first).await.unwrap();
        assert_eq!(credit.consumed.load(Ordering::Relaxed), 3);

        drop(reader);

        assert_eq!(credit.consumed.load(Ordering::Relaxed), 8);
    }

    #[test]
    fn dropping_the_read_queue_releases_queued_data_and_schedules_flush() {
        let (credit, dirty) = test_credit(32 * 1024);
        let (sender, queue) = receive_queue(credit.clone());
        sender
            .send(ChannelMsg::Data {
                data: Bytes::from_static(b"queued"),
            })
            .unwrap();
        sender.send(ChannelMsg::Success).unwrap();

        drop(queue);

        assert_eq!(dirty.take_all(), vec![ChannelId(1)]);
        assert_eq!(credit.take_flush(), 6);

        sender
            .send(ChannelMsg::Data {
                data: Bytes::from_static(b"discarded"),
            })
            .unwrap();
        assert_eq!(credit.consumed.load(Ordering::Relaxed), 9);
    }
}
