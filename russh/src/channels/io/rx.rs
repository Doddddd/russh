use std::borrow::BorrowMut;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use tokio::io::AsyncRead;

use super::{ChannelMsg, ChannelReadHalf};
use crate::channels::ReceiveCredit;

#[derive(Debug)]
pub struct ChannelRx<R> {
    channel: R,
    buffer: Option<(ChannelMsg, usize)>,
    receive: Option<Arc<ReceiveCredit>>,

    ext: Option<u32>,
    close_on_eof: bool,
}

impl<R> ChannelRx<R> {
    pub fn new(mut channel: R, ext: Option<u32>) -> Self
    where
        R: BorrowMut<ChannelReadHalf>,
    {
        let receive = channel.borrow_mut().receive.clone();
        Self {
            channel,
            buffer: None,
            receive,
            ext,
            close_on_eof: false,
        }
    }

    pub(crate) fn new_close_on_eof(mut channel: R, ext: Option<u32>) -> Self
    where
        R: BorrowMut<ChannelReadHalf>,
    {
        let read_half = channel.borrow_mut();
        if read_half.eof_seen {
            read_half.close_inbound();
        }
        let receive = read_half.receive.clone();
        Self {
            channel,
            buffer: None,
            receive,
            ext,
            close_on_eof: true,
        }
    }
}

impl<R> Drop for ChannelRx<R> {
    fn drop(&mut self) {
        if let (Some(receive), Some((message, offset))) = (&self.receive, self.buffer.take())
            && let ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } = message
        {
            receive.consume(data.len().saturating_sub(offset));
        }
    }
}

impl<R> AsyncRead for ChannelRx<R>
where
    R: BorrowMut<ChannelReadHalf> + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let close_on_eof = self.close_on_eof;
        let read_half = self.channel.borrow_mut();
        if read_half.eof_seen {
            if close_on_eof {
                read_half.close_inbound();
            }
            return Poll::Ready(Ok(()));
        }
        let (msg, mut idx) = match self.buffer.take() {
            Some(msg) => msg,
            None => match ready!(self.channel.borrow_mut().poll_receive(cx)) {
                Some(msg) => (msg, 0),
                None => return Poll::Ready(Ok(())),
            },
        };

        match (&msg, self.ext) {
            (ChannelMsg::Data { data }, None) => {
                let readable = buf.remaining().min(data.len() - idx);

                // Clamped to maximum `buf.remaining()` and `data.len() - idx` with `.min`
                #[allow(clippy::indexing_slicing)]
                buf.put_slice(&data[idx..idx + readable]);
                idx += readable;
                if let Some(receive) = &self.receive {
                    receive.consume(readable);
                }

                if idx != data.len() {
                    self.buffer = Some((msg, idx));
                }

                Poll::Ready(Ok(()))
            }
            (ChannelMsg::ExtendedData { data, ext }, Some(target)) if *ext == target => {
                let readable = buf.remaining().min(data.len() - idx);

                // Clamped to maximum `buf.remaining()` and `data.len() - idx` with `.min`
                #[allow(clippy::indexing_slicing)]
                buf.put_slice(&data[idx..idx + readable]);
                idx += readable;
                if let Some(receive) = &self.receive {
                    receive.consume(readable);
                }

                if idx != data.len() {
                    self.buffer = Some((msg, idx));
                }

                Poll::Ready(Ok(()))
            }
            (ChannelMsg::Eof, _) => {
                let close_on_eof = self.close_on_eof;
                let read_half = self.channel.borrow_mut();
                read_half.eof_seen = true;
                if close_on_eof {
                    // `ChannelStream` exposes no `wait()` method to drain post-EOF
                    // control messages, so close its inbound receiver immediately.
                    read_half.close_inbound();
                }

                Poll::Ready(Ok(()))
            }
            _ => {
                if let ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } = &msg
                    && let Some(receive) = &self.receive
                {
                    receive.consume(data.len().saturating_sub(idx));
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
}
