use detector_common::{CaptureToRelay, FlowId};
use std::io::{Error as IoError, ErrorKind as IoErrorKind};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::server::relay::OutSender;
use std::cmp::min;

pub(crate) struct MitmRelayStream {
    rx: mpsc::Receiver<Vec<u8>>,
    out_tx: OutSender,
    flow_id: u64,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl MitmRelayStream {
    pub(crate) fn new(
        rx: mpsc::Receiver<Vec<u8>>,
        out_tx: OutSender,
        flow_id: u64,
        first: Vec<u8>,
    ) -> Self {
        Self {
            rx,
            out_tx,
            flow_id,
            read_buf: first,
            read_pos: 0,
        }
    }
}

impl AsyncRead for MitmRelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), IoError>> {
        if self.read_pos < self.read_buf.len() {
            let avail = &self.read_buf[self.read_pos..];
            let n = min(avail.len(), buf.remaining());
            buf.put_slice(&avail[..n]);
            self.read_pos += n;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.rx).poll_recv(cx) {
            Poll::Ready(Some(data)) => {
                let n = min(data.len(), buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.read_buf = data;
                    self.read_pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for MitmRelayStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, IoError>> {
        let msg = CaptureToRelay::FlowData {
            id: FlowId(self.flow_id),
            data: buf.to_vec(),
        };
        match self.out_tx.try_send(self.flow_id, msg.encode()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(e) => {
                Poll::Ready(Err(IoError::new(IoErrorKind::BrokenPipe, e)))
            }
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), IoError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), IoError>> {
        Poll::Ready(Ok(()))
    }
}
