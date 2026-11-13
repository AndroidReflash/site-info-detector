use anyhow::Result;
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use std::collections::VecDeque;
use tokio::io::AsyncWriteExt;

use super::packet;

pub(super) struct TunPhy {
    pub(super) rx_queue: VecDeque<Vec<u8>>,
    pub(super) tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl TunPhy {
    pub(super) fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }
}

pub(super) struct RxTokenImpl(Vec<u8>);
impl RxToken for RxTokenImpl {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}
pub(super) struct TxTokenImpl<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for TxTokenImpl<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for TunPhy {
    type RxToken<'a>
        = RxTokenImpl
    where
        Self: 'a;
    type TxToken<'a>
        = TxTokenImpl<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((RxTokenImpl(pkt), TxTokenImpl(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TxTokenImpl(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

pub(super) async fn drain_tx(
    phy: &mut TunPhy,
    dev: &mut tun::AsyncDevice,
) -> Result<()> {
    while let Some(pkt) = phy.tx_queue.pop_front() {
        if let Some(_info) = packet::tcp_info(&pkt) {}
        dev.write_all(&pkt).await?;
    }
    Ok(())
}
