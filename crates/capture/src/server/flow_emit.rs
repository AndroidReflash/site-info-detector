use std::mem::take;

use detector_common::{CaptureToCollector, FlowId, FlowMeta};
use detector_constants::limits::CAPTURE_FLOW_QUEUE_CAP;
use quinn::SendStream;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use super::collector::CollectorSender;
use super::h1;
use super::h2;
use super::h2::H2Event;
use tokio::spawn;

pub(crate) struct CollectorFlow {
    session_id: u64,
    flow_id: FlowId,
    tx: Option<mpsc::Sender<CaptureToCollector>>,
    sender: Option<CollectorSender>,
    h2: Option<h2::Parser>,
    h1_buf: Vec<u8>,
    is_h2: bool,
    flow_open: CaptureToCollector,
}

impl CollectorFlow {
    pub(crate) async fn open(
        sender: Option<CollectorSender>,
        session_id: u64,
        meta: FlowMeta,
        ts_ms: u64,
        sni: Option<String>,
        alpn: Option<String>,
        device: Option<String>,
        is_h2: bool,
    ) -> Self {
        let flow_id = meta.id.clone();
        let flow_open = CaptureToCollector::FlowOpen {
            session_id,
            meta,
            ts_ms,
            sni,
            alpn,
            device,
        };
        let mut cf = Self {
            session_id,
            flow_id: flow_id.clone(),
            tx: None,
            sender,
            h2: if is_h2 { Some(h2::Parser::new()) } else { None },
            h1_buf: Vec::new(),
            is_h2,
            flow_open: flow_open.clone(),
        };
        cf.ensure_stream();
        cf.send_msg(flow_open).await;
        cf
    }

    pub(crate) async fn on_client_data(&mut self, ts_ms: u64, data: &[u8]) {
        if self.is_h2 {
            let Some(parser) = self.h2.as_mut() else {
                return;
            };
            parser.on_bytes(data);
            let events = take(&mut parser.events);
            for ev in events {
                match ev {
                    H2Event::Headers {
                        stream_id,
                        end_stream,
                        headers,
                    } => {
                        self.send_msg(CaptureToCollector::H2Headers {
                            session_id: self.session_id,
                            id: self.flow_id.clone(),
                            ts_ms,
                            stream_id,
                            end_stream,
                            headers,
                        })
                        .await;
                    }
                    H2Event::Data {
                        stream_id,
                        end_stream,
                        data,
                    } => {
                        self.send_msg(CaptureToCollector::H2Data {
                            session_id: self.session_id,
                            id: self.flow_id.clone(),
                            ts_ms,
                            stream_id,
                            end_stream,
                            data,
                        })
                        .await;
                    }
                }
            }
        } else {
            self.h1_buf.extend_from_slice(data);
            let (reqs, rest) = h1::split_h1_requests(&self.h1_buf);
            self.h1_buf = rest;
            for (headers, body) in reqs {
                self.send_msg(CaptureToCollector::H2Headers {
                    session_id: self.session_id,
                    id: self.flow_id.clone(),
                    ts_ms,
                    stream_id: 0,
                    end_stream: body.is_empty(),
                    headers,
                })
                .await;
                if !body.is_empty() {
                    self.send_msg(CaptureToCollector::H2Data {
                        session_id: self.session_id,
                        id: self.flow_id.clone(),
                        ts_ms,
                        stream_id: 0,
                        end_stream: true,
                        data: body,
                    })
                    .await;
                }
            }
        }
    }

    pub(crate) async fn close(mut self, ts_ms: u64) {
        if !self.is_h2 && !self.h1_buf.is_empty() {
            let headers =
                h1::parse_h1_headers(&self.h1_buf).unwrap_or_else(Vec::new);
            let body = h1::parse_h1_body(&self.h1_buf).unwrap_or_default();
            if !headers.is_empty() || !body.is_empty() {
                self.send_msg(CaptureToCollector::H2Headers {
                    session_id: self.session_id,
                    id: self.flow_id.clone(),
                    ts_ms,
                    stream_id: 0,
                    end_stream: body.is_empty(),
                    headers,
                })
                .await;
                if !body.is_empty() {
                    self.send_msg(CaptureToCollector::H2Data {
                        session_id: self.session_id,
                        id: self.flow_id.clone(),
                        ts_ms,
                        stream_id: 0,
                        end_stream: true,
                        data: body,
                    })
                    .await;
                }
            }
            self.h1_buf.clear();
        }
        self.send_msg(CaptureToCollector::FlowClose {
            session_id: self.session_id,
            id: self.flow_id.clone(),
            ts_ms,
        })
        .await;
    }

    async fn send_msg(&mut self, msg: CaptureToCollector) {
        if self.sender.is_none() {
            return;
        }
        self.ensure_stream();
        let Some(tx) = self.tx.as_ref() else {
            return;
        };
        match tx.try_send(msg) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.tx = None;
            }
            Err(TrySendError::Closed(_)) => {
                self.tx = None;
            }
        }
    }

    fn ensure_stream(&mut self) {
        if self.tx.is_some() {
            return;
        }
        let Some(sender) = self.sender.as_ref() else {
            return;
        };
        let Some(conn) = sender.connection() else {
            return;
        };
        if conn.close_reason().is_some() {
            self.sender = None;
            return;
        }
        let (tx, mut rx) =
            mpsc::channel::<CaptureToCollector>(CAPTURE_FLOW_QUEUE_CAP);
        let flow_open = self.flow_open.clone();
        spawn(async move {
            let mut stream = match conn.open_uni().await {
                Ok(s) => s,
                Err(_e) => {
                    return;
                }
            };
            let mut open_sent = false;
            while let Some(msg) = rx.recv().await {
                if !open_sent
                    && !matches!(msg, CaptureToCollector::FlowOpen { .. })
                {
                    if !Self::write_one(&mut stream, &flow_open).await {
                        return;
                    }
                    open_sent = true;
                }
                if !Self::write_one(&mut stream, &msg).await {
                    return;
                }
                if matches!(msg, CaptureToCollector::FlowOpen { .. }) {
                    open_sent = true;
                }
            }
            let _ = stream.finish();
        });
        self.tx = Some(tx);
    }

    async fn write_one(
        stream: &mut SendStream,
        msg: &CaptureToCollector,
    ) -> bool {
        let payload = msg.encode();
        let len = payload.len() as u32;
        if let Err(_e) = stream.write_all(&len.to_be_bytes()).await {
            return false;
        }
        if let Err(_e) = stream.write_all(&payload).await {
            return false;
        }
        true
    }
}
