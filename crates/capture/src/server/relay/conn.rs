use anyhow::Result;
use detector_common::CollectorToCapture;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::mpsc;

use super::handler::handle_msg;
use super::out::OutSender;
use super::server::{CollectorFlowKey, heartbeat_to_relay, watchdog};
use crate::server::collector::CollectorSender;
use quinn::Connection;
use tokio::{pin, select, spawn};

type FlowTx = mpsc::Sender<Vec<u8>>;

pub(crate) async fn handle_connection(
    connection: Connection,
    relay_id: u64,
    ca_pem: Arc<String>,
    ca_key_pem: Arc<String>,
    collector_sender: Option<CollectorSender>,
    collector_flows: Arc<
        Mutex<HashMap<CollectorFlowKey, mpsc::Sender<CollectorToCapture>>>,
    >,
) -> Result<()> {
    let flows: Arc<Mutex<HashMap<u64, FlowTx>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let session_id = Arc::new(Mutex::new(Some(relay_id)));
    let device: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let last_seen = Arc::new(Mutex::new(Instant::now()));
    let out_tx = OutSender::new(connection.clone());

    let hb = heartbeat_to_relay(connection.clone());
    spawn(hb);
    let wd = watchdog(connection.clone(), last_seen.clone());
    pin!(wd);

    let conn_uni = connection.clone();
    let seen_uni = last_seen.clone();
    let flows_uni = flows.clone();
    let ca_uni = ca_pem.clone();
    let cak_uni = ca_key_pem.clone();
    let out_uni = out_tx.clone();
    let coll_uni = collector_sender.clone();
    let coll_flows_uni = collector_flows.clone();
    let sid_uni = session_id.clone();
    let dev_uni = device.clone();
    spawn(async move {
        loop {
            match conn_uni.accept_uni().await {
                Ok(mut stream) => {
                    let seen = seen_uni.clone();
                    let flows = flows_uni.clone();
                    let ca = ca_uni.clone();
                    let cak = cak_uni.clone();
                    let out_tx = out_uni.clone();
                    let coll = coll_uni.clone();
                    let coll_flows = coll_flows_uni.clone();
                    let sid = sid_uni.clone();
                    let dev = dev_uni.clone();
                    spawn(async move {
                        loop {
                            let mut len_buf = [0u8; 4];
                            if let Err(_e) =
                                stream.read_exact(&mut len_buf).await
                            {
                                break;
                            }
                            let len = u32::from_be_bytes(len_buf) as usize;
                            let mut buf = vec![0u8; len];
                            if let Err(_e) = stream.read_exact(&mut buf).await {
                                break;
                            }
                            if let Ok(mut s) = seen.lock() {
                                *s = Instant::now();
                            }
                            handle_msg(
                                &buf,
                                &flows,
                                &ca,
                                &cak,
                                &out_tx,
                                &coll,
                                &coll_flows,
                                &sid,
                                &dev,
                                relay_id,
                            )
                            .await;
                        }
                    });
                }
                Err(_e) => {
                    break;
                }
            }
        }
    });

    loop {
        select! {
            _ = &mut wd => {

                out_tx.mark_dead();
                connection.close(0u32.into(), b"liveness-timeout");
                break;
            }
            _ = connection.closed() => {
                out_tx.mark_dead();
                return Ok(());
            }
        }
    }
    Ok(())
}
