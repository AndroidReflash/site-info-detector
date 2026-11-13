use detector_constants::limits::{
    CAPTURE_RELAY_ID_MAX, CAPTURE_RELAY_ID_MIN, MAX_CAPTURE_RELAY_CONNECTIONS,
};
use rand::Rng;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub(crate) struct RelayIdPool {
    inner: Arc<Mutex<HashMap<u64, ()>>>,
}

impl RelayIdPool {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn acquire(&self) -> Option<u64> {
        let mut g = match self.inner.lock() {
            Ok(v) => v,
            Err(e) => e.into_inner(),
        };
        if g.len() >= MAX_CAPTURE_RELAY_CONNECTIONS {
            return None;
        }
        let mut rng = rand::thread_rng();
        let span = CAPTURE_RELAY_ID_MAX - CAPTURE_RELAY_ID_MIN + 1;
        let mut i: u64 = 0;
        while i < span {
            let id = CAPTURE_RELAY_ID_MIN + rng.gen_range(0..span);
            if g.contains_key(&id) {
                i += 1;
                continue;
            }
            g.insert(id, ());
            return Some(id);
        }
        None
    }

    pub(crate) fn release(&self, id: u64) {
        let mut g = match self.inner.lock() {
            Ok(v) => v,
            Err(e) => e.into_inner(),
        };
        g.remove(&id);
    }
}
