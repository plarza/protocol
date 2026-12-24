//! Watches: requests a node answers for as long as they last, with a journal's newest position
//! each time it changes.
use axum::body::Body;
use aza::crypto::Hash;
use aza::journal::WATCH_BEAT;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::watch;

/// The most watches open for one identity.
pub const MAX_WATCHES: usize = 1 << 8;

/// Who is watching what. Dropping an identity's senders ends its watches.
#[derive(Default)]
pub struct Watches(Mutex<HashMap<Hash, HashMap<String, watch::Sender<u64>>>>);

impl Watches {
    fn all(&self) -> std::sync::MutexGuard<'_, HashMap<Hash, HashMap<String, watch::Sender<u64>>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts watching; `None` if the identity has too many watches.
    pub fn open(&self, identity: &Hash, app: &str) -> Option<watch::Receiver<u64>> {
        let mut all = self.all();
        let apps = all.entry(*identity).or_default();
        apps.retain(|_, s| s.receiver_count() > 0);
        if apps.values().map(watch::Sender::receiver_count).sum::<usize>() >= MAX_WATCHES {
            return None;
        }
        Some(apps.entry(app.into()).or_insert_with(|| watch::channel(0).0).subscribe())
    }

    pub fn tell(&self, identity: &Hash, app: &str, seq: u64) {
        if let Some(s) = self.all().get(identity).and_then(|apps| apps.get(app)) {
            s.send_if_modified(|n| seq > std::mem::replace(n, seq.max(*n)));
        }
    }

    /// Ends an identity's watches, so whoever still may watch asks again and nobody else can.
    pub fn end(&self, identity: &Hash) {
        self.all().remove(identity);
    }
}

/// The answer's body, as server-sent events: `data: <position>` past `told`, and a comment now
/// and then so both ends know the other is there.
pub fn body(rx: watch::Receiver<u64>, head: u64, told: u64) -> Body {
    // A comment first, so whoever waits for the answer has it at once.
    let state = (rx, head, told, true);
    Body::from_stream(futures_util::stream::unfold(state, |(mut rx, mut head, mut told, first)| async move {
        if first {
            return Some((Ok::<_, std::convert::Infallible>(":\n\n".to_string()), (rx, head, told, false)));
        }
        loop {
            head = head.max(*rx.borrow_and_update());
            if head > told {
                told = head;
                return Some((Ok(format!("data: {head}\n\n")), (rx, head, told, false)));
            }
            match tokio::time::timeout(Duration::from_secs(WATCH_BEAT), rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return None,
                Err(_) => return Some((Ok(":\n\n".to_string()), (rx, head, told, false))),
            }
        }
    }))
}
