//! Watches: requests a node answers for as long as they last, with a journal's newest position
//! each time it changes.
use crate::room::Share;
use axum::body::Body;
use aza::crypto::Hash;
use aza::journal::WATCH_BEAT;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

/// The most watches open for one identity.
pub const MAX_WATCHES: usize = 1 << 8;

/// Who is watching what. Dropping an identity's senders ends its watches.
#[derive(Default)]
pub struct Watches(Mutex<HashMap<Hash, HashMap<String, watch::Sender<u64>>>>);

/// One open watch. Dropping it, however the request ends, leaves nothing behind.
pub struct Watch {
    rx: Option<watch::Receiver<u64>>,
    key: (Hash, String),
    of: Arc<Watches>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        let mut all = self.of.all();
        self.rx = None;
        let (identity, app) = &self.key;
        if let Some(apps) = all.get_mut(identity) {
            if apps.get(app).is_some_and(|s| s.receiver_count() == 0) {
                apps.remove(app);
            }
            if apps.is_empty() {
                all.remove(identity);
            }
        }
    }
}

impl Watches {
    fn all(&self) -> std::sync::MutexGuard<'_, HashMap<Hash, HashMap<String, watch::Sender<u64>>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts watching, for someone known to be allowed to; `None` if the identity has too many
    /// watches.
    pub fn open(self: &Arc<Self>, identity: &Hash, app: &str) -> Option<Watch> {
        let mut all = self.all();
        let open = |apps: &HashMap<String, watch::Sender<u64>>| -> usize {
            apps.values().map(watch::Sender::receiver_count).sum()
        };
        if all.get(identity).is_some_and(|apps| open(apps) >= MAX_WATCHES) {
            return None;
        }
        let apps = all.entry(*identity).or_default();
        let rx = apps.entry(app.into()).or_insert_with(|| watch::channel(0).0).subscribe();
        Some(Watch { rx: Some(rx), key: (*identity, app.into()), of: self.clone() })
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

    /// How many identities have any.
    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.all().len()
    }
}

/// The answer's body, as server-sent events: `data: <position>` past `told`, and a comment now
/// and then so both ends know the other is there. Its share is that of the request: where there are
/// too many connections the oldest watches end, and whoever still wants one asks again.
pub fn body(watch: Watch, head: u64, told: u64, share: Share) -> Body {
    // A comment first, so whoever waits for the answer has it at once.
    let state = (watch, head, told, true, share);
    Body::from_stream(futures_util::stream::unfold(state, |(mut watch, mut head, mut told, first, share)| async move {
        if first {
            return Some((Ok::<_, std::convert::Infallible>(":\n\n".to_string()), (watch, head, told, false, share)));
        }
        loop {
            let rx = watch.rx.as_mut()?;
            head = head.max(*rx.borrow_and_update());
            if head > told {
                told = head;
                return Some((Ok(format!("data: {head}\n\n")), (watch, head, told, false, share)));
            }
            let changed = tokio::select! {
                changed = tokio::time::timeout(Duration::from_secs(WATCH_BEAT), rx.changed()) => changed,
                () = share.gone() => return None,
            };
            match changed {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return None,
                Err(_) => return Some((Ok(":\n\n".to_string()), (watch, head, told, false, share))),
            }
        }
    }))
}
