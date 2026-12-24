//! What a request may cost before the node knows who sent it, and how much memory all of them
//! together may take. The unit it runs under is stopped at 1 GiB.
//!
//! - A signed request that names its body's hash (`aza-body`) has its signature checked before any
//!   of its body is read. Every request for journals and chunks has to.
//! - Any other body, from clients before that header or from strangers, is read into a small pool
//!   shared by all of them, and decoded only up to `STRANGE_ITEMS` values unless its signature
//!   turned out good.
//! - Answers too large to hand over at once share a pool until they are sent.
use axum::http::Method;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The most bytes in a body.
pub const MAX_BODY: usize = 1 << 24;
/// A body at most this large is small: strangers' large ones can't keep them out.
const SMALL: usize = 1 << 16;
/// The most values in a body nobody has signed for, and in any.
const STRANGE_ITEMS: usize = 1 << 14;
const MAX_ITEMS: usize = 1 << 20;
/// Answers larger than this are sent from the pool.
pub const LARGE_ANSWER: usize = 1 << 16;
/// How long a body may take to arrive, a piece of an answer to be taken, and either to find room.
pub const PATIENCE: Duration = Duration::from_secs(64);

const MIB: usize = 1 << 10;

/// The pools, in KiB.
pub struct Pools {
    strange_small: Arc<Semaphore>,
    strange_large: Arc<Semaphore>,
    signed: Arc<Semaphore>,
    answers: Arc<Semaphore>,
    /// Requests whose answer can be all an account holds: one at a time.
    whole: Arc<Semaphore>,
    /// All others.
    work: Arc<Semaphore>,
}

/// How a request is taken in.
#[derive(Clone, Copy, Debug)]
pub struct Intake {
    /// It is only read once its signature is known to be good.
    pub signed: bool,
    pub max_body: usize,
    /// The most values its body may hold, once its signature is known to be good.
    pub max_items: usize,
    /// Its answer can be all an account holds.
    pub whole: bool,
}

pub fn intake(method: &Method, segs: &[&str]) -> Intake {
    let signed = |max_body, max_items| Intake { signed: true, max_body, max_items, whole: false };
    let open = |max_body| Intake { signed: false, max_body, max_items: MAX_ITEMS, whole: false };
    let batch = aza::journal::MAX_PART + SMALL;
    match (method, segs) {
        (&Method::POST, ["journal", ..]) => signed(batch, 1 << 6),
        (&Method::POST, ["snapshots", ..]) => signed(batch, 1 << 13),
        (&Method::PUT, ["chunks", ..]) => signed(batch, 0),
        (&Method::POST, ["chunks", ..]) => signed(1 << 19, 1 << 14),
        (&Method::POST, ["import", _, _] | ["rewrite", ..]) => signed(MAX_BODY, MAX_ITEMS),
        (&Method::POST, ["pairing"]) | (&Method::PUT, ["pairing", ..]) => open(SMALL),
        (&Method::POST, ["inbox", ..]) => open(crate::MAX_INBOX_ITEM + SMALL),
        (&Method::POST, ["log", _]) => open(1 << 22),
        (&Method::GET, ["sync" | "records" | "inbox" | "log" | "export", ..]) => Intake { whole: true, ..open(SMALL) },
        (&Method::GET | &Method::DELETE, _) => open(SMALL),
        _ => open(MAX_BODY),
    }
}

/// How many values a body may hold.
pub fn items(of: &Intake, signature: bool) -> usize {
    if signature { of.max_items } else { of.max_items.min(STRANGE_ITEMS) }
}

impl Default for Pools {
    fn default() -> Pools {
        let of = |n| Arc::new(Semaphore::new(n));
        Pools {
            strange_small: of(16 * MIB),
            strange_large: of(64 * MIB),
            signed: of(128 * MIB),
            answers: of(128 * MIB),
            whole: of(1),
            work: of(16),
        }
    }
}

async fn room(pool: &Arc<Semaphore>, most: usize, n: usize) -> Option<OwnedSemaphorePermit> {
    let n = n.div_ceil(1 << 10).clamp(1, most) as u32;
    tokio::time::timeout(PATIENCE, pool.clone().acquire_many_owned(n)).await.ok()?.ok()
}

impl Pools {
    /// Room for a body of up to `size` bytes; `None` if there is none for a while.
    pub async fn body(&self, signature: bool, size: usize) -> Option<OwnedSemaphorePermit> {
        match (signature, size <= SMALL) {
            (true, _) => room(&self.signed, 128 * MIB, size).await,
            (false, true) => room(&self.strange_small, 16 * MIB, size).await,
            (false, false) => room(&self.strange_large, 64 * MIB, size).await,
        }
    }

    pub async fn answer(&self, size: usize) -> Option<OwnedSemaphorePermit> {
        room(&self.answers, 128 * MIB, size).await
    }

    /// A turn to work out an answer, kept until the answer has room of its own.
    pub async fn turn(&self, whole: bool) -> Option<OwnedSemaphorePermit> {
        let pool = if whole { &self.whole } else { &self.work };
        tokio::time::timeout(PATIENCE, pool.clone().acquire_owned()).await.ok()?.ok()
    }
}
