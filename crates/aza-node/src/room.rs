//! How much large requests and answers may hold in memory together: the unit is stopped at 1 GiB.
//!
//! Nothing here makes anyone wait. Bytes count once they are here, and each request counts as
//! `OPEN` more, for what a connection takes. When all of it comes to more than `MOST`, what held
//! the most for the longest is let go, so slow and idle connections make room for others and not
//! the other way round. What someone the node knows signed goes last.
use axum::body::{Body, Bytes};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;
use tokio::sync::Notify;

const SMALL: usize = 1 << 16;
/// How much less a signed one weighs.
const SIGNED: u128 = 1 << 6;
/// More than the largest answer about one app, 100 MB.
const MOST: usize = 128 << 20;
/// Eight thousand of these fill the room, which is fewer connections than the node may have
/// (`nix/module.nix`).
const OPEN: usize = 1 << 14;

#[derive(Default)]
pub struct Room(Mutex<Held>);

#[derive(Default)]
struct Held {
    total: usize,
    next: u64,
    shares: HashMap<u64, Holding>,
}

struct Holding {
    bytes: usize,
    since: Instant,
    signed: bool,
    gone: Arc<Notify>,
}

impl Holding {
    fn weight(&self) -> u128 {
        let held = self.bytes as u128 * (self.since.elapsed().as_millis() + 1000);
        if self.signed { held / SIGNED } else { held }
    }
}

/// What one request or answer holds, until it is dropped or let go.
pub struct Share {
    room: Arc<Room>,
    id: u64,
    gone: Arc<Notify>,
}

/// Why a body wasn't read.
pub enum Unread {
    TooLarge,
    /// Its connection failed, or it was let go to make room.
    Gone,
}

impl Room {
    fn held(&self) -> MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn share(self: &Arc<Self>, signed: bool) -> Share {
        let (mut held, gone) = (self.held(), Arc::new(Notify::new()));
        held.next += 1;
        let id = held.next;
        held.shares.insert(id, Holding { bytes: 0, since: Instant::now(), signed, gone: gone.clone() });
        drop(held);
        let share = Share { room: self.clone(), id, gone };
        share.holds(0);
        share
    }
}

impl Share {
    /// Notes that it holds `bytes` now, and lets go of whatever that leaves no room for, which may
    /// be this one.
    fn holds(&self, bytes: usize) {
        let mut held = self.room.held();
        let counted = OPEN + bytes;
        let Some(share) = held.shares.get_mut(&self.id) else { return };
        let before = std::mem::replace(&mut share.bytes, counted);
        held.total = held.total - before + counted;
        while held.total > MOST {
            let Some(most) =
                held.shares.iter().max_by_key(|(id, s)| (s.weight(), std::cmp::Reverse(**id))).map(|(id, _)| *id)
            else {
                return;
            };
            held.let_go(most);
        }
    }

    /// Notes that someone the node knows signed for it.
    pub fn sign(&self) {
        if let Some(share) = self.room.held().shares.get_mut(&self.id) {
            share.signed = true;
        }
    }

    /// Ends when it is let go.
    pub async fn gone(&self) {
        self.gone.notified().await;
    }
}

impl Held {
    fn let_go(&mut self, id: u64) {
        if let Some(h) = self.shares.remove(&id) {
            self.total -= h.bytes;
            h.gone.notify_one();
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.room.held().let_go(self.id);
    }
}

/// A request's body: in blocks until it is worked on, so nothing waits its turn twice in memory.
#[derive(Default)]
pub struct Taken {
    blocks: Vec<Vec<u8>>,
    joined: OnceLock<Vec<u8>>,
}

impl Taken {
    pub fn len(&self) -> usize {
        self.blocks.iter().map(Vec::len).sum()
    }

    pub fn is_small(&self) -> bool {
        self.blocks.len() <= 1
    }

    /// All of it in one piece, kept until `part`.
    pub fn bytes(&self) -> &[u8] {
        match self.blocks.as_slice() {
            [] => &[],
            [one] => one,
            all => self.joined.get_or_init(|| all.concat()),
        }
    }

    pub fn part(&mut self) {
        self.joined.take();
    }

    /// Copied, not kept as it came: whoever sends a byte at a time would have each one take a
    /// hundred.
    fn add(&mut self, mut piece: &[u8]) {
        while !piece.is_empty() {
            if self.blocks.last().is_none_or(|b| b.len() == SMALL) {
                self.blocks.push(Vec::new());
            }
            let Some(block) = self.blocks.last_mut() else { return };
            let (now, rest) = piece.split_at(piece.len().min(SMALL - block.len()));
            block.extend_from_slice(now);
            piece = rest;
        }
    }
}

/// Reads a body.
pub async fn read(body: Body, most: usize, share: &Share) -> Result<Taken, Unread> {
    let (mut taken, mut size, mut stream) = (Taken::default(), 0, body.into_data_stream());
    loop {
        let piece = tokio::select! {
            piece = stream.next() => piece,
            () = share.gone() => return Err(Unread::Gone),
        };
        let Some(piece) = piece else { return Ok(taken) };
        let piece = piece.map_err(|_| Unread::Gone)?;
        size += piece.len();
        if size > most {
            return Err(Unread::TooLarge);
        }
        share.holds(size);
        taken.add(&piece);
    }
}

/// An answer's bytes as a body. A large one is handed over in copies of a piece at a time, so that
/// all of it can be let go whoever still has one.
pub fn answer(bytes: Vec<u8>, room: &Arc<Room>, signed: bool) -> Body {
    if bytes.len() <= SMALL {
        return bytes.into();
    }
    let share = room.share(signed);
    share.holds(bytes.len());
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::convert::Infallible>>(1);
    tokio::spawn(async move {
        for piece in bytes.chunks(SMALL) {
            tokio::select! {
                sent = tx.send(Ok(Bytes::copy_from_slice(piece))) => if sent.is_err() { return },
                () = share.gone() => return,
            }
        }
    });
    Body::from_stream(futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|p| (p, rx)) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn too_many_open_requests_let_go_of_the_oldest() {
        let room = Arc::new(Room::default());
        let shares: Vec<Share> = (0..MOST / OPEN + 1).map(|_| room.share(false)).collect();
        let held = room.held();
        assert_eq!((held.shares.len(), held.total), (MOST / OPEN, MOST));
        assert!(held.shares.contains_key(&shares.last().unwrap().id));
    }

    #[test]
    fn a_body_in_crumbs_takes_no_more_than_its_size() {
        let mut taken = Taken::default();
        let all: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        for piece in all[..100_000].chunks(1).chain([&all[100_000..]]) {
            taken.add(piece);
        }
        assert_eq!((taken.len(), taken.blocks.len(), taken.is_small()), (200_000, 4, false));
        assert!(taken.bytes() == all);
        assert!(taken.blocks.iter().map(Vec::capacity).sum::<usize>() <= 4 * SMALL);
    }
}
