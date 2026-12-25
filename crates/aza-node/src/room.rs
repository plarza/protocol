//! How much large requests and answers may hold in memory together: the unit is stopped at 1 GiB.
//!
//! Nothing here makes anyone wait. Bytes count once they are here, and each request counts as
//! `OPEN` more, for what a connection takes. When all of it comes to more than `MOST`, what held
//! the most for the longest is let go, so slow and idle connections make room for others and not
//! the other way round.
use axum::body::{Body, Bytes};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use tokio::sync::Notify;

/// The most bytes in a body.
pub const MAX_BODY: usize = 16 * 1024 * 1024;
/// The most CBOR values in a body: one takes far more memory than the byte it can be written in.
pub const MAX_VALUES: usize = MAX_BODY / 8;
const SMALL: usize = 1 << 16;
const MOST: usize = 192 << 20;
/// Twelve thousand of these fill the room, which is fewer connections than the node may have
/// (`nix/module.nix`).
const OPEN: usize = 1 << 14;

#[derive(Default)]
pub struct Room(Mutex<Held>);

#[derive(Default)]
struct Held {
    total: usize,
    next: u64,
    shares: HashMap<u64, (usize, Instant, Arc<Notify>)>,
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

    pub fn share(self: &Arc<Self>) -> Share {
        let (mut held, gone) = (self.held(), Arc::new(Notify::new()));
        held.next += 1;
        let id = held.next;
        held.shares.insert(id, (0, Instant::now(), gone.clone()));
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
        let before = std::mem::replace(&mut share.0, counted);
        held.total = held.total - before + counted;
        while held.total > MOST {
            let weight = |(n, since, _): &(usize, Instant, _)| *n as u128 * (since.elapsed().as_millis() + 1000);
            let Some(most) = held.shares.iter().max_by_key(|(_, s)| weight(s)).map(|(id, _)| *id) else { return };
            held.let_go(most);
        }
    }

    /// Ends when it is let go.
    pub async fn gone(&self) {
        self.gone.notified().await;
    }
}

impl Held {
    fn let_go(&mut self, id: u64) {
        if let Some((n, _, gone)) = self.shares.remove(&id) {
            self.total -= n;
            gone.notify_one();
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.room.held().let_go(self.id);
    }
}

/// Adds what came to blocks of `SMALL` bytes. Copied, not kept as it came: whoever sends a byte at
/// a time would have each one take a hundred.
fn add(blocks: &mut Vec<Vec<u8>>, mut piece: &[u8]) {
    while !piece.is_empty() {
        if blocks.last().is_none_or(|b| b.len() == SMALL) {
            blocks.push(Vec::new());
        }
        let Some(block) = blocks.last_mut() else { return };
        let (now, rest) = piece.split_at(piece.len().min(SMALL - block.len()));
        block.extend_from_slice(now);
        piece = rest;
    }
}

/// Reads a body, in blocks.
pub async fn read(body: Body, share: &Share) -> Result<Vec<Vec<u8>>, Unread> {
    let (mut blocks, mut size, mut stream) = (Vec::new(), 0, body.into_data_stream());
    loop {
        let piece = tokio::select! {
            piece = stream.next() => piece,
            () = share.gone() => return Err(Unread::Gone),
        };
        let Some(piece) = piece else { return Ok(blocks) };
        let piece = piece.map_err(|_| Unread::Gone)?;
        size += piece.len();
        if size > MAX_BODY {
            return Err(Unread::TooLarge);
        }
        share.holds(size);
        add(&mut blocks, &piece);
    }
}

/// An answer's bytes as a body. A large one is handed over in copies of a piece at a time, so that
/// all of it can be let go whoever still has one.
pub fn answer(bytes: Vec<u8>, room: &Arc<Room>) -> Body {
    if bytes.len() <= SMALL {
        return bytes.into();
    }
    let share = room.share();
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

/// Whether CBOR holds at most `max` values, counted without decoding. What isn't CBOR is for the
/// decoder to refuse.
pub fn at_most(bytes: &[u8], max: usize) -> bool {
    let (mut at, mut seen) = (0, 0);
    while at < bytes.len() {
        seen += 1;
        if seen > max {
            return false;
        }
        let (major, info) = (bytes[at] >> 5, bytes[at] & 31);
        let len = if (24..28).contains(&info) { 1 << (info - 24) } else { 0 };
        let Some(argument) = bytes.get(at + 1..at + 1 + len) else { return true };
        let n = if len == 0 { u64::from(info) } else { argument.iter().fold(0, |n, b| n << 8 | u64::from(*b)) };
        at += 1 + len;
        // Strings are passed over; arrays and maps are followed by what they hold.
        if major == 2 || major == 3 {
            at = usize::try_from(n).ok().and_then(|n| at.checked_add(n)).unwrap_or(bytes.len());
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_in_crumbs_takes_no_more_than_its_size() {
        let (mut blocks, all) = (Vec::new(), (0..200_000u32).map(|i| i as u8).collect::<Vec<u8>>());
        for piece in all[..100_000].chunks(1).chain([&all[100_000..]]) {
            add(&mut blocks, piece);
        }
        assert!(blocks.len() == 4 && blocks.concat() == all);
        assert!(blocks.iter().map(Vec::capacity).sum::<usize>() <= 4 * SMALL);
    }
}
