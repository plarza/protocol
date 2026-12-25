//! What a request may be, by its kind: how large, and whether the node reads it at all before it
//! knows who sent it. How much all of them may hold together is for `room.rs`.
//!
//! A signed request that names its body's hash (`aza-body`) has its signature checked before any
//! of its body is read. Every request for journals and chunks has to. Any other body is from a
//! client before that header, or from a stranger.
use axum::http::Method;

/// The most bytes in a body.
pub const MAX_BODY: usize = 1 << 24;
const SMALL: usize = 1 << 16;
/// The most values in a body: one takes far more memory than the byte it can be written in.
const MAX_ITEMS: usize = MAX_BODY / 8;

/// Which requests one is worked out in turn with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// Beside others that only read.
    Read,
    /// One at a time, as the database takes them.
    Write,
    /// Change logs that take long to read, one at a time and beside everything else.
    Log,
    /// Answers of many megabytes, one at a time and beside everything else.
    Whole,
}

/// How a request is taken in.
#[derive(Clone, Copy, Debug)]
pub struct Intake {
    /// It is only read once its signature is known to be good.
    pub signed: bool,
    pub max_body: usize,
    /// The most values its body may hold, once its signature is known to be good.
    pub max_items: usize,
    pub turn: Turn,
}

pub fn intake(method: &Method, segs: &[&str]) -> Intake {
    let turn = match (method, segs) {
        // Handing out a key package removes it.
        (&Method::GET, ["keypackages", ..]) => Turn::Write,
        (&Method::GET, _) => Turn::Read,
        // It takes the database itself once it is worked out.
        (&Method::POST, ["log", ..]) => Turn::Read,
        _ => Turn::Write,
    };
    let signed = |max_body, max_items| Intake { signed: true, max_body, max_items, turn };
    let open = |max_body| Intake { signed: false, max_body, max_items: MAX_ITEMS, turn };
    let batch = aza::journal::MAX_PART + SMALL;
    match (method, segs) {
        (&Method::POST, ["journal", ..]) => signed(batch, 1 << 6),
        (&Method::POST, ["snapshots", ..]) => signed(batch, 1 << 13),
        (&Method::PUT, ["chunks", ..]) => signed(batch, 0),
        (&Method::POST, ["chunks", ..]) => signed(1 << 19, 1 << 14),
        // One row of a move may be a blob, which came in a body of its own.
        (&Method::PUT, ["arrivals", ..]) => signed(MAX_BODY + SMALL, MAX_ITEMS),
        (&Method::POST, ["arrivals", _, _] | ["rewrite", ..]) => signed(MAX_BODY, MAX_ITEMS),
        // Checked against a key that is in the body, so anyone's is decoded.
        (&Method::POST, ["certificates", ..]) => open(SMALL),
        (&Method::POST, ["pairing"]) | (&Method::PUT, ["pairing", ..]) => open(SMALL),
        (&Method::POST, ["inbox", ..]) => open(crate::MAX_INBOX_ITEM + SMALL),
        (&Method::GET | &Method::DELETE, _) => open(SMALL),
        _ => open(MAX_BODY),
    }
}
