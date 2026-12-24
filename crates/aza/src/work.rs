//! Proof of work, section 12.
use crate::crypto::{Hash, argon2id};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// The minimum work in version 1.
pub const MIN_WORK: u32 = 6;

/// The work of a genesis change, given its encoding without `sig`: how many zero bits the
/// Argon2id output starts with (counted by the verified `aza_core::heads::leading_zero_bits`).
pub fn work(genesis_without_sig: &[u8]) -> u32 {
    let out = argon2id(genesis_without_sig, b"aza work v1", 65536, 1, 1).expect("fixed Argon2id parameters are valid");
    aza_core::heads::leading_zero_bits(&out) as u32
}

/// The work of an identity's genesis change, computed once per process.
pub fn cached_work(identity: &Hash, genesis_without_sig: &[u8]) -> u32 {
    static CACHE: OnceLock<Mutex<HashMap<Hash, u32>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(w) = cache.lock().unwrap().get(identity) {
        return *w;
    }
    // One at a time: each takes 64 MiB, and strangers can ask for many.
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(w) = cache.lock().unwrap().get(identity) {
        return *w;
    }
    let w = work(genesis_without_sig);
    let mut cache = cache.lock().unwrap();
    if cache.len() >= 100_000 {
        cache.clear();
    }
    cache.insert(*identity, w);
    w
}
