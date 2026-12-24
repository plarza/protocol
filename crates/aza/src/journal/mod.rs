//! App journals, section 9: sealed batches, snapshots and chunks, and the bodies of the requests
//! that move them. [`Journal`] is the client's side.
use crate::Value;
use crate::change::Change;
use crate::crypto::{self, Hash, SigningKey, hkdf, sha256};
use crate::data::{Envelope, SyncItem};
use crate::error::{Error, Result};

#[cfg(feature = "client")]
pub(crate) mod client;
#[cfg(all(feature = "client", not(target_arch = "wasm32")))]
mod files;
#[cfg(feature = "client")]
pub use client::{Append, Appended, Cursor, Entry, Gap, Journal, Page, Snapshot, SnapshotOutcome, Tail, Watch};

/// The most bytes of a batch, a snapshot part or a chunk, before encryption.
pub const MAX_PART: usize = 1 << 22;
/// The most bytes of entries in one answer, unless a single entry is larger.
pub const MAX_PAGE: u64 = 1 << 23;
/// The most parts in a snapshot.
pub const MAX_PARTS: usize = 1 << 12;
/// The most hashes in one `POST chunks`.
pub const MAX_HASHES: usize = 1 << 12;
/// How often a watch says it is alive, in seconds.
pub const WATCH_BEAT: u64 = 64;
/// Bytes AES-256-GCM adds to what it encrypts.
pub const SEAL_OVERHEAD: usize = 16;
/// The status a node answers with when it isn't the identity's home and the request belongs there.
pub const MOVED: u16 = 421;
/// How far a stamp may be ahead of the node's clock, in milliseconds (section 3's 5 minutes).
pub const STAMP_SKEW: u64 = 300_000;

/// Names a run of a node, and with it the positions that run gave out (`aza_core::journal::Era`).
/// Positions given out before nodes named their runs are of the one that is all zeros.
pub type Epoch = [u8; 16];
/// The largest position, count or version a node takes from another: far more than any account
/// comes to, and far from where the node's own numbers end.
pub const MAX_COUNT: u64 = 1 << 53;

pub(crate) fn hash_at(v: &Value, key: &str) -> Option<Hash> {
    v.get(key)?.as_hash()
}

fn epoch_at(v: &Value) -> Option<Epoch> {
    v.get("epoch")?.as_bytes()?.try_into().ok()
}

fn hashes(v: &Value) -> Option<Vec<Hash>> {
    v.as_array()?.iter().map(Value::as_hash).collect()
}

fn hash_list(h: &[Hash]) -> Value {
    Value::Array(h.iter().map(|h| (*h).into()).collect())
}

/// A digest of a set of changes, whatever order they are in, for telling whether two copies of a
/// change log differ.
pub fn log_digest(changes: &[Change]) -> Hash {
    let mut all: Vec<Hash> = changes.iter().map(|c| sha256(&c.to_bytes())).collect();
    all.sort_unstable();
    sha256(&all.concat())
}

/// A digest of a holder's envelopes, in the order the node stored them.
pub fn envelopes_digest<B: AsRef<[u8]>>(envelopes: &[B]) -> Hash {
    let all: Vec<Hash> = envelopes.iter().map(|e| sha256(e.as_ref())).collect();
    sha256(&all.concat())
}

/// Changes to an app's data, encrypted, as a node stores them.
#[derive(Clone, Debug, PartialEq)]
pub struct Batch {
    /// Who wrote it: a client key fingerprint or a device ID.
    pub writer: Hash,
    /// The writer's own count of its batches: 1, 2, 3…
    pub n: u64,
    /// The same for the same contents from the same writer, so a batch sent again is known.
    pub id: Hash,
    /// Milliseconds since 1970; no stamp inside is later.
    pub time: u64,
    pub secret: Hash,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

/// Whose journal it is: part of what every seal in it covers.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    pub identity: Hash,
    pub app: &'a str,
}

impl Batch {
    fn header(&self) -> Vec<(&'static str, Value)> {
        vec![
            ("writer", self.writer.into()),
            ("n", self.n.into()),
            ("id", self.id.into()),
            ("time", self.time.into()),
            ("secret", self.secret.into()),
        ]
    }

    fn aad(&self, at: Place) -> Vec<u8> {
        let mut m = self.header();
        m.extend([("identity", at.identity.into()), ("app", at.app.into())]);
        Value::map(m).to_bytes()
    }

    /// The `id` of `data` from the writer whose signing key is `key`.
    pub fn id_of(key: &SigningKey, data: &[u8]) -> Hash {
        let mut info = b"aza batch id v1".to_vec();
        info.extend_from_slice(&sha256(data));
        hkdf(key.secret(), &info)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        at: Place,
        writer: Hash,
        n: u64,
        id: Hash,
        time: u64,
        secret: Hash,
        app_key: &Hash,
        data: &[u8],
    ) -> Batch {
        let mut b = Batch { writer, n, id, time, secret, nonce: crypto::random(), ciphertext: Vec::new() };
        b.ciphertext = crypto::aes_encrypt(app_key, &b.nonce, data, &b.aad(at));
        b
    }

    pub fn open(&self, at: Place, app_key: &Hash) -> Option<Vec<u8>> {
        crypto::aes_decrypt(app_key, &self.nonce, &self.ciphertext, &self.aad(at))
    }

    /// The same contents under another data secret.
    pub fn reseal(&self, at: Place, old: &Hash, secret: Hash, app_key: &Hash) -> Option<Batch> {
        let data = self.open(at, old)?;
        Some(Batch::seal(at, self.writer, self.n, self.id, self.time, secret, app_key, &data))
    }

    pub fn to_value(&self) -> Value {
        let mut m = self.header();
        m.extend([("nonce", self.nonce.to_vec().into()), ("ciphertext", self.ciphertext.clone().into())]);
        Value::map(m)
    }

    pub fn from_value(v: &Value) -> Result<Batch> {
        let read = || {
            Some(Batch {
                writer: hash_at(v, "writer")?,
                n: v.get("n")?.as_u64()?,
                id: hash_at(v, "id")?,
                time: v.get("time")?.as_u64()?,
                secret: hash_at(v, "secret")?,
                nonce: v.get("nonce")?.as_bytes()?.try_into().ok()?,
                ciphertext: v.get("ciphertext")?.as_bytes()?.to_vec(),
            })
        };
        read().ok_or(Error::Malformed("batch"))
    }

    /// Everything but the secret and what it encrypts is `other`'s.
    pub fn same_entry(&self, other: &Batch) -> bool {
        (self.writer, self.n, self.id, self.time, self.ciphertext.len())
            == (other.writer, other.n, other.id, other.time, other.ciphertext.len())
    }
}

/// What stands in for every entry up to a position. The sealed part names its chunks and their
/// keys, or for a small one holds the parts themselves.
#[derive(Clone, Debug, PartialEq)]
pub struct Sealed {
    pub writer: Hash,
    pub upto: u64,
    /// The chunks it needs, which the node keeps for as long as it keeps the snapshot.
    pub chunks: Vec<Hash>,
    pub secret: Hash,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl Sealed {
    fn header(&self) -> Vec<(&'static str, Value)> {
        vec![
            ("writer", self.writer.into()),
            ("upto", self.upto.into()),
            ("chunks", hash_list(&self.chunks)),
            ("secret", self.secret.into()),
        ]
    }

    fn aad(&self, at: Place) -> Vec<u8> {
        let mut m = self.header();
        m.extend([("identity", at.identity.into()), ("app", at.app.into())]);
        Value::map(m).to_bytes()
    }

    pub fn seal(
        at: Place,
        writer: Hash,
        upto: u64,
        chunks: Vec<Hash>,
        secret: Hash,
        app_key: &Hash,
        contents: &[u8],
    ) -> Sealed {
        let mut s = Sealed { writer, upto, chunks, secret, nonce: crypto::random(), ciphertext: Vec::new() };
        s.ciphertext = crypto::aes_encrypt(app_key, &s.nonce, contents, &s.aad(at));
        s
    }

    pub fn open(&self, at: Place, app_key: &Hash) -> Option<Vec<u8>> {
        crypto::aes_decrypt(app_key, &self.nonce, &self.ciphertext, &self.aad(at))
    }

    pub fn reseal(&self, at: Place, old: &Hash, secret: Hash, app_key: &Hash) -> Option<Sealed> {
        let contents = self.open(at, old)?;
        Some(Sealed::seal(at, self.writer, self.upto, self.chunks.clone(), secret, app_key, &contents))
    }

    pub fn to_value(&self) -> Value {
        let mut m = self.header();
        m.extend([("nonce", self.nonce.to_vec().into()), ("ciphertext", self.ciphertext.clone().into())]);
        Value::map(m)
    }

    pub fn from_value(v: &Value) -> Result<Sealed> {
        let read = || {
            Some(Sealed {
                writer: hash_at(v, "writer")?,
                upto: v.get("upto")?.as_u64()?,
                chunks: hashes(v.get("chunks")?).filter(|c| c.len() <= MAX_PARTS)?,
                secret: hash_at(v, "secret")?,
                nonce: v.get("nonce")?.as_bytes()?.try_into().ok()?,
                ciphertext: v.get("ciphertext")?.as_bytes()?.to_vec(),
            })
        };
        read().ok_or(Error::Malformed("snapshot"))
    }

    pub fn same_entry(&self, other: &Sealed) -> bool {
        (self.writer, self.upto, &self.chunks, self.ciphertext.len())
            == (other.writer, other.upto, &other.chunks, other.ciphertext.len())
    }
}

// Chunks.

/// A chunk's name, the hash of its ciphertext, and the key that opens it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkRef {
    pub name: Hash,
    pub key: Hash,
}

/// Encrypts a chunk under a key made from the app key and the chunk itself. A key only ever
/// encrypts the one chunk it is made from, so the nonce is fixed, and the same bytes in the same
/// app make the same chunk.
pub fn seal_chunk(app_key: &Hash, data: &[u8]) -> (ChunkRef, Vec<u8>) {
    let mut info = b"aza chunk key v1".to_vec();
    info.extend_from_slice(&sha256(data));
    let key = hkdf(app_key, &info);
    let ciphertext = crypto::aes_encrypt(&key, &[0; 12], data, b"aza chunk v1");
    (ChunkRef { name: sha256(&ciphertext), key }, ciphertext)
}

pub fn open_chunk(chunk: &ChunkRef, ciphertext: &[u8]) -> Result<Vec<u8>> {
    if sha256(ciphertext) != chunk.name {
        return Err(Error::Damaged("chunk doesn't match its name".into()));
    }
    crypto::aes_decrypt(&chunk.key, &[0; 12], ciphertext, b"aza chunk v1")
        .ok_or(Error::Damaged("chunk doesn't decrypt".into()))
}

/// Whether `data` is what a chunk holds: the same bytes always seal to the same chunk.
pub fn is_chunk(chunk: &ChunkRef, data: &[u8]) -> bool {
    sha256(&crypto::aes_encrypt(&chunk.key, &[0; 12], data, b"aza chunk v1")) == chunk.name
}

/// A file kept as chunks: every one is `MAX_PART` bytes but the last. Holds the keys, so it only
/// goes inside encrypted data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRef {
    size: u64,
    chunks: Vec<ChunkRef>,
}

impl FileRef {
    pub(crate) fn new(size: u64, chunks: Vec<ChunkRef>) -> Result<FileRef> {
        if chunks.len() as u64 != size.div_ceil(MAX_PART as u64) {
            return Err(Error::Malformed("file reference"));
        }
        Ok(FileRef { size, chunks })
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn chunks(&self) -> &[ChunkRef] {
        &self.chunks
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let packed: Vec<u8> = self.chunks.iter().flat_map(|c| [c.name, c.key].concat()).collect();
        Value::map([("size", self.size.into()), ("chunks", packed.into())]).to_bytes()
    }

    pub fn from_bytes(b: &[u8]) -> Result<FileRef> {
        let bad = || Error::Malformed("file reference");
        let v = Value::from_bytes(b).ok_or_else(bad)?;
        let packed = v.get("chunks").and_then(Value::as_bytes).ok_or_else(bad)?;
        let (chunks, rest) = packed.as_chunks::<64>();
        if !rest.is_empty() {
            return Err(bad());
        }
        let half = |c: &[u8]| c.try_into().expect("half of 64 bytes");
        let chunks = chunks.iter().map(|c| ChunkRef { name: half(&c[..32]), key: half(&c[32..]) }).collect();
        FileRef::new(v.get("size").and_then(Value::as_u64).ok_or_else(bad)?, chunks)
    }
}

// Request and answer bodies.

/// `POST journal/{identity}/{app}`.
#[derive(Clone, Debug, Default)]
pub struct SyncRequest {
    pub epoch: Epoch,
    pub since: u64,
    pub append: Option<Batch>,
    /// About how many bytes of entries to answer with; 0 for none, and no snapshot either.
    pub limit: Option<u64>,
    /// Digests of the change log and envelopes the client holds.
    pub log: Option<Hash>,
    pub envelopes: Option<Hash>,
    /// The newest snapshot doesn't open: answer with the one before, if a snapshot is needed.
    pub older: bool,
}

impl SyncRequest {
    pub fn to_value(&self) -> Value {
        let mut m: Vec<(&str, Value)> = vec![("epoch", self.epoch.to_vec().into()), ("since", self.since.into())];
        m.extend(self.append.as_ref().map(|b| ("append", b.to_value())));
        m.extend(self.limit.map(|l| ("limit", l.into())));
        m.extend(self.log.map(|h| ("log", h.into())));
        m.extend(self.envelopes.map(|h| ("envelopes", h.into())));
        m.extend(self.older.then(|| ("older", true.into())));
        Value::map(m)
    }

    pub fn from_value(v: &Value) -> Result<SyncRequest> {
        let bad = || Error::Malformed("sync request");
        let digest = |key| v.get(key).map(|h| h.as_hash().ok_or_else(bad)).transpose();
        Ok(SyncRequest {
            epoch: epoch_at(v).ok_or_else(bad)?,
            since: v.get("since").and_then(Value::as_u64).ok_or_else(bad)?,
            append: v.get("append").map(Batch::from_value).transpose()?,
            limit: v.get("limit").map(|l| l.as_u64().ok_or_else(bad)).transpose()?,
            log: digest("log")?,
            envelopes: digest("envelopes")?,
            older: v.get("older").and_then(Value::as_bool).unwrap_or(false),
        })
    }
}

/// What became of the batch in a [`SyncRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Stored(u64),
    /// Its number is taken by another batch.
    Position,
    /// The node lost batches from this client.
    Rewound,
    /// It isn't under the current data secret.
    Secret,
    /// Its time is too far ahead of the node's clock.
    Clock,
    /// The identity's storage is full.
    Full,
    /// The identity's home is another node.
    Moved,
}

impl Outcome {
    pub fn to_value(self) -> Value {
        match self {
            Outcome::Stored(seq) => seq.into(),
            Outcome::Position => "position".into(),
            Outcome::Rewound => "rewound".into(),
            Outcome::Secret => "secret".into(),
            Outcome::Clock => "clock".into(),
            Outcome::Full => "full".into(),
            Outcome::Moved => "moved".into(),
        }
    }

    pub(crate) fn from_value(v: &Value) -> Option<Outcome> {
        if let Some(seq) = v.as_u64() {
            return Some(Outcome::Stored(seq));
        }
        Some(match v.as_text()? {
            "position" => Outcome::Position,
            "rewound" => Outcome::Rewound,
            "secret" => Outcome::Secret,
            "clock" => Outcome::Clock,
            "full" => Outcome::Full,
            "moved" => Outcome::Moved,
            _ => return None,
        })
    }
}

/// An entry as a node sends it.
#[derive(Clone, Debug, PartialEq)]
pub enum Stored {
    Batch(u64, Batch),
    /// Written with `PUT sync`.
    Item(u64, SyncItem),
}

impl Stored {
    pub fn seq(&self) -> u64 {
        match self {
            Stored::Batch(seq, _) | Stored::Item(seq, _) => *seq,
        }
    }

    pub fn to_value(&self) -> Value {
        match self {
            Stored::Batch(seq, b) => Value::map([("seq", (*seq).into()), ("batch", b.to_value())]),
            Stored::Item(seq, i) => Value::map([("seq", (*seq).into()), ("item", i.to_value())]),
        }
    }

    pub fn from_value(v: &Value) -> Result<Stored> {
        let seq = v.get("seq").and_then(Value::as_u64).ok_or(Error::Malformed("entry"))?;
        match (v.get("batch"), v.get("item")) {
            (Some(b), None) => Ok(Stored::Batch(seq, Batch::from_value(b)?)),
            (None, Some(i)) => Ok(Stored::Item(seq, SyncItem::from_value(i)?)),
            _ => Err(Error::Malformed("entry")),
        }
    }

    pub(crate) fn list(v: &Value) -> Result<Vec<Stored>> {
        v.as_array().ok_or(Error::Malformed("entries"))?.iter().map(Stored::from_value).collect()
    }
}

/// The answer to a [`SyncRequest`].
#[derive(Clone, Debug)]
pub struct SyncReply {
    /// The run `cursor` is from.
    pub epoch: Epoch,
    /// The node doesn't know the position asked from: it lost what came after an older copy of
    /// it, so this starts from the beginning.
    pub rewound: bool,
    pub append: Option<Outcome>,
    /// The number of the last batch the node holds from this client.
    pub last: u64,
    pub snapshot: Option<Sealed>,
    pub entries: Vec<Stored>,
    /// Where to read on from.
    pub cursor: u64,
    pub more: bool,
    pub head: u64,
    /// The position the newest snapshot covers up to, and what was stored since.
    pub base: u64,
    pub tail_batches: u64,
    pub tail_bytes: u64,
    /// The node's clock, in milliseconds.
    pub time: u64,
    /// The change log and envelopes, where the client's differ.
    pub log: Option<Vec<Change>>,
    pub envelopes: Option<Vec<Envelope>>,
}

impl SyncReply {
    pub fn from_value(v: &Value) -> Result<SyncReply> {
        let bad = || Error::Malformed("sync answer");
        let int = |key| v.get(key).and_then(Value::as_u64).ok_or_else(bad);
        let list = |key: &str| v.get(key).map(|l| l.as_array().ok_or_else(bad)).transpose();
        Ok(SyncReply {
            epoch: epoch_at(v).ok_or_else(bad)?,
            rewound: v.get("rewound").and_then(Value::as_bool).ok_or_else(bad)?,
            append: v.get("append").map(|a| Outcome::from_value(a).ok_or_else(bad)).transpose()?,
            last: int("last")?,
            snapshot: v.get("snapshot").map(Sealed::from_value).transpose()?,
            entries: Stored::list(v.get("entries").ok_or_else(bad)?)?,
            cursor: int("cursor")?,
            more: v.get("more").and_then(Value::as_bool).ok_or_else(bad)?,
            head: int("head")?,
            base: int("base")?,
            tail_batches: int("batches")?,
            tail_bytes: int("bytes")?,
            time: int("time")?,
            log: match list("log")? {
                None => None,
                Some(l) => Some(l.iter().map(|c| Change::from_value(c.clone())).collect::<Result<_>>()?),
            },
            envelopes: match list("envelopes")? {
                None => None,
                Some(l) => Some(l.iter().map(|e| Envelope::from_value(e.clone())).collect::<Result<_>>()?),
            },
        })
    }
}

/// `POST snapshots/{identity}/{app}`.
#[derive(Clone, Debug)]
pub struct SnapshotRequest {
    pub epoch: Epoch,
    /// The position covered by the snapshot this one replaces.
    pub base: u64,
    pub snapshot: Sealed,
}

impl SnapshotRequest {
    pub fn to_value(&self) -> Value {
        Value::map([
            ("epoch", self.epoch.to_vec().into()),
            ("base", self.base.into()),
            ("snapshot", self.snapshot.to_value()),
        ])
    }

    pub fn from_value(v: &Value) -> Result<SnapshotRequest> {
        let bad = || Error::Malformed("snapshot request");
        Ok(SnapshotRequest {
            epoch: epoch_at(v).ok_or_else(bad)?,
            base: v.get("base").and_then(Value::as_u64).ok_or_else(bad)?,
            snapshot: Sealed::from_value(v.get("snapshot").ok_or_else(bad)?)?,
        })
    }
}

/// `POST chunks/{identity}/{app}`: chunks to keep for files, and chunks no file needs any more.
#[derive(Clone, Debug, Default)]
pub struct KeepRequest {
    pub keep: Vec<Hash>,
    pub drop: Vec<Hash>,
}

impl KeepRequest {
    pub fn to_value(&self) -> Value {
        Value::map([("keep", hash_list(&self.keep)), ("drop", hash_list(&self.drop))])
    }

    pub fn from_value(v: &Value) -> Result<KeepRequest> {
        let list = |key: &str| v.get(key).and_then(hashes).filter(|l| l.len() <= MAX_HASHES);
        match (list("keep"), list("drop")) {
            (Some(keep), Some(drop)) => Ok(KeepRequest { keep, drop }),
            _ => Err(Error::Malformed("chunk request")),
        }
    }
}

/// The chunks an answer says the node doesn't have.
pub fn missing_value(missing: &[Hash]) -> Value {
    Value::map([("missing", hash_list(missing))])
}

#[cfg(feature = "client")]
pub(crate) fn missing_from(v: &Value) -> Result<Vec<Hash>> {
    v.get("missing").and_then(hashes).ok_or(Error::Malformed("chunk answer"))
}

/// One chunk a node holds, as `GET chunks/{identity}/{app}` lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkInfo {
    pub name: Hash,
    pub size: u64,
    /// Kept for a file, not only for a snapshot.
    pub file: bool,
}

impl ChunkInfo {
    pub fn to_value(self) -> Value {
        Value::map([("name", self.name.into()), ("size", self.size.into()), ("file", self.file.into())])
    }

    pub fn from_value(v: &Value) -> Result<ChunkInfo> {
        let read = || {
            Some(ChunkInfo {
                name: hash_at(v, "name")?,
                size: v.get("size")?.as_u64()?,
                file: v.get("file")?.as_bool()?,
            })
        };
        read().ok_or(Error::Malformed("chunk list"))
    }
}

/// A client's place in a journal, as it moves between nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Writer {
    pub writer: Hash,
    pub n: u64,
    pub id: Hash,
    pub seq: u64,
}

/// A run of a node and the first of an identity's positions it gave out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub epoch: Epoch,
    pub first: u64,
}

/// Part of a journal exactly as a node holds it, old items included: for moving it to another
/// node and for writing it again under a new data secret.
#[derive(Clone, Debug, PartialEq)]
pub struct Portion {
    pub entries: Vec<Stored>,
    /// These four are whole in the first portion, and empty after.
    pub snapshots: Vec<Sealed>,
    pub writers: Vec<Writer>,
    pub runs: Vec<Run>,
    pub dropped: u64,
    /// The latest time of a batch the node took, in milliseconds.
    pub latest: u64,
    /// The first portion of a journal. The last, without `more`, puts all of them in place of
    /// what the other node held of it.
    pub first: bool,
    pub cursor: u64,
    pub more: bool,
}

/// Whether positions rise from `from`, none past `MAX_COUNT`.
fn rising(all: impl Iterator<Item = u64>, from: u64) -> bool {
    let mut last = from;
    all.into_iter().all(|n| n > std::mem::replace(&mut last, n) && n <= MAX_COUNT)
}

impl Portion {
    /// Whether every number in it is in order and in reason, `after` being the cursor of the
    /// portion before. Both nodes and devices check: the node it comes from may be hostile.
    pub fn sound(&self, after: u64) -> bool {
        let newest = self.snapshots.iter().map(|s| s.upto).max().unwrap_or(0);
        self.first == (after == 0)
            && self.cursor <= MAX_COUNT
            && rising(self.entries.iter().map(Stored::seq), after)
            && self.entries.last().is_none_or(|e| e.seq() <= self.cursor)
            && (!self.more || self.cursor > after)
            && rising(self.snapshots.iter().map(|s| s.upto), 0)
            && self.runs.windows(2).all(|r| r[0].first < r[1].first)
            && self.runs.iter().all(|r| r.first <= MAX_COUNT)
            && self.writers.iter().all(|w| w.n <= MAX_COUNT && w.seq <= MAX_COUNT)
            && self.dropped <= newest
            && self.entries.iter().all(|e| match e {
                Stored::Batch(_, b) => b.n <= MAX_COUNT,
                Stored::Item(_, i) => i.version <= MAX_COUNT,
            })
    }
}

impl Portion {
    pub fn to_value(&self) -> Value {
        let writer = |w: &Writer| {
            Value::map([("writer", w.writer.into()), ("n", w.n.into()), ("id", w.id.into()), ("seq", w.seq.into())])
        };
        let run = |r: &Run| Value::map([("epoch", r.epoch.to_vec().into()), ("first", r.first.into())]);
        Value::map([
            ("entries", Value::Array(self.entries.iter().map(Stored::to_value).collect())),
            ("snapshots", Value::Array(self.snapshots.iter().map(Sealed::to_value).collect())),
            ("writers", Value::Array(self.writers.iter().map(writer).collect())),
            ("runs", Value::Array(self.runs.iter().map(run).collect())),
            ("dropped", self.dropped.into()),
            ("latest", self.latest.into()),
            ("first", self.first.into()),
            ("cursor", self.cursor.into()),
            ("more", self.more.into()),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Portion> {
        let bad = || Error::Malformed("journal portion");
        let list = |key: &str| v.get(key).and_then(Value::as_array).ok_or_else(bad);
        let writer = |w: &Value| {
            Some(Writer {
                writer: hash_at(w, "writer")?,
                n: w.get("n")?.as_u64()?,
                id: hash_at(w, "id")?,
                seq: w.get("seq")?.as_u64()?,
            })
        };
        let run = |r: &Value| Some(Run { epoch: epoch_at(r)?, first: r.get("first")?.as_u64()? });
        Ok(Portion {
            entries: Stored::list(v.get("entries").ok_or_else(bad)?)?,
            snapshots: list("snapshots")?.iter().map(Sealed::from_value).collect::<Result<_>>()?,
            writers: list("writers")?.iter().map(|w| writer(w).ok_or_else(bad)).collect::<Result<_>>()?,
            runs: list("runs")?.iter().map(|r| run(r).ok_or_else(bad)).collect::<Result<_>>()?,
            dropped: v.get("dropped").and_then(Value::as_u64).ok_or_else(bad)?,
            latest: v.get("latest").and_then(Value::as_u64).ok_or_else(bad)?,
            first: v.get("first").and_then(Value::as_bool).ok_or_else(bad)?,
            cursor: v.get("cursor").and_then(Value::as_u64).ok_or_else(bad)?,
            more: v.get("more").and_then(Value::as_bool).ok_or_else(bad)?,
        })
    }
}

/// `POST rewrite/{identity}/{app}`: the same contents under the current data secret. Items go up
/// one version, as with `PUT sync`; batches and snapshots stay where they are.
#[derive(Clone, Debug, Default)]
pub struct Rewrite {
    pub entries: Vec<Stored>,
    pub snapshots: Vec<Sealed>,
}

impl Rewrite {
    pub fn to_value(&self) -> Value {
        Value::map([
            ("entries", Value::Array(self.entries.iter().map(Stored::to_value).collect())),
            ("snapshots", Value::Array(self.snapshots.iter().map(Sealed::to_value).collect())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Rewrite> {
        let bad = || Error::Malformed("rewrite");
        Ok(Rewrite {
            entries: Stored::list(v.get("entries").ok_or_else(bad)?)?,
            snapshots: v
                .get("snapshots")
                .and_then(Value::as_array)
                .ok_or_else(bad)?
                .iter()
                .map(Sealed::from_value)
                .collect::<Result<_>>()?,
        })
    }
}
