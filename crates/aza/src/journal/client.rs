//! A client's side of its app's journal.
use super::*;
use crate::certificate::Certificate;
use crate::crypto::EncKey;
use crate::data;
use crate::identity::Identity;
use crate::node::{NodeClient, Signer};
use futures_util::StreamExt;
use futures_util::stream::{self, TryStreamExt};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// How many chunks move at once.
pub(super) const AT_ONCE: usize = 4;
/// Chunks sent together that took longer than this, in milliseconds, are too many.
const SLOW: u64 = 4096;
/// A snapshot whose parts come to less than this holds them itself.
const INLINE: usize = 1 << 16;
/// How often one call starts over because the account changed under it.
pub(super) const TRIES: usize = 8;

/// What a client's calls share: its keys, and the change log and envelopes as last read.
pub(crate) struct Shared {
    pub(crate) app: String,
    pub(crate) signer: Signer,
    pub(crate) enc: Option<EncKey>,
    /// Lets the client in, and is brought again to a node that was put back from an older copy.
    certificate: Certificate,
    state: Mutex<State>,
    /// How many chunks to send at once: more while they go fast.
    width: AtomicUsize,
}

struct State {
    node: NodeClient,
    log: Option<(Hash, Arc<Identity>)>,
    envelopes: Option<(Hash, Vec<Envelope>)>,
    /// App keys opened from those envelopes, checked against that log; dropped with either.
    keys: HashMap<Hash, Hash>,
    /// The node's clock less this machine's, in milliseconds, once known.
    offset: Option<i64>,
    /// Changes the node lacks: it was put back from an older copy.
    lacking: Vec<Change>,
}

impl Shared {
    pub(crate) fn new(
        app: &str,
        signer: Signer,
        enc: Option<EncKey>,
        certificate: Certificate,
        node: NodeClient,
    ) -> Shared {
        let state = State { node, log: None, envelopes: None, keys: HashMap::new(), offset: None, lacking: Vec::new() };
        Shared { app: app.into(), signer, enc, certificate, state: Mutex::new(state), width: AtomicUsize::new(1) }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn node(&self) -> NodeClient {
        self.state().node.clone()
    }

    pub(crate) fn log(&self) -> Option<Arc<Identity>> {
        self.state().log.as_ref().map(|(_, l)| l.clone())
    }

    pub(crate) fn envelopes(&self) -> Option<Vec<Envelope>> {
        self.state().envelopes.as_ref().map(|(_, e)| e.clone())
    }

    /// Takes in a change log, and the home node it names.
    pub(crate) fn set_log(&self, log: Arc<Identity>, node: NodeClient) {
        let mut s = self.state();
        let digest = log_digest(log.changes());
        if s.log.as_ref().is_none_or(|(d, _)| *d != digest) {
            s.keys.clear();
            s.log = Some((digest, log));
        }
        s.node = node;
    }

    /// Takes in the envelopes a node holds. Any it doesn't, because it was put back from an older
    /// copy, stay: they are signed, and open what they always did.
    pub(crate) fn set_envelopes(&self, envelopes: Vec<Envelope>) {
        let raw: Vec<Vec<u8>> = envelopes.iter().map(|e| e.to_value().to_bytes()).collect();
        let mut s = self.state();
        s.keys.clear();
        let known = s.envelopes.take().map(|(_, known)| known).unwrap_or_default();
        let mut all: Vec<Envelope> = known.into_iter().filter(|e| !raw.contains(&e.to_value().to_bytes())).collect();
        all.extend(envelopes);
        s.envelopes = Some((envelopes_digest(&raw), all));
    }

    /// Takes in what a node said is new. True if the identity's home is now another node, so the
    /// request has to be made again there.
    fn absorb(&self, asked: &NodeClient, reply: &mut SyncReply) -> Result<bool> {
        // A request is only answered if both clocks are within 5 minutes of each other, so a node
        // that says otherwise is wrong or worse, and this machine's clock is the better one.
        let offset = (reply.time as i64).wrapping_sub(local_ms() as i64);
        self.state().offset = Some(if offset.unsigned_abs() <= STAMP_SKEW { offset } else { 0 });
        if let Some(changes) = reply.log.take() {
            // With the changes already known, so a node can't take any back.
            let known = self.log().map(|l| l.changes().to_vec()).unwrap_or_default();
            let theirs: HashSet<Hash> = changes.iter().map(Change::hash).collect();
            let lacking = known.iter().filter(|c| !theirs.contains(&c.hash())).cloned().collect();
            self.state().lacking = lacking;
            let log = Arc::new(Identity::read(self.signer.identity, known.into_iter().chain(changes))?);
            let home = log.home();
            let node = match &home {
                Some(h) if *h != asked.url => NodeClient::new(h)?,
                _ => asked.clone(),
            };
            self.set_log(log, node);
        }
        if let Some(envelopes) = reply.envelopes.take() {
            self.set_envelopes(envelopes);
        }
        Ok(self.state().node.url != asked.url)
    }

    /// The app key of a data secret, opened from this client's envelopes.
    fn app_key(&self, secret: &Hash) -> Result<Hash> {
        let mut s = self.state();
        if let Some(k) = s.keys.get(secret) {
            return Ok(*k);
        }
        let enc = self.enc.as_ref().ok_or(Error::Refused("this client can't read".into()))?;
        let missing = || Error::NotFound("app key envelope".into());
        let (_, log) = s.log.as_ref().ok_or_else(missing)?;
        let (_, envelopes) = s.envelopes.as_ref().ok_or_else(missing)?;
        let key = data::open_app_key(envelopes, log, &self.signer.by, enc, secret)?;
        s.keys.insert(*secret, key);
        Ok(key)
    }

    /// The current data secret's name and app key.
    fn current(&self) -> Result<(Hash, Hash)> {
        let log = self.log().ok_or(Error::NotFound("change log".into()))?;
        let secret = log.current_secret();
        Ok((secret, self.app_key(&secret)?))
    }
}

fn local_ms() -> u64 {
    crate::change::now_ms()
}

/// Whether a node refused because the identity's home is another one now.
pub(super) fn moved<T>(r: &Result<T>) -> bool {
    matches!(r, Err(Error::Node { status: MOVED, .. }))
}

/// Runs heavy work off the async threads.
pub(super) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    #[cfg(not(target_arch = "wasm32"))]
    return tokio::task::spawn_blocking(f).await.expect("the work doesn't panic");
    #[cfg(target_arch = "wasm32")]
    f()
}

/// How far a device has read a journal. Store it with what was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    epoch: Epoch,
    seq: u64,
}

impl Cursor {
    pub const START: Cursor = Cursor { epoch: [0; 16], seq: 0 };

    /// The position in the journal.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.epoch[..], &self.seq.to_be_bytes()].concat()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Cursor> {
        let b: &[u8; 24] = b.try_into().map_err(|_| Error::Malformed("cursor"))?;
        let (epoch, seq) = b.split_at(16);
        Ok(Cursor {
            epoch: epoch.try_into().expect("16 bytes"),
            seq: u64::from_be_bytes(seq.try_into().expect("8 bytes")),
        })
    }
}

/// A batch to store.
#[derive(Clone, Copy, Debug)]
pub struct Append<'a> {
    /// This client's count of its batches: one more than the last. The same again to send the
    /// same data again.
    pub n: u64,
    /// The time of the latest stamp in `data`, in milliseconds since 1970.
    pub time: u64,
    pub data: &'a [u8],
}

/// What became of an [`Append`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appended {
    /// Stored at this position, by this call or an earlier one with the same data.
    Stored { seq: u64 },
    /// `n` is taken by other data. The last one stored is `last`.
    Position { last: u64 },
    /// The node lost batches from this client: `last` is the last it holds.
    Rewound { last: u64 },
    /// `time` is more than 5 minutes ahead of the node, whose clock says `now`, and later than
    /// any the journal holds. Stamps the merge rule makes from what was read and `now` are taken.
    Clock { now: u64 },
    /// The identity's storage is full.
    Full,
}

/// Everything after a cursor, or as much as fits one answer.
#[derive(Clone, Debug)]
pub struct Page {
    /// Stands in for everything up to its position. Apply it first.
    pub snapshot: Option<Snapshot>,
    /// In order; never the batch the same call stored.
    pub entries: Vec<Entry>,
    pub cursor: Cursor,
    /// There is more to read now.
    pub more: bool,
    pub append: Option<Appended>,
    /// The `n` of the last batch the node holds from this client.
    pub last_n: u64,
    /// The node lost data it once had, so this starts from the beginning: once `more` is false,
    /// append whatever this device holds that the node doesn't.
    pub rewound: bool,
    pub head: u64,
    /// The position the newest snapshot covers up to, 0 without one: what `snapshot` takes.
    pub base: u64,
    /// What was stored since that snapshot.
    pub tail: Tail,
    /// Batches missing among these: a node that is damaged or withholds them.
    pub gaps: Vec<Gap>,
}

/// A writer's batches from `after` to `next`, neither included, that should be in a page and
/// aren't; if `next` isn't past `after`, they are out of order. Only what one page shows: whoever
/// keeps each writer's last `n` can see the same from page to page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gap {
    pub writer: Hash,
    pub after: u64,
    pub next: u64,
}

/// The gaps among a page's batches. Read from the start without a snapshot, a writer's first is 1.
fn gaps(entries: &[Entry], whole: bool) -> Vec<Gap> {
    let mut last: HashMap<Hash, u64> = HashMap::new();
    let mut out = Vec::new();
    for e in entries {
        let Entry::Batch { writer, n, .. } = e else { continue };
        let after = last.insert(*writer, *n).or(whole.then_some(0));
        if let Some(after) = after.filter(|a| *n != a + 1) {
            out.push(Gap { writer: *writer, after, next: *n });
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tail {
    pub batches: u64,
    pub bytes: u64,
}

/// What stands in for the start of a journal. Its parts are fetched one at a time, when asked for:
/// store the page's cursor only once all of them are applied.
#[derive(Clone)]
pub struct Snapshot {
    upto: u64,
    parts: Parts,
}

#[derive(Clone)]
enum Parts {
    Here(Vec<Vec<u8>>),
    Chunks(Journal, Vec<ChunkRef>),
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Snapshot({} parts up to {})", self.len(), self.upto)
    }
}

impl Snapshot {
    /// The position it covers up to.
    pub fn upto(&self) -> u64 {
        self.upto
    }

    /// How many parts it has.
    pub fn len(&self) -> usize {
        match &self.parts {
            Parts::Here(p) => p.len(),
            Parts::Chunks(_, c) => c.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// One part. `Damaged` or `NotFound` means a newer snapshot has replaced this one, or the node
    /// lost it: sync again from the cursor this page was read from.
    pub async fn part(&self, i: usize) -> Result<Vec<u8>> {
        match &self.parts {
            Parts::Here(p) => p.get(i).cloned().ok_or(Error::NotFound("snapshot part".into())),
            Parts::Chunks(j, c) => j.get_chunk(*c.get(i).ok_or(Error::NotFound("snapshot part".into()))?).await,
        }
    }

    /// All of them in order, a few fetched at once. A large snapshot takes that much memory.
    pub async fn parts(&self) -> Result<Vec<Vec<u8>>> {
        // Made here, not inside the stream: a closure held across an await isn't `Send` enough.
        let gets: Vec<_> = (0..self.len()).map(|i| self.part(i)).collect();
        stream::iter(gets).buffered(AT_ONCE).try_collect().await
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Entry {
    Batch {
        seq: u64,
        writer: Hash,
        n: u64,
        time: u64,
        data: Vec<u8>,
    },
    /// Written as an item, before the app used its journal or by a version that doesn't.
    Item {
        seq: u64,
        name: String,
        version: u64,
        data: Vec<u8>,
    },
    /// Doesn't decrypt.
    Unreadable {
        seq: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotOutcome {
    Stored,
    /// Another snapshot was stored first, or the journal isn't what `cursor` read.
    Stale,
}

/// One app's journal of the signed-in identity.
#[derive(Clone)]
pub struct Journal {
    pub(super) shared: Arc<Shared>,
}

impl Journal {
    pub(crate) fn new(shared: Arc<Shared>) -> Journal {
        Journal { shared }
    }

    pub(super) fn place(&self) -> Place<'_> {
        Place { identity: self.shared.signer.identity, app: &self.shared.app }
    }

    /// This client in stamps.
    pub fn writer(&self) -> u64 {
        let by = &self.shared.signer.by;
        u64::from_be_bytes(by[..8].try_into().expect("8 of 32 bytes"))
    }

    /// Milliseconds since 1970 by the node's clock, or this machine's until a node has answered
    /// or if the node's is more than 5 minutes from it.
    pub fn now(&self) -> u64 {
        let offset = self.shared.state().offset.unwrap_or(0);
        local_ms().saturating_add_signed(offset)
    }

    async fn ask(&self, node: &NodeClient, request: SyncRequest) -> Result<SyncReply> {
        let signer = &self.shared.signer;
        let refused = match node.post_journal(self.place(), &request, signer).await {
            Err(e @ Error::Node { status: 401, .. }) => e,
            answer => return answer,
        };
        // It may know neither this client nor the device that approved it: it was put back from a
        // copy made before.
        let changes = self.shared.log().map(|l| l.changes().to_vec()).unwrap_or_default();
        if node.post_log(&signer.identity, &changes).await.is_err()
            || node.post_certificate(&self.shared.certificate, signer).await.is_err()
        {
            return Err(refused);
        }
        node.post_journal(self.place(), &request, signer).await
    }

    /// `ask`, or nothing if it is to be asked again: of another home, where the one it was asked of
    /// doesn't answer and a home before knows of a newer one.
    async fn ask_or_follow(&self, node: &NodeClient, request: SyncRequest) -> Result<Option<SyncReply>> {
        match self.ask(node, request).await {
            Err(Error::Network(e)) => {
                let Some(log) = self.shared.log() else { return Err(Error::Network(e)) };
                for home in log.other_homes(&node.url) {
                    let Ok(changes) = NodeClient::new(&home)?.get_log(&log.id).await else { continue };
                    let new = Identity::read(log.id, log.changes().iter().cloned().chain(changes))?;
                    if let Some(home) = new.home().filter(|h| *h != node.url) {
                        self.shared.set_log(Arc::new(new), NodeClient::new(&home)?);
                        return Ok(None);
                    }
                }
                Err(Error::Network(e))
            }
            reply => reply.map(Some),
        }
    }

    /// Gives a node the changes it has forgotten. True if there were any: what it said before
    /// didn't take them into account.
    async fn remind(&self, node: &NodeClient) -> bool {
        let lacking = std::mem::take(&mut self.shared.state().lacking);
        !lacking.is_empty() && node.post_log(&self.shared.signer.identity, &lacking).await.is_ok()
    }

    /// Sends chunks, as many at once as the connection carries: a slow one would finish none of
    /// several. Those under way when one fails are finished first, so the next try has less to do.
    pub(super) async fn send_all<F: Future<Output = Result<()>>>(&self, mut puts: VecDeque<F>) -> Result<()> {
        let width = &self.shared.width;
        while !puts.is_empty() {
            let (n, start) = (width.load(Ordering::Relaxed), local_ms());
            let now: Vec<F> = puts.drain(..n.min(puts.len())).collect();
            let done: Vec<Result<()>> = stream::iter(now).buffer_unordered(n).collect().await;
            let fast = local_ms().saturating_sub(start) < SLOW && done.iter().all(Result::is_ok);
            width.store(if fast { (2 * n).min(AT_ONCE) } else { 1 }, Ordering::Relaxed);
            done.into_iter().collect::<Result<()>>()?;
        }
        Ok(())
    }

    fn request(&self, cursor: &Cursor) -> SyncRequest {
        let s = self.shared.state();
        SyncRequest {
            epoch: cursor.epoch,
            since: cursor.seq,
            log: s.log.as_ref().map(|(d, _)| *d),
            envelopes: s.envelopes.as_ref().map(|(d, _)| *d),
            ..Default::default()
        }
    }

    /// Reads only the change log and envelopes, where they are new.
    pub(super) async fn catch_up(&self) -> Result<()> {
        for _ in 0..TRIES {
            let node = self.shared.node();
            let request = SyncRequest { limit: Some(0), ..self.request(&Cursor::START) };
            let Some(mut reply) = self.ask_or_follow(&node, request).await? else { continue };
            let moved = self.shared.absorb(&node, &mut reply)?;
            if !moved && !self.remind(&node).await {
                return Ok(());
            }
        }
        Err(Error::Refused("too many moves between home nodes".into()))
    }

    /// The current data secret and its app key, asking the node if they aren't known.
    pub(super) async fn current(&self) -> Result<(Hash, Hash)> {
        match self.shared.current() {
            Err(Error::NotFound(_)) => {
                self.catch_up().await?;
                self.shared.current()
            }
            known => known,
        }
    }

    /// Stores `append`, if given, and reads what follows `cursor`, in one request.
    pub async fn sync(&self, cursor: &Cursor, append: Option<Append<'_>>) -> Result<Page> {
        if append.is_some_and(|a| a.data.len() > MAX_PART) {
            return Err(Error::Refused("a batch is at most 4 MiB".into()));
        }
        let mut id = None;
        let (mut gone, mut older) = (None, false);
        for _ in 0..TRIES {
            let sealing = match &append {
                None => None,
                Some(a) => Some((a, self.current().await?)),
            };
            let mut request = self.request(cursor);
            if let Some((a, (secret, key))) = sealing {
                let id = *id.get_or_insert_with(|| Batch::id_of(&self.shared.signer.key, a.data));
                let known = self.shared.state().offset.is_some();
                let time = if known { a.time.max(self.now()) } else { a.time };
                let by = self.shared.signer.by;
                request.append = Some(Batch::seal(self.place(), by, a.n, id, time, secret, &key, a.data));
            }
            request.older = older;
            let node = self.shared.node();
            let Some(mut reply) = self.ask_or_follow(&node, request).await? else { continue };
            let moved = self.shared.absorb(&node, &mut reply)?;
            if moved || self.remind(&node).await || matches!(reply.append, Some(Outcome::Secret | Outcome::Moved)) {
                continue;
            }
            match self.page(cursor, reply).await {
                // Ask for the one before it.
                Err(Error::Damaged(what)) if !older => {
                    older = true;
                    gone = Some(what);
                }
                page => return page,
            }
        }
        Err(Error::Refused(gone.unwrap_or("the account kept changing".into())))
    }

    async fn page(&self, cursor: &Cursor, reply: SyncReply) -> Result<Page> {
        let snapshot = match reply.snapshot {
            None => None,
            Some(s) => Some(self.open_snapshot(s)?),
        };
        let rewound = cursor.seq > 0 && reply.rewound;
        let whole = snapshot.is_none() && (cursor.seq == 0 || rewound);
        let append = reply.append.map(|o| match o {
            Outcome::Stored(seq) => Appended::Stored { seq },
            Outcome::Rewound => Appended::Rewound { last: reply.last },
            Outcome::Clock => Appended::Clock { now: reply.time },
            Outcome::Full => Appended::Full,
            Outcome::Position | Outcome::Secret | Outcome::Moved => Appended::Position { last: reply.last },
        });
        // Every key first: without one, the page fails whole and the cursor stays. Unless there is
        // no such secret: then nobody can read that, and it stops nothing else.
        let log = self.shared.log().ok_or(Error::NotFound("change log".into()))?;
        let mut keys = HashMap::new();
        for e in &reply.entries {
            let secret = match e {
                Stored::Batch(_, b) => b.secret,
                Stored::Item(_, i) => i.secret,
            };
            if log.secret_check(&secret).is_none() {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(v) = keys.entry(secret) {
                v.insert(self.shared.app_key(&secret)?);
            }
        }
        let (stored, shared) = (reply.entries, self.shared.clone());
        let entries: Vec<Entry> = blocking(move || {
            let at = Place { identity: shared.signer.identity, app: &shared.app };
            stored.into_iter().map(|e| open_entry(at, &keys, e)).collect()
        })
        .await;
        Ok(Page {
            snapshot,
            gaps: gaps(&entries, whole),
            entries,
            cursor: Cursor { epoch: reply.epoch, seq: reply.cursor },
            more: reply.more,
            append,
            last_n: reply.last,
            rewound,
            head: reply.head,
            base: reply.base,
            tail: Tail { batches: reply.tail_batches, bytes: reply.tail_bytes },
        })
    }

    // Snapshots.

    fn open_snapshot(&self, s: Sealed) -> Result<Snapshot> {
        let damaged = |what: &str| Error::Damaged(format!("snapshot: {what}"));
        if self.shared.log().is_none_or(|l| l.secret_check(&s.secret).is_none()) {
            return Err(damaged("it is under no secret of this account"));
        }
        let key = self.shared.app_key(&s.secret)?;
        let contents = s.open(self.place(), &key).ok_or_else(|| damaged("it doesn't decrypt"))?;
        let bad = || damaged("malformed");
        let v = Value::from_bytes(&contents).ok_or_else(bad)?;
        let parts = v.as_array().ok_or_else(bad)?;
        let parts = if s.chunks.is_empty() {
            Parts::Here(parts.iter().map(|p| p.as_bytes().map(<[u8]>::to_vec).ok_or_else(bad)).collect::<Result<_>>()?)
        } else {
            let keys: Vec<Hash> = parts.iter().map(|k| k.as_hash().ok_or_else(bad)).collect::<Result<_>>()?;
            if keys.len() != s.chunks.len() {
                return Err(bad());
            }
            let chunks = s.chunks.iter().zip(keys).map(|(name, key)| ChunkRef { name: *name, key });
            Parts::Chunks(self.clone(), chunks.collect())
        };
        Ok(Snapshot { upto: s.upto, parts })
    }

    /// Stores `parts` in place of everything up to `cursor`, for devices that start later.
    /// `base` is the `base` of the page that ended at `cursor`. Parts the node already holds
    /// aren't sent again.
    pub async fn snapshot(&self, cursor: &Cursor, base: u64, parts: Vec<Vec<u8>>) -> Result<SnapshotOutcome> {
        let count = parts.len();
        self.snapshot_with(cursor, base, count, move |i| Ok(parts[i].clone())).await
    }

    /// `snapshot`, with each of `count` parts made when it is needed, so only a few are in memory.
    /// Each is asked for once, and again if the node lacks it: it must be the same both times.
    pub async fn snapshot_with(
        &self,
        cursor: &Cursor,
        base: u64,
        count: usize,
        part: impl Fn(usize) -> Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Result<SnapshotOutcome> {
        if count > MAX_PARTS {
            return Err(Error::Refused("a snapshot is at most 4,096 parts".into()));
        }
        let part = Arc::new(move |i| {
            part(i).and_then(|p| match p.len() > MAX_PART {
                true => Err(Error::Refused("a snapshot part is at most 4 MiB".into())),
                false => Ok(p),
            })
        });
        for _ in 0..TRIES {
            let (secret, key) = self.current().await?;
            let (shared, part_of, seq) = (self.shared.clone(), part.clone(), cursor.seq);
            let sealed = blocking(move || -> Result<Sealed> {
                let at = Place { identity: shared.signer.identity, app: &shared.app };
                // Small ones are kept inside, as far as they stay small.
                let (mut small, mut size, mut refs) = (Vec::new(), 0, Vec::with_capacity(count));
                for i in 0..count {
                    let data = part_of(i)?;
                    refs.push(seal_chunk(&key, &data).0);
                    size += data.len();
                    if size < INLINE {
                        small.push(data);
                    }
                }
                let (chunks, contents): (Vec<Hash>, Vec<Value>) = match size < INLINE {
                    true => (Vec::new(), small.into_iter().map(Value::from).collect()),
                    false => refs.into_iter().map(|c| (c.name, Value::from(c.key))).unzip(),
                };
                let contents = Value::Array(contents).to_bytes();
                Ok(Sealed::seal(at, shared.signer.by, seq, chunks, secret, &key, &contents))
            })
            .await?;
            let request = SnapshotRequest { epoch: cursor.epoch, base, snapshot: sealed };
            let node = self.shared.node();
            let mut stored = node.post_snapshot(self.place(), &request, &self.shared.signer).await?;
            if let Ok(missing) = &stored
                && !missing.is_empty()
            {
                let names = &request.snapshot.chunks;
                let needed = (0..count).filter(|&i| missing.contains(&names[i]));
                let puts: VecDeque<_> = needed.map(|i| self.put_part(&node, part.clone(), i, key)).collect();
                let sent = self.send_all(puts).await;
                if moved(&sent) {
                    self.catch_up().await?;
                    continue;
                }
                sent?;
                stored = node.post_snapshot(self.place(), &request, &self.shared.signer).await?;
            }
            match stored {
                Ok(missing) if missing.is_empty() => return Ok(SnapshotOutcome::Stored),
                // Dropped between the two requests.
                Ok(_) => continue,
                Err(Outcome::Secret | Outcome::Moved) => self.catch_up().await?,
                Err(Outcome::Full) => {
                    return Err(Error::Node { status: 413, message: "storage limit reached".into() });
                }
                Err(_) => return Ok(SnapshotOutcome::Stale),
            }
        }
        Err(Error::Refused("the account kept changing".into()))
    }

    async fn put_part(
        &self,
        node: &NodeClient,
        part: Arc<impl Fn(usize) -> Result<Vec<u8>> + Send + Sync + 'static>,
        i: usize,
        key: Hash,
    ) -> Result<()> {
        let (chunk, ciphertext) = blocking(move || part(i).map(|p| seal_chunk(&key, &p))).await?;
        node.put_chunk(self.place(), &chunk.name, ciphertext, false, &self.shared.signer).await
    }

    pub(super) async fn get_chunk(&self, chunk: ChunkRef) -> Result<Vec<u8>> {
        let node = self.shared.node();
        let mut got = node.get_chunk(self.place(), &chunk.name, &self.shared.signer).await;
        if let Err(Error::NotFound(_)) = got {
            // It may be at a home this hasn't heard of.
            self.catch_up().await?;
            let home = self.shared.node();
            if home.url != node.url {
                got = home.get_chunk(self.place(), &chunk.name, &self.shared.signer).await;
            }
        }
        let ciphertext = got?;
        blocking(move || open_chunk(&chunk, &ciphertext)).await
    }

    // Watching.

    /// Tells of changes after `cursor` as they are stored. Needs a `sync` first, which finds the
    /// identity's home node.
    pub async fn watch(&self, cursor: &Cursor) -> Result<Watch> {
        let response = self.shared.node().watch_journal(self.place(), cursor.seq, &self.shared.signer).await?;
        Ok(Watch { response: listen(response), line: Vec::new(), waiting: Default::default() })
    }
}

fn open_entry(at: Place, keys: &HashMap<Hash, Hash>, e: Stored) -> Entry {
    match e {
        Stored::Batch(seq, b) => match keys.get(&b.secret).and_then(|k| b.open(at, k)) {
            Some(data) => Entry::Batch { seq, writer: b.writer, n: b.n, time: b.time, data },
            None => Entry::Unreadable { seq },
        },
        Stored::Item(seq, i) => {
            let ours = i.identity == at.identity && i.app == at.app;
            match keys.get(&i.secret).filter(|_| ours).and_then(|k| i.open(k).ok()) {
                Some(data) => Entry::Item { seq, name: i.name, version: i.version, data },
                None => Entry::Unreadable { seq },
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
type Listening = reqwest::Response;
/// In a browser an answer in progress is only to be had as a stream.
#[cfg(target_arch = "wasm32")]
type Listening = stream::LocalBoxStream<'static, reqwest::Result<Vec<u8>>>;

#[cfg(not(target_arch = "wasm32"))]
fn listen(response: reqwest::Response) -> Listening {
    response
}

#[cfg(target_arch = "wasm32")]
fn listen(response: reqwest::Response) -> Listening {
    response.bytes_stream().map(|b| b.map(|b| b.to_vec())).boxed_local()
}

/// An open watch on a journal.
pub struct Watch {
    response: Listening,
    line: Vec<u8>,
    waiting: std::collections::VecDeque<u8>,
}

impl Watch {
    /// The journal's newest position, once it is past the last one told. An error means the watch
    /// is over: sync, then open another.
    pub async fn next(&mut self) -> Result<u64> {
        loop {
            while let Some(b) = self.waiting.pop_front() {
                if b != b'\n' {
                    self.line.push(b);
                    continue;
                }
                let line = std::mem::take(&mut self.line);
                if let Some(n) = line.strip_prefix(b"data: ") {
                    let n = std::str::from_utf8(n).ok().and_then(|n| n.parse().ok());
                    return n.ok_or(Error::Malformed("watch"));
                }
            }
            if self.line.len() > 1 << 10 {
                return Err(Error::Malformed("watch"));
            }
            match self.chunk().await? {
                Some(bytes) => self.waiting.extend(bytes),
                None => return Err(Error::Network("the watch ended".into())),
            }
        }
    }

    /// A node says something every `WATCH_BEAT` seconds: past three of those, the connection is
    /// gone.
    #[cfg(not(target_arch = "wasm32"))]
    async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let beats = std::time::Duration::from_secs(3 * WATCH_BEAT);
        let bytes = tokio::time::timeout(beats, self.response.chunk()).await;
        Ok(bytes.map_err(|_| Error::Network("the watch went quiet".into()))??.map(|b| b.to_vec()))
    }

    #[cfg(target_arch = "wasm32")]
    async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.response.next().await.transpose()?.map(|b| b.to_vec()))
    }
}
