//! An aza node (section 11): stores change logs, sync data, envelopes, certificates, profile
//! records, public records, blobs, tag bindings, registrations, inbox items and key packages,
//! app journals and chunks, and answers the node API under `/aza/v1/`.
//!
//! A request that writes runs alone, in one transaction, so what a handler checks is still true
//! when it writes. One that only reads runs beside it, on the database as it was at one moment.
mod check;
mod chunks;
mod intake;
mod journal;
mod moving;
mod raw;
mod room;
pub mod store;
mod watch;

pub use check::{Found, check};

use axum::extract::State;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use aza::Value;
use aza::aza_core::access::{Request, Who};
use aza::certificate::{Certificate, PUBLISH, READ, RECEIVE, WRITE};
use aza::change::CLOCK_SKEW;
use aza::change::{Body, Change};
use aza::crypto::{self, Hash, sha256};
use aza::data::{Envelope, SyncItem};
use aza::identity::{Identity, MAX_PREV};
use aza::journal::{MOVED, SyncRequest, log_digest};
use aza::message::{InboxItem, KeyPackage};
use aza::node::{Auth, Export, Inbox, PairingKeys, TagBinding, decode_name, error_body, parse_hex32};
use aza::profile::Profile;
use aza::record::{InclusionProof, Record};
use intake::Turn;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use store::{Binding, Db, Store};
use tokio::sync::Semaphore;

pub fn now() -> u64 {
    aza::change::now()
}

/// The largest inbox item a node takes; anyone who knows a tag may post one.
pub const MAX_INBOX_ITEM: usize = 1 << 20;
/// How many identities' logs the node keeps read in memory.
const CACHED_LOGS: usize = 1024;
/// How many changes those may come to.
const CACHED_CHANGES: u64 = 1 << 13;
/// How many bytes of changes.
const CACHED_BYTES: u64 = 1 << 26;
/// The longest log read in a turn that others wait for. No real one comes near it.
const SHORT_LOG: u64 = 1 << 8;
/// The most new changes read with a log that isn't short; the most of a new log is four times it.
const MAX_UPLOAD: usize = 1 << 10;
/// The most bytes in a change, `prev` aside: in a repair or a handoff, and in any other.
const MAX_LARGE: usize = 1 << 14;
const MAX_CHANGE: usize = 1 << 13;
/// The most bytes a hash takes in `prev`.
const HASH_SIZE: usize = 34;
/// The most bytes in a log. What a thief can put in it (`aza_core::admit`) is less, and the
/// master's repairs have as much again.
const MAX_LOG: u64 = 1 << 25;
/// An account that holds more is answered in a turn of its own where the answer may be all of it.
const LARGE_ACCOUNT: u64 = 1 << 22;
/// The largest body decoded beside others.
const SMALL_BODY: usize = 1 << 20;
/// How many certificates it remembers having checked.
const CACHED_CERTS: usize = 1 << 14;
/// How often a request is tried again when what it was worked out from changed meanwhile.
const TRIES: usize = 1 << 3;
/// How often nonces are saved when nothing else is, in seconds.
const SAVE_NONCES: u64 = 64;
/// How many times that it is between looks for chunks nothing needs.
const SWEEP_EVERY: u64 = 64;
/// How often the database notes that it is in use, in seconds.
const ALIVE_EVERY: u64 = 1 << 10;

#[derive(Clone, Debug)]
pub struct Config {
    /// The node's own URL, such as `https://node.example`; its host is what `aza-auth` must name.
    pub url: String,
    /// The SQLite database file; in memory if `None`.
    pub db: Option<String>,
    /// The admission price: the least work a new identity needs (section 12).
    pub min_work: u32,
    /// Bytes of sync data, certificates, envelopes, profile records, public records,
    /// registrations, key packages and blobs per identity. The change log never counts.
    pub quota: u64,
    /// Bytes of inbox items per identity, which strangers write.
    pub inbox_quota: u64,
    /// Bytes of files' chunks (section 9) per identity.
    pub file_quota: u64,
    /// The most bytes of files' chunks for everyone. Files that reach it stop only files.
    pub max_files: Option<u64>,
    /// The most bytes the whole database and all snapshots' chunks may take: past it the node refuses anything that
    /// stores more, from anyone, except changes to logs it holds, so a device can always be
    /// signed out. It keeps serving reads and deletes.
    pub max_total: Option<u64>,
}

impl Config {
    pub fn new(url: &str) -> Config {
        Config {
            url: url.into(),
            db: None,
            min_work: aza::work::MIN_WORK,
            quota: 100_000_000,
            inbox_quota: 100_000_000,
            file_quota: 1 << 33,
            max_files: None,
            max_total: None,
        }
    }
}

pub struct Node {
    config: Config,
    host: String,
    store: Store,
    logs: Mutex<HashMap<Hash, Arc<Held>>>,
    /// Whether certificates pass checks 1 to 3, by the hash of each and for the log whose digest
    /// is beside the answer.
    certs: Mutex<HashMap<Hash, (Hash, bool)>>,
    nonces: Mutex<Nonces>,
    watches: Arc<watch::Watches>,
    room: Arc<room::Room>,
    turns: Turns,
}

/// Who may be worked out at once. Turns are held while something is worked out and never while
/// anyone is waited for, so slow connections hold none.
struct Turns {
    read: Arc<Semaphore>,
    write: Arc<Semaphore>,
    log: Arc<Semaphore>,
    whole: Arc<Semaphore>,
}

impl Default for Turns {
    fn default() -> Turns {
        let of = |n| Arc::new(Semaphore::new(n));
        Turns { read: of(store::READERS), write: of(1), log: of(1), whole: of(1) }
    }
}

impl Turns {
    fn of(&self, turn: Turn) -> Arc<Semaphore> {
        match turn {
            Turn::Read => self.read.clone(),
            Turn::Write => self.write.clone(),
            Turn::Log => self.log.clone(),
            Turn::Whole => self.whole.clone(),
        }
    }
}

/// An identity's change log, read.
pub(crate) struct Held {
    count: u64,
    bytes: u64,
    digest: Hash,
    log: Arc<Identity>,
}

/// What the node keeps of an upload, worked out from a log of `count` changes.
struct Kept {
    count: u64,
    changes: Vec<(Hash, Vec<u8>)>,
    /// The log with every uploaded change that is signed, unless nothing was new.
    log: Option<Arc<Identity>>,
    refused: bool,
}

impl Kept {
    fn done(&self) -> R<u64> {
        if self.refused {
            return Err(Fail::TooLarge("the node keeps no more of these changes (section 11)".into()));
        }
        Ok(self.changes.len() as u64)
    }
}

/// The `aza-auth` nonces used lately, which the database keeps too, so a restart doesn't make a
/// captured request usable again. A request that writes stores its nonce with what it writes;
/// one that only reads leaves it for the next that writes, or for `flush`.
#[derive(Default)]
struct Nonces {
    used: HashMap<[u8; 16], u64>,
    unsaved: Vec<([u8; 16], u64)>,
    swept: u64,
}

impl Nonces {
    /// False if the nonce was used already.
    fn take(&mut self, nonce: [u8; 16], now: u64) -> bool {
        if now >= self.swept + CLOCK_SKEW {
            self.used.retain(|_, expires| *expires >= now);
            self.swept = now;
        }
        let expires = now + 2 * CLOCK_SKEW;
        if self.used.get(&nonce).is_some_and(|e| *e >= now) {
            return false;
        }
        self.used.insert(nonce, expires);
        self.unsaved.push((nonce, expires));
        true
    }
}

/// What a request is answered with.
enum Reply {
    Value(Value),
    /// Encoded already.
    Cbor(Vec<u8>),
    /// A chunk's bytes, as they are.
    Octets(Vec<u8>),
}

impl From<Value> for Reply {
    fn from(v: Value) -> Reply {
        Reply::Value(v)
    }
}

/// Why a request failed.
#[derive(Debug)]
pub enum Fail {
    Bad(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound,
    Conflict(String),
    TooLarge(String),
    Internal(String),
    /// Fails as inside, and undoes what the request wrote.
    Undo(Box<Fail>),
    /// The request turned out to write: it is run again where it can.
    Writes,
    /// The identity's home is another node.
    Moved,
    /// It was let go to make room for others.
    Busy,
    /// It has to wait for another turn than the one it had.
    Turn(Turn),
}

type R<T> = Result<T, Fail>;

impl From<rusqlite::Error> for Fail {
    fn from(e: rusqlite::Error) -> Self {
        Fail::Internal(e.to_string())
    }
}

impl From<aza::Error> for Fail {
    fn from(e: aza::Error) -> Self {
        match e {
            aza::Error::NoIdentity => Fail::NotFound,
            aza::Error::Refused(m) => Fail::Forbidden(m),
            e => Fail::Bad(e.to_string()),
        }
    }
}

fn node_full() -> Fail {
    Fail::TooLarge("this node is full".into())
}

fn bad(what: &str) -> Fail {
    Fail::Bad(format!("malformed {what}"))
}

fn forbidden(why: &str) -> Fail {
    Fail::Forbidden(why.into())
}

/// Who made a request.
enum Principal {
    Device { id: Hash, current: bool },
    Client { fp: Hash, certs: Vec<Certificate> },
}

impl Principal {
    fn by(&self) -> Hash {
        match self {
            Principal::Device { id, .. } => *id,
            Principal::Client { fp, .. } => *fp,
        }
    }
}

/// What a request names that decides who may make it (section 11.1).
#[derive(Default)]
struct Scope<'a> {
    /// The request's app, and the scope a client's certificate needs for it.
    app: Option<(&'a str, &'a str)>,
    /// `GET envelopes`: a certificate with `read` or `receive`, for any app.
    envelopes: bool,
    holder: Option<&'a Hash>,
    tag: Option<&'a Hash>,
    /// `PUT …/endorsed`: the device that signed the endorsing change.
    ended: Option<&'a Hash>,
}

struct Req {
    method: Method,
    segs: Vec<String>,
    path: String,
    query: HashMap<String, String>,
    auth: Option<String>,
    body: room::Taken,
    body_hash: OnceLock<Hash>,
    /// Whether the signature is valid for a key, worked out before the database is held.
    verified: OnceLock<(Vec<u8>, bool)>,
    intake: intake::Intake,
    /// What it holds in memory, for as long as anything works on it.
    share: room::Share,
}

impl Req {
    fn body_hash(&self) -> Hash {
        *self.body_hash.get_or_init(|| sha256(self.body.bytes()))
    }

    fn since(&self) -> R<u64> {
        match self.query.get("since") {
            None => Ok(0),
            Some(s) => s.parse().map_err(|_| bad("since")),
        }
    }

    /// Whether its signature is known to be good. Whose it is, and what they may do, is for
    /// `permit`.
    fn is_signed(&self) -> bool {
        self.verified.get().is_some_and(|(_, ok)| *ok)
    }

    fn value(&self) -> R<Value> {
        if !raw::at_most(self.body.bytes(), self.intake.max_items) {
            return Err(bad("CBOR body"));
        }
        Value::from_bytes(self.body.bytes()).ok_or_else(|| bad("CBOR body"))
    }

    /// The body as a list of objects.
    fn list<T>(&self, what: &str, parse: impl Fn(&Value) -> aza::Result<T>) -> R<Vec<T>> {
        let v = self.value()?;
        let items = v.as_array().ok_or_else(|| bad(what))?;
        parsed(items.iter().map(parse).collect())
    }
}

fn parsed<T>(r: aza::Result<T>) -> R<T> {
    r.map_err(|e| Fail::Bad(e.to_string()))
}

fn hex_seg(s: &str) -> R<Hash> {
    parse_hex32(s).ok_or_else(|| bad("hex in path"))
}

fn app_seg(s: &str) -> R<String> {
    if aza::certificate::is_app_id(s) { Ok(s.into()) } else { Err(bad("app ID")) }
}

fn values(rows: Vec<Vec<u8>>) -> Reply {
    Reply::Cbor(raw::array(&rows))
}

fn page(rows: Vec<Vec<u8>>, counter: u64) -> Reply {
    Reply::Cbor(raw::map(vec![("items", raw::array(&rows)), ("counter", raw::uint(counter))]))
}

fn parse_all<T>(rows: Vec<Vec<u8>>, parse: impl Fn(Value) -> aza::Result<T>) -> Vec<T> {
    rows.into_iter().filter_map(|r| parse(Value::from_bytes(&r)?).ok()).collect()
}

fn size(v: &Value) -> u64 {
    v.to_bytes().len() as u64
}

impl Node {
    pub fn new(config: Config) -> Result<Arc<Node>, String> {
        let host = aza::node::host_of(&config.url).map_err(|e| e.to_string())?;
        let store = Store::open(config.db.as_deref())?;
        let used = store.writer().nonces(now()).map_err(|e| e.to_string())?;
        let used = used.into_iter().filter_map(|(n, e)| Some((n.try_into().ok()?, e))).collect();
        let node = Node {
            config,
            host,
            store,
            logs: Default::default(),
            certs: Default::default(),
            nonces: Mutex::new(Nonces { used, ..Default::default() }),
            watches: Default::default(),
            room: Default::default(),
            turns: Default::default(),
        };
        chunks::sweep(&node.store.files);
        node.stay_alive();
        Ok(Arc::new(node))
    }

    fn nonces(&self) -> std::sync::MutexGuard<'_, Nonces> {
        self.nonces.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether the node is past `max_total`.
    fn full(&self, s: &Db) -> R<bool> {
        Ok(match self.config.max_total {
            None => false,
            Some(max) => s.size()? + s.all_usages()?.parts >= max,
        })
    }

    /// The identity's log as this node holds it, read again only when a change was added.
    fn identity(&self, s: &Db, id: &Hash) -> R<Arc<Identity>> {
        Ok(self.held(s, id)?.log.clone())
    }

    fn held(&self, s: &Db, id: &Hash) -> R<Arc<Held>> {
        let count = s.change_count(id)?;
        if count == 0 {
            return Err(Fail::NotFound);
        }
        if let Some(held) = self.logs.lock().unwrap().get(id)
            && held.count == count
        {
            return Ok(held.clone());
        }
        if let Some(held) = s.brought.borrow().as_ref().filter(|h| h.log.id == *id && h.count == count) {
            return Ok(held.clone());
        }
        // A long one isn't read in a turn that others wait for.
        if count > SHORT_LOG && !s.long.get() {
            return Err(Fail::Turn(Turn::Log));
        }
        let rows = s.changes(id)?;
        let bytes = rows.iter().map(|r| r.len() as u64).sum();
        // Every change was checked before it was stored.
        let known = parse_all(rows, Change::from_value);
        let log = Arc::new(Identity::read_known(*id, known, Vec::new(), aza::work::MIN_WORK)?);
        let held = Arc::new(Held { count, bytes, digest: log_digest(log.changes()), log });
        let mut logs = self.logs.lock().unwrap();
        logs.remove(id);
        let fits = |logs: &HashMap<Hash, Arc<Held>>| {
            let (changes, all) = logs.values().fold((count, bytes), |(c, b), h| (c + h.count, b + h.bytes));
            logs.len() < CACHED_LOGS && changes <= CACHED_CHANGES && all <= CACHED_BYTES
        };
        while !fits(&logs) {
            // The longest first, so that nobody's long ones push out everyone's short ones.
            let Some(old) = logs.iter().max_by_key(|(_, h)| h.count.max(h.bytes >> 10)).map(|(id, _)| *id) else {
                return Ok(held);
            };
            logs.remove(&old);
        }
        logs.insert(*id, held.clone());
        Ok(held)
    }

    /// `Certificate::check`, worked out once for each certificate and log.
    fn works(&self, digest: &Hash, identity: &Identity, c: &Certificate) -> bool {
        let name = sha256(&c.to_bytes());
        if let Some((log, ok)) = self.certs.lock().unwrap().get(&name)
            && log == digest
        {
            return *ok;
        }
        let ok = c.check(identity).is_ok();
        let mut certs = self.certs.lock().unwrap();
        if certs.len() >= CACHED_CERTS {
            certs.clear();
        }
        certs.insert(name, (*digest, ok));
        ok
    }

    /// Works out whether a request's signature is valid, so that nothing waits for it. Which key
    /// must have signed is settled for good by the ID the header names: both kinds are hashes.
    fn verify_early(&self, req: &Req, turn: Turn) -> R<()> {
        let Some(a) = req.auth.as_deref().and_then(|h| Auth::parse(h).ok()) else { return Ok(()) };
        if req.verified.get().is_some() || a.time.abs_diff(now()) > CLOCK_SKEW {
            return Ok(());
        }
        let key = self.reading(turn, |s| {
            let identity = self.identity(s, &a.identity)?;
            if let Some(device) = identity.device(&a.by) {
                return Ok(device.key);
            }
            let certs = parse_all(s.certificates_of(&identity.id, &a.by)?, Certificate::from_value);
            certs.into_iter().next().map(|c| c.client).ok_or(Fail::NotFound)
        });
        match key {
            Ok(key) => {
                let ok = a.verify(&key, &self.host, req.method.as_str(), &req.path, req.body_hash());
                let _ = req.verified.set((key, ok));
                Ok(())
            }
            Err(Fail::Turn(turn)) => Err(Fail::Turn(turn)),
            // Said again, with everything else there is to say, by `authenticate`.
            Err(_) => Ok(()),
        }
    }

    /// Checks the `aza-auth` header: its identity, time, nonce and signature, by a device of the
    /// identity or a client whose certificate the node holds (or whose key is `client_key`). To
    /// `peek` leaves the nonce for the check that counts.
    fn authenticate(
        &self,
        s: &Db,
        req: &Req,
        identity: &Identity,
        client_key: Option<&[u8]>,
        peek: bool,
    ) -> R<Principal> {
        let header = req.auth.as_deref().ok_or_else(|| Fail::Unauthorized("aza-auth header required".into()))?;
        let a = Auth::parse(header).map_err(|_| Fail::Unauthorized("malformed aza-auth header".into()))?;
        if a.identity != identity.id {
            return Err(Fail::Unauthorized("aza-auth names another identity".into()));
        }
        let t = now();
        if a.time.abs_diff(t) > CLOCK_SKEW {
            return Err(Fail::Unauthorized("aza-auth time is off".into()));
        }
        let verify = |key: &[u8]| match req.verified.get() {
            Some((k, ok)) if k == key => *ok,
            _ => a.verify(key, &self.host, req.method.as_str(), &req.path, req.body_hash()),
        };
        let principal = if let Some(key) = client_key {
            if crypto::fingerprint(key) != a.by || !verify(key) {
                return Err(Fail::Unauthorized("aza-auth signature".into()));
            }
            Principal::Client { fp: a.by, certs: Vec::new() }
        } else if let Some(device) = identity.device(&a.by) {
            if !verify(&device.key) {
                return Err(Fail::Unauthorized("aza-auth signature".into()));
            }
            Principal::Device { id: a.by, current: device.current }
        } else {
            let certs = parse_all(s.certificates_of(&identity.id, &a.by)?, Certificate::from_value);
            let first = certs.first().ok_or_else(|| Fail::Unauthorized("unknown device or client".into()))?;
            if !verify(&first.client) {
                return Err(Fail::Unauthorized("aza-auth signature".into()));
            }
            Principal::Client { fp: a.by, certs }
        };
        if !peek && !self.nonces().take(a.nonce, t) {
            return Err(Fail::Unauthorized("aza-auth nonce reused".into()));
        }
        Ok(principal)
    }

    /// Authenticates a request and checks whoever signed it may make it, by section 11.1's
    /// table (decided by the verified `aza_core::access`).
    fn permit(&self, s: &Db, request: Request, req: &Req, identity: &Identity, scope: Scope) -> R<Principal> {
        self.permit_unless(s, request, req, identity, scope, false)
    }

    /// `permit`, or with `peek` whether it would.
    fn permit_unless(
        &self,
        s: &Db,
        request: Request,
        req: &Req,
        identity: &Identity,
        scope: Scope,
        peek: bool,
    ) -> R<Principal> {
        let p = self.authenticate(s, req, identity, None, peek)?;
        let who = match &p {
            Principal::Device { id, current } => {
                Who::Device { current: *current, ended: scope.ended == Some(id), holder: scope.holder == Some(id) }
            }
            Principal::Client { fp, certs } => {
                let digest = match self.logs.lock().unwrap().get(&identity.id) {
                    // The log this request is judged by, unless another was read meanwhile.
                    Some(held) if std::ptr::eq(&*held.log, identity) => held.digest,
                    _ => log_digest(identity.changes()),
                };
                let works = |c: &&Certificate| self.works(&digest, identity, c);
                let has = match scope.app {
                    Some((app, needed)) => certs.iter().filter(works).any(|c| c.app == app && c.has(needed)),
                    None => scope.envelopes && certs.iter().filter(works).any(|c| c.has(READ) || c.has(RECEIVE)),
                };
                let registered = match scope.tag {
                    Some(tag) => match tag_state(s, identity, tag)? {
                        Some((app, _)) => registered(s, identity, tag, &app, fp)?.is_some(),
                        None => false,
                    },
                    None => false,
                };
                Who::Client {
                    revoked: identity.is_revoked(fp),
                    scope: has,
                    registered,
                    holder: scope.holder == Some(fp),
                }
            }
        };
        if !aza::aza_core::access::allowed(&request, &who) {
            return Err(forbidden("whoever signed this request may not make it (section 11.1)"));
        }
        self.belongs(s, &request, identity, Some(&p))?;
        Ok(p)
    }

    /// Refuses what doesn't belong on a node that isn't the identity's home. One that was says so
    /// to everyone who writes, so that what moves is all there is; one that isn't yet, to its
    /// clients and strangers in all things.
    fn belongs(&self, s: &Db, request: &Request, identity: &Identity, p: Option<&Principal>) -> R<()> {
        let reads = matches!(
            request,
            Request::GetSync | Request::GetEnvelopes | Request::GetInbox | Request::GetExport | Request::ReadJournal
        );
        // A device brings an identity here; what a journal takes is for its own handlers.
        let moves =
            matches!(request, Request::MoveJournal | Request::PostImport | Request::PutTag | Request::WriteJournal);
        let journal = matches!(request, Request::WriteJournal);
        let device = matches!(p, Some(Principal::Device { .. }));
        let refused = if self.arriving(s, identity)? {
            !device && !journal
        } else {
            !reads && !(moves && (device || journal)) && self.away(s, identity)?
        };
        if refused { Err(Fail::Moved) } else { Ok(()) }
    }

    /// `permit` for requests where only the identity's own devices and the request kind matter.
    fn permit_device(&self, s: &Db, request: Request, req: &Req, id: &Hash) -> R<Hash> {
        let identity = self.identity(s, id)?;
        Ok(self.permit(s, request, req, &identity, Scope::default())?.by())
    }

    fn check_quota(&self, s: &Db, identity: &Hash, removing: u64, adding: u64) -> R<()> {
        if s.usage(identity)?.saturating_sub(removing) + adding > self.config.quota {
            return Err(Fail::TooLarge("storage limit reached".into()));
        }
        Ok(())
    }

    /// Runs `f` where it can only read, beside whatever else is running.
    fn reading<T>(&self, turn: Turn, f: impl FnOnce(&Db) -> R<T>) -> R<T> {
        let s = self.store.reader();
        s.long.set(matches!(turn, Turn::Log | Turn::Whole));
        s.begin_read()?;
        let result = f(&s);
        s.commit()?;
        result
    }

    /// Runs `f` alone, in one transaction. Handlers check before they write, so a refused request
    /// keeps what it wrote (a log upload keeps the changes the node may keep); only a storage
    /// failure, or a handler that says so, undoes it.
    fn writing<T>(&self, f: impl FnOnce(&Db) -> R<T>) -> R<T> {
        self.writing_with(None, f)
    }

    /// The same, with a log that was read before: here a long one never is.
    fn writing_with<T>(&self, log: Option<Arc<Held>>, f: impl FnOnce(&Db) -> R<T>) -> R<T> {
        let s = self.store.writer();
        *s.brought.borrow_mut() = log;
        s.begin()?;
        let unsaved = std::mem::take(&mut self.nonces().unsaved);
        let result = f(&s).and_then(|done| self.save_nonces(&s, &unsaved).map(|()| done));
        let after = |s: &Db| std::mem::take(&mut *s.after.borrow_mut());
        if let Err(Fail::Internal(_) | Fail::Undo(_)) = result {
            s.rollback();
            after(&s);
            self.nonces().unsaved.extend(unsaved);
            return result.map_err(|e| if let Fail::Undo(e) = e { *e } else { e });
        }
        if result.is_err() {
            self.save_nonces(&s, &unsaved)?;
        }
        s.commit()?;
        // Still alone, so a file that is unused now isn't one that was just stored again.
        let after = after(&s);
        for path in after.unused {
            let _ = std::fs::remove_file(path);
        }
        drop(s);
        for identity in after.logs {
            self.watches.end(&identity);
        }
        for (identity, app, seq) in after.news {
            self.watches.tell(&identity, &app, seq);
        }
        result
    }

    /// Stores the nonces used since the last time, this request's own included.
    fn save_nonces(&self, s: &Db, before: &[([u8; 16], u64)]) -> R<()> {
        let own = std::mem::take(&mut self.nonces().unsaved);
        for (nonce, expires) in before.iter().chain(&own) {
            s.add_nonce(nonce, *expires)?;
        }
        s.forget_nonces(now())?;
        Ok(())
    }

    /// Stores what is only in memory: before the process ends, and now and then until it does.
    pub fn flush(&self) {
        if !self.nonces().unsaved.is_empty()
            && let Err(e) = self.writing(|_| Ok(()))
        {
            eprintln!("aza node: {e:?}");
        }
    }

    /// Lets a request in before its body is read: its header is signed, now, by a device or client
    /// the node knows, over the hash the request says its body has.
    fn admit(&self, req: &Req, turn: Turn) -> R<()> {
        self.verify_early(req, turn)?;
        if req.is_signed() {
            return Ok(());
        }
        let missing = if req.auth.is_none() { "aza-auth header required" } else { "aza-auth signature" };
        Err(Fail::Unauthorized(missing.into()))
    }

    /// Answers a request, or fails with the turn it needs instead before it did anything.
    fn dispatch(&self, req: &Req, turn: Turn) -> R<Reply> {
        let segs: Vec<&str> = req.segs.iter().map(String::as_str).collect();
        // Before the database is held, and before the body is decoded.
        self.verify_early(req, turn)?;
        if req.is_signed() {
            req.share.sign();
        }
        let journal = match (&req.method, segs.as_slice()) {
            (&Method::PUT, ["chunks", id, app, name]) => {
                return self.put_chunk(&hex_seg(id)?, &app_seg(app)?, &hex_seg(name)?, req, turn);
            }
            (&Method::POST, ["log", id]) => return self.post_log(&hex_seg(id)?, req, turn),
            (&Method::POST, ["import", id]) => return self.post_import(&hex_seg(id)?, req, turn),
            (&Method::POST, ["arrivals", id]) => return self.post_arrival(&hex_seg(id)?, req, turn),
            (&Method::PUT, ["arrivals", id, arrival, n]) => {
                let n = n.parse().map_err(|_| bad("part"))?;
                return self.put_part(&hex_seg(id)?, &hex_seg(arrival)?, n, req, turn);
            }
            (&Method::POST, ["arrivals", id, arrival]) => {
                return self.post_settle(&hex_seg(id)?, &hex_seg(arrival)?, req, turn);
            }
            (&Method::POST, ["journal", _, _]) => Some(parsed(SyncRequest::from_value(&req.value()?))?),
            _ => None,
        };
        let reads = match &journal {
            Some(sync) => sync.append.is_none(),
            None => req.intake.turn == Turn::Read,
        };
        if reads {
            let read = self.reading(turn, |s| {
                if turn != Turn::Whole && self.answers_much(s, &segs)? {
                    return Err(Fail::Turn(Turn::Whole));
                }
                self.route(s, req, journal.as_ref())
            });
            match read {
                Err(Fail::Writes) => {}
                result => return result,
            }
        }
        let id = segs.get(1).and_then(|id| parse_hex32(id));
        self.writing_with(self.bring(id, turn), |s| self.route(s, req, journal.as_ref()))
    }

    /// An identity's log for a transaction that writes, if this is the turn to read long ones.
    fn bring(&self, id: Option<Hash>, turn: Turn) -> Option<Arc<Held>> {
        let id = id.filter(|_| matches!(turn, Turn::Log | Turn::Whole))?;
        self.reading(turn, |s| self.held(s, &id)).ok()
    }

    /// Whether the answer to a request may come to many megabytes.
    fn answers_much(&self, s: &Db, segs: &[&str]) -> R<bool> {
        let id = segs.get(1).and_then(|id| parse_hex32(id));
        Ok(match (segs, id) {
            (["log", ..], Some(id)) => s.log_size(&id)? > LARGE_ACCOUNT,
            (["inbox", ..], Some(id)) => s.inbox_usage(&id)? > LARGE_ACCOUNT,
            (["sync" | "records", ..], Some(id)) => s.usage(&id)? > LARGE_ACCOUNT,
            (["export", _], Some(id)) => s.usage(&id)? + s.inbox_usage(&id)? + s.log_size(&id)? > LARGE_ACCOUNT,
            _ => false,
        })
    }

    fn route(&self, s: &Db, req: &Req, journal: Option<&SyncRequest>) -> R<Reply> {
        let segs: Vec<&str> = req.segs.iter().map(String::as_str).collect();
        if let (Some(sync), ["journal", id, app]) = (journal, segs.as_slice()) {
            return self.sync_journal(s, &hex_seg(id)?, &app_seg(app)?, req, sync);
        }
        // These look for room themselves, or make it.
        let makes_room = matches!(segs.first(), Some(&("chunks" | "snapshots" | "rewrite")));
        let stores = matches!(req.method, Method::POST | Method::PUT) && !makes_room;
        if stores && self.full(s)? {
            return Err(node_full());
        }
        match (req.method.clone(), segs.as_slice()) {
            (Method::GET, ["log", id]) => {
                let id = hex_seg(id)?;
                if let Some(have) = req.query.get("have")
                    && parse_hex32(have) == Some(self.held(s, &id)?.digest)
                {
                    return Ok(values(Vec::new()));
                }
                let rows = s.changes(&id)?;
                if rows.is_empty() { Err(Fail::NotFound) } else { Ok(values(rows)) }
            }
            (Method::GET, ["export", id]) => self.get_export(s, &hex_seg(id)?, req),
            (Method::GET, ["departures", id]) => self.get_departure(s, &hex_seg(id)?, req),
            (Method::GET, ["departures", id, after]) => self.get_leaving(s, &hex_seg(id)?, after, req),
            (Method::GET, ["arrivals", id]) => {
                let identity = self.identity(s, &hex_seg(id)?)?;
                Ok(Value::from(self.arriving(s, &identity)?).into())
            }
            (Method::DELETE, ["arrivals", id]) => self.delete_arrival(s, &hex_seg(id)?, req),
            (Method::GET, ["export", id, app]) => self.get_portion(s, &hex_seg(id)?, &app_seg(app)?, req),
            (Method::POST, ["rewrite", id, app]) => self.post_rewrite(s, &hex_seg(id)?, &app_seg(app)?, req),
            (Method::POST, ["snapshots", id, app]) => self.post_snapshot(s, &hex_seg(id)?, &app_seg(app)?, req),
            (Method::GET, ["chunks", id, app]) => self.get_chunks(s, &hex_seg(id)?, &app_seg(app)?, req),
            (Method::POST, ["chunks", id, app]) => self.post_chunks(s, &hex_seg(id)?, &app_seg(app)?, req),
            (Method::GET, ["chunks", id, app, name]) => {
                self.get_chunk(s, &hex_seg(id)?, &app_seg(app)?, &hex_seg(name)?, req)
            }
            (Method::GET, ["sync", id, app]) => {
                let (id, app) = (hex_seg(id)?, app_seg(app)?);
                let identity = self.identity(s, &id)?;
                let scope = Scope { app: Some((&app, READ)), ..Default::default() };
                self.permit(s, Request::GetSync, req, &identity, scope)?;
                Ok(page(s.sync_since(&id, &app, req.since()?)?, s.counter(&id)?))
            }
            (Method::PUT, ["sync", id, app, name]) => self.put_sync(s, &hex_seg(id)?, &app_seg(app)?, name, req),
            (Method::POST, ["certificates", id]) => self.post_certificate(s, &hex_seg(id)?, req),
            (Method::GET, ["envelopes", id, holder]) => {
                let (id, holder) = (hex_seg(id)?, hex_seg(holder)?);
                let identity = self.identity(s, &id)?;
                let scope = Scope { envelopes: true, holder: Some(&holder), ..Default::default() };
                self.permit(s, Request::GetEnvelopes, req, &identity, scope)?;
                Ok(values(s.envelopes_for(&id, &holder)?))
            }
            (Method::POST, ["envelopes", id]) => self.post_envelopes(s, &hex_seg(id)?, req),
            (Method::GET, ["records", id, app]) => {
                let id = hex_seg(id)?;
                Ok(page(s.records_since(&id, &app_seg(app)?, req.since()?)?, s.counter(&id)?))
            }
            (Method::PUT, ["records", id, app, name]) => self.put_record(s, &hex_seg(id)?, &app_seg(app)?, name, req),
            (Method::PUT, ["records", id, app, name, version, "endorsed"]) => {
                let version = version.parse().map_err(|_| bad("version"))?;
                self.put_endorsed(s, &hex_seg(id)?, &app_seg(app)?, name, version, req)
            }
            (Method::POST, ["inbox", id, inbox]) => self.post_inbox(s, &hex_seg(id)?, inbox, req),
            (Method::GET, ["inbox", id, inbox, holder]) => {
                let (id, holder) = (hex_seg(id)?, hex_seg(holder)?);
                let inbox = self.permit_inbox(s, Request::GetInbox, req, &id, inbox, &holder)?;
                Ok(page(s.inbox_since(&id, &inbox.segment(), &holder, req.since()?)?, s.counter(&id)?))
            }
            (Method::DELETE, ["inbox", id, inbox, holder, item]) => {
                let (id, holder) = (hex_seg(id)?, hex_seg(holder)?);
                let inbox = self.permit_inbox(s, Request::DeleteInbox, req, &id, inbox, &holder)?;
                if s.delete_inbox(&id, &inbox.segment(), &holder, &hex_seg(item)?)? == 0 {
                    return Err(Fail::NotFound);
                }
                Ok(Value::null().into())
            }
            (Method::PUT, ["registrations", id, tag]) => self.put_registration(s, &hex_seg(id)?, &hex_seg(tag)?, req),
            (Method::DELETE, ["registrations", id, tag, client]) => {
                let id = hex_seg(id)?;
                self.permit_device(s, Request::DeleteRegistration, req, &id)?;
                s.delete_registration(&id, &hex_seg(tag)?, &hex_seg(client)?)?;
                Ok(Value::null().into())
            }
            (Method::POST, ["keypackages", id, tag]) => self.post_key_packages(s, &hex_seg(id)?, &hex_seg(tag)?, req),
            (Method::GET, ["keypackages", id, tag]) => self.get_key_packages(s, &hex_seg(id)?, &hex_seg(tag)?),
            (Method::DELETE, ["keypackages", id, tag]) => {
                let id = hex_seg(id)?;
                self.permit_device(s, Request::DeleteKeyPackages, req, &id)?;
                s.delete_key_packages(&id, &hex_seg(tag)?)?;
                Ok(Value::null().into())
            }
            (Method::GET, ["profile", id]) => {
                let identity = self.identity(s, &hex_seg(id)?)?;
                Ok(Value::Array(current_profiles(s, &identity)?.iter().map(|p| p.to_value().clone()).collect()).into())
            }
            (Method::PUT, ["profile", id]) => self.put_profile(s, &hex_seg(id)?, req),
            (Method::PUT, ["blobs", id, hash]) => {
                let (id, hash) = (hex_seg(id)?, hex_seg(hash)?);
                self.permit_device(s, Request::PutBlob, req, &id)?;
                let v = req.value()?;
                let data = v.as_bytes().ok_or_else(|| bad("blob"))?;
                if sha256(data) != hash {
                    return Err(Fail::Bad("blob doesn't match its hash".into()));
                }
                self.check_quota(s, &id, 0, data.len() as u64)?;
                s.put_blob(&id, &hash, data)?;
                Ok(Value::null().into())
            }
            (Method::GET, ["blobs", _, hash]) => {
                Ok(Value::Bytes(s.blob(&hex_seg(hash)?)?.ok_or(Fail::NotFound)?).into())
            }
            (Method::DELETE, ["blobs", id, hash]) => {
                let id = hex_seg(id)?;
                self.permit_device(s, Request::DeleteBlob, req, &id)?;
                s.delete_blob(&id, &hex_seg(hash)?)?;
                Ok(Value::null().into())
            }
            (Method::POST, ["pairing"]) => {
                let keys = parsed(PairingKeys::from_value(&req.value()?))?;
                let id = aza::node::hex(&crypto::random::<16>());
                s.add_pairing(&id, &keys.to_value().to_bytes(), now(), now() + 600)?;
                Ok(Value::map([("url", format!("{}/aza/v1/pairing/{id}", self.config.url).into())]).into())
            }
            (Method::GET, ["pairing", pid]) => {
                let (keys, _) = s.pairing(pid, now())?.ok_or(Fail::NotFound)?;
                Ok(Reply::Cbor(keys))
            }
            (Method::PUT, ["pairing", pid, "reply"]) => {
                let v = req.value()?;
                v.get("sealed").and_then(Value::as_bytes).ok_or_else(|| bad("pairing reply"))?;
                s.pairing(pid, now())?.ok_or(Fail::NotFound)?;
                if s.set_pairing_reply(pid, &v.to_bytes())? == 0 {
                    return Err(Fail::Conflict("this pairing already has a reply".into()));
                }
                Ok(Value::null().into())
            }
            (Method::GET, ["pairing", pid, "reply"]) => {
                let (_, reply) = s.pairing(pid, now())?.ok_or(Fail::NotFound)?;
                Ok(Reply::Cbor(reply.ok_or(Fail::NotFound)?))
            }
            (Method::PUT, ["tags", id, tag]) => {
                let (id, tag) = (hex_seg(id)?, hex_seg(tag)?);
                let device = self.permit_device(s, Request::PutTag, req, &id)?;
                let v = req.value()?;
                let app = v.get("app").and_then(Value::as_text).filter(|a| aza::certificate::is_app_id(a));
                let current = v.get("current").and_then(Value::as_bool);
                let (Some(app), Some(current)) = (app, current) else { return Err(bad("tag binding")) };
                s.put_tag(&id, &tag, app, current, &device)?;
                Ok(Value::null().into())
            }
            _ => Err(Fail::NotFound),
        }
    }

    // Change logs.

    /// Keeps the uploaded changes with valid signatures; a new identity's work must meet the
    /// admission price. Logs are read, and signatures checked, before the database is held.
    fn post_log(&self, id: &Hash, req: &Req, turn: Turn) -> R<Reply> {
        if turn == Turn::Read && req.body.len() > SMALL_BODY {
            return Err(Fail::Turn(Turn::Log));
        }
        if self.reading(turn, |s| Ok(s.change_count(id)? == 0 && self.full(s)?))? {
            return Err(node_full());
        }
        let uploaded = req.list("change list", |c| Change::from_value(c.clone()))?;
        for _ in 0..TRIES {
            let kept = self.kept_of(id, &uploaded, turn)?;
            let stored = self.writing(|s| self.store_kept(s, id, &kept))?;
            if stored {
                return kept.done().map(|n| Value::map([("stored", n.into())]).into());
            }
        }
        Err(Fail::Busy)
    }

    /// Which of the uploaded changes the node keeps, with the log as it was.
    fn kept_of(&self, id: &Hash, uploaded: &[Change], turn: Turn) -> R<Kept> {
        let (held, count, bytes, news) = self.reading(turn, |s| {
            let count = s.change_count(id)?;
            let mut news = Vec::new();
            for c in uploaded {
                let hash = c.hash();
                if !s.has_change(id, &hash)? {
                    news.push((hash, c));
                }
            }
            // Nothing new needs no reading.
            if count > 0 && news.is_empty() {
                return Ok((None, count, 0, news));
            }
            if turn == Turn::Read && count + news.len() as u64 > SHORT_LOG {
                return Err(Fail::Turn(Turn::Log));
            }
            let held = if count == 0 { None } else { Some(self.held(s, id)?.log.clone()) };
            Ok((held, count, s.log_size(id)?, news))
        })?;
        if news.is_empty() && count > 0 {
            return Ok(Kept { count, changes: Vec::new(), log: None, refused: false });
        }
        if news.len() > MAX_UPLOAD && count as usize + news.len() > 4 * MAX_UPLOAD {
            return Err(Fail::TooLarge("too many changes at once".into()));
        }
        let min = if count == 0 { self.config.min_work } else { aza::work::MIN_WORK };
        let existing = held.map(|l| l.changes().to_vec()).unwrap_or_default();
        let before: HashSet<Hash> = existing.iter().map(Change::hash).collect();
        let log = Identity::read_known(*id, existing, news.iter().map(|(_, c)| (*c).clone()), min)
            .map_err(|_| forbidden("no valid genesis change, or too little work"))?;
        let mut fresh = HashSet::new();
        for (hash, c) in news {
            if before.contains(&hash) || log.change(&hash).is_none() {
                continue;
            }
            let key = match c.own_signer() {
                Some(k) => Some(k.to_vec()),
                None => c.by.and_then(|b| log.device_key_any(&b).map(<[u8]>::to_vec)),
            };
            if key.is_some_and(|k| c.verify_with(&k)) {
                fresh.insert(hash);
            }
        }
        // The node limits a log only as section 11 allows.
        let admitted: HashSet<Hash> = log.admit(&before, &fresh).into_iter().collect();
        let (mut changes, mut total) = (Vec::new(), bytes);
        // The copy the reading keeps, whose signature is valid.
        for c in log.changes().iter().filter(|c| admitted.contains(&c.hash())) {
            let (hash, data) = (c.hash(), c.to_bytes());
            let repair = log.is_repair(&hash);
            let size = data.len() as u64;
            // A handoff holds two devices' keys. Only who has a next key signs one that counts, and
            // it goes in whatever a stolen master key has filled the log with.
            let handoff = matches!(c.body, Body::SetMaster { .. });
            let most = if repair || handoff { MAX_LARGE } else { MAX_CHANGE };
            let all = match () {
                _ if handoff => u64::MAX,
                _ if repair => 2 * MAX_LOG,
                _ => MAX_LOG,
            };
            // More names than there are changes, but for a few this node may not have, only take room.
            if c.prev.len() > log.changes().len() + MAX_PREV
                || data.len() > most + HASH_SIZE * c.prev.len()
                || !repair && !handoff && c.prev.len() > MAX_PREV
                || total + size > all
            {
                continue;
            }
            total += size;
            changes.push((hash, data));
        }
        Ok(Kept { count, refused: changes.len() < fresh.len(), changes, log: Some(Arc::new(log)) })
    }

    /// Stores them, unless the log changed since.
    fn store_kept(&self, s: &Db, id: &Hash, kept: &Kept) -> R<bool> {
        if s.change_count(id)? != kept.count {
            return Ok(false);
        }
        if kept.count == 0 && self.full(s)? {
            return Err(node_full());
        }
        for (hash, data) in &kept.changes {
            s.add_change(id, hash, data)?;
        }
        Ok(true)
    }

    fn get_export(&self, s: &Db, id: &Hash, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::GetExport, req, &identity, Scope::default())?;
        // An aza app that doesn't know journals would leave them behind.
        if s.has_journals(id)? {
            return Err(Fail::Conflict("this identity has journals: update the aza app to move it".into()));
        }
        let export = Export {
            log: identity.changes().to_vec(),
            sync: parse_all(s.all("sync", id)?, |v| SyncItem::from_value(&v)),
            envelopes: parse_all(s.all("envelopes", id)?, Envelope::from_value),
            certificates: parse_all(s.all("certificates", id)?, Certificate::from_value),
            profiles: parse_all(s.all("profiles", id)?, Profile::from_value),
            records: parse_all(s.all("records", id)?, Record::from_value),
            blobs: s.all_blobs(id)?,
            tags: s
                .tags(id)?
                .into_iter()
                .map(|b| TagBinding { tag: b.tag, app: b.app, current: b.current, by: b.by })
                .collect(),
            registrations: s
                .all_registrations(id)?
                .into_iter()
                .filter_map(|(t, d)| Some((t, Certificate::from_bytes(&d).ok()?)))
                .collect(),
            inbox: s
                .all_inbox(id)?
                .into_iter()
                .filter_map(|(b, d)| Some((Inbox::parse(&b)?, InboxItem::from_value(&Value::from_bytes(&d)?).ok()?)))
                .collect(),
            key_packages: s
                .all_key_packages(id)?
                .into_iter()
                .filter_map(|(t, c, d)| Some((t, c, KeyPackage::from_value(&Value::from_bytes(&d)?).ok()?)))
                .collect(),
        };
        Ok(export.to_value().into())
    }

    /// Stores an export from another node. Permission is judged with the log inside it; sync
    /// data, blobs, tag bindings, registrations, inbox items and key packages are kept as they
    /// were, without the usual version and client checks.
    fn post_import(&self, id: &Hash, req: &Req, turn: Turn) -> R<Reply> {
        // Whoever sent it is only known from inside it, so it takes the one turn there is for large
        // bodies from anyone.
        if turn != Turn::Log && req.body.len() > SMALL_BODY {
            return Err(Fail::Turn(Turn::Log));
        }
        if self.reading(turn, |s| self.full(s))? {
            return Err(node_full());
        }
        let export = parsed(Export::from_value(&req.value()?))?;
        if turn != Turn::Log && export.log.len() as u64 > SHORT_LOG {
            return Err(Fail::Turn(Turn::Log));
        }
        for _ in 0..TRIES {
            let kept = self.kept_of(id, &export.log, turn)?;
            let log = match &kept.log {
                Some(log) => log.clone(),
                None => self.reading(turn, |s| self.identity(s, id))?,
            };
            let stored = self.writing(|s| {
                if s.change_count(id)? != kept.count {
                    return Ok(false);
                }
                self.permit(s, Request::PostImport, req, &log, Scope::default())?;
                self.store_kept(s, id, &kept)?;
                kept.done()?;
                self.store_import(s, id, &export, &log).map(|()| true)
            })?;
            if stored {
                return Ok(Value::null().into());
            }
        }
        Err(Fail::Busy)
    }

    fn store_import(&self, s: &Db, id: &Hash, export: &Export, log: &Identity) -> R<()> {
        let adding = export.sync.iter().map(|i| size(&i.to_value())).sum::<u64>()
            + export.envelopes.iter().map(|e| size(e.to_value())).sum::<u64>()
            + export.certificates.iter().map(|c| size(c.to_value())).sum::<u64>()
            + export.profiles.iter().map(|p| size(p.to_value())).sum::<u64>()
            + export.records.iter().map(|r| size(r.to_value())).sum::<u64>()
            + export.registrations.iter().map(|(_, c)| size(c.to_value())).sum::<u64>()
            + export.key_packages.iter().map(|(_, _, k)| size(&k.to_value())).sum::<u64>()
            + export.blobs.iter().map(|(_, d)| d.len() as u64).sum::<u64>();
        self.check_quota(s, id, 0, adding)?;
        for item in export.sync.iter().filter(|i| i.identity == *id) {
            s.put_sync(id, &item.app, &item.name, item.version, &item.secret, &item.to_value().to_bytes())?;
        }
        for e in export.envelopes.iter().filter(|e| e.signature_valid(log)) {
            s.add_envelope(id, &e.holder, &e.to_value().to_bytes())?;
        }
        for c in export.certificates.iter().filter(|c| c.signed_by_device_key(log)) {
            s.add_certificate(id, &c.client_fp(), &c.to_bytes())?;
        }
        for p in export.profiles.iter().filter(|p| p.signature_valid(log)) {
            s.put_profile(id, &p.by, &p.to_value().to_bytes())?;
        }
        for r in export.records.iter().filter(|r| r.authentic(log)) {
            s.put_record(id, &r.app, &r.name, r.version, &r.to_value().to_bytes())?;
        }
        for (h, d) in export.blobs.iter().filter(|(h, d)| sha256(d) == *h) {
            s.put_blob(id, h, d)?;
        }
        for t in &export.tags {
            s.put_tag(id, &t.tag, &t.app, t.current, &t.by)?;
        }
        for (tag, c) in &export.registrations {
            s.put_registration(id, tag, &c.client_fp(), &c.to_bytes())?;
        }
        for (inbox, item) in &export.inbox {
            s.add_inbox(id, &inbox.segment(), &item.to, &item.hash(), &item.to_value().to_bytes())?;
        }
        for (tag, client, k) in &export.key_packages {
            s.add_key_package(id, tag, client, &k.to_value().to_bytes())?;
        }
        Ok(())
    }

    fn put_sync(&self, s: &Db, id: &Hash, app: &str, name: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        let p =
            self.permit(s, Request::PutSync, req, &identity, Scope { app: Some((app, WRITE)), ..Default::default() })?;
        // An item says no time, so in a journal it would lose to any change there, however old.
        // The older version of the app that sent it keeps it instead, and imports it when updated.
        if matches!(p, Principal::Client { .. }) && s.is_written(&s.journal(id, app)?)? {
            return Err(Fail::Conflict("updated on another device: update this one".into()));
        }
        let name = decode_name(name).ok_or_else(|| bad("item name"))?;
        let item = parsed(SyncItem::from_value(&req.value()?))?;
        if item.identity != *id || item.app != app || item.name != name {
            return Err(Fail::Bad("item doesn't match its path".into()));
        }
        let stored = s.sync_item(id, app, &name)?;
        let expected = stored.as_ref().map_or(1, |(v, _)| v + 1);
        if item.version != expected {
            return Err(Fail::Conflict(format!("version must be {expected}")));
        }
        if item.secret != identity.current_secret() {
            return Err(Fail::Conflict("not the current data secret".into()));
        }
        let data = item.to_value().to_bytes();
        self.check_quota(s, id, stored.map_or(0, |(_, d)| d.len() as u64), data.len() as u64)?;
        s.allowing_items(|| s.put_sync(id, app, &name, item.version, &item.secret, &data))?;
        Ok(Value::null().into())
    }

    fn post_certificate(&self, s: &Db, id: &Hash, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        let cert = parsed(Certificate::from_value(req.value()?))?;
        self.authenticate(s, req, &identity, Some(&cert.client), false)?;
        cert.check(&identity)?;
        if self.away(s, &identity)? {
            return Err(Fail::Moved);
        }
        let data = cert.to_bytes();
        self.check_quota(s, id, 0, data.len() as u64)?;
        s.add_certificate(id, &cert.client_fp(), &data)?;
        Ok(Value::null().into())
    }

    fn post_envelopes(&self, s: &Db, id: &Hash, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::PostEnvelopes, req, &identity, Scope::default())?;
        let envs = req.list("envelope list", |e| Envelope::from_value(e.clone()))?;
        let valid: Vec<&Envelope> = envs.iter().filter(|e| e.signature_valid(&identity)).collect();
        self.check_quota(s, id, 0, valid.iter().map(|e| size(e.to_value())).sum())?;
        for e in valid {
            s.add_envelope(id, &e.holder, &e.to_value().to_bytes())?;
        }
        Ok(Value::null().into())
    }

    fn put_record(&self, s: &Db, id: &Hash, app: &str, name: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        let scope = Scope { app: Some((app, PUBLISH)), ..Default::default() };
        let p = self.permit(s, Request::PutRecord, req, &identity, scope)?;
        let name = decode_name(name).ok_or_else(|| bad("record name"))?;
        let record = parsed(Record::from_value(req.value()?))?;
        if record.identity != *id || record.app != app || record.name != name || !record.endorsed.is_empty() {
            return Err(Fail::Bad("record doesn't match its path".into()));
        }
        if record.certificate.client_fp() != p.by() {
            return Err(forbidden("a record must be signed by the client storing it"));
        }
        if !record.is_valid(&identity) {
            return Err(forbidden("record isn't valid"));
        }
        let expected = s.record_max_version(id, app, &name)? + 1;
        if record.version != expected {
            return Err(Fail::Conflict(format!("version must be {expected}")));
        }
        let data = record.to_value().to_bytes();
        self.check_quota(s, id, 0, data.len() as u64)?;
        s.put_record(id, app, &name, record.version, &data)?;
        Ok(Value::null().into())
    }

    /// A device that signed itself out attaches its sign-out's proofs after it stopped being
    /// current, so the device that signed the endorsing change may do so. The proof checks itself
    /// against the change's root either way.
    fn put_endorsed(&self, s: &Db, id: &Hash, app: &str, name: &str, version: u64, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        let proof = parsed(InclusionProof::from_value(&req.value()?))?;
        let change = identity.change(&proof.change).ok_or_else(|| Fail::Bad("unknown endorsing change".into()))?;
        let scope = Scope { ended: change.by.as_ref(), ..Default::default() };
        self.permit(s, Request::PutEndorsed, req, &identity, scope)?;
        let name = decode_name(name).ok_or_else(|| bad("record name"))?;
        let stored = s.record(id, app, &name, version)?.ok_or(Fail::NotFound)?;
        let record = parsed(Record::from_value(Value::from_bytes(&stored).ok_or_else(|| bad("stored record"))?))?;
        let root = match &change.body {
            Body::SignOut { endorse: Some(r), .. }
            | Body::RemoveDevice { endorse: Some(r), .. }
            | Body::SetMaster { endorse: Some(r), .. } => *r,
            _ => return Err(Fail::Bad("that change endorses nothing".into())),
        };
        if !proof.verifies(&record.leaf(), &root) {
            return Err(Fail::Bad("the proof doesn't rebuild the endorsement".into()));
        }
        s.put_record(id, app, &name, version, &record.with_proof(proof).to_value().to_bytes())?;
        Ok(Value::null().into())
    }

    // Inboxes.

    fn post_inbox(&self, s: &Db, id: &Hash, inbox: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        if self.away(s, &identity)? {
            return Err(Fail::Moved);
        }
        let inbox = Inbox::parse(inbox).ok_or_else(|| bad("inbox"))?;
        let item = parsed(InboxItem::from_value(&req.value()?))?;
        match inbox {
            Inbox::Requests => {
                let devices = identity.current_ordinary_devices();
                let ok = if devices.is_empty() {
                    identity.master().is_some_and(|m| m.id == item.to)
                } else {
                    devices.iter().any(|d| d.id == item.to)
                };
                if !ok {
                    return Err(forbidden("requests go to a current ordinary device"));
                }
            }
            Inbox::Tag(tag) => {
                let (app, _) = tag_state(s, &identity, &tag)?.ok_or(Fail::NotFound)?;
                if registered(s, &identity, &tag, &app, &item.to)?.is_none() {
                    return Err(forbidden("no receive client registered under this tag has that fingerprint"));
                }
            }
        }
        let data = item.to_value().to_bytes();
        if data.len() > MAX_INBOX_ITEM {
            return Err(Fail::TooLarge("inbox items are at most 1 MiB".into()));
        }
        if s.inbox_usage(id)? + data.len() as u64 > self.config.inbox_quota {
            return Err(Fail::TooLarge("inbox is full".into()));
        }
        s.add_inbox(id, &inbox.segment(), &item.to, &item.hash(), &data)?;
        Ok(Value::null().into())
    }

    /// Checks the holder of an inbox may read or delete in it.
    fn permit_inbox(&self, s: &Db, request: Request, req: &Req, id: &Hash, inbox: &str, holder: &Hash) -> R<Inbox> {
        let identity = self.identity(s, id)?;
        let inbox = Inbox::parse(inbox).ok_or_else(|| bad("inbox"))?;
        let tag = match &inbox {
            Inbox::Tag(t) => Some(t),
            Inbox::Requests => None,
        };
        self.permit(s, request, req, &identity, Scope { holder: Some(holder), tag, ..Default::default() })?;
        Ok(inbox)
    }

    // Registrations and key packages.

    fn put_registration(&self, s: &Db, id: &Hash, tag: &Hash, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        let (app, _) = tag_state(s, &identity, tag)?.ok_or_else(|| forbidden("tag isn't bound to an app"))?;
        let scope = Scope { app: Some((&app, RECEIVE)), ..Default::default() };
        let p = self.permit(s, Request::PutRegistration, req, &identity, scope)?;
        let cert = parsed(Certificate::from_value(req.value()?))?;
        if cert.client_fp() != p.by() || cert.app != app || !cert.has(RECEIVE) || cert.check(&identity).is_err() {
            return Err(forbidden("a client registers with its own receive certificate for the tag's app"));
        }
        let data = cert.to_bytes();
        self.check_quota(s, id, 0, data.len() as u64)?;
        s.put_registration(id, tag, &cert.client_fp(), &data)?;
        Ok(Value::null().into())
    }

    fn post_key_packages(&self, s: &Db, id: &Hash, tag: &Hash, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        let (app, current) = tag_state(s, &identity, tag)?.ok_or_else(|| forbidden("tag isn't bound to an app"))?;
        if !current {
            return Err(forbidden("tag is marked old"));
        }
        let scope = Scope { tag: Some(tag), ..Default::default() };
        let p = self.permit(s, Request::PostKeyPackages, req, &identity, scope)?;
        let pkgs = req.list("key package list", KeyPackage::from_value)?;
        for k in &pkgs {
            if k.credential.certificate.client_fp() != p.by() || k.credential.check(&identity, &app).is_err() {
                return Err(forbidden("key package credential doesn't check out"));
            }
        }
        self.check_quota(s, id, 0, pkgs.iter().map(|k| size(&k.to_value())).sum())?;
        for k in &pkgs {
            s.add_key_package(id, tag, &p.by(), &k.to_value().to_bytes())?;
        }
        Ok(Value::null().into())
    }

    fn get_key_packages(&self, s: &Db, id: &Hash, tag: &Hash) -> R<Reply> {
        let identity = self.identity(s, id)?;
        let Some((app, _)) = tag_state(s, &identity, tag)? else { return Ok(Value::Array(Vec::new()).into()) };
        let mut out = Vec::new();
        for (client, _) in s.registrations(id, tag)? {
            if registered(s, &identity, tag, &app, &client)?.is_some()
                && let Some(k) = s.take_key_package(id, tag, &client)?
            {
                out.extend(Value::from_bytes(&k));
            }
        }
        Ok(Value::Array(out).into())
    }

    fn put_profile(&self, s: &Db, id: &Hash, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::PutProfile, req, &identity, Scope::default())?;
        let p = parsed(Profile::from_value(req.value()?))?;
        if p.identity != *id || !p.signature_valid(&identity) || !identity.is_current(&p.by) {
            return Err(forbidden("profile record must be signed by a current device"));
        }
        let held = current_profiles(s, &identity)?;
        if held.iter().any(|h| h.version >= p.version) {
            return Err(Fail::Conflict("version must be higher than any held from a current device".into()));
        }
        let data = p.to_value().to_bytes();
        let old = held.iter().find(|h| h.by == p.by).map_or(0, |h| size(h.to_value()));
        self.check_quota(s, id, old, data.len() as u64)?;
        s.put_profile(id, &p.by, &data)?;
        Ok(Value::null().into())
    }
}

/// Tag bindings that count: those made by a device that is still current.
fn live_bindings(s: &Db, identity: &Identity) -> R<Vec<Binding>> {
    Ok(s.tags(&identity.id)?.into_iter().filter(|b| identity.is_current(&b.by)).collect())
}

/// The app a tag is bound to, and whether it is that app's current tag.
fn tag_state(s: &Db, identity: &Identity, tag: &Hash) -> R<Option<(String, bool)>> {
    let live = live_bindings(s, identity)?;
    let Some(b) = live.iter().find(|b| b.tag == *tag) else { return Ok(None) };
    let current = live.iter().filter(|x| x.app == b.app && x.current).max_by_key(|x| x.seq).map(|x| x.tag);
    Ok(Some((b.app.clone(), current == Some(*tag))))
}

/// The certificate of a client registered under a tag, if it still passes checks for the app the
/// tag is bound to.
fn registered(s: &Db, identity: &Identity, tag: &Hash, app: &str, client: &Hash) -> R<Option<Certificate>> {
    Ok(s.registrations(&identity.id, tag)?
        .into_iter()
        .filter(|(c, _)| c == client)
        .filter_map(|(_, d)| Certificate::from_bytes(&d).ok())
        .find(|c| c.app == app && c.has(RECEIVE) && c.check(identity).is_ok()))
}

/// The newest profile record from each current device; records from devices no longer current
/// are dropped, which takes a transaction that writes.
fn current_profiles(s: &Db, identity: &Identity) -> R<Vec<Profile>> {
    let mut out = Vec::new();
    for (device, data) in s.profiles(&identity.id)? {
        match Value::from_bytes(&data).and_then(|v| Profile::from_value(v).ok()) {
            Some(p) if identity.is_current(&device) && p.signature_valid(identity) => out.push(p),
            _ if s.reads_only()? => return Err(Fail::Writes),
            _ => s.delete_profile(&identity.id, &device)?,
        }
    }
    Ok(out)
}

fn respond(result: R<Reply>) -> Response {
    let (status, kind, body) = encode(result);
    (status, [("content-type", kind)], body).into_response()
}

/// An answer's status, content type and bytes.
fn encode(result: R<Reply>) -> (StatusCode, &'static str, Vec<u8>) {
    let (status, body) = match result {
        Ok(Reply::Value(v)) => (StatusCode::OK, v.to_bytes()),
        Ok(Reply::Cbor(b)) => (StatusCode::OK, b),
        Ok(Reply::Octets(b)) => return (StatusCode::OK, "application/octet-stream", b),
        Err(f) => {
            let (status, msg) = match f {
                Fail::Bad(m) => (StatusCode::BAD_REQUEST, m),
                Fail::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m),
                Fail::Forbidden(m) => (StatusCode::FORBIDDEN, m),
                Fail::NotFound => (StatusCode::NOT_FOUND, "not found".into()),
                Fail::Conflict(m) => (StatusCode::CONFLICT, m),
                Fail::TooLarge(m) => (StatusCode::PAYLOAD_TOO_LARGE, m),
                // Logged, never sent: it may name the database's internals.
                Fail::Internal(m) => {
                    eprintln!("aza node: {m}");
                    (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
                }
                Fail::Moved => {
                    (StatusCode::from_u16(MOVED).expect("a status"), "the identity's home is another node".into())
                }
                Fail::Busy => (StatusCode::SERVICE_UNAVAILABLE, "busy: try again".into()),
                Fail::Undo(_) | Fail::Writes | Fail::Turn(_) => {
                    (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
                }
            };
            (status, error_body(&msg))
        }
    };
    (status, "application/cbor", body)
}

async fn handle(State(node): State<Arc<Node>>, request: axum::extract::Request) -> Response {
    let (parts, body) = request.into_parts();
    let Some(rest) = parts.uri.path().strip_prefix(aza::node::API) else { return respond(Err(Fail::NotFound)) };
    let segs: Vec<String> = rest.split('/').map(str::to_string).collect();
    let intake = intake::intake(&parts.method, &segs.iter().map(String::as_str).collect::<Vec<_>>());
    let header = |name: &str| parts.headers.get(name).and_then(|h| h.to_str().ok());
    let req = Req {
        intake,
        path: parts.uri.path_and_query().map_or_else(|| parts.uri.path().to_string(), |p| p.as_str().to_string()),
        query: parts
            .uri
            .query()
            .unwrap_or("")
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        auth: header("aza-auth").map(str::to_string),
        body: Default::default(),
        body_hash: OnceLock::new(),
        verified: OnceLock::new(),
        method: parts.method.clone(),
        segs,
        share: node.room.share(false),
    };
    if let (&Method::GET, ["journal", _, _, "watch"]) =
        (&req.method, req.segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice())
    {
        return watch_journal(node, req).await;
    }
    let named = header(aza::node::BODY_HEADER).and_then(parse_hex32);
    let size = header("content-length").and_then(|l| l.parse::<usize>().ok());
    match answer(node, req, named, size, body).await {
        Ok(response) => response,
        Err(e) => respond(Err(e)),
    }
}

/// Works on a request when it is its turn, and in another where it turns out to need that. Its
/// share goes with the work, which goes on if nobody waits for the answer any more.
async fn work<T: Send + 'static>(
    node: &Arc<Node>,
    mut req: Req,
    f: impl Fn(&Node, &Req, Turn) -> R<T> + Copy + Send + 'static,
) -> R<(R<T>, Req)> {
    let mut turn = req.intake.turn;
    for _ in 0..TRIES {
        let permit = tokio::select! {
            permit = node.turns.of(turn).acquire_owned() => permit.map_err(|e| Fail::Internal(e.to_string()))?,
            () = req.share.gone() => return Err(Fail::Busy),
        };
        let at = node.clone();
        let worked = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            (f(&at, &req, turn), req)
        });
        let (result, back) = worked.await.map_err(|e| Fail::Internal(e.to_string()))?;
        req = back;
        req.body.part();
        match result {
            Err(Fail::Turn(next)) => turn = next,
            result => return Ok((result, req)),
        }
    }
    Err(Fail::Busy)
}

/// Takes in a request's body, no more of it than whoever sends it has earned, and answers.
async fn answer(
    node: Arc<Node>,
    mut req: Req,
    named: Option<Hash>,
    size: Option<usize>,
    body: axum::body::Body,
) -> R<Response> {
    let too_large = || Fail::TooLarge("the request is too large".into());
    let max = req.intake.max_body;
    if size.is_some_and(|s| s > max) {
        return Err(too_large());
    }
    if let Some(hash) = named {
        let _ = req.body_hash.set(hash);
        let (admitted, back) = work(&node, req, Node::admit).await?;
        req = back;
        if req.intake.signed {
            admitted?;
        }
        if req.is_signed() {
            req.share.sign();
        }
    } else if req.intake.signed {
        return Err(Fail::Unauthorized("aza-auth and aza-body headers required".into()));
    }
    req.body = room::read(body, max, &req.share).await.map_err(|e| match e {
        room::Unread::TooLarge => too_large(),
        room::Unread::Gone => Fail::Busy,
    })?;
    if let Some(named) = named {
        let hash = if req.body.is_small() {
            sha256(req.body.bytes())
        } else {
            let (hash, back) = work(&node, req, |_, req, _| Ok(sha256(req.body.bytes()))).await?;
            req = back;
            hash?
        };
        if hash != named {
            // Nobody signed this. What comes before the header existed is answered as it always was.
            if req.intake.signed {
                return Err(Fail::Unauthorized("the body isn't the one aza-body names".into()));
            }
            (req.body_hash, req.verified) = Default::default();
        }
    }
    // Encoded in its turn too, so there are never more large answers in the making than turns.
    let (result, req) = work(&node, req, |node, req, turn| match node.dispatch(req, turn) {
        Err(Fail::Turn(turn)) => Err(Fail::Turn(turn)),
        result => Ok(encode(result)),
    })
    .await?;
    let ((status, kind, bytes), signed) = (result?, req.is_signed());
    drop(req);
    let headers = [("content-type", kind.to_string()), ("content-length", bytes.len().to_string())];
    Ok((status, headers, room::answer(bytes, &node.room, signed)).into_response())
}

/// `GET journal/{identity}/{app}/watch`.
async fn watch_journal(node: Arc<Node>, req: Req) -> Response {
    let open = |node: &Node, req: &Req, turn: Turn| {
        let (id, app) = (hex_seg(&req.segs[1])?, app_seg(&req.segs[2])?);
        let since = req.since()?;
        // Who may watch comes first: only for them is anything kept.
        node.permit_watch(&id, &app, req, turn, false)?;
        let watch = node.watches.open(&id, &app).ok_or_else(|| Fail::TooLarge("too many watches".into()))?;
        // And again now that it listens, so nothing falls between: no news, and no change to who
        // may watch.
        let head = node.permit_watch(&id, &app, req, Turn::Log, true)?;
        req.share.sign();
        Ok((watch, head, since))
    };
    let opened = work(&node, req, open).await.and_then(|(result, req)| Ok((result?, req.share)));
    match opened.map(|((watch, head, since), share)| watch::body(watch, head, since, share)) {
        Ok(body) => ([("content-type", "text/event-stream"), ("cache-control", "no-store")], body).into_response(),
        Err(e) => respond(Err(e)),
    }
}

/// For health checks: 200 while the database answers, 503 otherwise.
async fn healthz(State(node): State<Arc<Node>>) -> StatusCode {
    match tokio::task::spawn_blocking(move || node.store.reader().ping()).await {
        Ok(Ok(())) => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// The node's HTTP routes: the node API, and `/healthz` for health checks.
pub fn router(node: Arc<Node>) -> axum::Router {
    axum::Router::new().route("/healthz", axum::routing::get(healthz)).fallback(handle).with_state(node)
}

/// Serves a node on a listener until the process ends.
pub async fn serve(config: Config, listener: tokio::net::TcpListener) -> std::io::Result<()> {
    serve_until(config, listener, std::future::pending()).await
}

/// Serves a node until `stop`, then saves what is only in memory.
pub async fn serve_until(
    config: Config,
    listener: tokio::net::TcpListener,
    stop: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let node = Node::new(config).map_err(std::io::Error::other)?;
    let saving = node.clone();
    tokio::spawn(async move {
        let mut each = tokio::time::interval(std::time::Duration::from_secs(SAVE_NONCES));
        let mut ticks = 0u64;
        loop {
            each.tick().await;
            let (node, sweep) = (saving.clone(), ticks.is_multiple_of(SWEEP_EVERY));
            let alive = ticks.is_multiple_of(ALIVE_EVERY / SAVE_NONCES);
            ticks += 1;
            let _ = tokio::task::spawn_blocking(move || {
                node.flush();
                if alive {
                    node.stay_alive();
                }
                if sweep {
                    node.sweep_all();
                    node.check_chunks();
                }
            })
            .await;
        }
    });
    tokio::select! {
        served = axum::serve(listener, router(node.clone())) => served,
        () = stop => {
            node.flush();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing is kept for whoever hasn't shown they may watch.
    #[tokio::test(flavor = "multi_thread")]
    async fn strangers_watches_leave_nothing_behind() {
        let node = Node::new(Config::new("http://127.0.0.1:1")).unwrap();
        for i in 0..1000u32 {
            let id = aza::node::hex(&sha256(&i.to_be_bytes()));
            let uri = format!("/aza/v1/journal/{id}/a.example/watch");
            let request = axum::http::Request::get(uri).body(axum::body::Body::empty()).unwrap();
            assert_eq!(handle(State(node.clone()), request).await.status(), StatusCode::NOT_FOUND);
        }
        assert_eq!(node.watches.held(), 0);
        // Nor once one is over.
        let watch = node.watches.open(&[1; 32], "a.example").unwrap();
        let second = node.watches.open(&[1; 32], "a.example").unwrap();
        drop(watch);
        assert_eq!(node.watches.held(), 1);
        drop(second);
        assert_eq!(node.watches.held(), 0);
    }
}
