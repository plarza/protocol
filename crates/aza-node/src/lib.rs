//! An aza node (section 11): stores change logs, sync data, envelopes, certificates, profile
//! records, public records, blobs, tag bindings, registrations, inbox items and key packages,
//! and answers the node API under `/aza/v1/`.
//!
//! Each request runs under the one store lock, in one transaction, so what a handler checks is
//! still true when it writes.
mod room;
pub mod store;

use axum::body::Bytes;
use axum::extract::{Request as HttpRequest, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use aza::Value;
use aza::aza_core::access::{Request, Who};
use aza::certificate::{Certificate, PUBLISH, READ, RECEIVE, WRITE};
use aza::change::CLOCK_SKEW;
use aza::change::{Body, Change};
use aza::crypto::{self, Hash, sha256};
use aza::data::{Envelope, SyncItem};
use aza::identity::Identity;
use aza::message::{InboxItem, KeyPackage};
use aza::node::{Auth, Export, Inbox, PairingKeys, TagBinding, decode_name, error_body, parse_hex32};
use aza::profile::Profile;
use aza::record::{InclusionProof, Record};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use store::{Binding, Store};

pub fn now() -> u64 {
    aza::change::now()
}

/// The largest inbox item a node takes; anyone who knows a tag may post one.
pub const MAX_INBOX_ITEM: usize = 1 << 20;
/// How many small requests are worked out at once.
const SMALL_TURNS: usize = 4;
/// A body or an answer over this is large.
const LARGE: usize = 1 << 20;
/// How many identities' logs the node keeps read in memory.
const CACHED_LOGS: usize = 1024;
/// How many bytes of changes those may come to, unless one log alone has more.
const CACHED_BYTES: u64 = 1 << 27;
/// The most bytes in a change beside its `prev`: about twice what the largest comes to. `prev` can
/// be long after a theft, when a repair lists every change nothing follows.
const MAX_CHANGE: usize = 1 << 14;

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
    /// The most bytes the whole database may take: past it the node refuses anything that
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
            max_total: None,
        }
    }
}

pub struct Node {
    config: Config,
    host: String,
    store: Mutex<Store>,
    logs: Mutex<HashMap<Hash, CachedLog>>,
    room: Arc<room::Room>,
    /// Who is worked out at once, answers included: a few small requests, and one with a large body
    /// or answer.
    small: Arc<tokio::sync::Semaphore>,
    large: Arc<tokio::sync::Semaphore>,
}

/// How many changes a log has, their bytes, and the log as read.
type CachedLog = (u64, u64, Arc<Identity>);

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
    body: Bytes,
}

impl Req {
    fn since(&self) -> R<u64> {
        match self.query.get("since") {
            None => Ok(0),
            Some(s) => s.parse().map_err(|_| bad("since")),
        }
    }

    fn value(&self) -> R<Value> {
        if !room::at_most(&self.body, room::MAX_VALUES) {
            return Err(bad("CBOR body"));
        }
        Value::from_bytes(&self.body).ok_or_else(|| bad("CBOR body"))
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

fn values(rows: Vec<Vec<u8>>) -> Value {
    Value::Array(rows.into_iter().filter_map(|r| Value::from_bytes(&r)).collect())
}

fn page(rows: Vec<Vec<u8>>, counter: u64) -> Value {
    Value::map([("items", values(rows)), ("counter", counter.into())])
}

fn parse_all<T>(rows: Vec<Vec<u8>>, parse: impl Fn(Value) -> aza::Result<T>) -> Vec<T> {
    rows.into_iter().filter_map(|r| parse(Value::from_bytes(&r)?).ok()).collect()
}

fn size(v: &Value) -> u64 {
    v.to_bytes().len() as u64
}

/// The identity's log, or none yet.
fn changes_or_none(log: R<Arc<Identity>>) -> R<Vec<Change>> {
    match log {
        Ok(log) => Ok(log.changes().to_vec()),
        Err(Fail::NotFound) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

impl Node {
    pub fn new(config: Config) -> Result<Arc<Node>, String> {
        let host = aza::node::host_of(&config.url).map_err(|e| e.to_string())?;
        let store = Store::open(config.db.as_deref()).map_err(|e| e.to_string())?;
        let (logs, room) = Default::default();
        let turns = |n| Arc::new(tokio::sync::Semaphore::new(n));
        let (small, large) = (turns(SMALL_TURNS), turns(1));
        Ok(Arc::new(Node { config, host, store: Mutex::new(store), logs, room, small, large }))
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The identity's log as this node holds it, read again only when a change was added.
    fn identity(&self, s: &Store, id: &Hash) -> R<Arc<Identity>> {
        let count = s.change_count(id)?;
        if count == 0 {
            return Err(Fail::NotFound);
        }
        if let Some((n, _, log)) = self.logs.lock().unwrap().get(id)
            && *n == count
        {
            return Ok(log.clone());
        }
        let log = Arc::new(Identity::read(*id, parse_all(s.changes(id)?, Change::from_value))?);
        let bytes = s.log_size(id)?;
        let mut logs = self.logs.lock().unwrap();
        // The largest goes first, so nobody's long log pushes out everyone's short ones.
        while (logs.len() >= CACHED_LOGS || logs.values().map(|l| l.1).sum::<u64>() + bytes > CACHED_BYTES)
            && let Some(old) = logs.iter().max_by_key(|(_, l)| l.1).map(|(id, _)| *id)
        {
            logs.remove(&old);
        }
        logs.insert(*id, (count, bytes, log.clone()));
        Ok(log)
    }

    /// Checks the `aza-auth` header: its identity, time, nonce and signature, by a device of the
    /// identity or a client whose certificate the node holds (or whose key is `client_key`).
    fn authenticate(&self, s: &Store, req: &Req, identity: &Identity, client_key: Option<&[u8]>) -> R<Principal> {
        let header = req.auth.as_deref().ok_or_else(|| Fail::Unauthorized("aza-auth header required".into()))?;
        let a = Auth::parse(header).map_err(|_| Fail::Unauthorized("malformed aza-auth header".into()))?;
        if a.identity != identity.id {
            return Err(Fail::Unauthorized("aza-auth names another identity".into()));
        }
        let t = now();
        if a.time.abs_diff(t) > CLOCK_SKEW {
            return Err(Fail::Unauthorized("aza-auth time is off".into()));
        }
        let verify = |key: &[u8]| a.verify(key, &self.host, req.method.as_str(), &req.path, &req.body);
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
        // Kept in the database, so a restart doesn't make a captured request usable again.
        if !s.use_nonce(&a.nonce, t, t + 2 * CLOCK_SKEW)? {
            return Err(Fail::Unauthorized("aza-auth nonce reused".into()));
        }
        Ok(principal)
    }

    /// Authenticates a request and checks whoever signed it may make it, by section 11.1's
    /// table (decided by the verified `aza_core::access`).
    fn permit(&self, s: &Store, request: Request, req: &Req, identity: &Identity, scope: Scope) -> R<Principal> {
        let p = self.authenticate(s, req, identity, None)?;
        let who = match &p {
            Principal::Device { id, current } => {
                Who::Device { current: *current, ended: scope.ended == Some(id), holder: scope.holder == Some(id) }
            }
            Principal::Client { fp, certs } => {
                let works = |c: &&Certificate| c.check(identity).is_ok();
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
        Ok(p)
    }

    /// `permit` for requests where only the identity's own devices and the request kind matter.
    fn permit_device(&self, s: &Store, request: Request, req: &Req, id: &Hash) -> R<Hash> {
        let identity = self.identity(s, id)?;
        Ok(self.permit(s, request, req, &identity, Scope::default())?.by())
    }

    fn check_quota(&self, s: &Store, identity: &Hash, removing: u64, adding: u64) -> R<()> {
        if s.usage(identity)?.saturating_sub(removing) + adding > self.config.quota {
            return Err(Fail::TooLarge("storage limit reached".into()));
        }
        Ok(())
    }

    fn dispatch(&self, req: Req) -> R<Value> {
        let s = self.store();
        s.begin()?;
        let result = self.route(&s, &req);
        // Handlers check before they write, so a refused request keeps what it wrote (a log
        // upload keeps the changes the node may keep); only a storage failure undoes it.
        if matches!(result, Err(Fail::Internal(_))) {
            s.rollback();
        } else {
            s.commit()?;
        }
        result
    }

    /// Whether a request has a large answer. One that can't be told is one with an error for one.
    fn answers_much(&self, req: &Req) -> bool {
        let segs: Vec<&str> = req.segs.iter().map(String::as_str).collect();
        let since = req.since().unwrap_or(0);
        req.method == Method::GET && self.store().answer_size(&segs, since).is_ok_and(|n| n > LARGE as u64)
    }

    fn route(&self, s: &Store, req: &Req) -> R<Value> {
        let segs: Vec<&str> = req.segs.iter().map(String::as_str).collect();
        let to_held_log = matches!((&req.method, segs.as_slice()), (&Method::POST, ["log", id])
            if parse_hex32(id).is_some_and(|id| s.change_count(&id).is_ok_and(|n| n > 0)));
        if let Some(max) = self.config.max_total
            && matches!(req.method, Method::POST | Method::PUT)
            && !to_held_log
            && s.size()? >= max
        {
            return Err(Fail::TooLarge("this node is full".into()));
        }
        match (req.method.clone(), segs.as_slice()) {
            (Method::GET, ["log", id]) => {
                let rows = s.changes(&hex_seg(id)?)?;
                if rows.is_empty() { Err(Fail::NotFound) } else { Ok(values(rows)) }
            }
            (Method::POST, ["log", id]) => {
                let changes = req.list("change list", |c| Change::from_value(c.clone()))?;
                Ok(Value::map([("stored", self.store_changes(s, &hex_seg(id)?, changes)?.into())]))
            }
            (Method::GET, ["export", id]) => self.get_export(s, &hex_seg(id)?, req),
            (Method::POST, ["import", id]) => self.post_import(s, &hex_seg(id)?, req),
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
                Ok(Value::null())
            }
            (Method::PUT, ["registrations", id, tag]) => self.put_registration(s, &hex_seg(id)?, &hex_seg(tag)?, req),
            (Method::DELETE, ["registrations", id, tag, client]) => {
                let id = hex_seg(id)?;
                self.permit_device(s, Request::DeleteRegistration, req, &id)?;
                s.delete_registration(&id, &hex_seg(tag)?, &hex_seg(client)?)?;
                Ok(Value::null())
            }
            (Method::POST, ["keypackages", id, tag]) => self.post_key_packages(s, &hex_seg(id)?, &hex_seg(tag)?, req),
            (Method::GET, ["keypackages", id, tag]) => self.get_key_packages(s, &hex_seg(id)?, &hex_seg(tag)?),
            (Method::DELETE, ["keypackages", id, tag]) => {
                let id = hex_seg(id)?;
                self.permit_device(s, Request::DeleteKeyPackages, req, &id)?;
                s.delete_key_packages(&id, &hex_seg(tag)?)?;
                Ok(Value::null())
            }
            (Method::GET, ["profile", id]) => {
                let identity = self.identity(s, &hex_seg(id)?)?;
                Ok(Value::Array(current_profiles(s, &identity)?.iter().map(|p| p.to_value().clone()).collect()))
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
                Ok(Value::null())
            }
            (Method::GET, ["blobs", _, hash]) => Ok(Value::Bytes(s.blob(&hex_seg(hash)?)?.ok_or(Fail::NotFound)?)),
            (Method::DELETE, ["blobs", id, hash]) => {
                let id = hex_seg(id)?;
                self.permit_device(s, Request::DeleteBlob, req, &id)?;
                s.delete_blob(&id, &hex_seg(hash)?)?;
                Ok(Value::null())
            }
            (Method::POST, ["pairing"]) => {
                let keys = parsed(PairingKeys::from_value(&req.value()?))?;
                let id = aza::node::hex(&crypto::random::<16>());
                s.add_pairing(&id, &keys.to_value().to_bytes(), now(), now() + 600)?;
                Ok(Value::map([("url", format!("{}/aza/v1/pairing/{id}", self.config.url).into())]))
            }
            (Method::GET, ["pairing", pid]) => {
                let (keys, _) = s.pairing(pid, now())?.ok_or(Fail::NotFound)?;
                Value::from_bytes(&keys).ok_or_else(|| Fail::Internal("stored pairing keys".into()))
            }
            (Method::PUT, ["pairing", pid, "reply"]) => {
                let v = req.value()?;
                v.get("sealed").and_then(Value::as_bytes).ok_or_else(|| bad("pairing reply"))?;
                s.pairing(pid, now())?.ok_or(Fail::NotFound)?;
                if s.set_pairing_reply(pid, &v.to_bytes())? == 0 {
                    return Err(Fail::Conflict("this pairing already has a reply".into()));
                }
                Ok(Value::null())
            }
            (Method::GET, ["pairing", pid, "reply"]) => {
                let (_, reply) = s.pairing(pid, now())?.ok_or(Fail::NotFound)?;
                Value::from_bytes(&reply.ok_or(Fail::NotFound)?)
                    .ok_or_else(|| Fail::Internal("stored pairing reply".into()))
            }
            (Method::PUT, ["tags", id, tag]) => {
                let (id, tag) = (hex_seg(id)?, hex_seg(tag)?);
                let device = self.permit_device(s, Request::PutTag, req, &id)?;
                let v = req.value()?;
                let app = v.get("app").and_then(Value::as_text).filter(|a| aza::certificate::is_app_id(a));
                let current = v.get("current").and_then(Value::as_bool);
                let (Some(app), Some(current)) = (app, current) else { return Err(bad("tag binding")) };
                s.put_tag(&id, &tag, app, current, &device)?;
                Ok(Value::null())
            }
            _ => Err(Fail::NotFound),
        }
    }

    // Change logs.

    /// Keeps the uploaded changes with valid signatures; a new identity's work must meet the
    /// admission price.
    fn store_changes(&self, s: &Store, id: &Hash, uploaded: Vec<Change>) -> R<u64> {
        // Changes it has already are answered without reading the log.
        if s.change_count(id)? > 0 && uploaded.iter().all(|c| s.has_change(id, &c.hash()).unwrap_or(false)) {
            return Ok(0);
        }
        if uploaded.iter().any(|c| c.to_bytes().len() > MAX_CHANGE + 34 * c.prev.len()) {
            return Err(Fail::TooLarge("a change is too large".into()));
        }
        let existing = changes_or_none(self.identity(s, id))?;
        let min = if existing.is_empty() { self.config.min_work } else { aza::work::MIN_WORK };
        let held: HashSet<Hash> = existing.iter().map(Change::hash).collect();
        let mut all = existing;
        all.extend(uploaded.iter().cloned());
        let log = Identity::read_with_work(*id, all, min)
            .map_err(|_| forbidden("no valid genesis change, or too little work"))?;
        let mut fresh = HashSet::new();
        for c in &uploaded {
            if held.contains(&c.hash()) || log.change(&c.hash()).is_none() {
                continue;
            }
            let key = match c.own_signer() {
                Some(k) => Some(k.to_vec()),
                None => c.by.and_then(|b| log.device_key_any(&b).map(<[u8]>::to_vec)),
            };
            if key.is_some_and(|k| c.verify_with(&k)) {
                fresh.insert(c.hash());
            }
        }
        // The node limits a log only as section 11 allows: per signing device.
        let kept: HashSet<Hash> = log.admit(&held, &fresh).into_iter().collect();
        // The copy the reading keeps, whose signature is valid.
        for c in log.changes().iter().filter(|c| kept.contains(&c.hash())) {
            s.add_change(id, &c.hash(), &c.to_bytes())?;
        }
        if kept.len() < fresh.len() {
            return Err(Fail::TooLarge("the node keeps no more of these changes (section 11)".into()));
        }
        Ok(kept.len() as u64)
    }

    fn get_export(&self, s: &Store, id: &Hash, req: &Req) -> R<Value> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::GetExport, req, &identity, Scope::default())?;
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
        Ok(export.to_value())
    }

    /// Stores an export from another node. Permission is judged with the log inside it; sync
    /// data, blobs, tag bindings, registrations, inbox items and key packages are kept as they
    /// were, without the usual version and client checks.
    fn post_import(&self, s: &Store, id: &Hash, req: &Req) -> R<Value> {
        let export = parsed(Export::from_value(&req.value()?))?;
        let mut all = changes_or_none(self.identity(s, id))?;
        all.extend(export.log.iter().cloned());
        let log = Identity::read_with_work(*id, all, self.config.min_work)?;
        self.permit(s, Request::PostImport, req, &log, Scope::default())?;
        self.store_changes(s, id, export.log.clone())?;
        let log = self.identity(s, id)?;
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
        for e in export.envelopes.iter().filter(|e| e.signature_valid(&log)) {
            s.add_envelope(id, &e.holder, &e.to_value().to_bytes())?;
        }
        for c in export.certificates.iter().filter(|c| c.signed_by_device_key(&log)) {
            s.add_certificate(id, &c.client_fp(), &c.to_bytes())?;
        }
        for p in export.profiles.iter().filter(|p| p.signature_valid(&log)) {
            s.put_profile(id, &p.by, &p.to_value().to_bytes())?;
        }
        for r in export.records.iter().filter(|r| r.authentic(&log)) {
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
        Ok(Value::null())
    }

    fn put_sync(&self, s: &Store, id: &Hash, app: &str, name: &str, req: &Req) -> R<Value> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::PutSync, req, &identity, Scope { app: Some((app, WRITE)), ..Default::default() })?;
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
        s.put_sync(id, app, &name, item.version, &item.secret, &data)?;
        Ok(Value::null())
    }

    fn post_certificate(&self, s: &Store, id: &Hash, req: &Req) -> R<Value> {
        let identity = self.identity(s, id)?;
        let cert = parsed(Certificate::from_value(req.value()?))?;
        self.authenticate(s, req, &identity, Some(&cert.client))?;
        cert.check(&identity)?;
        let data = cert.to_bytes();
        self.check_quota(s, id, 0, data.len() as u64)?;
        s.add_certificate(id, &cert.client_fp(), &data)?;
        Ok(Value::null())
    }

    fn post_envelopes(&self, s: &Store, id: &Hash, req: &Req) -> R<Value> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::PostEnvelopes, req, &identity, Scope::default())?;
        let envs = req.list("envelope list", |e| Envelope::from_value(e.clone()))?;
        let valid: Vec<&Envelope> = envs.iter().filter(|e| e.signature_valid(&identity)).collect();
        self.check_quota(s, id, 0, valid.iter().map(|e| size(e.to_value())).sum())?;
        for e in valid {
            s.add_envelope(id, &e.holder, &e.to_value().to_bytes())?;
        }
        Ok(Value::null())
    }

    fn put_record(&self, s: &Store, id: &Hash, app: &str, name: &str, req: &Req) -> R<Value> {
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
        Ok(Value::null())
    }

    /// A device that signed itself out attaches its sign-out's proofs after it stopped being
    /// current, so the device that signed the endorsing change may do so. The proof checks itself
    /// against the change's root either way.
    fn put_endorsed(&self, s: &Store, id: &Hash, app: &str, name: &str, version: u64, req: &Req) -> R<Value> {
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
        Ok(Value::null())
    }

    // Inboxes.

    fn post_inbox(&self, s: &Store, id: &Hash, inbox: &str, req: &Req) -> R<Value> {
        let identity = self.identity(s, id)?;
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
        Ok(Value::null())
    }

    /// Checks the holder of an inbox may read or delete in it.
    fn permit_inbox(&self, s: &Store, request: Request, req: &Req, id: &Hash, inbox: &str, holder: &Hash) -> R<Inbox> {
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

    fn put_registration(&self, s: &Store, id: &Hash, tag: &Hash, req: &Req) -> R<Value> {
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
        Ok(Value::null())
    }

    fn post_key_packages(&self, s: &Store, id: &Hash, tag: &Hash, req: &Req) -> R<Value> {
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
        Ok(Value::null())
    }

    fn get_key_packages(&self, s: &Store, id: &Hash, tag: &Hash) -> R<Value> {
        let identity = self.identity(s, id)?;
        let Some((app, _)) = tag_state(s, &identity, tag)? else { return Ok(Value::Array(Vec::new())) };
        let mut out = Vec::new();
        for (client, _) in s.registrations(id, tag)? {
            if registered(s, &identity, tag, &app, &client)?.is_some()
                && let Some(k) = s.take_key_package(id, tag, &client)?
            {
                out.extend(Value::from_bytes(&k));
            }
        }
        Ok(Value::Array(out))
    }

    fn put_profile(&self, s: &Store, id: &Hash, req: &Req) -> R<Value> {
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
        Ok(Value::null())
    }
}

/// Tag bindings that count: those made by a device that is still current.
fn live_bindings(s: &Store, identity: &Identity) -> R<Vec<Binding>> {
    Ok(s.tags(&identity.id)?.into_iter().filter(|b| identity.is_current(&b.by)).collect())
}

/// The app a tag is bound to, and whether it is that app's current tag.
fn tag_state(s: &Store, identity: &Identity, tag: &Hash) -> R<Option<(String, bool)>> {
    let live = live_bindings(s, identity)?;
    let Some(b) = live.iter().find(|b| b.tag == *tag) else { return Ok(None) };
    let current = live.iter().filter(|x| x.app == b.app && x.current).max_by_key(|x| x.seq).map(|x| x.tag);
    Ok(Some((b.app.clone(), current == Some(*tag))))
}

/// The certificate of a client registered under a tag, if it still passes checks for the app the
/// tag is bound to.
fn registered(s: &Store, identity: &Identity, tag: &Hash, app: &str, client: &Hash) -> R<Option<Certificate>> {
    Ok(s.registrations(&identity.id, tag)?
        .into_iter()
        .filter(|(c, _)| c == client)
        .filter_map(|(_, d)| Certificate::from_bytes(&d).ok())
        .find(|c| c.app == app && c.has(RECEIVE) && c.check(identity).is_ok()))
}

/// The newest profile record from each current device; records from devices no longer current
/// are dropped.
fn current_profiles(s: &Store, identity: &Identity) -> R<Vec<Profile>> {
    let mut out = Vec::new();
    for (device, data) in s.profiles(&identity.id)? {
        match Value::from_bytes(&data).and_then(|v| Profile::from_value(v).ok()) {
            Some(p) if identity.is_current(&device) && p.signature_valid(identity) => out.push(p),
            _ => s.delete_profile(&identity.id, &device)?,
        }
    }
    Ok(out)
}

fn encode(result: R<Value>) -> (StatusCode, Vec<u8>) {
    let (status, body) = match result {
        Ok(v) => (StatusCode::OK, v.to_bytes()),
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
            };
            (status, error_body(&msg))
        }
    };
    (status, body)
}

fn respond(result: R<Value>) -> Response {
    let (status, body) = encode(result);
    (status, [("content-type", "application/cbor")], body).into_response()
}

/// For a request let go to make room for others.
fn busy() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, [("content-type", "application/cbor")], error_body("busy: try again"))
        .into_response()
}

async fn handle(State(node): State<Arc<Node>>, request: HttpRequest) -> Response {
    let (method, uri, headers) = (request.method().clone(), request.uri().clone(), request.headers().clone());
    let mut share = node.room.share();
    let mut blocks = match room::read(request.into_body(), &share).await {
        Ok(blocks) => blocks,
        Err(room::Unread::TooLarge) => {
            return (StatusCode::PAYLOAD_TOO_LARGE, "Failed to buffer the request body: length limit exceeded")
                .into_response();
        }
        Err(room::Unread::Gone) => return busy(),
    };
    let Some(rest) = uri.path().strip_prefix(aza::node::API) else { return respond(Err(Fail::NotFound)) };
    let mut req = Req {
        method,
        segs: rest.split('/').map(str::to_string).collect(),
        path: uri.path_and_query().map_or_else(|| uri.path().to_string(), |p| p.as_str().to_string()),
        query: uri
            .query()
            .unwrap_or("")
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        auth: headers.get("aza-auth").and_then(|h| h.to_str().ok()).map(str::to_string),
        body: Bytes::new(),
    };
    let mut large = blocks.iter().map(Vec::len).sum::<usize>() > LARGE;
    loop {
        let turns = if large { &node.large } else { &node.small };
        let turn = tokio::select! {
            turn = turns.clone().acquire_owned() => turn,
            () = share.gone() => return busy(),
        };
        let at = node.clone();
        let worked = tokio::task::spawn_blocking(move || {
            // Until this is done, whether or not anyone still waits for it.
            let _turn = turn;
            if !large && at.answers_much(&req) {
                return Err(Box::new((req, blocks, share)));
            }
            let (mut req, mut blocks) = (req, blocks);
            // One copy, and only now that it is this request's turn.
            req.body = if blocks.len() == 1 { blocks.remove(0) } else { blocks.concat() }.into();
            drop(blocks);
            let answer = encode(at.dispatch(req));
            drop(share);
            Ok(answer)
        });
        let (status, bytes) = match worked.await {
            Ok(Err(back)) => {
                (req, blocks, share) = *back;
                large = true;
                continue;
            }
            Ok(Ok(answer)) => answer,
            Err(e) => encode(Err(Fail::Internal(e.to_string()))),
        };
        let headers = [("content-type", "application/cbor".to_string()), ("content-length", bytes.len().to_string())];
        return (status, headers, room::answer(bytes, &node.room)).into_response();
    }
}

/// For health checks: 200 while the database answers, 503 otherwise.
async fn healthz(State(node): State<Arc<Node>>) -> StatusCode {
    match tokio::task::spawn_blocking(move || node.store().ping()).await {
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
    let node = Node::new(config).map_err(std::io::Error::other)?;
    axum::serve(listener, router(node)).await
}
