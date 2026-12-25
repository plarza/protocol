//! Moving an identity to another node (section 11): everything a node holds for it but its change
//! log and chunks, as one list of [`Row`]s in the order they are to be stored.
//!
//! No position, count of what follows or claim about what is whole comes along: the new home gives
//! everything positions of its own. So all a hostile old home can do is leave something out.
use crate::Value;
use crate::certificate::{Certificate, is_app_id};
use crate::change::Change;
use crate::crypto::{Hash, sha256};
use crate::data::{Envelope, SyncItem};
use crate::error::{Error, Result};
use crate::identity::Identity;
use crate::journal::{Batch, Sealed};
use crate::message::{InboxItem, KeyPackage};
use crate::node::{Inbox, TagBinding};
use crate::profile::Profile;
use crate::record::Record;

/// The most bytes of rows in one part, unless a single row is larger.
pub const MAX_ROWS: usize = 1 << 23;

/// One thing a node holds.
#[derive(Clone, Debug)]
pub enum Row {
    Certificate(Certificate),
    Envelope(Envelope),
    Profile(Profile),
    Record(Record),
    Blob(Vec<u8>),
    Tag(TagBinding),
    Registration(Hash, Certificate),
    Inbox(Inbox, InboxItem),
    /// A tag, a client's fingerprint and its key package.
    KeyPackage(Hash, Hash, KeyPackage),
    /// An app's items, batches and snapshots come in the order they were stored, then its writers.
    Item(SyncItem),
    Batch(String, Batch),
    /// `replaces` says that nothing before it in this app's journal is needed any more.
    Snapshot(String, Sealed, bool),
    /// A client's last batch: its count and its ID.
    Writer(String, Hash, u64, Hash),
    /// The latest time of a batch the node took, in milliseconds.
    Latest(String, u64),
}

impl Row {
    /// The app whose journal it belongs in.
    pub fn app(&self) -> Option<&str> {
        match self {
            Row::Item(i) => Some(&i.app),
            Row::Batch(app, _) | Row::Snapshot(app, ..) | Row::Writer(app, ..) | Row::Latest(app, _) => Some(app),
            _ => None,
        }
    }

    pub fn to_value(&self) -> Value {
        let row = |kind: &'static str, v: Value| Value::map([(kind, v)]);
        let of = |kind: &'static str, app: &str, v: Value| Value::map([("app", app.into()), (kind, v)]);
        match self {
            Row::Certificate(c) => row("certificate", c.to_value().clone()),
            Row::Envelope(e) => row("envelope", e.to_value().clone()),
            Row::Profile(p) => row("profile", p.to_value().clone()),
            Row::Record(r) => row("record", r.to_value().clone()),
            Row::Blob(b) => row("blob", b.clone().into()),
            Row::Tag(t) => row("tag", t.to_value()),
            Row::Registration(tag, c) => Value::map([("under", (*tag).into()), ("registration", c.to_value().clone())]),
            Row::Inbox(inbox, item) => {
                Value::map([("box", inbox.segment().as_str().into()), ("inbox", item.to_value())])
            }
            Row::KeyPackage(tag, client, k) => {
                Value::map([("under", (*tag).into()), ("client", (*client).into()), ("keypackage", k.to_value())])
            }
            Row::Item(i) => row("item", i.to_value()),
            Row::Batch(app, b) => of("batch", app, b.to_value()),
            Row::Snapshot(app, s, replaces) => {
                Value::map([("app", app.as_str().into()), ("snapshot", s.to_value()), ("replaces", (*replaces).into())])
            }
            Row::Writer(app, writer, n, id) => {
                let at = Value::map([("writer", (*writer).into()), ("n", (*n).into()), ("id", (*id).into())]);
                of("writer", app, at)
            }
            Row::Latest(app, time) => of("latest", app, (*time).into()),
        }
    }

    pub fn from_value(v: &Value) -> Result<Row> {
        let bad = || Error::Malformed("row");
        let hash = |key: &str| v.get(key).and_then(Value::as_hash).ok_or_else(bad);
        let app = || {
            let app = v.get("app").and_then(Value::as_text).filter(|a| is_app_id(a));
            app.map(str::to_string).ok_or_else(bad)
        };
        let whole = |key: &str| v.get(key).cloned();
        Ok(if let Some(c) = whole("certificate") {
            Row::Certificate(Certificate::from_value(c)?)
        } else if let Some(e) = whole("envelope") {
            Row::Envelope(Envelope::from_value(e)?)
        } else if let Some(p) = whole("profile") {
            Row::Profile(Profile::from_value(p)?)
        } else if let Some(r) = whole("record") {
            Row::Record(Record::from_value(r)?)
        } else if let Some(b) = v.get("blob") {
            Row::Blob(b.as_bytes().ok_or_else(bad)?.to_vec())
        } else if let Some(t) = v.get("tag") {
            Row::Tag(TagBinding::from_value(t)?)
        } else if let Some(c) = whole("registration") {
            Row::Registration(hash("under")?, Certificate::from_value(c)?)
        } else if let Some(i) = v.get("inbox") {
            let inbox = v.get("box").and_then(Value::as_text).and_then(Inbox::parse).ok_or_else(bad)?;
            Row::Inbox(inbox, InboxItem::from_value(i)?)
        } else if let Some(k) = v.get("keypackage") {
            Row::KeyPackage(hash("under")?, hash("client")?, KeyPackage::from_value(k)?)
        } else if let Some(i) = v.get("item") {
            Row::Item(SyncItem::from_value(i)?)
        } else if let Some(b) = v.get("batch") {
            Row::Batch(app()?, Batch::from_value(b)?)
        } else if let Some(s) = v.get("snapshot") {
            let replaces = v.get("replaces").and_then(Value::as_bool).ok_or_else(bad)?;
            Row::Snapshot(app()?, Sealed::from_value(s)?, replaces)
        } else if let Some(w) = v.get("writer") {
            let at = |key: &str| w.get(key).and_then(Value::as_hash).ok_or_else(bad);
            Row::Writer(app()?, at("writer")?, w.get("n").and_then(Value::as_u64).ok_or_else(bad)?, at("id")?)
        } else {
            Row::Latest(app()?, v.get("latest").and_then(Value::as_u64).ok_or_else(bad)?)
        })
    }

    /// Whether a node takes it: it is the identity's, signed where that counts, sealed under a data
    /// secret the log announces, and every number in it is one a real account could come to. The
    /// device leaves out what isn't, so that one bad row stops nothing.
    pub fn sound(&self, log: &Identity, now: u64) -> bool {
        const MOST: u64 = 1 << 53;
        let announced = |secret: &Hash| log.secret_check(secret).is_some();
        match self {
            Row::Certificate(c) => c.identity == log.id && c.signed_by_device_key(log),
            Row::Envelope(e) => e.signature_valid(log),
            Row::Profile(p) => p.identity == log.id && p.signature_valid(log),
            Row::Record(r) => r.identity == log.id && r.version <= MOST && r.authentic(log),
            Row::Registration(_, c) => c.identity == log.id && c.signed_by_device_key(log),
            Row::Blob(_) | Row::Tag(_) | Row::Inbox(..) | Row::KeyPackage(..) => true,
            Row::Item(i) => i.identity == log.id && is_app_id(&i.app) && i.version <= MOST && announced(&i.secret),
            Row::Batch(_, b) => b.n <= MOST && announced(&b.secret),
            Row::Snapshot(_, s, _) => announced(&s.secret),
            Row::Writer(_, _, n, _) => *n <= MOST,
            // A little ahead is what a journal takes from its clients' clocks.
            Row::Latest(_, time) => *time <= now.saturating_add(crate::journal::STAMP_SKEW),
        }
    }
}

/// `GET departures/{identity}`: what there is to move.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Departure {
    /// The bytes that count toward the account's storage, inbox items included.
    pub size: u64,
    /// The newest position the node gave out.
    pub counter: u64,
    /// The apps with items, a journal or files.
    pub apps: Vec<String>,
}

impl Departure {
    pub fn to_value(&self) -> Value {
        let apps = self.apps.iter().map(|a| a.as_str().into()).collect();
        Value::map([("size", self.size.into()), ("counter", self.counter.into()), ("apps", Value::Array(apps))])
    }

    pub fn from_value(v: &Value) -> Result<Departure> {
        let bad = || Error::Malformed("departure");
        let int = |key: &str| v.get(key).and_then(Value::as_u64).ok_or_else(bad);
        let app = |a: &Value| a.as_text().filter(|a| is_app_id(a)).map(str::to_string).ok_or_else(bad);
        let apps = v.get("apps").and_then(Value::as_array).ok_or_else(bad)?;
        Ok(Departure {
            size: int("size")?,
            counter: int("counter")?,
            apps: apps.iter().map(app).collect::<Result<_>>()?,
        })
    }
}

/// `GET departures/{identity}/{after}`: the rows after a place in the list, and the place after
/// them unless these are the last.
pub struct Leaving {
    pub rows: Vec<Value>,
    pub next: Option<String>,
}

impl Leaving {
    pub fn from_value(v: &Value) -> Result<Leaving> {
        let bad = || Error::Malformed("departure");
        Ok(Leaving {
            rows: v.get("rows").and_then(Value::as_array).ok_or_else(bad)?.to_vec(),
            next: v.get("next").map(|n| n.as_text().map(str::to_string).ok_or_else(bad)).transpose()?,
        })
    }
}

/// `POST arrivals/{identity}`: announces a move to this node, under a random ID. A later one takes
/// its place, and nothing of the earlier one is kept.
#[derive(Clone, Debug)]
pub struct Arrival {
    pub id: Hash,
    pub size: u64,
    pub counter: u64,
    /// The change log, without the `set-home` that ends the move.
    pub log: Vec<Change>,
    /// That change's hash, once it is signed.
    pub home: Option<Hash>,
}

impl Arrival {
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            ("id", self.id.into()),
            ("size", self.size.into()),
            ("counter", self.counter.into()),
            ("log", Value::Array(self.log.iter().map(|c| c.to_value().clone()).collect())),
        ];
        m.extend(self.home.map(|h| ("home", h.into())));
        Value::map(m)
    }

    pub fn from_value(v: &Value) -> Result<Arrival> {
        let bad = || Error::Malformed("arrival");
        let int = |key: &str| v.get(key).and_then(Value::as_u64).ok_or_else(bad);
        let log = v.get("log").and_then(Value::as_array).ok_or_else(bad)?;
        Ok(Arrival {
            id: v.get("id").and_then(Value::as_hash).ok_or_else(bad)?,
            size: int("size")?,
            counter: int("counter")?,
            log: log.iter().map(|c| Change::from_value(c.clone())).collect::<Result<_>>()?,
            home: v.get("home").map(|h| h.as_hash().ok_or_else(bad)).transpose()?,
        })
    }
}

/// `POST arrivals/{identity}/{id}`: everything was sent. The node puts all of it in place at once,
/// if it has exactly these parts, and is the home from then on.
#[derive(Clone, Debug)]
pub struct Settle {
    pub parts: u64,
    /// `digest` of the parts.
    pub digest: Hash,
    /// The home before is gone, and nothing could be sent: what this node holds stays.
    pub without: bool,
    /// The changes the node lacks, the `set-home` among them.
    pub log: Vec<Change>,
}

impl Settle {
    pub fn to_value(&self) -> Value {
        Value::map([
            ("parts", self.parts.into()),
            ("digest", self.digest.into()),
            ("without", self.without.into()),
            ("log", Value::Array(self.log.iter().map(|c| c.to_value().clone()).collect())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Settle> {
        let bad = || Error::Malformed("arrival");
        let log = v.get("log").and_then(Value::as_array).ok_or_else(bad)?;
        Ok(Settle {
            parts: v.get("parts").and_then(Value::as_u64).ok_or_else(bad)?,
            digest: v.get("digest").and_then(Value::as_hash).ok_or_else(bad)?,
            without: v.get("without").and_then(Value::as_bool).ok_or_else(bad)?,
            log: log.iter().map(|c| Change::from_value(c.clone())).collect::<Result<_>>()?,
        })
    }
}

/// A digest of parts, from each one's hash in order.
pub fn digest(parts: &[Hash]) -> Hash {
    sha256(&parts.concat())
}
