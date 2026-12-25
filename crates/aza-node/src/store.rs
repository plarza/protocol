//! SQLite storage for everything a node holds but chunks, whose bytes are files (`chunks.rs`).
//!
//! One connection writes, a transaction at a time; a few others read, each seeing the database as
//! one transaction left it, without waiting for the writer.
use aza::aza_core::journal::Era;
use aza::crypto::Hash;
use rusqlite::types::FromSql;
use rusqlite::{Connection, OptionalExtension, Params, Row, params};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

/// Connections that only read.
pub const READERS: usize = 4;

pub struct Store {
    writer: Mutex<Db>,
    readers: Vec<Mutex<Db>>,
    /// Where the files beside the database go.
    pub files: PathBuf,
    /// Set when the store was made for this process only.
    temporary: Option<PathBuf>,
}

/// A connection inside a transaction, and what is to happen once it commits.
pub struct Db {
    db: Connection,
    pub after: RefCell<After>,
    /// Whether a long change log may be read now, in this turn.
    pub long: Cell<bool>,
    /// One that was read before this transaction.
    pub(crate) brought: RefCell<Option<Arc<crate::Held>>>,
    /// The run (`aza_core::journal::Era`) this process gives out each identity's positions under.
    runs: RefCell<HashMap<Hash, [u8; 16]>>,
}

/// What follows a commit.
#[derive(Default)]
pub struct After {
    /// Journals that reached a new position.
    pub news: Vec<(Hash, String, u64)>,
    /// Identities whose change log grew.
    pub logs: Vec<Hash>,
    /// Files nothing refers to any more.
    pub unused: Vec<PathBuf>,
}

// `IF NOT EXISTS` throughout, so opening an existing database adds what it lacks.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, identity BLOB NOT NULL, hash BLOB NOT NULL, data BLOB NOT NULL, UNIQUE(identity, hash));
CREATE TABLE IF NOT EXISTS counters (identity BLOB PRIMARY KEY, counter INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sync (identity BLOB NOT NULL, app TEXT NOT NULL, name TEXT NOT NULL, version INTEGER NOT NULL, secret BLOB NOT NULL, data BLOB NOT NULL, counter INTEGER NOT NULL, PRIMARY KEY(identity, app, name));
CREATE TABLE IF NOT EXISTS certificates (seq INTEGER PRIMARY KEY AUTOINCREMENT, identity BLOB NOT NULL, client BLOB NOT NULL, data BLOB NOT NULL, UNIQUE(identity, data));
CREATE TABLE IF NOT EXISTS envelopes (seq INTEGER PRIMARY KEY AUTOINCREMENT, identity BLOB NOT NULL, holder BLOB NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS records (identity BLOB NOT NULL, app TEXT NOT NULL, name TEXT NOT NULL, version INTEGER NOT NULL, data BLOB NOT NULL, counter INTEGER NOT NULL, PRIMARY KEY(identity, app, name, version));
CREATE TABLE IF NOT EXISTS inbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, identity BLOB NOT NULL, box TEXT NOT NULL, holder BLOB NOT NULL, hash BLOB NOT NULL, data BLOB NOT NULL, counter INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS registrations (identity BLOB NOT NULL, tag BLOB NOT NULL, client BLOB NOT NULL, data BLOB NOT NULL, PRIMARY KEY(identity, tag, client));
CREATE TABLE IF NOT EXISTS keypackages (seq INTEGER PRIMARY KEY AUTOINCREMENT, identity BLOB NOT NULL, tag BLOB NOT NULL, client BLOB NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS profiles (identity BLOB NOT NULL, device BLOB NOT NULL, data BLOB NOT NULL, PRIMARY KEY(identity, device));
CREATE TABLE IF NOT EXISTS blobs (identity BLOB NOT NULL, hash BLOB NOT NULL, data BLOB NOT NULL, PRIMARY KEY(identity, hash));
CREATE TABLE IF NOT EXISTS tags (seq INTEGER PRIMARY KEY AUTOINCREMENT, identity BLOB NOT NULL, tag BLOB NOT NULL, app TEXT NOT NULL, current INTEGER NOT NULL, by BLOB NOT NULL, UNIQUE(identity, tag));
CREATE TABLE IF NOT EXISTS pairing (id TEXT PRIMARY KEY, keys BLOB NOT NULL, reply BLOB, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS nonces (nonce BLOB PRIMARY KEY, expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sync_by_counter ON sync (identity, app, counter);
CREATE INDEX IF NOT EXISTS certificates_by_client ON certificates (identity, client);
CREATE INDEX IF NOT EXISTS envelopes_by_holder ON envelopes (identity, holder);
CREATE INDEX IF NOT EXISTS records_by_counter ON records (identity, app, counter);
CREATE INDEX IF NOT EXISTS inbox_by_holder ON inbox (identity, box, holder, counter);
CREATE INDEX IF NOT EXISTS keypackages_by_client ON keypackages (identity, tag, client);
CREATE INDEX IF NOT EXISTS blobs_by_hash ON blobs (hash);
CREATE INDEX IF NOT EXISTS nonces_by_expiry ON nonces (expires);
CREATE INDEX IF NOT EXISTS pairing_by_expiry ON pairing (expires);
CREATE TABLE IF NOT EXISTS journals (id INTEGER PRIMARY KEY, identity BLOB NOT NULL, app TEXT NOT NULL, head INTEGER NOT NULL DEFAULT 0, newest INTEGER NOT NULL DEFAULT 0, dropped INTEGER NOT NULL DEFAULT 0, latest INTEGER NOT NULL DEFAULT 0, batches INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, UNIQUE(identity, app));
CREATE TABLE IF NOT EXISTS runs (identity BLOB NOT NULL, first INTEGER NOT NULL, epoch BLOB NOT NULL, PRIMARY KEY(identity, first)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS batches (journal INTEGER NOT NULL, seq INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY(journal, seq));
CREATE TABLE IF NOT EXISTS writers (journal INTEGER NOT NULL, writer BLOB NOT NULL, n INTEGER NOT NULL, id BLOB NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(journal, writer)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS snapshots (journal INTEGER NOT NULL, upto INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY(journal, upto));
CREATE TABLE IF NOT EXISTS snapshot_chunks (journal INTEGER NOT NULL, name BLOB NOT NULL, upto INTEGER NOT NULL, PRIMARY KEY(journal, name, upto)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS chunks (journal INTEGER NOT NULL, name BLOB NOT NULL, size INTEGER NOT NULL, file INTEGER NOT NULL, made INTEGER NOT NULL, checked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(journal, name)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS chunks_by_age ON chunks (made) WHERE file != 1;
CREATE TABLE IF NOT EXISTS arrivals (identity BLOB PRIMARY KEY, id BLOB NOT NULL, counter INTEGER NOT NULL, made INTEGER NOT NULL, home BLOB, known INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS parts (identity BLOB NOT NULL, n INTEGER NOT NULL, hash BLOB NOT NULL, data BLOB NOT NULL, PRIMARY KEY(identity, n));
CREATE TABLE IF NOT EXISTS facts (name TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS usage (identity BLOB PRIMARY KEY, data INTEGER NOT NULL, parts INTEGER NOT NULL, files INTEGER NOT NULL) WITHOUT ROWID;
";

/// A journal's row: what the node holds of one app's data for one identity.
#[derive(Clone, Debug, Default)]
pub struct JournalRow {
    pub id: i64,
    /// The newest position, items (section 9) included.
    pub head: u64,
    pub newest: u64,
    pub dropped: u64,
    /// The latest time of a batch taken, in milliseconds.
    pub latest: u64,
    /// What was stored since the newest snapshot.
    pub batches: u64,
    pub bytes: u64,
}

/// A client's newest batch in a journal.
#[derive(Clone, Copy, Debug)]
pub struct WriterRow {
    pub n: u64,
    pub id: Hash,
    pub seq: u64,
}

/// What counts toward an identity's quota: everything but the change log and inbox items.
const QUOTA_TABLES: [&str; 8] =
    ["sync", "certificates", "envelopes", "records", "registrations", "keypackages", "profiles", "blobs"];

/// What a chunk is kept for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A snapshot, or nothing yet.
    Part = 0,
    File = 1,
    /// A file until it was dropped. It counts as one for as long as it is on the disk.
    Dropped = 2,
}

/// A chunk's row.
#[derive(Clone, Copy, Debug)]
pub struct ChunkRow {
    pub name: Hash,
    pub size: u64,
    pub kind: Kind,
}

/// Bytes held.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub data: u64,
    pub parts: u64,
    pub files: u64,
}

/// A move to this node that hasn't ended.
#[derive(Clone, Debug)]
pub struct ArrivalRow {
    /// The random ID of the device's attempt, or nothing's once its parts were dropped.
    pub id: Hash,
    /// The newest position the old home gave out.
    pub counter: u64,
    /// The `set-home` that starts it, if it was signed already.
    pub home: Option<Hash>,
    /// How far the change log went when it began.
    pub known: i64,
}

/// The tables whose rows move as they are, in the order they are stored: what each is called in a
/// `Row`, and for a list the column to go by and the columns beside the row's own bytes.
pub struct Moved {
    table: &'static str,
    row: &'static str,
    order: &'static str,
    beside: &'static [(&'static str, &'static str)],
}

const fn moved(table: &'static str, row: &'static str) -> Moved {
    Moved { table, row, order: "rowid", beside: &[] }
}

pub const MOVED: [Moved; 9] = [
    moved("certificates", "certificate"),
    moved("envelopes", "envelope"),
    moved("profiles", "profile"),
    Moved { order: "counter", ..moved("records", "record") },
    moved("blobs", "blob"),
    moved("tags", "tag"),
    Moved { beside: &[("tag", "under")], ..moved("registrations", "registration") },
    Moved { order: "counter", beside: &[("box", "box")], ..moved("inbox", "inbox") },
    Moved { beside: &[("tag", "under"), ("client", "client")], ..moved("keypackages", "keypackage") },
];

/// A stored tag binding.
#[derive(Clone, Debug)]
pub struct Binding {
    pub seq: i64,
    pub tag: Hash,
    pub app: String,
    pub current: bool,
    pub by: Hash,
}

/// A pairing's stored keys and, once there is one, the reply.
pub type Pairing = (Vec<u8>, Option<Vec<u8>>);

fn h(v: Vec<u8>) -> Hash {
    v.try_into().unwrap_or([0; 32])
}

type Q<T> = rusqlite::Result<T>;

fn chunk_row(r: &Row) -> Q<ChunkRow> {
    let kind = match r.get::<_, i64>(2)? {
        0 => Kind::Part,
        1 => Kind::File,
        _ => Kind::Dropped,
    };
    Ok(ChunkRow { name: r.get(0)?, size: r.get::<_, i64>(1)? as u64, kind })
}

/// Triggers that keep `usage` right whatever writes a table, `size` being a row's bytes and
/// `owner` its identity.
fn usage_triggers(table: &str, column: &str, size: &str, owner: &str) -> String {
    let (new, old) = (size.replace('$', "NEW"), size.replace('$', "OLD"));
    let (to, from) = (owner.replace('$', "NEW"), owner.replace('$', "OLD"));
    format!(
        "CREATE TRIGGER IF NOT EXISTS usage_{table}_added AFTER INSERT ON {table} BEGIN
           UPDATE usage SET {column} = {column} + {new} WHERE identity = {to}; END;
         CREATE TRIGGER IF NOT EXISTS usage_{table}_removed AFTER DELETE ON {table} BEGIN
           UPDATE usage SET {column} = {column} - {old} WHERE identity = {from}; END;
         CREATE TRIGGER IF NOT EXISTS usage_{table}_changed AFTER UPDATE ON {table} BEGIN
           UPDATE usage SET {column} = {column} + {new} - {old} WHERE identity = {to}; END;"
    )
}

/// Once an app has a journal, no version of the node takes an item for it unless it is this one and
/// says so: an older one, run again after this one, would take an old app's edit, which then loses
/// to whatever the journal says of the same thing.
const NO_ITEMS: &str = "BEGIN
    SELECT RAISE(ABORT, 'updated on another device: update this one') WHERE NOT EXISTS (SELECT 1 FROM facts WHERE name = 'items')
      AND EXISTS (SELECT 1 FROM journals j WHERE j.identity = NEW.identity AND j.app = NEW.app
        AND (j.newest > 0 OR EXISTS (SELECT 1 FROM writers w WHERE w.journal = j.id)));
  END;";

/// The owner of a row of a journal's table.
const JOURNAL_OWNER: &str = "(SELECT identity FROM journals WHERE id = $.journal)";

impl Store {
    pub fn open(path: Option<&str>) -> Result<Store, String> {
        let temporary = path.is_none().then(|| {
            let name = format!("aza-node-{}", aza::node::hex(&aza::crypto::random::<16>()));
            std::env::temp_dir().join(name)
        });
        if let Some(dir) = &temporary {
            std::fs::create_dir(dir).map_err(|e| e.to_string())?;
        }
        let db = match (path, &temporary) {
            (Some(p), _) => PathBuf::from(p),
            (None, dir) => dir.as_ref().expect("made above").join("node.db"),
        };
        let mut files = db.clone().into_os_string();
        files.push(".chunks");
        let open = || -> Q<(Db, Vec<Mutex<Db>>)> {
            let writer = Db::open(&db)?;
            writer.prepare()?;
            let readers = (0..READERS).map(|_| {
                let reader = Db::open(&db)?;
                reader.db.execute_batch("PRAGMA query_only = ON")?;
                Ok(Mutex::new(reader))
            });
            Ok((writer, readers.collect::<Q<_>>()?))
        };
        let (writer, readers) = open().map_err(|e| e.to_string())?;
        Ok(Store { writer: Mutex::new(writer), readers, files: files.into(), temporary })
    }

    /// The writing connection. Whoever holds it is alone in changing the database and the files
    /// beside it.
    pub fn writer(&self) -> MutexGuard<'_, Db> {
        self.writer.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A reading connection: a free one, or the first to become free of those in one place.
    pub fn reader(&self) -> MutexGuard<'_, Db> {
        for r in &self.readers {
            match r.try_lock() {
                Ok(db) => return db,
                Err(std::sync::TryLockError::Poisoned(e)) => return e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
        }
        let any = aza::crypto::random::<1>()[0] as usize % self.readers.len();
        self.readers[any].lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if let Some(dir) = &self.temporary {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl Db {
    fn open(path: &std::path::Path) -> Q<Db> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(8))?;
        db.set_prepared_statement_cache_capacity(128);
        // FULL: what a client was told is stored outlives a power cut. Recursive triggers, so
        // replacing a row counts as removing the old one.
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA recursive_triggers = ON;")?;
        Ok(Db {
            db,
            after: Default::default(),
            long: Default::default(),
            brought: Default::default(),
            runs: Default::default(),
        })
    }

    /// Adds what the database lacks and counts what everyone holds: afterwards triggers keep
    /// count, but a node from before they existed may have written meanwhile.
    fn prepare(&self) -> Q<()> {
        self.begin()?;
        self.db.execute_batch(SCHEMA)?;
        for when in ["INSERT", "UPDATE"] {
            let name = when.to_lowercase();
            self.db.execute_batch(&format!(
                "CREATE TRIGGER IF NOT EXISTS no_items_{name} BEFORE {when} ON sync {NO_ITEMS}"
            ))?;
        }
        let mut sums = Vec::new();
        let journals = "JOIN journals ON journals.id = journal";
        for t in QUOTA_TABLES {
            self.db.execute_batch(&usage_triggers(t, "data", "LENGTH($.data)", "$.identity"))?;
            sums.push(format!("SELECT identity, LENGTH(data), 0, 0 FROM {t}"));
        }
        for t in ["batches", "snapshots"] {
            self.db.execute_batch(&usage_triggers(t, "data", "LENGTH($.data)", JOURNAL_OWNER))?;
            sums.push(format!("SELECT identity, LENGTH(data), 0, 0 FROM {t} {journals}"));
        }
        for (column, size) in [("parts", "$.size * ($.file = 0)"), ("files", "$.size * ($.file != 0)")] {
            let triggers = usage_triggers("chunks", column, size, JOURNAL_OWNER);
            self.db.execute_batch(&triggers.replace("usage_chunks", &format!("usage_{column}")))?;
        }
        sums.push(format!("SELECT identity, 0, size * (file = 0), size * (file != 0) FROM chunks {journals}"));
        self.db.execute_batch(&format!(
            "DELETE FROM usage;
             INSERT INTO usage SELECT identity, SUM(data), SUM(parts), SUM(files) FROM (
               SELECT DISTINCT identity, 0 AS data, 0 AS parts, 0 AS files FROM changes UNION ALL {}
             ) GROUP BY identity;",
            sums.join(" UNION ALL ")
        ))?;
        self.commit()
    }

    fn rows<T>(&self, sql: &str, p: impl Params, f: impl FnMut(&Row) -> Q<T>) -> Q<Vec<T>> {
        self.db.prepare_cached(sql)?.query_map(p, f)?.collect()
    }

    fn data(&self, sql: &str, p: impl Params) -> Q<Vec<Vec<u8>>> {
        self.rows(sql, p, |r| r.get(0))
    }

    fn one<T: FromSql>(&self, sql: &str, p: impl Params) -> Q<Option<T>> {
        self.db.prepare_cached(sql)?.query_row(p, |r| r.get(0)).optional()
    }

    fn run(&self, sql: &str, p: impl Params) -> Q<usize> {
        self.db.prepare_cached(sql)?.execute(p)
    }

    /// Whether this connection can't write.
    pub fn reads_only(&self) -> Q<bool> {
        Ok(self.one::<i64>("PRAGMA query_only", [])? == Some(1))
    }

    /// Whether the database answers a query.
    pub fn ping(&self) -> Q<()> {
        self.one::<i64>("SELECT 1", []).map(drop)
    }

    pub fn is_sound(&self) -> Q<bool> {
        Ok(self.one::<String>("PRAGMA integrity_check", [])?.as_deref() == Some("ok"))
    }

    /// How many rows a table has.
    pub fn count(&self, table: &str) -> Q<u64> {
        Ok(self.one::<i64>(&format!("SELECT COUNT(*) FROM {table}"), [])?.unwrap_or(0) as u64)
    }

    pub fn identities(&self) -> Q<Vec<Hash>> {
        self.rows("SELECT DISTINCT identity FROM changes", [], |r| r.get(0))
    }

    /// The bytes the database holds, leaving out free pages that deleted rows left behind.
    pub fn size(&self) -> Q<u64> {
        let sql = "SELECT (page_count - freelist_count) * page_size FROM pragma_page_count(), pragma_freelist_count(), pragma_page_size()";
        Ok(self.one::<i64>(sql, [])?.unwrap_or(0) as u64)
    }

    pub fn begin(&self) -> Q<()> {
        self.db.execute_batch("BEGIN IMMEDIATE")
    }

    /// Begins a transaction that only reads: everything it reads is from one moment.
    pub fn begin_read(&self) -> Q<()> {
        self.db.execute_batch("BEGIN")
    }

    pub fn commit(&self) -> Q<()> {
        self.db.execute_batch("COMMIT")
    }

    pub fn rollback(&self) {
        let _ = self.db.execute_batch("ROLLBACK");
    }

    /// The `aza-auth` nonces that haven't expired.
    pub fn nonces(&self, now: u64) -> Q<Vec<(Vec<u8>, u64)>> {
        let sql = "SELECT nonce, expires FROM nonces WHERE expires >= ?1";
        self.rows(sql, [now as i64], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))
    }

    pub fn add_nonce(&self, nonce: &[u8], expires: u64) -> Q<()> {
        self.run("INSERT OR IGNORE INTO nonces (nonce, expires) VALUES (?1, ?2)", params![nonce, expires as i64])
            .map(drop)
    }

    pub fn forget_nonces(&self, now: u64) -> Q<()> {
        self.run("DELETE FROM nonces WHERE expires < ?1", [now as i64]).map(drop)
    }

    /// Raises and returns the identity's counter for sync data, records and inbox items. The first
    /// time in this process, or since another node's positions were taken in, it starts a run.
    pub fn bump(&self, identity: &Hash) -> Q<u64> {
        let sql = "INSERT INTO counters (identity, counter) VALUES (?1, 1) ON CONFLICT(identity) DO UPDATE SET counter = counter + 1 RETURNING counter";
        let seq = self.one::<i64>(sql, [identity])?.unwrap_or(0);
        let last = "SELECT epoch FROM runs WHERE identity = ?1 ORDER BY first DESC LIMIT 1";
        let last: Option<[u8; 16]> = self.one(last, [identity])?;
        let mut runs = self.runs.borrow_mut();
        if last.is_none() || last.as_ref() != runs.get(identity) {
            let epoch: [u8; 16] = aza::crypto::random();
            let sql = "INSERT INTO runs (identity, first, epoch) VALUES (?1, ?2, ?3)";
            self.run(sql, params![identity, seq, epoch])?;
            runs.insert(*identity, epoch);
        }
        Ok(seq as u64)
    }

    /// The runs an identity's positions were given out by, after the one without a name.
    pub fn runs(&self, identity: &Hash) -> Q<Vec<(u64, [u8; 16])>> {
        self.rows("SELECT first, epoch FROM runs WHERE identity = ?1 ORDER BY first", [identity], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get(1)?))
        })
    }

    /// The same as the verified core takes them, from position 0 on.
    pub fn eras(&self, identity: &Hash) -> Q<Vec<Era>> {
        let named = self.runs(identity)?.into_iter().map(|(first, e)| Era { id: u128::from_be_bytes(e), first });
        Ok(std::iter::once(Era { id: 0, first: 0 }).chain(named).collect())
    }

    /// Makes the identity's next position the first of a run of its own.
    pub fn start_run(&self, identity: &Hash) {
        self.runs.borrow_mut().remove(identity);
    }

    pub fn counter(&self, identity: &Hash) -> Q<u64> {
        Ok(self.one::<i64>("SELECT counter FROM counters WHERE identity = ?1", [identity])?.unwrap_or(0) as u64)
    }

    // Change logs.

    pub fn changes(&self, identity: &Hash) -> Q<Vec<Vec<u8>>> {
        self.data("SELECT data FROM changes WHERE identity = ?1 ORDER BY seq", [identity])
    }

    pub fn change_count(&self, identity: &Hash) -> Q<u64> {
        Ok(self.one::<i64>("SELECT COUNT(*) FROM changes WHERE identity = ?1", [identity])?.unwrap_or(0) as u64)
    }

    pub fn has_change(&self, identity: &Hash, hash: &Hash) -> Q<bool> {
        let sql = "SELECT 1 FROM changes WHERE identity = ?1 AND hash = ?2";
        Ok(self.one::<i64>(sql, [identity, hash])?.is_some())
    }

    /// The bytes in a log.
    pub fn log_size(&self, identity: &Hash) -> Q<u64> {
        let sql = "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM changes WHERE identity = ?1";
        Ok(self.one::<i64>(sql, [identity])?.unwrap_or(0) as u64)
    }

    pub fn add_change(&self, identity: &Hash, hash: &Hash, data: &[u8]) -> Q<()> {
        self.run("INSERT OR IGNORE INTO usage (identity, data, parts, files) VALUES (?1, 0, 0, 0)", [identity])?;
        self.after.borrow_mut().logs.push(*identity);
        self.run(
            "INSERT OR IGNORE INTO changes (identity, hash, data) VALUES (?1, ?2, ?3)",
            params![identity, hash, data],
        )
        .map(drop)
    }

    /// Bytes counting toward the identity's quota.
    pub fn usage(&self, identity: &Hash) -> Q<u64> {
        Ok(self.one::<i64>("SELECT data FROM usage WHERE identity = ?1", [identity])?.unwrap_or(0) as u64)
    }

    /// Bytes of every kind the identity holds.
    pub fn usages(&self, identity: &Hash) -> Q<Usage> {
        self.usage_rows("SELECT data, parts, files FROM usage WHERE identity = ?1", [identity])
    }

    /// Bytes of every kind everyone holds.
    pub fn all_usages(&self) -> Q<Usage> {
        let sql = "SELECT COALESCE(SUM(data), 0), COALESCE(SUM(parts), 0), COALESCE(SUM(files), 0) FROM usage";
        self.usage_rows(sql, [])
    }

    fn usage_rows(&self, sql: &str, p: impl Params) -> Q<Usage> {
        let int = |r: &Row, i| Ok::<_, rusqlite::Error>(r.get::<_, i64>(i)? as u64);
        let row = |r: &Row| Ok(Usage { data: int(r, 0)?, parts: int(r, 1)?, files: int(r, 2)? });
        Ok(self.rows(sql, p, row)?.pop().unwrap_or_default())
    }

    /// Bytes of inbox items held for the identity.
    pub fn inbox_usage(&self, identity: &Hash) -> Q<u64> {
        let sql = "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM inbox WHERE identity = ?1";
        Ok(self.one::<i64>(sql, [identity])?.unwrap_or(0) as u64)
    }

    /// Everything of one kind the identity holds, for an export.
    pub fn all(&self, table: &str, identity: &Hash) -> Q<Vec<Vec<u8>>> {
        self.data(&format!("SELECT data FROM {table} WHERE identity = ?1 ORDER BY rowid"), [identity])
    }

    // Sync data.

    pub fn sync_item(&self, identity: &Hash, app: &str, name: &str) -> Q<Option<(u64, Vec<u8>)>> {
        let sql = "SELECT version, data FROM sync WHERE identity = ?1 AND app = ?2 AND name = ?3";
        Ok(self.rows(sql, params![identity, app, name], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?.pop())
    }

    pub fn put_sync(&self, identity: &Hash, app: &str, name: &str, version: u64, secret: &Hash, data: &[u8]) -> Q<()> {
        let counter = self.bump(identity)? as i64;
        self.run(
            "INSERT INTO sync (identity, app, name, version, secret, data, counter) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(identity, app, name) DO UPDATE SET version = ?4, secret = ?5, data = ?6, counter = ?7",
            params![identity, app, name, version as i64, secret, data, counter],
        )?;
        self.tell(identity, app, counter as u64);
        Ok(())
    }

    pub fn sync_since(&self, identity: &Hash, app: &str, since: u64) -> Q<Vec<Vec<u8>>> {
        let sql = "SELECT data FROM sync WHERE identity = ?1 AND app = ?2 AND counter > ?3 ORDER BY counter";
        self.data(sql, params![identity, app, since as i64])
    }

    fn tell(&self, identity: &Hash, app: &str, seq: u64) {
        self.after.borrow_mut().news.push((*identity, app.into(), seq));
    }

    /// Runs `f`, in which items are stored for apps that have a journal too.
    pub fn allowing_items<T>(&self, f: impl FnOnce() -> Q<T>) -> Q<T> {
        self.set_fact("items", 1)?;
        let done = f();
        self.run("DELETE FROM facts WHERE name = 'items'", [])?;
        done
    }

    pub fn fact(&self, name: &str) -> Q<Option<u64>> {
        Ok(self.one::<i64>("SELECT value FROM facts WHERE name = ?1", [name])?.map(|v| v as u64))
    }

    pub fn set_fact(&self, name: &str, value: u64) -> Q<()> {
        self.run("INSERT OR REPLACE INTO facts (name, value) VALUES (?1, ?2)", params![name, value as i64]).map(drop)
    }

    /// Raises the identity's counter to at least `to`.
    pub fn raise(&self, identity: &Hash, to: u64) -> Q<()> {
        let sql = "INSERT INTO counters (identity, counter) VALUES (?1, ?2) ON CONFLICT(identity) DO UPDATE SET counter = MAX(counter, ?2)";
        self.run(sql, params![identity, to as i64]).map(drop)
    }

    // Journals.

    /// Every app the identity has items or a journal for.
    pub fn apps(&self, identity: &Hash) -> Q<Vec<String>> {
        let sql = "SELECT DISTINCT app FROM sync WHERE identity = ?1 UNION SELECT app FROM journals WHERE identity = ?1 ORDER BY app";
        self.rows(sql, [identity], |r| r.get(0))
    }

    /// Whether any app has more than items.
    pub fn has_journals(&self, identity: &Hash) -> Q<bool> {
        Ok(self.one::<i64>("SELECT 1 FROM journals WHERE identity = ?1 LIMIT 1", [identity])?.is_some())
    }

    /// A journal's row; for an app with items at most, what its row would be, with `id` 0.
    pub fn journal(&self, identity: &Hash, app: &str) -> Q<JournalRow> {
        let sql =
            "SELECT id, latest, head, newest, dropped, batches, bytes FROM journals WHERE identity = ?1 AND app = ?2";
        let int = |r: &Row, i| Ok::<_, rusqlite::Error>(r.get::<_, i64>(i)? as u64);
        let row = self.rows(sql, params![identity, app], |r| {
            Ok(JournalRow {
                id: r.get(0)?,
                latest: int(r, 1)?,
                head: int(r, 2)?,
                newest: int(r, 3)?,
                dropped: int(r, 4)?,
                batches: int(r, 5)?,
                bytes: int(r, 6)?,
            })
        })?;
        let mut row = row.into_iter().next().unwrap_or_default();
        let items: Option<Option<i64>> =
            self.one("SELECT MAX(counter) FROM sync WHERE identity = ?1 AND app = ?2", params![identity, app])?;
        row.head = row.head.max(items.flatten().unwrap_or(0) as u64);
        Ok(row)
    }

    /// The same, making the row if there is none.
    pub fn journal_mut(&self, identity: &Hash, app: &str) -> Q<JournalRow> {
        self.run("INSERT OR IGNORE INTO journals (identity, app) VALUES (?1, ?2)", params![identity, app])?;
        self.journal(identity, app)
    }

    /// Whether anyone has written to an app's journal.
    pub fn is_written(&self, j: &JournalRow) -> Q<bool> {
        Ok(j.newest > 0 || self.one::<i64>("SELECT 1 FROM writers WHERE journal = ?1 LIMIT 1", [j.id])?.is_some())
    }

    pub fn writer_of(&self, journal: i64, writer: &Hash) -> Q<Option<WriterRow>> {
        let sql = "SELECT n, id, seq FROM writers WHERE journal = ?1 AND writer = ?2";
        let row =
            |r: &Row| Ok(WriterRow { n: r.get::<_, i64>(0)? as u64, id: r.get(1)?, seq: r.get::<_, i64>(2)? as u64 });
        Ok(self.rows(sql, params![journal, writer], row)?.pop())
    }

    pub fn writers_of(&self, journal: i64) -> Q<Vec<(Hash, WriterRow)>> {
        self.rows("SELECT writer, n, id, seq FROM writers WHERE journal = ?1 ORDER BY writer", [journal], |r| {
            let (n, seq) = (r.get::<_, i64>(1)? as u64, r.get::<_, i64>(3)? as u64);
            Ok((r.get(0)?, WriterRow { n, id: r.get(2)?, seq }))
        })
    }

    pub fn put_writer(&self, journal: i64, writer: &Hash, at: &WriterRow) -> Q<()> {
        let sql = "INSERT INTO writers (journal, writer, n, id, seq) VALUES (?1, ?2, ?3, ?4, ?5)
                   ON CONFLICT(journal, writer) DO UPDATE SET n = ?3, id = ?4, seq = ?5";
        self.run(sql, params![journal, writer, at.n as i64, at.id, at.seq as i64]).map(drop)
    }

    /// Stores a client's next batch at the identity's next position, which it returns.
    #[allow(clippy::too_many_arguments)]
    pub fn add_batch(
        &self,
        identity: &Hash,
        app: &str,
        journal: i64,
        writer: &Hash,
        n: u64,
        id: &Hash,
        time: u64,
        data: &[u8],
    ) -> Q<u64> {
        let seq = self.bump(identity)?;
        self.put_batch(journal, seq, data)?;
        self.put_writer(journal, writer, &WriterRow { n, id: *id, seq })?;
        self.run(
            "UPDATE journals SET head = ?2, batches = batches + 1, bytes = bytes + ?3, latest = MAX(latest, ?4) WHERE id = ?1",
            params![journal, seq as i64, data.len() as i64, time.min(i64::MAX as u64) as i64],
        )?;
        self.tell(identity, app, seq);
        Ok(seq)
    }

    pub fn put_batch(&self, journal: i64, seq: u64, data: &[u8]) -> Q<()> {
        let sql = "INSERT INTO batches (journal, seq, data) VALUES (?1, ?2, ?3) ON CONFLICT(journal, seq) DO UPDATE SET data = ?3";
        self.run(sql, params![journal, seq as i64, data]).map(drop)
    }

    pub fn batch(&self, journal: i64, seq: u64) -> Q<Option<Vec<u8>>> {
        self.one("SELECT data FROM batches WHERE journal = ?1 AND seq = ?2", [journal, seq as i64])
    }

    /// The positions and sizes of the batches after `from`, in order.
    pub fn batch_sizes(&self, journal: i64, from: u64) -> Q<Vec<(u64, u64)>> {
        let sql = "SELECT seq, LENGTH(data) FROM batches WHERE journal = ?1 AND seq > ?2 ORDER BY seq";
        self.rows(sql, [journal, from as i64], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))
    }

    /// The same for an app's items.
    pub fn item_sizes(&self, identity: &Hash, app: &str, from: u64) -> Q<Vec<(u64, u64)>> {
        let sql =
            "SELECT counter, LENGTH(data) FROM sync WHERE identity = ?1 AND app = ?2 AND counter > ?3 ORDER BY counter";
        self.rows(sql, params![identity, app, from as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
        })
    }

    /// An app's item at a position.
    pub fn item_at(&self, identity: &Hash, app: &str, seq: u64) -> Q<Option<Vec<u8>>> {
        let sql = "SELECT data FROM sync WHERE identity = ?1 AND app = ?2 AND counter = ?3";
        self.one(sql, params![identity, app, seq as i64])
    }

    pub fn snapshot(&self, journal: i64, upto: u64) -> Q<Option<Vec<u8>>> {
        self.one("SELECT data FROM snapshots WHERE journal = ?1 AND upto = ?2", [journal, upto as i64])
    }

    pub fn snapshots(&self, journal: i64) -> Q<Vec<Vec<u8>>> {
        self.data("SELECT data FROM snapshots WHERE journal = ?1 ORDER BY upto", [journal])
    }

    /// The chunks a journal's snapshots need.
    pub fn snapshot_names(&self, journal: i64) -> Q<Vec<Hash>> {
        self.rows("SELECT DISTINCT name FROM snapshot_chunks WHERE journal = ?1", [journal], |r| r.get(0))
    }

    /// The chunks one snapshot needs.
    pub fn named_by(&self, journal: i64, upto: u64) -> Q<Vec<Hash>> {
        let sql = "SELECT name FROM snapshot_chunks WHERE journal = ?1 AND upto = ?2";
        self.rows(sql, [journal, upto as i64], |r| r.get(0))
    }

    pub fn put_snapshot(&self, journal: i64, upto: u64, chunks: &[Hash], data: &[u8]) -> Q<()> {
        let sql = "INSERT INTO snapshots (journal, upto, data) VALUES (?1, ?2, ?3) ON CONFLICT(journal, upto) DO UPDATE SET data = ?3";
        self.run(sql, params![journal, upto as i64, data])?;
        for name in chunks {
            let sql = "INSERT OR IGNORE INTO snapshot_chunks (journal, name, upto) VALUES (?1, ?2, ?3)";
            self.run(sql, params![journal, name, upto as i64])?;
        }
        Ok(())
    }

    /// Sets what a journal holds: its newest snapshot, what may be dropped, and from them what
    /// was stored since; then drops what those allow.
    pub fn settle(&self, journal: i64, head: u64, newest: u64, dropped: u64) -> Q<()> {
        self.run("DELETE FROM batches WHERE journal = ?1 AND seq <= ?2", [journal, dropped as i64])?;
        self.run("DELETE FROM snapshots WHERE journal = ?1 AND upto < ?2", [journal, dropped as i64])?;
        self.run("DELETE FROM snapshot_chunks WHERE journal = ?1 AND upto < ?2", [journal, dropped as i64])?;
        self.run(
            "UPDATE journals SET head = MAX(head, ?2), newest = ?3, dropped = ?4,
               (batches, bytes) = (SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM batches WHERE journal = ?1 AND seq > ?3)
             WHERE id = ?1",
            [journal, head as i64, newest as i64, dropped as i64],
        )
        .map(drop)
    }

    /// Bytes a snapshot up to `upto` lets go of when room is short: every batch and snapshot it
    /// covers.
    pub fn covered(&self, journal: i64, upto: u64) -> Q<u64> {
        let sql = "SELECT (SELECT COALESCE(SUM(LENGTH(data)), 0) FROM batches WHERE journal = ?1 AND seq <= ?2)
                        + (SELECT COALESCE(SUM(LENGTH(data)), 0) FROM snapshots WHERE journal = ?1 AND upto < ?2)";
        Ok(self.one::<i64>(sql, [journal, upto as i64])?.unwrap_or(0) as u64)
    }

    /// Empties a journal, chunks aside.
    pub fn clear_journal(&self, journal: i64) -> Q<()> {
        for table in ["batches", "snapshots", "snapshot_chunks", "writers"] {
            self.run(&format!("DELETE FROM {table} WHERE journal = ?1"), [journal])?;
        }
        self.run(
            "UPDATE journals SET head = 0, newest = 0, dropped = 0, latest = 0, batches = 0, bytes = 0 WHERE id = ?1",
            [journal],
        )
        .map(drop)
    }

    pub fn set_latest(&self, journal: i64, latest: u64) -> Q<()> {
        self.run("UPDATE journals SET latest = ?2 WHERE id = ?1", [journal, latest as i64]).map(drop)
    }

    // Moving.

    /// The rows of one table as they leave, each encoded, after the one at `after` and until `f`
    /// has enough. Returns where it stopped, unless there are no more.
    pub fn leaving(
        &self,
        identity: &Hash,
        of: &Moved,
        after: u64,
        mut f: impl FnMut(Vec<u8>) -> bool,
    ) -> Q<Option<u64>> {
        let Moved { table, row, order, beside } = of;
        let columns: String = beside.iter().map(|(column, _)| format!(", {column}")).collect();
        let data = if *table == "tags" { "tag, app, current, by" } else { "data" };
        let sql = format!(
            "SELECT {order}, {data}{columns} FROM {table} WHERE identity = ?1 AND {order} > ?2 ORDER BY {order}"
        );
        let mut statement = self.db.prepare_cached(&sql)?;
        let mut rows = statement.query(params![identity, after as i64])?;
        while let Some(r) = rows.next()? {
            let own = match *table {
                "tags" => {
                    let (tag, app, current, by) = (h(r.get(1)?), r.get(2)?, r.get(3)?, h(r.get(4)?));
                    aza::node::TagBinding { tag, app, current, by }.to_value().to_bytes()
                }
                "blobs" => aza::Value::from(r.get::<_, Vec<u8>>(1)?).to_bytes(),
                _ => r.get(1)?,
            };
            let mut all = vec![(*row, own)];
            for (i, (column, name)) in beside.iter().enumerate() {
                let value = match *column {
                    "box" => aza::Value::from(r.get::<_, String>(2 + i)?.as_str()),
                    _ => aza::Value::from(r.get::<_, Vec<u8>>(2 + i)?),
                };
                all.push((*name, value.to_bytes()));
            }
            if !f(crate::raw::map(all)) {
                return Ok(Some(r.get::<_, i64>(0)? as u64));
            }
        }
        Ok(None)
    }

    pub fn arrival(&self, identity: &Hash) -> Q<Option<ArrivalRow>> {
        let row = |r: &Row| {
            Ok(ArrivalRow { id: r.get(0)?, counter: r.get::<_, i64>(1)? as u64, home: r.get(2)?, known: r.get(3)? })
        };
        Ok(self.rows("SELECT id, counter, home, known FROM arrivals WHERE identity = ?1", [identity], row)?.pop())
    }

    /// Starts a move here, in place of any before. The chunks that are here already are left for as
    /// long as if they had just come.
    pub fn begin_arrival(&self, identity: &Hash, id: &Hash, counter: u64, home: Option<&Hash>, now: u64) -> Q<()> {
        self.end_arrival(identity)?;
        let sql = "INSERT INTO arrivals (identity, id, counter, made, home, known) VALUES (?1, ?2, ?3, ?4, ?5,
                     (SELECT COALESCE(MAX(seq), 0) FROM changes WHERE identity = ?1))";
        self.run(sql, params![identity, id, counter.min(i64::MAX as u64) as i64, now as i64, home])?;
        let sql = "UPDATE chunks SET made = ?2 WHERE journal IN (SELECT id FROM journals WHERE identity = ?1)";
        self.run(sql, params![identity, now as i64]).map(drop)
    }

    /// Whether a change was in the log when a move began.
    pub fn knew(&self, identity: &Hash, hash: &Hash, known: i64) -> Q<bool> {
        let sql = "SELECT 1 FROM changes WHERE identity = ?1 AND hash = ?2 AND seq <= ?3";
        Ok(self.one::<i64>(sql, params![identity, hash, known])?.is_some())
    }

    pub fn end_arrival(&self, identity: &Hash) -> Q<()> {
        self.run("DELETE FROM parts WHERE identity = ?1", [identity])?;
        self.run("DELETE FROM arrivals WHERE identity = ?1", [identity]).map(drop)
    }

    /// Drops the parts of moves nobody went on with since `since`. That they began is still known:
    /// the identity isn't at home here until one ends.
    pub fn sweep_arrivals(&self, since: u64) -> Q<()> {
        let old = "SELECT identity FROM arrivals WHERE made < ?1";
        if self.run(&format!("DELETE FROM parts WHERE identity IN ({old})"), [since as i64])? > 0 {
            self.run("UPDATE arrivals SET id = randomblob(32) WHERE made < ?1", [since as i64])?;
        }
        Ok(())
    }

    pub fn put_part(&self, identity: &Hash, n: u64, hash: &Hash, data: &[u8]) -> Q<()> {
        let sql = "INSERT INTO parts (identity, n, hash, data) VALUES (?1, ?2, ?3, ?4)";
        self.run(sql, params![identity, n as i64, hash, data]).map(drop)
    }

    pub fn part(&self, identity: &Hash, n: u64) -> Q<Option<Vec<u8>>> {
        self.one("SELECT data FROM parts WHERE identity = ?1 AND n = ?2", params![identity, n as i64])
    }

    pub fn part_hash(&self, identity: &Hash, n: u64) -> Q<Option<Hash>> {
        self.one("SELECT hash FROM parts WHERE identity = ?1 AND n = ?2", params![identity, n as i64])
    }

    pub fn part_hashes(&self, identity: &Hash) -> Q<Vec<Hash>> {
        self.rows("SELECT hash FROM parts WHERE identity = ?1 ORDER BY n", [identity], |r| r.get(0))
    }

    pub fn part_count(&self, identity: &Hash) -> Q<u64> {
        Ok(self.one::<i64>("SELECT COUNT(*) FROM parts WHERE identity = ?1", [identity])?.unwrap_or(0) as u64)
    }

    pub fn parts_size(&self, identity: &Hash) -> Q<u64> {
        let sql = "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM parts WHERE identity = ?1";
        Ok(self.one::<i64>(sql, [identity])?.unwrap_or(0) as u64)
    }

    /// Removes everything the identity has here but its change log and chunks.
    pub fn clear_identity(&self, identity: &Hash) -> Q<()> {
        for table in QUOTA_TABLES.iter().chain(&["inbox"]) {
            self.run(&format!("DELETE FROM {table} WHERE identity = ?1"), [identity])?;
        }
        for journal in self.rows("SELECT id FROM journals WHERE identity = ?1", [identity], |r| r.get(0))? {
            self.clear_journal(journal)?;
        }
        Ok(())
    }

    pub fn snapshot_positions(&self, journal: i64) -> Q<Vec<u64>> {
        self.rows("SELECT upto FROM snapshots WHERE journal = ?1 ORDER BY upto", [journal], |r| {
            Ok(r.get::<_, i64>(0)? as u64)
        })
    }

    // Chunks.

    pub fn chunk(&self, journal: i64, name: &Hash) -> Q<Option<ChunkRow>> {
        let sql = "SELECT name, size, file FROM chunks WHERE journal = ?1 AND name = ?2";
        Ok(self.rows(sql, params![journal, name], chunk_row)?.pop())
    }

    /// Every chunk of a journal the database knows.
    pub fn chunks(&self, journal: i64) -> Q<Vec<ChunkRow>> {
        self.rows("SELECT name, size, file FROM chunks WHERE journal = ?1 ORDER BY name", [journal], chunk_row)
    }

    /// Adds a chunk or changes what it is kept for, as of `now`.
    pub fn put_chunk(&self, journal: i64, c: &ChunkRow, now: u64) -> Q<()> {
        let sql = "INSERT INTO chunks (journal, name, size, file, made) VALUES (?1, ?2, ?3, ?4, ?5)
                   ON CONFLICT(journal, name) DO UPDATE SET size = ?3, file = ?4, made = ?5";
        self.run(sql, params![journal, c.name, c.size as i64, c.kind as i64, now as i64]).map(drop)
    }

    /// Bytes of snapshots' parts no snapshot names: one may be about to. Of one journal, or all.
    pub fn pending_parts(&self, journal: Option<i64>) -> Q<u64> {
        let sql = "SELECT COALESCE(SUM(size), 0) FROM chunks WHERE file = 0 AND journal = COALESCE(?1, journal) AND NOT EXISTS
                     (SELECT 1 FROM snapshot_chunks s WHERE s.journal = chunks.journal AND s.name = chunks.name)";
        Ok(self.one::<i64>(sql, [journal])?.unwrap_or(0) as u64)
    }

    /// Bytes of the parts a journal's snapshots name.
    pub fn named_parts(&self, journal: i64) -> Q<u64> {
        let sql = "SELECT COALESCE(SUM(size), 0) FROM chunks WHERE file = 0 AND journal = ?1 AND name IN
                     (SELECT name FROM snapshot_chunks WHERE journal = ?1)";
        Ok(self.one::<i64>(sql, [journal])?.unwrap_or(0) as u64)
    }

    /// Leaves a chunk nothing needs yet for as long as if it had just come.
    pub fn touch_chunk(&self, journal: i64, name: &Hash, now: u64) -> Q<()> {
        let sql = "UPDATE chunks SET made = ?3 WHERE journal = ?1 AND name = ?2 AND file = 0";
        self.run(sql, params![journal, name, now as i64]).map(drop)
    }

    /// The same for all of them.
    pub fn touch_chunks(&self, now: u64) -> Q<()> {
        self.run("UPDATE chunks SET made = MAX(made, ?1) WHERE file != 1", [now as i64]).map(drop)
    }

    /// The chunks whose bytes were looked at longest ago.
    pub fn unchecked(&self, most: u64) -> Q<Vec<(i64, Hash, String, ChunkRow)>> {
        let sql = "SELECT c.name, c.size, c.file, c.journal, j.identity, j.app FROM chunks c JOIN journals j ON j.id = c.journal ORDER BY c.checked LIMIT ?1";
        self.rows(sql, [most as i64], |r| Ok((r.get(3)?, r.get(4)?, r.get(5)?, chunk_row(r)?)))
    }

    pub fn set_checked(&self, journal: i64, name: &Hash, now: u64) -> Q<()> {
        let sql = "UPDATE chunks SET checked = ?3 WHERE journal = ?1 AND name = ?2";
        self.run(sql, params![journal, name, now as i64]).map(drop)
    }

    /// Removes chunks that no file and no snapshot needs and nobody touched since `since`: a
    /// record or a snapshot may be about to name the others. Returns their names.
    pub fn sweep_chunks(&self, journal: i64, since: u64) -> Q<Vec<Hash>> {
        let sql = "DELETE FROM chunks WHERE journal = ?1 AND file != 1 AND made < ?2 AND NOT EXISTS
                     (SELECT 1 FROM snapshot_chunks s WHERE s.journal = chunks.journal AND s.name = chunks.name)
                   RETURNING name";
        self.rows(sql, [journal, since as i64], |r| r.get(0))
    }

    /// The journals that may have chunks to sweep: id, identity and app.
    pub fn unswept(&self, since: u64) -> Q<Vec<(i64, Hash, String)>> {
        let sql = "SELECT id, identity, app FROM journals WHERE id IN (SELECT journal FROM chunks WHERE file != 1 AND made < ?1)";
        self.rows(sql, [since as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
    }

    // Certificates and envelopes.

    pub fn add_certificate(&self, identity: &Hash, client: &Hash, data: &[u8]) -> Q<()> {
        let sql = "INSERT OR IGNORE INTO certificates (identity, client, data) VALUES (?1, ?2, ?3)";
        self.run(sql, params![identity, client, data]).map(drop)
    }

    pub fn certificates_of(&self, identity: &Hash, client: &Hash) -> Q<Vec<Vec<u8>>> {
        self.data("SELECT data FROM certificates WHERE identity = ?1 AND client = ?2 ORDER BY seq", [identity, client])
    }

    pub fn add_envelope(&self, identity: &Hash, holder: &Hash, data: &[u8]) -> Q<()> {
        // Storing the same envelope again moves it to the end, so it counts as the newest.
        let p = params![identity, holder, data];
        self.run("DELETE FROM envelopes WHERE identity = ?1 AND holder = ?2 AND data = ?3", p)?;
        self.run("INSERT INTO envelopes (identity, holder, data) VALUES (?1, ?2, ?3)", p).map(drop)
    }

    pub fn envelopes_for(&self, identity: &Hash, holder: &Hash) -> Q<Vec<Vec<u8>>> {
        self.data("SELECT data FROM envelopes WHERE identity = ?1 AND holder = ?2 ORDER BY seq", [identity, holder])
    }

    // Public records.

    pub fn record_max_version(&self, identity: &Hash, app: &str, name: &str) -> Q<u64> {
        let sql = "SELECT COALESCE(MAX(version), 0) FROM records WHERE identity = ?1 AND app = ?2 AND name = ?3";
        Ok(self.one::<i64>(sql, params![identity, app, name])?.unwrap_or(0) as u64)
    }

    pub fn record(&self, identity: &Hash, app: &str, name: &str, version: u64) -> Q<Option<Vec<u8>>> {
        let sql = "SELECT data FROM records WHERE identity = ?1 AND app = ?2 AND name = ?3 AND version = ?4";
        self.one(sql, params![identity, app, name, version as i64])
    }

    /// Stores a record version, or replaces it (to add an inclusion proof).
    pub fn put_record(&self, identity: &Hash, app: &str, name: &str, version: u64, data: &[u8]) -> Q<()> {
        let counter = self.bump(identity)? as i64;
        self.run(
            "INSERT INTO records (identity, app, name, version, data, counter) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(identity, app, name, version) DO UPDATE SET data = ?5, counter = ?6",
            params![identity, app, name, version as i64, data, counter],
        )
        .map(drop)
    }

    pub fn records_since(&self, identity: &Hash, app: &str, since: u64) -> Q<Vec<Vec<u8>>> {
        let sql = "SELECT data FROM records WHERE identity = ?1 AND app = ?2 AND counter > ?3 ORDER BY counter";
        self.data(sql, params![identity, app, since as i64])
    }

    // Inboxes.

    pub fn add_inbox(&self, identity: &Hash, inbox: &str, holder: &Hash, hash: &Hash, data: &[u8]) -> Q<()> {
        let counter = self.bump(identity)? as i64;
        self.run(
            "INSERT INTO inbox (identity, box, holder, hash, data, counter) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![identity, inbox, holder, hash, data, counter],
        )
        .map(drop)
    }

    /// Whether an inbox holds an item already.
    pub fn has_inbox(&self, identity: &Hash, inbox: &str, holder: &Hash, hash: &Hash) -> Q<bool> {
        let sql = "SELECT 1 FROM inbox WHERE identity = ?1 AND box = ?2 AND holder = ?3 AND hash = ?4 LIMIT 1";
        Ok(self.one::<i64>(sql, params![identity, inbox, holder, hash])?.is_some())
    }

    pub fn inbox_since(&self, identity: &Hash, inbox: &str, holder: &Hash, since: u64) -> Q<Vec<Vec<u8>>> {
        let sql =
            "SELECT data FROM inbox WHERE identity = ?1 AND box = ?2 AND holder = ?3 AND counter > ?4 ORDER BY counter";
        self.data(sql, params![identity, inbox, holder, since as i64])
    }

    pub fn delete_inbox(&self, identity: &Hash, inbox: &str, holder: &Hash, hash: &Hash) -> Q<usize> {
        let sql = "DELETE FROM inbox WHERE identity = ?1 AND box = ?2 AND holder = ?3 AND hash = ?4";
        self.run(sql, params![identity, inbox, holder, hash])
    }

    pub fn all_inbox(&self, identity: &Hash) -> Q<Vec<(String, Vec<u8>)>> {
        let sql = "SELECT box, data FROM inbox WHERE identity = ?1 ORDER BY counter";
        self.rows(sql, [identity], |r| Ok((r.get(0)?, r.get(1)?)))
    }

    // Registrations and key packages.

    pub fn put_registration(&self, identity: &Hash, tag: &Hash, client: &Hash, data: &[u8]) -> Q<()> {
        let sql = "INSERT OR REPLACE INTO registrations (identity, tag, client, data) VALUES (?1, ?2, ?3, ?4)";
        self.run(sql, params![identity, tag, client, data]).map(drop)
    }

    pub fn registrations(&self, identity: &Hash, tag: &Hash) -> Q<Vec<(Hash, Vec<u8>)>> {
        let sql = "SELECT client, data FROM registrations WHERE identity = ?1 AND tag = ?2";
        self.rows(sql, [identity, tag], |r| Ok((h(r.get(0)?), r.get(1)?)))
    }

    pub fn all_registrations(&self, identity: &Hash) -> Q<Vec<(Hash, Vec<u8>)>> {
        self.rows("SELECT tag, data FROM registrations WHERE identity = ?1", [identity], |r| {
            Ok((h(r.get(0)?), r.get(1)?))
        })
    }

    pub fn delete_registration(&self, identity: &Hash, tag: &Hash, client: &Hash) -> Q<usize> {
        self.run("DELETE FROM registrations WHERE identity = ?1 AND tag = ?2 AND client = ?3", [identity, tag, client])
    }

    pub fn add_key_package(&self, identity: &Hash, tag: &Hash, client: &Hash, data: &[u8]) -> Q<()> {
        let sql = "INSERT INTO keypackages (identity, tag, client, data) VALUES (?1, ?2, ?3, ?4)";
        self.run(sql, params![identity, tag, client, data]).map(drop)
    }

    pub fn has_key_package(&self, identity: &Hash, tag: &Hash, client: &Hash, data: &[u8]) -> Q<bool> {
        let sql = "SELECT 1 FROM keypackages WHERE identity = ?1 AND tag = ?2 AND client = ?3 AND data = ?4 LIMIT 1";
        Ok(self.one::<i64>(sql, params![identity, tag, client, data])?.is_some())
    }

    /// Hands out one unused key package of a client, removing it.
    pub fn take_key_package(&self, identity: &Hash, tag: &Hash, client: &Hash) -> Q<Option<Vec<u8>>> {
        let sql = "DELETE FROM keypackages WHERE seq = (SELECT seq FROM keypackages WHERE identity = ?1 AND tag = ?2 AND client = ?3 ORDER BY seq LIMIT 1) RETURNING data";
        self.one(sql, [identity, tag, client])
    }

    pub fn delete_key_packages(&self, identity: &Hash, tag: &Hash) -> Q<usize> {
        self.run("DELETE FROM keypackages WHERE identity = ?1 AND tag = ?2", [identity, tag])
    }

    pub fn all_key_packages(&self, identity: &Hash) -> Q<Vec<(Hash, Hash, Vec<u8>)>> {
        let sql = "SELECT tag, client, data FROM keypackages WHERE identity = ?1 ORDER BY seq";
        self.rows(sql, [identity], |r| Ok((h(r.get(0)?), h(r.get(1)?), r.get(2)?)))
    }

    // Profiles and blobs.

    pub fn put_profile(&self, identity: &Hash, device: &Hash, data: &[u8]) -> Q<()> {
        let sql = "INSERT OR REPLACE INTO profiles (identity, device, data) VALUES (?1, ?2, ?3)";
        self.run(sql, params![identity, device, data]).map(drop)
    }

    pub fn profiles(&self, identity: &Hash) -> Q<Vec<(Hash, Vec<u8>)>> {
        self.rows("SELECT device, data FROM profiles WHERE identity = ?1", [identity], |r| {
            Ok((h(r.get(0)?), r.get(1)?))
        })
    }

    pub fn delete_profile(&self, identity: &Hash, device: &Hash) -> Q<()> {
        self.run("DELETE FROM profiles WHERE identity = ?1 AND device = ?2", [identity, device]).map(drop)
    }

    pub fn put_blob(&self, identity: &Hash, hash: &Hash, data: &[u8]) -> Q<()> {
        self.run(
            "INSERT OR REPLACE INTO blobs (identity, hash, data) VALUES (?1, ?2, ?3)",
            params![identity, hash, data],
        )
        .map(drop)
    }

    /// A blob by hash; any node may serve a copy it holds, whoever stored it.
    pub fn blob(&self, hash: &Hash) -> Q<Option<Vec<u8>>> {
        self.one("SELECT data FROM blobs WHERE hash = ?1 LIMIT 1", [hash])
    }

    pub fn delete_blob(&self, identity: &Hash, hash: &Hash) -> Q<usize> {
        self.run("DELETE FROM blobs WHERE identity = ?1 AND hash = ?2", [identity, hash])
    }

    pub fn all_blobs(&self, identity: &Hash) -> Q<Vec<(Hash, Vec<u8>)>> {
        self.rows("SELECT hash, data FROM blobs WHERE identity = ?1", [identity], |r| Ok((h(r.get(0)?), r.get(1)?)))
    }

    // Tag bindings.

    pub fn put_tag(&self, identity: &Hash, tag: &Hash, app: &str, current: bool, by: &Hash) -> Q<()> {
        // Replacing the row gives it a new sequence number, so the most recent mark wins.
        let sql = "INSERT OR REPLACE INTO tags (identity, tag, app, current, by) VALUES (?1, ?2, ?3, ?4, ?5)";
        self.run(sql, params![identity, tag, app, current, by]).map(drop)
    }

    pub fn tags(&self, identity: &Hash) -> Q<Vec<Binding>> {
        let sql = "SELECT seq, tag, app, current, by FROM tags WHERE identity = ?1 ORDER BY seq";
        self.rows(sql, [identity], |r| {
            Ok(Binding { seq: r.get(0)?, tag: h(r.get(1)?), app: r.get(2)?, current: r.get(3)?, by: h(r.get(4)?) })
        })
    }

    // Pairing.

    pub fn add_pairing(&self, id: &str, keys: &[u8], now: u64, expires: u64) -> Q<()> {
        self.run("DELETE FROM pairing WHERE expires < ?1", [now as i64])?;
        self.run("INSERT INTO pairing (id, keys, expires) VALUES (?1, ?2, ?3)", params![id, keys, expires as i64])
            .map(drop)
    }

    pub fn pairing(&self, id: &str, now: u64) -> Q<Option<Pairing>> {
        let sql = "SELECT keys, reply FROM pairing WHERE id = ?1 AND expires >= ?2";
        Ok(self.rows(sql, params![id, now as i64], |r| Ok((r.get(0)?, r.get(1)?)))?.pop())
    }

    /// Keeps only the first reply.
    pub fn set_pairing_reply(&self, id: &str, reply: &[u8]) -> Q<usize> {
        self.run("UPDATE pairing SET reply = ?2 WHERE id = ?1 AND reply IS NULL", params![id, reply])
    }
}
