//! SQLite storage for everything a node holds.
use aza::crypto::Hash;
use rusqlite::types::FromSql;
use rusqlite::{Connection, OptionalExtension, Params, Row, params};

pub struct Store {
    db: Connection,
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
";

/// What counts toward an identity's quota: everything but the change log and inbox items.
const QUOTA_TABLES: [&str; 8] =
    ["sync", "certificates", "envelopes", "records", "registrations", "keypackages", "profiles", "blobs"];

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

impl Store {
    pub fn open(path: Option<&str>) -> Q<Store> {
        let db = match path {
            Some(p) => Connection::open(p)?,
            None => Connection::open_in_memory()?,
        };
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        db.execute_batch(SCHEMA)?;
        Ok(Store { db })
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

    /// Whether the database answers a query.
    pub fn ping(&self) -> Q<()> {
        self.one::<i64>("SELECT 1", []).map(drop)
    }

    /// The bytes the database holds, leaving out free pages that deleted rows left behind.
    pub fn size(&self) -> Q<u64> {
        let sql = "SELECT (page_count - freelist_count) * page_size FROM pragma_page_count(), pragma_freelist_count(), pragma_page_size()";
        Ok(self.one::<i64>(sql, [])?.unwrap_or(0) as u64)
    }

    pub fn begin(&self) -> Q<()> {
        self.db.execute_batch("BEGIN IMMEDIATE")
    }

    pub fn commit(&self) -> Q<()> {
        self.db.execute_batch("COMMIT")
    }

    pub fn rollback(&self) {
        let _ = self.db.execute_batch("ROLLBACK");
    }

    /// Records an `aza-auth` nonce until it expires; false if it was used already.
    pub fn use_nonce(&self, nonce: &[u8], now: u64, expires: u64) -> Q<bool> {
        self.run("DELETE FROM nonces WHERE expires < ?1", [now as i64])?;
        Ok(self.run("INSERT OR IGNORE INTO nonces (nonce, expires) VALUES (?1, ?2)", params![nonce, expires as i64])?
            == 1)
    }

    /// Raises and returns the identity's counter for sync data, records and inbox items.
    pub fn bump(&self, identity: &Hash) -> Q<u64> {
        let sql = "INSERT INTO counters (identity, counter) VALUES (?1, 1) ON CONFLICT(identity) DO UPDATE SET counter = counter + 1 RETURNING counter";
        Ok(self.one::<i64>(sql, [identity])?.unwrap_or(0) as u64)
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

    /// Bytes of the identity's changes.
    pub fn log_size(&self, identity: &Hash) -> Q<u64> {
        let sql = "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM changes WHERE identity = ?1";
        Ok(self.one::<i64>(sql, [identity])?.unwrap_or(0) as u64)
    }

    /// About how many bytes the answer to a `GET` takes from the database.
    pub fn answer_size(&self, segs: &[&str], since: u64) -> Q<u64> {
        let id = |i: usize| segs.get(i).and_then(|s| aza::node::parse_hex32(s)).unwrap_or([0; 32]);
        let sum = "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM";
        let after = since.min(i64::MAX as u64) as i64;
        let size: Option<i64> = match segs {
            [table @ ("sync" | "records"), _, app] => {
                let sql = format!("{sum} {table} WHERE identity = ?1 AND app = ?2 AND counter > ?3");
                self.one(&sql, params![id(1), app, after])?
            }
            ["inbox", _, inbox, _] => {
                let sql = format!("{sum} inbox WHERE identity = ?1 AND box = ?2 AND holder = ?3 AND counter > ?4");
                self.one(&sql, params![id(1), inbox, id(3), after])?
            }
            ["blobs", _, _] => self.one("SELECT LENGTH(data) FROM blobs WHERE hash = ?1 LIMIT 1", [id(2)])?,
            ["log", _] => Some(self.log_size(&id(1))? as i64),
            ["export", _] => Some(i64::MAX),
            _ => None,
        };
        Ok(size.unwrap_or(0) as u64)
    }

    pub fn has_change(&self, identity: &Hash, hash: &Hash) -> Q<bool> {
        Ok(self.one::<i64>("SELECT 1 FROM changes WHERE identity = ?1 AND hash = ?2", [identity, hash])?.is_some())
    }

    pub fn add_change(&self, identity: &Hash, hash: &Hash, data: &[u8]) -> Q<()> {
        self.run(
            "INSERT OR IGNORE INTO changes (identity, hash, data) VALUES (?1, ?2, ?3)",
            params![identity, hash, data],
        )
        .map(drop)
    }

    /// Bytes counting toward the identity's quota.
    pub fn usage(&self, identity: &Hash) -> Q<u64> {
        let sums: Vec<String> = QUOTA_TABLES
            .iter()
            .map(|t| format!("(SELECT COALESCE(SUM(LENGTH(data)), 0) FROM {t} WHERE identity = ?1)"))
            .collect();
        Ok(self.one::<i64>(&format!("SELECT {}", sums.join(" + ")), [identity])?.unwrap_or(0) as u64)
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
        )
        .map(drop)
    }

    pub fn sync_since(&self, identity: &Hash, app: &str, since: u64) -> Q<Vec<Vec<u8>>> {
        let sql = "SELECT data FROM sync WHERE identity = ?1 AND app = ?2 AND counter > ?3 ORDER BY counter";
        self.data(sql, params![identity, app, since as i64])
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
