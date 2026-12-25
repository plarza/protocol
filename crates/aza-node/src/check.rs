//! Reading all of a copy of a database, for backups (`aza-node --check`). Says how much there is, and
//! never what.
use crate::store::Store;
use crate::{Fail, chunks, parse_all};
use aza::change::{Body, Change};
use aza::identity::Identity;
use std::fmt;

/// What a copy holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub accounts: u64,
    /// Accounts whose change log doesn't read.
    pub unreadable: u64,
    /// Accounts with a `set-home` that isn't the master's, which counts for nothing.
    pub homes: u64,
    pub items: u64,
    pub batches: u64,
    pub snapshots: u64,
    pub chunks: u64,
    /// Chunks that aren't in the folder beside the database, or aren't what they were.
    pub lost: u64,
}

impl Found {
    pub fn is_whole(&self) -> bool {
        self.accounts > 0 && self.unreadable == 0 && self.lost == 0
    }
}

impl fmt::Display for Found {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: accounts {}, unreadable {}, homes not named by the master {}, items {}, batches {}, snapshots {}, chunks {}, lost {}",
            if self.is_whole() { "whole" } else { "NOT WHOLE" },
            self.accounts,
            self.unreadable,
            self.homes,
            self.items,
            self.batches,
            self.snapshots,
            self.chunks,
            self.lost
        )
    }
}

pub fn check(db: &str) -> Result<Found, String> {
    if !std::path::Path::new(db).is_file() {
        return Err(format!("{db}: no such file"));
    }
    let store = Store::open(Some(db))?;
    read(&store).map_err(|e| format!("{e:?}"))
}

fn read(store: &Store) -> Result<Found, Fail> {
    let s = store.writer();
    if !s.is_sound()? {
        return Err(Fail::Internal("the database is damaged".into()));
    }
    let mut found = Found {
        items: s.count("sync")?,
        batches: s.count("batches")?,
        snapshots: s.count("snapshots")?,
        ..Default::default()
    };
    for id in s.identities()? {
        found.accounts += 1;
        let changes = parse_all(s.changes(&id)?, Change::from_value);
        let Ok(log) = Identity::read(id, changes) else {
            found.unreadable += 1;
            continue;
        };
        let others = |c: &&Change| matches!(c.body, Body::SetHome { .. }) && !log.is_master_change(&c.hash());
        found.homes += u64::from(log.changes().iter().any(|c| others(&c)));
    }
    for (_, id, app, c) in s.unchecked(i64::MAX as u64)? {
        found.chunks += 1;
        let path = chunks::path(&store.files, &id, &app, &c.name);
        found.lost += u64::from(!chunks::has(&path, c.size) || chunks::damaged(&path, &c.name));
    }
    Ok(found)
}
