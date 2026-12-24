//! App journals, section 9: sync, snapshots, chunks, moving a journal and writing it again under
//! a new data secret. What is stored, sent and dropped is decided by the verified
//! `aza_core::journal`.
use super::*;
use crate::raw;
use crate::store::{JournalRow, WriterRow};
use aza::aza_core::journal::{self as core, Append, Kept, RewriteFacts};
use aza::journal::{
    ChunkInfo, KeepRequest, MAX_PAGE, MAX_PART, Outcome, Portion, Rewrite, SEAL_OVERHEAD, STAMP_SKEW, Sealed,
    SnapshotRequest, Stored, SyncRequest, envelopes_digest, missing_value,
};

/// How long a chunk nothing refers to is left for a snapshot to name, in seconds.
const CHUNK_GRACE: u64 = 1 << 17;

fn kept(j: &JournalRow) -> Kept {
    Kept { head: j.head, newest: j.newest, dropped: j.dropped }
}

fn sound(j: &JournalRow) -> R<Kept> {
    let k = kept(j);
    if k.dropped <= k.newest && k.newest <= k.head { Ok(k) } else { Err(Fail::Internal("journal positions".into())) }
}

fn too_large(what: &str) -> Fail {
    Fail::TooLarge(format!("{what} is too large"))
}

/// What an answer carries of a journal's entries.
struct Cutting {
    entries: Vec<Vec<u8>>,
    cursor: u64,
    more: bool,
}

/// The items and batches after `from`, without the one at `but`, as many as fit `limit` bytes.
fn entries(s: &Db, id: &Hash, app: &str, j: &JournalRow, from: u64, but: Option<u64>, limit: u64) -> R<Cutting> {
    // Both kinds take their positions from the identity's one counter.
    let mut all: Vec<(u64, u64, bool)> = s.item_sizes(id, app, from)?.into_iter().map(|(q, n)| (q, n, true)).collect();
    all.extend(s.batch_sizes(j.id, from)?.into_iter().filter(|(q, _)| Some(*q) != but).map(|(q, n)| (q, n, false)));
    all.sort_unstable();
    let (seqs, sizes) = all.iter().map(|(q, n, _)| (*q, *n)).unzip();
    let broken = || Fail::Internal("journal positions".into());
    let cut = core::cut(&seqs, &sizes, from, j.head, limit).ok_or_else(broken)?;
    let mut out = Vec::with_capacity(cut.count);
    for (seq, _, item) in &all[..cut.count] {
        let data = if *item { s.item_at(id, app, *seq)? } else { s.batch(j.id, *seq)? };
        let kind = if *item { "item" } else { "batch" };
        out.push(raw::map(vec![("seq", raw::uint(*seq)), (kind, data.ok_or_else(broken)?)]));
    }
    Ok(Cutting { entries: out, cursor: cut.cursor, more: cut.count < all.len() })
}

impl Node {
    fn journal_scope<'a>(app: &'a str, scope: &'a str) -> Scope<'a> {
        Scope { app: Some((app, scope)), ..Default::default() }
    }

    /// Whether another node is the identity's home, so nothing new belongs here.
    fn moved(&self, identity: &Identity) -> bool {
        identity.home().is_some_and(|h| h != self.config.url)
    }

    pub(super) fn sync_journal(&self, s: &Db, id: &Hash, app: &str, req: &Req, body: &SyncRequest) -> R<Reply> {
        let held = self.held(s, id)?;
        let identity = &held.log;
        let (request, scope) = match &body.append {
            Some(_) => (Request::WriteJournal, WRITE),
            None => (Request::ReadJournal, READ),
        };
        let by = self.permit(s, request, req, identity, Self::journal_scope(app, scope))?.by();
        let mut j = s.journal(id, app)?;
        let mut last = s.writer_of(j.id, &by)?;
        let outcome = match &body.append {
            None => None,
            Some(b) if b.writer != by => return Err(forbidden("a batch is written by whoever signs the request")),
            Some(b) if b.ciphertext.len() > MAX_PART + SEAL_OVERHEAD => return Err(too_large("a batch")),
            Some(b) => {
                let outcome = self.append(s, identity, app, b, last)?;
                j = s.journal(id, app)?;
                last = s.writer_of(j.id, &by)?;
                Some(outcome)
            }
        };
        let mut answer = vec![
            ("epoch", Value::from(j.epoch.to_vec()).to_bytes()),
            ("last", raw::uint(last.map_or(0, |w| w.n))),
            ("head", raw::uint(j.head)),
            ("base", raw::uint(j.newest)),
            ("time", raw::uint(aza::change::now_ms())),
        ];
        let limit = body.limit.unwrap_or(MAX_PAGE).min(MAX_PAGE);
        let cutting = if limit == 0 {
            Cutting { entries: Vec::new(), cursor: body.since, more: false }
        } else {
            let plan = core::plan(&sound(&j)?, body.since, body.epoch == j.epoch);
            if plan.snapshot {
                let snapshot = s.snapshot(j.id, j.newest)?;
                answer.push(("snapshot", snapshot.ok_or_else(|| Fail::Internal("snapshot".into()))?));
            }
            let own = match outcome {
                Some(Outcome::Stored(seq)) => Some(seq),
                _ => None,
            };
            entries(s, id, app, &j, plan.from, own, limit)?
        };
        let items = s.item_sizes(id, app, j.newest)?;
        answer.extend([
            ("entries", raw::array(&cutting.entries)),
            ("cursor", raw::uint(cutting.cursor)),
            ("more", Value::from(cutting.more).to_bytes()),
            ("batches", raw::uint(j.batches + items.len() as u64)),
            ("bytes", raw::uint(j.bytes + items.iter().map(|i| i.1).sum::<u64>())),
        ]);
        answer.extend(outcome.map(|o| ("append", o.to_value().to_bytes())));
        if body.log != Some(held.digest) {
            answer.push(("log", raw::array(&s.changes(id)?)));
        }
        let envelopes = s.envelopes_for(id, &by)?;
        if body.envelopes != Some(envelopes_digest(&envelopes)) {
            answer.push(("envelopes", raw::array(&envelopes)));
        }
        Ok(Reply::Cbor(raw::map(answer)))
    }

    /// Stores a client's batch, if it is the client's next.
    fn append(
        &self,
        s: &Db,
        identity: &Identity,
        app: &str,
        b: &aza::journal::Batch,
        last: Option<WriterRow>,
    ) -> R<Outcome> {
        let id = &identity.id;
        if self.moved(identity) {
            return Ok(Outcome::Moved);
        }
        let same = last.is_some_and(|w| w.id == b.id);
        match core::append(last.map_or(0, |w| w.n), b.n, same) {
            Append::Same => return Ok(Outcome::Stored(last.map_or(0, |w| w.seq))),
            Append::Position => return Ok(Outcome::Position),
            Append::Rewound => {
                // Everyone reads from the start again, and so finds what to send again.
                s.set_epoch(s.journal_mut(id, app)?.id, &crypto::random())?;
                return Ok(Outcome::Rewound);
            }
            Append::Store => {}
        }
        if b.secret != identity.current_secret() {
            return Ok(Outcome::Secret);
        }
        if b.time > aza::change::now_ms() + STAMP_SKEW {
            return Ok(Outcome::Clock);
        }
        let data = b.to_value().to_bytes();
        if self.full(s)? || s.usage(id)? + data.len() as u64 > self.config.quota {
            return Ok(Outcome::Full);
        }
        let j = s.journal_mut(id, app)?;
        Ok(Outcome::Stored(s.add_batch(id, app, j.id, &b.writer, b.n, &b.id, &data)?))
    }

    // Snapshots.

    pub(super) fn post_snapshot(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        let by = self.permit(s, Request::WriteJournal, req, &identity, Self::journal_scope(app, WRITE))?.by();
        let body = parsed(SnapshotRequest::from_value(&req.value()?))?;
        let snapshot = &body.snapshot;
        if snapshot.writer != by {
            return Err(forbidden("a snapshot is written by whoever signs the request"));
        }
        if snapshot.ciphertext.len() > MAX_PART + SEAL_OVERHEAD {
            return Err(too_large("a snapshot"));
        }
        let refused = |o: Outcome| Ok(Reply::Value(Value::map([("refused", o.to_value())])));
        if self.moved(&identity) {
            return refused(Outcome::Moved);
        }
        if snapshot.secret != identity.current_secret() {
            return refused(Outcome::Secret);
        }
        let j = s.journal_mut(id, app)?;
        let after = core::snapshot(&sound(&j)?, body.base, snapshot.upto).filter(|_| body.epoch == j.epoch);
        let Some(after) = after else { return refused(Outcome::Position) };
        let mut missing = Vec::new();
        for name in &snapshot.chunks {
            if s.chunk(j.id, name)?.is_none() {
                missing.push(*name);
            }
        }
        if !missing.is_empty() {
            return Ok(Reply::Value(missing_value(&missing)));
        }
        let data = snapshot.to_value().to_bytes();
        if s.usage(id)? + data.len() as u64 > self.config.quota {
            return refused(Outcome::Full);
        }
        s.put_snapshot(j.id, snapshot.upto, &snapshot.chunks, &data)?;
        s.settle(j.id, after.head, after.newest, after.dropped)?;
        self.sweep(s, id, app, j.id)?;
        Ok(Reply::Value(missing_value(&[])))
    }

    /// Drops the chunks nothing needs any more.
    fn sweep(&self, s: &Db, id: &Hash, app: &str, journal: i64) -> R<()> {
        let gone = s.sweep_chunks(journal, now().saturating_sub(CHUNK_GRACE))?;
        let files = &self.store.files;
        s.after.borrow_mut().unused.extend(gone.iter().map(|n| chunks::path(files, id, app, n)));
        Ok(())
    }

    // Chunks.

    /// Stores a chunk. Its bytes reach the disk before the database is held for it: whoever
    /// signed the request is checked first, and again when the database takes the chunk.
    pub(super) fn put_chunk(&self, id: &Hash, app: &str, name: &Hash, req: &Req) -> R<Reply> {
        let size = req.body.len() as u64;
        if req.body.len() > MAX_PART + SEAL_OVERHEAD {
            return Err(too_large("a chunk"));
        }
        let file = req.query.contains_key("file");
        let check = |s: &Db, peek: bool| -> R<bool> {
            let identity = self.identity(s, id)?;
            let scope = Self::journal_scope(app, WRITE);
            self.permit_unless(s, Request::WriteJournal, req, &identity, scope, peek)?;
            if req.body_hash() != *name {
                return Err(Fail::Bad("chunk doesn't match its name".into()));
            }
            let there = s.chunk(s.journal(id, app)?.id, name)?.is_some();
            if !there && (self.full(s)? || s.chunk_usage(id)? + size > self.config.file_quota) {
                return Err(Fail::TooLarge("storage limit reached".into()));
            }
            Ok(there)
        };
        let path = chunks::path(&self.store.files, id, app, name);
        let io = |e: std::io::Error| Fail::Internal(e.to_string());
        let waiting = match self.reading(|s| check(s, true))? {
            true => None,
            false => Some(chunks::write(&path, &req.body).map_err(io)?),
        };
        let stored = self.writing(|s| {
            let there = check(s, false)?;
            if let Some(w) = waiting.as_ref().filter(|_| !there) {
                std::fs::rename(w, &path).map_err(io)?;
            } else if !there {
                // Dropped between the two checks.
                std::fs::rename(chunks::write(&path, &req.body).map_err(io)?, &path).map_err(io)?;
            }
            s.put_chunk(s.journal_mut(id, app)?.id, name, size, file, now())?;
            Ok(Reply::Value(Value::null()))
        });
        if let Some(w) = waiting {
            // Gone already if it was used.
            let _ = std::fs::remove_file(w);
        }
        stored
    }

    pub(super) fn get_chunk(&self, s: &Db, id: &Hash, app: &str, name: &Hash, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::ReadJournal, req, &identity, Self::journal_scope(app, READ))?;
        s.chunk(s.journal(id, app)?.id, name)?.ok_or(Fail::NotFound)?;
        match std::fs::read(chunks::path(&self.store.files, id, app, name)) {
            Ok(data) => Ok(Reply::Octets(data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Fail::NotFound),
            Err(e) => Err(Fail::Internal(e.to_string())),
        }
    }

    pub(super) fn get_chunks(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::ReadJournal, req, &identity, Self::journal_scope(app, READ))?;
        let all = s.chunks(s.journal(id, app)?.id)?.into_iter();
        let all = all.map(|(name, size, file)| ChunkInfo { name, size, file }.to_value());
        Ok(Reply::Value(Value::Array(all.collect())))
    }

    pub(super) fn post_chunks(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::WriteJournal, req, &identity, Self::journal_scope(app, WRITE))?;
        let body = parsed(KeepRequest::from_value(&req.value()?))?;
        let j = s.journal_mut(id, app)?;
        for name in &body.drop {
            s.keep_chunk(j.id, name, false)?;
        }
        let mut missing = Vec::new();
        for name in &body.keep {
            if !s.keep_chunk(j.id, name, true)? {
                missing.push(*name);
            }
        }
        self.sweep(s, id, app, j.id)?;
        Ok(Reply::Value(missing_value(&missing)))
    }

    // Moving.

    /// A portion of a journal as it is stored, every item and both snapshots included.
    pub(super) fn get_portion(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        self.permit_device(s, Request::MoveJournal, req, id)?;
        let since = req.since()?;
        let j = s.journal(id, app)?;
        let cutting = entries(s, id, app, &j, since.min(j.head), None, MAX_PAGE)?;
        let first = since == 0;
        let (snapshots, writers) =
            if first { (s.snapshots(j.id)?, s.writers_of(j.id)?) } else { (Vec::new(), Vec::new()) };
        let writer = |(w, at): (Hash, WriterRow)| {
            Value::map([("writer", w.into()), ("n", at.n.into()), ("id", at.id.into()), ("seq", at.seq.into())])
                .to_bytes()
        };
        Ok(Reply::Cbor(raw::map(vec![
            ("epoch", Value::from(j.epoch.to_vec()).to_bytes()),
            ("entries", raw::array(&cutting.entries)),
            ("snapshots", raw::array(&snapshots)),
            ("writers", raw::array(&writers.into_iter().map(writer).collect::<Vec<_>>())),
            ("dropped", raw::uint(if first { j.dropped } else { 0 })),
            ("first", Value::from(first).to_bytes()),
            ("cursor", raw::uint(cutting.cursor)),
            ("more", Value::from(cutting.more).to_bytes()),
        ])))
    }

    /// Takes a portion of a journal from another node, positions and all. Never into the
    /// identity's home, whose own journal it would replace.
    pub(super) fn post_portion(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::MoveJournal, req, &identity, Scope::default())?;
        if !self.moved(&identity) {
            return Err(forbidden("this node is the identity's home"));
        }
        let p = parsed(Portion::from_value(&req.value()?))?;
        let mut j = s.journal_mut(id, app)?;
        if p.first {
            s.clear_journal(j.id)?;
            s.set_epoch(j.id, &p.epoch)?;
            (j.newest, j.dropped) = (p.snapshots.iter().map(|x| x.upto).max().unwrap_or(0), p.dropped);
        }
        for snapshot in &p.snapshots {
            for name in &snapshot.chunks {
                s.chunk(j.id, name)?
                    .ok_or_else(|| Fail::Bad("chunks go before the snapshots that name them".into()))?;
            }
            s.put_snapshot(j.id, snapshot.upto, &snapshot.chunks, &snapshot.to_value().to_bytes())?;
        }
        for w in &p.writers {
            s.put_writer(j.id, &w.writer, &WriterRow { n: w.n, id: w.id, seq: w.seq })?;
        }
        let mut head = p.cursor.max(j.newest);
        for e in &p.entries {
            head = head.max(e.seq());
            match e {
                Stored::Batch(seq, b) => s.put_batch(j.id, *seq, &b.to_value().to_bytes())?,
                Stored::Item(seq, i) if i.identity == *id && i.app == app => {
                    s.put_item_at(id, app, &i.name, i.version, &i.secret, &i.to_value().to_bytes(), *seq)?;
                }
                Stored::Item(..) => return Err(Fail::Bad("item doesn't match its path".into())),
            }
        }
        if j.dropped > j.newest || self.full(s)? || s.usage(id)? > self.config.quota {
            // Undone whole: part of a portion is no journal.
            return Err(Fail::Undo(Box::new(if j.dropped > j.newest {
                bad("journal portion")
            } else {
                Fail::TooLarge("storage limit reached".into())
            })));
        }
        s.settle(j.id, head, j.newest, j.dropped)?;
        s.raise(id, head)?;
        Ok(Reply::Value(Value::null()))
    }

    // Replacing the data secret.

    pub(super) fn post_rewrite(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::MoveJournal, req, &identity, Scope::default())?;
        let body = parsed(Rewrite::from_value(&req.value()?))?;
        let current = identity.current_secret();
        let j = s.journal(id, app)?;
        // What changed since the device read it is left: it is under the current secret already,
        // or the device finds it when it looks again.
        for e in &body.entries {
            match e {
                Stored::Item(_, i) => {
                    let next = s.sync_item(id, app, &i.name)?.is_some_and(|(v, _)| v + 1 == i.version);
                    if next && i.identity == *id && i.app == app && i.secret == current {
                        s.put_sync(id, app, &i.name, i.version, &i.secret, &i.to_value().to_bytes())?;
                    }
                }
                Stored::Batch(seq, b) => {
                    let Some(old) = s.batch(j.id, *seq)?.and_then(|d| Value::from_bytes(&d)) else { continue };
                    let old = parsed(aza::journal::Batch::from_value(&old))?;
                    let facts = RewriteFacts {
                        same_entry: b.same_entry(&old),
                        stored_current: old.secret == current,
                        new_current: b.secret == current,
                    };
                    if core::rewrites(&facts) {
                        s.put_batch(j.id, *seq, &b.to_value().to_bytes())?;
                    }
                }
            }
        }
        for snapshot in &body.snapshots {
            let Some(old) = s.snapshot(j.id, snapshot.upto)?.and_then(|d| Value::from_bytes(&d)) else { continue };
            let old = parsed(Sealed::from_value(&old))?;
            let facts = RewriteFacts {
                same_entry: snapshot.same_entry(&old),
                stored_current: old.secret == current,
                new_current: snapshot.secret == current,
            };
            if core::rewrites(&facts) {
                s.put_snapshot(j.id, snapshot.upto, &[], &snapshot.to_value().to_bytes())?;
            }
        }
        Ok(Reply::Value(Value::null()))
    }

    /// Checks whoever asks to watch a journal, and gives its newest position.
    pub(super) fn permit_watch(&self, id: &Hash, app: &str, req: &Req) -> R<u64> {
        self.reading(|s| {
            let identity = self.identity(s, id)?;
            self.permit(s, Request::ReadJournal, req, &identity, Self::journal_scope(app, READ))?;
            Ok(s.journal(id, app)?.head)
        })
    }
}
