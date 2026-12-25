//! App journals, section 9: sync, snapshots, chunks, moving a journal and writing it again under
//! a new data secret. What is stored, sent and dropped is decided by the verified
//! `aza_core::journal`.
use super::*;
use crate::raw;
use crate::store::{ChunkRow, JournalRow, Kind, WriterRow};
use aza::aza_core::journal::{self as core, Append, Era, Kept, RewriteFacts};
use aza::journal::{
    ChunkInfo, Epoch, KeepRequest, MAX_PAGE, MAX_PART, Outcome, Rewrite, SEAL_OVERHEAD, STAMP_SKEW, Sealed,
    SnapshotRequest, Stored, SyncRequest, envelopes_digest, missing_value,
};

/// How long a chunk nothing refers to is left for a record or a snapshot to name, in seconds.
const CHUNK_GRACE: u64 = 1 << 17;
/// The same for a snapshot's parts while the node is out of room.
const SHORT_GRACE: u64 = 1 << 10;
/// What part of `max_total` such parts may come to on top of it.
const RESERVE: u64 = 4;
/// How many chunks' bytes are looked at in one sweep.
const CHECKED: u64 = 1 << 7;

fn kept(j: &JournalRow) -> Kept {
    Kept { head: j.head, newest: j.newest, dropped: j.dropped }
}

fn sound(j: &JournalRow) -> R<Kept> {
    let k = kept(j);
    if k.dropped <= k.newest && k.newest <= k.head { Ok(k) } else { Err(Fail::Internal("journal positions".into())) }
}

/// The runs an identity's positions are from, and the newest position.
fn eras(s: &Db, id: &Hash) -> R<(Vec<Era>, u64)> {
    let (eras, counter) = (s.eras(id)?, s.counter(id)?);
    let rising = eras.windows(2).all(|e| e[0].first < e[1].first);
    if !rising || eras.last().is_some_and(|e| e.first > counter) {
        return Err(Fail::Internal("runs of positions".into()));
    }
    Ok((eras, counter))
}

fn id_of(epoch: &Epoch) -> u128 {
    u128::from_be_bytes(*epoch)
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

    pub(super) fn sync_journal(&self, s: &Db, id: &Hash, app: &str, req: &Req, body: &SyncRequest) -> R<Reply> {
        let held = self.held(s, id)?;
        let identity = &held.log;
        let (request, scope) = match &body.append {
            Some(_) => (Request::WriteJournal, WRITE),
            None => (Request::ReadJournal, READ),
        };
        let by = self.permit(s, request, req, identity, Self::journal_scope(app, scope))?.by();
        if self.arriving(s, identity)? {
            return Err(Fail::Moved);
        }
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
            ("last", raw::uint(last.map_or(0, |w| w.n))),
            ("head", raw::uint(j.head)),
            ("base", raw::uint(j.newest)),
            ("time", raw::uint(aza::change::now_ms())),
        ];
        let limit = body.limit.unwrap_or(MAX_PAGE).min(MAX_PAGE);
        let cutting = if limit == 0 {
            answer.push(("epoch", Value::from(body.epoch.to_vec()).to_bytes()));
            answer.push(("rewound", Value::from(false).to_bytes()));
            Cutting { entries: Vec::new(), cursor: body.since, more: false }
        } else {
            let (eras, counter) = eras(s, id)?;
            let known = body.since <= j.head && core::knows(&eras, counter, id_of(&body.epoch), body.since);
            let older = body.older || !self.is_whole(s, &j, id, app)?;
            let mut held = sound(&j)?;
            if older && held.dropped == 0 {
                // Everything it covers is still here.
                held.newest = 0;
            }
            let plan = core::plan(&held, body.since, known, older);
            if plan.snapshot > 0 {
                let snapshot = s.snapshot(j.id, plan.snapshot)?;
                answer.push(("snapshot", snapshot.ok_or_else(|| Fail::Internal("snapshot".into()))?));
            }
            let own = match outcome {
                Some(Outcome::Stored(seq)) => Some(seq),
                _ => None,
            };
            let cutting = entries(s, id, app, &j, plan.from, own, limit)?;
            let epoch = core::era_of(&eras, counter, cutting.cursor.min(counter)).to_be_bytes();
            answer.push(("epoch", Value::from(epoch.to_vec()).to_bytes()));
            answer.push(("rewound", Value::from(!known).to_bytes()));
            cutting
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
        if self.away(s, identity)? {
            return Ok(Outcome::Moved);
        }
        let same = last.is_some_and(|w| w.id == b.id);
        match core::append(last.map_or(0, |w| w.n), b.n, same) {
            Append::Same => return Ok(Outcome::Stored(last.map_or(0, |w| w.seq))),
            Append::Position => return Ok(Outcome::Position),
            // Everyone else learns of it from their own cursors.
            Append::Rewound => return Ok(Outcome::Rewound),
            Append::Store => {}
        }
        if b.secret != identity.current_secret() {
            return Ok(Outcome::Secret);
        }
        let j = s.journal(id, app)?;
        if !core::timely(b.time, aza::change::now_ms(), j.latest, STAMP_SKEW) {
            return Ok(Outcome::Clock);
        }
        let data = b.to_value().to_bytes();
        if self.full(s)? || s.usage(id)? + data.len() as u64 > self.config.quota {
            return Ok(Outcome::Full);
        }
        let j = s.journal_mut(id, app)?;
        Ok(Outcome::Stored(s.add_batch(id, app, j.id, &b.writer, b.n, &b.id, b.time, &data)?))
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
        if self.away(s, &identity)? {
            return refused(Outcome::Moved);
        }
        if snapshot.secret != identity.current_secret() {
            return refused(Outcome::Secret);
        }
        let j = s.journal_mut(id, app)?;
        let (eras, counter) = eras(s, id)?;
        if !core::knows(&eras, counter, id_of(&body.epoch), snapshot.upto) {
            return refused(Outcome::Position);
        }
        let data = snapshot.to_value().to_bytes();
        let (used, size) = (s.usage(id)?, data.len() as u64);
        // Out of room, the node lets go of all the snapshot covers at once, and takes it if that
        // leaves the account no fuller than it was: this is how room is made.
        let full = self.full(s)? || used + size > self.config.quota;
        let Some(after) = core::snapshot(&sound(&j)?, body.base, snapshot.upto, full) else {
            return refused(Outcome::Position);
        };
        let mut missing = Vec::new();
        for name in &snapshot.chunks {
            if self.chunk_here(s, j.id, id, app, name)?.is_none() {
                missing.push(*name);
            }
        }
        if !missing.is_empty() {
            for name in &snapshot.chunks {
                s.touch_chunk(j.id, name, now())?;
            }
            return Ok(Reply::Value(missing_value(&missing)));
        }
        if full && size > s.covered(j.id, snapshot.upto)? {
            return refused(Outcome::Full);
        }
        s.put_snapshot(j.id, snapshot.upto, &snapshot.chunks, &data)?;
        s.settle(j.id, after.head, after.newest, after.dropped)?;
        // Out of room, what the snapshot replaced goes at once; whoever was sending parts of another
        // one finds them missing and sends them again.
        self.sweep(s, id, app, j.id, if full { 0 } else { CHUNK_GRACE })?;
        Ok(Reply::Value(missing_value(&[])))
    }

    /// Whether every part of a journal's newest snapshot is on the disk.
    fn is_whole(&self, s: &Db, j: &JournalRow, id: &Hash, app: &str) -> R<bool> {
        for name in s.named_by(j.id, j.newest)? {
            if self.chunk_here(s, j.id, id, app, &name)?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// A chunk's row, if its bytes are on the disk too: the two come apart when one is put back
    /// from a copy without the other.
    pub(super) fn chunk_here(&self, s: &Db, journal: i64, id: &Hash, app: &str, name: &Hash) -> R<Option<ChunkRow>> {
        let row = s.chunk(journal, name)?;
        Ok(row.filter(|c| chunks::has(&chunks::path(&self.store.files, id, app, name), c.size)))
    }

    /// Drops the chunks nothing needs any more.
    fn sweep(&self, s: &Db, id: &Hash, app: &str, journal: i64, grace: u64) -> R<()> {
        let gone = s.sweep_chunks(journal, now().saturating_sub(grace) + u64::from(grace == 0))?;
        let files = &self.store.files;
        s.after.borrow_mut().unused.extend(gone.iter().map(|n| chunks::path(files, id, app, n)));
        Ok(())
    }

    /// Drops them in every journal, those nobody writes to any more included.
    pub fn sweep_all(&self) {
        let swept = self.writing(|s| {
            for (journal, id, app) in s.unswept(now().saturating_sub(CHUNK_GRACE))? {
                self.sweep(s, &id, &app, journal, CHUNK_GRACE)?;
            }
            Ok(s.sweep_arrivals(now().saturating_sub(CHUNK_GRACE))?)
        });
        if let Err(e) = swept {
            eprintln!("aza node: {e:?}");
        }
    }

    /// Looks whether the chunks not looked at for longest still are what they were, and deletes the
    /// file of one that isn't: then it counts as missing, and whoever has it is asked for it.
    pub fn check_chunks(&self) {
        let checked = || -> R<()> {
            for (journal, id, app, c) in self.reading(Turn::Read, |s| Ok(s.unchecked(CHECKED)?))? {
                let path = chunks::path(&self.store.files, &id, &app, &c.name);
                let damaged = chunks::damaged(&path, &c.name);
                self.writing(|s| {
                    // Again, alone: it may have been replaced meanwhile.
                    if damaged && chunks::damaged(&path, &c.name) {
                        eprintln!("aza node: a chunk was damaged: {}", path.display());
                        let _ = std::fs::remove_file(&path);
                    }
                    Ok(s.set_checked(journal, &c.name, now())?)
                })?;
            }
            Ok(())
        };
        if let Err(e) = checked() {
            eprintln!("aza node: {e:?}");
        }
    }

    /// Notes that this database is in use. Chunks wait for whoever may name them only while it is:
    /// a database put back from a copy, or one that lay still, gives them all the time again.
    pub fn stay_alive(&self) {
        let alive = self.writing(|s| {
            if s.fact("alive")?.is_none_or(|at| now().saturating_sub(at) > 4 * ALIVE_EVERY) {
                s.touch_chunks(now())?;
            }
            Ok(s.set_fact("alive", now())?)
        });
        if let Err(e) = alive {
            eprintln!("aza node: {e:?}");
        }
    }

    /// Whether an account and the node have room for `size` more bytes of a kind of chunk.
    /// Files have limits of their own, so they never take room from anything else; a snapshot's
    /// parts are what the account's small data comes to, twice at most. Where there is none, there
    /// still is for the parts of a snapshot that lets go of as much, or nobody could make any.
    fn room_for(&self, s: &Db, id: &Hash, app: &str, kind: Kind, size: u64) -> R<bool> {
        let mine = s.usages(id)?;
        Ok(match kind {
            Kind::Part if mine.parts + size <= 2 * self.config.quota && !self.full(s)? => true,
            Kind::Part => {
                let j = s.journal(id, app)?.id;
                let reserve = self.config.max_total.map_or(u64::MAX, |max| max / RESERVE);
                let gone = s.covered(j, i64::MAX as u64)? + s.named_parts(j)?;
                let fits = |s: &Db| {
                    Ok::<_, Fail>(s.pending_parts(Some(j))? + size <= gone && s.pending_parts(None)? + size <= reserve)
                };
                // What an earlier try left.
                if !fits(s)? && !s.reads_only()? {
                    for (journal, id, app) in s.unswept(now().saturating_sub(SHORT_GRACE))? {
                        self.sweep(s, &id, &app, journal, SHORT_GRACE)?;
                    }
                }
                s.reads_only()? || fits(s)?
            }
            _ => {
                let max = self.config.max_files.unwrap_or(u64::MAX);
                mine.files + size <= self.config.file_quota && s.all_usages()?.files + size <= max
            }
        })
    }

    /// Refuses a client whose account's home is another node: what it stores here nobody would
    /// find. A device stores here while moving.
    fn at_home(&self, s: &Db, identity: &Identity, p: &Principal) -> R<()> {
        match p {
            Principal::Client { .. } if self.away(s, identity)? => Err(Fail::Moved),
            _ => Ok(()),
        }
    }

    // Chunks.

    /// Stores a chunk. Its bytes reach the disk before the database is held for it: whoever
    /// signed the request is checked first, and again when the database takes the chunk.
    pub(super) fn put_chunk(&self, id: &Hash, app: &str, name: &Hash, req: &Req, turn: Turn) -> R<Reply> {
        let size = req.body.len() as u64;
        if req.body.len() > MAX_PART + SEAL_OVERHEAD {
            return Err(too_large("a chunk"));
        }
        let kind = if req.query.contains_key("file") { Kind::File } else { Kind::Part };
        let path = chunks::path(&self.store.files, id, app, name);
        // Whether these very bytes are on the disk already.
        let check = |s: &Db, peek: bool| -> R<(ChunkRow, bool)> {
            let identity = self.identity(s, id)?;
            let scope = Self::journal_scope(app, WRITE);
            let p = self.permit_unless(s, Request::WriteJournal, req, &identity, scope, peek)?;
            self.at_home(s, &identity, &p)?;
            if req.body_hash() != *name {
                return Err(Fail::Bad("chunk doesn't match its name".into()));
            }
            let held = s.chunk(s.journal(id, app)?.id, name)?;
            // A snapshot's part that a file needs too is a file's; not the other way round.
            let kind = if held.is_some_and(|c| c.kind == Kind::File) { Kind::File } else { kind };
            let counted = held.is_some_and(|c| (c.kind == Kind::Part) == (kind == Kind::Part));
            if !counted && !self.room_for(s, id, app, kind, size)? {
                return Err(Fail::TooLarge("storage limit reached".into()));
            }
            let here = held.is_some() && chunks::holds(&path, req.body.bytes());
            Ok((ChunkRow { name: *name, size, kind }, here))
        };
        let io = |e: std::io::Error| Fail::Internal(e.to_string());
        let waiting = match self.reading(turn, |s| check(s, true))?.1 {
            true => None,
            false => Some(chunks::write(&path, req.body.bytes()).map_err(io)?),
        };
        let stored = self.writing_with(self.bring(Some(*id), turn), |s| {
            let (chunk, here) = check(s, false)?;
            match &waiting {
                Some(w) if !here => std::fs::rename(w, &path).map_err(io)?,
                // Dropped between the two checks.
                None if !here => {
                    std::fs::rename(chunks::write(&path, req.body.bytes()).map_err(io)?, &path).map_err(io)?;
                }
                _ => {}
            }
            s.put_chunk(s.journal_mut(id, app)?.id, &chunk, now())?;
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
            Ok(data) if sha256(&data) == *name => Ok(Reply::Octets(data)),
            // Damaged: `check_chunks` comes to it.
            Ok(_) => Err(Fail::NotFound),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Fail::NotFound),
            Err(e) => Err(Fail::Internal(e.to_string())),
        }
    }

    pub(super) fn get_chunks(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::ReadJournal, req, &identity, Self::journal_scope(app, READ))?;
        let files = &self.store.files;
        let here = |c: &ChunkRow| chunks::has(&chunks::path(files, id, app, &c.name), c.size);
        let all = s.chunks(s.journal(id, app)?.id)?.into_iter().filter(here);
        let all = all.map(|c| ChunkInfo { name: c.name, size: c.size, file: c.kind == Kind::File }.to_value());
        Ok(Reply::Value(Value::Array(all.collect())))
    }

    /// Notes which chunks files need and which they don't any more. Either way a chunk stays for
    /// `CHUNK_GRACE` from now: another device may be about to name it.
    pub(super) fn post_chunks(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        let p = self.permit(s, Request::WriteJournal, req, &identity, Self::journal_scope(app, WRITE))?;
        self.at_home(s, &identity, &p)?;
        let body = parsed(KeepRequest::from_value(&req.value()?))?;
        let j = s.journal(id, app)?;
        for name in &body.drop {
            if let Some(c) = s.chunk(j.id, name)?.filter(|c| c.kind == Kind::File) {
                s.put_chunk(j.id, &ChunkRow { kind: Kind::Dropped, ..c }, now())?;
            }
        }
        let mut missing = Vec::new();
        for name in &body.keep {
            let Some(c) = self.chunk_here(s, j.id, id, app, name)? else {
                missing.push(*name);
                continue;
            };
            if c.kind == Kind::Part && !self.room_for(s, id, app, Kind::File, c.size)? {
                return Err(Fail::TooLarge("storage limit reached".into()));
            }
            s.put_chunk(j.id, &ChunkRow { kind: Kind::File, ..c }, now())?;
        }
        Ok(Reply::Value(missing_value(&missing)))
    }

    // Replacing the data secret.

    /// A portion of a journal as it is stored, items and both snapshots included.
    pub(super) fn get_portion(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        self.permit_device(s, Request::MoveJournal, req, id)?;
        let since = req.since()?;
        let j = s.journal(id, app)?;
        let cutting = entries(s, id, app, &j, since.min(j.head), None, MAX_PAGE)?;
        let snapshots = if since == 0 { s.snapshots(j.id)? } else { Vec::new() };
        Ok(Reply::Cbor(raw::map(vec![
            ("entries", raw::array(&cutting.entries)),
            ("snapshots", raw::array(&snapshots)),
            ("cursor", raw::uint(cutting.cursor)),
            ("more", Value::from(cutting.more).to_bytes()),
        ])))
    }

    pub(super) fn post_rewrite(&self, s: &Db, id: &Hash, app: &str, req: &Req) -> R<Reply> {
        let identity = self.identity(s, id)?;
        self.permit(s, Request::MoveJournal, req, &identity, Scope::default())?;
        if self.away(s, &identity)? {
            return Err(Fail::Moved);
        }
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
                        let data = i.to_value().to_bytes();
                        s.allowing_items(|| s.put_sync(id, app, &i.name, i.version, &i.secret, &data))?;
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

    /// Checks whoever asks to watch a journal, and gives its newest position. To `peek` is to
    /// check again.
    pub(super) fn permit_watch(&self, id: &Hash, app: &str, req: &Req, turn: Turn, peek: bool) -> R<u64> {
        self.reading(turn, |s| {
            let identity = self.identity(s, id)?;
            let scope = Self::journal_scope(app, READ);
            self.permit_unless(s, Request::ReadJournal, req, &identity, scope, peek)?;
            Ok(s.journal(id, app)?.head)
        })
    }
}
