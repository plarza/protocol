//! Moving an identity between nodes, section 11 (`aza::moving`). The old home lists everything it
//! holds, a part at a time, and takes nothing new meanwhile: a `set-home` naming the new one is
//! signed first. The new home keeps the parts as they come and puts them in place in one
//! transaction, so there is never half of an identity. Until then it is no home, whatever the log
//! says.
use super::*;
use crate::store::JournalRow;
use aza::moving::{Arrival, Departure, MAX_ROWS, Row, Settle, digest};

/// Where a list of rows goes on: a kind of row (an app's journal past the tables), and the last
/// one of it.
struct Place {
    kind: usize,
    after: u64,
}

impl Place {
    fn parse(s: &str) -> Option<Place> {
        let (kind, after) = s.split_once('.')?;
        Some(Place { kind: kind.parse().ok()?, after: after.parse().ok().filter(|a| *a <= i64::MAX as u64)? })
    }
}

/// What an app's journal came to, while it is put in place.
struct Settling {
    row: JournalRow,
    /// The last batch of each writer: its ID and position.
    last: HashMap<Hash, (Hash, u64)>,
}

fn full() -> Fail {
    Fail::TooLarge("storage limit reached".into())
}

fn journal_of<'a>(journals: &'a mut HashMap<String, Settling>, app: &str) -> R<&'a mut Settling> {
    journals.get_mut(app).ok_or(Fail::Internal("journal".into()))
}

fn undo(e: Fail) -> Fail {
    Fail::Undo(Box::new(e))
}

fn superseded() -> Fail {
    Fail::Conflict("another device is moving this identity, or has".into())
}

impl Node {
    /// Whether this node isn't the identity's home: its log names another, or it is still arriving.
    pub(super) fn away(&self, s: &Db, identity: &Identity) -> R<bool> {
        Ok(identity.home().is_some_and(|h| h != self.config.url) || self.arriving(s, identity)?)
    }

    /// Whether a move to this node goes on. One that began while another node was the home is over
    /// when the log names this one again by a change that was there before: that move's own
    /// `set-home` doesn't count any more, and what this node holds is the identity's.
    pub(super) fn arriving(&self, s: &Db, identity: &Identity) -> R<bool> {
        let Some(a) = s.arrival(&identity.id)? else { return Ok(false) };
        let now = identity.home_change().filter(|_| identity.home().is_some_and(|h| h == self.config.url));
        Ok(match now {
            Some(now) => a.home == Some(now) || !s.knew(&identity.id, &now, a.known)?,
            None => true,
        })
    }

    pub(super) fn get_departure(&self, s: &Db, id: &Hash, req: &Req) -> R<Reply> {
        self.permit_device(s, Request::MoveJournal, req, id)?;
        Ok(Departure { size: s.usage(id)?, counter: s.counter(id)?, apps: s.apps(id)? }.to_value().into())
    }

    pub(super) fn get_leaving(&self, s: &Db, id: &Hash, after: &str, req: &Req) -> R<Reply> {
        self.permit_device(s, Request::MoveJournal, req, id)?;
        let mut at = Place::parse(after).ok_or_else(|| bad("place"))?;
        let apps = s.apps(id)?;
        let (mut rows, mut size) = (Vec::new(), 0);
        while at.kind < store::MOVED.len() + apps.len() {
            let last = match store::MOVED.get(at.kind) {
                Some(table) => s.leaving(id, table, at.after, |row| {
                    size += row.len();
                    rows.push(row);
                    size < MAX_ROWS
                })?,
                None => self.leaving_app(s, id, &apps[at.kind - store::MOVED.len()], at.after, &mut rows, &mut size)?,
            };
            at = match last {
                Some(after) => Place { after, ..at },
                None => Place { kind: at.kind + 1, after: 0 },
            };
            if size >= MAX_ROWS {
                break;
            }
        }
        let mut answer = vec![("rows", raw::array(&rows))];
        if at.kind < store::MOVED.len() + apps.len() {
            answer.push(("next", Value::from(format!("{}.{}", at.kind, at.after).as_str()).to_bytes()));
        }
        Ok(Reply::Cbor(raw::map(answer)))
    }

    /// An app's items, batches and snapshots by position, then what is known of its writers.
    /// Returns where it stopped, unless it is through.
    fn leaving_app(
        &self,
        s: &Db,
        id: &Hash,
        app: &str,
        after: u64,
        rows: &mut Vec<Vec<u8>>,
        size: &mut usize,
    ) -> R<Option<u64>> {
        let (j, name) = (s.journal(id, app)?, Value::from(app).to_bytes());
        let lost = || Fail::Internal("journal positions".into());
        // Twice a position, and one more for a snapshot, which comes after what it covers.
        let from = after / 2;
        let mut all: Vec<(u64, bool)> = s.item_sizes(id, app, from)?.iter().map(|(q, _)| (2 * q, true)).collect();
        all.extend(s.batch_sizes(j.id, from)?.iter().map(|(q, _)| (2 * q, false)));
        all.extend(s.snapshot_positions(j.id)?.iter().map(|q| (2 * q + 1, false)));
        all.retain(|(k, _)| *k > after);
        all.sort_unstable();
        for (key, item) in all {
            let seq = key / 2;
            let row = if item {
                vec![("item", s.item_at(id, app, seq)?.ok_or_else(lost)?)]
            } else if key % 2 == 0 {
                vec![("app", name.clone()), ("batch", s.batch(j.id, seq)?.ok_or_else(lost)?)]
            } else {
                let replaces = Value::from(j.dropped == seq).to_bytes();
                let snapshot = s.snapshot(j.id, seq)?.ok_or_else(lost)?;
                vec![("app", name.clone()), ("replaces", replaces), ("snapshot", snapshot)]
            };
            let row = raw::map(row);
            *size += row.len();
            rows.push(row);
            if *size >= MAX_ROWS {
                return Ok(Some(key));
            }
        }
        for (writer, at) in s.writers_of(j.id)? {
            rows.push(Row::Writer(app.into(), writer, at.n, at.id).to_value().to_bytes());
        }
        if j.latest > 0 {
            rows.push(Row::Latest(app.into(), j.latest).to_value().to_bytes());
        }
        Ok(None)
    }

    /// Announces a move to this node.
    pub(super) fn post_arrival(&self, id: &Hash, req: &Req, turn: Turn) -> R<Reply> {
        let body = parsed(Arrival::from_value(&req.value()?))?;
        if turn != Turn::Log && body.log.len() as u64 > SHORT_LOG {
            return Err(Fail::Turn(Turn::Log));
        }
        for _ in 0..TRIES {
            let kept = self.kept_of(id, &body.log, turn)?;
            let log = match &kept.log {
                Some(log) => log.clone(),
                None => self.reading(turn, |s| self.identity(s, id))?,
            };
            let begun = self.writing(|s| {
                if s.change_count(id)? != kept.count {
                    return Ok(false);
                }
                self.permit(s, Request::PostImport, req, &log, Scope::default())?;
                let here = log.home().is_some_and(|h| h == self.config.url);
                let done = body.home.is_some_and(|h| log.change(&h).is_some());
                if !self.arriving(s, &log)? && (here || done) {
                    return Err(Fail::Conflict("this node is the identity's home already".into()));
                }
                if self.full(s)? || body.size > self.config.quota {
                    return Err(full());
                }
                self.store_kept(s, id, &kept)?;
                kept.done()?;
                s.begin_arrival(id, &body.id, body.counter, body.home.as_ref(), now())?;
                Ok(true)
            })?;
            if begun {
                return Ok(Value::null().into());
            }
        }
        Err(Fail::Busy)
    }

    /// Keeps a part until all are here. Its rows are checked before the database is held.
    pub(super) fn put_part(&self, id: &Hash, arrival: &Hash, n: u64, req: &Req, turn: Turn) -> R<Reply> {
        let rows = req.value()?;
        let rows = rows.as_array().ok_or_else(|| bad("rows"))?;
        let log = self.reading(turn, |s| self.identity(s, id))?;
        if !rows.iter().all(|r| Row::from_value(r).is_ok_and(|r| r.sound(&log, aza::change::now_ms()))) {
            return Err(bad("rows"));
        }
        self.writing_with(self.bring(Some(*id), turn), |s| {
            self.permit_device(s, Request::MoveJournal, req, id)?;
            s.arrival(id)?.filter(|a| a.id == *arrival).ok_or_else(superseded)?;
            let hash = req.body_hash();
            match s.part_hash(id, n)? {
                // Sent again because the answer was lost.
                Some(held) if held == hash => return Ok(Value::null().into()),
                Some(_) => return Err(bad("part")),
                None if n != s.part_count(id)? => return Err(bad("part")),
                None => {}
            }
            let most = 2 * self.config.quota + self.config.inbox_quota;
            if self.full(s)? || s.parts_size(id)? + req.body.len() as u64 > most {
                return Err(full());
            }
            s.put_part(id, n, &hash, req.body.bytes())?;
            Ok(Value::null().into())
        })
    }

    /// Puts everything that arrived in place, and becomes the identity's home.
    pub(super) fn post_settle(&self, id: &Hash, arrival: &Hash, req: &Req, turn: Turn) -> R<Reply> {
        let body = parsed(Settle::from_value(&req.value()?))?;
        for _ in 0..TRIES {
            let kept = self.kept_of(id, &body.log, turn)?;
            let log = match &kept.log {
                Some(log) => log.clone(),
                None => self.reading(turn, |s| self.identity(s, id))?,
            };
            let settled = self.writing_with(self.bring(Some(*id), turn), |s| {
                if s.change_count(id)? != kept.count {
                    return Ok(false);
                }
                self.permit_device(s, Request::MoveJournal, req, id)?;
                let held = s.arrival(id)?.filter(|a| a.id == *arrival).ok_or_else(superseded)?;
                self.store_kept(s, id, &kept).map_err(undo)?;
                kept.done().map_err(undo)?;
                if log.home().is_none_or(|h| h != self.config.url) || !self.arriving(s, &log)? {
                    return Err(undo(Fail::Conflict("the log doesn't say that the identity moves here".into())));
                }
                if !body.without {
                    let parts = s.part_hashes(id)?;
                    // Every home has something: nothing at all is no copy of one.
                    if parts.is_empty() || parts.len() as u64 != body.parts || digest(&parts) != body.digest {
                        return Err(undo(bad("parts")));
                    }
                    self.settle(s, id, parts.len() as u64, held.counter).map_err(undo)?;
                }
                s.end_arrival(id)?;
                Ok(true)
            })?;
            if settled {
                return Ok(Value::null().into());
            }
        }
        Err(Fail::Busy)
    }

    /// Stores the rows that arrived in place of all this node held, at positions of its own: past
    /// any the old home gave out, so a client of the old API that asks for what is new gets it all.
    fn settle(&self, s: &Db, id: &Hash, parts: u64, counter: u64) -> R<()> {
        s.clear_identity(id)?;
        s.raise(id, counter.min(1 << 53))?;
        s.start_run(id);
        let start = s.bump(id)?;
        let mut journals: HashMap<String, Settling> = HashMap::new();
        for n in 0..parts {
            let rows = s.part(id, n)?.and_then(|p| Value::from_bytes(&p));
            let rows = rows.as_ref().and_then(Value::as_array).ok_or_else(|| Fail::Internal("part".into()))?;
            for row in rows {
                let row = parsed(Row::from_value(row))?;
                if let Some(app) = row.app().filter(|a| !journals.contains_key(*a)) {
                    let row = JournalRow { id: s.journal_mut(id, app)?.id, ..Default::default() };
                    journals.insert(app.into(), Settling { row, last: HashMap::new() });
                }
                self.settle_row(s, id, start, row, &mut journals)?;
            }
        }
        for (app, j) in journals {
            for name in s.snapshot_names(j.row.id)? {
                self.chunk_here(s, j.row.id, id, &app, &name)?
                    .ok_or_else(|| Fail::Bad("chunks go before the snapshots that name them".into()))?;
            }
            s.settle(j.row.id, j.row.head, j.row.newest, j.row.dropped)?;
            s.set_latest(j.row.id, j.row.latest)?;
        }
        if s.usage(id)? > self.config.quota || s.inbox_usage(id)? > self.config.inbox_quota {
            return Err(full());
        }
        Ok(())
    }

    fn settle_row(&self, s: &Db, id: &Hash, start: u64, row: Row, journals: &mut HashMap<String, Settling>) -> R<()> {
        match &row {
            Row::Certificate(c) => s.add_certificate(id, &c.client_fp(), &c.to_bytes())?,
            Row::Envelope(e) => s.add_envelope(id, &e.holder, &e.to_value().to_bytes())?,
            Row::Profile(p) => s.put_profile(id, &p.by, &p.to_value().to_bytes())?,
            Row::Record(r) => s.put_record(id, &r.app, &r.name, r.version, &r.to_value().to_bytes())?,
            Row::Blob(data) => s.put_blob(id, &sha256(data), data)?,
            Row::Tag(t) => s.put_tag(id, &t.tag, &t.app, t.current, &t.by)?,
            Row::Registration(tag, c) => s.put_registration(id, tag, &c.client_fp(), &c.to_bytes())?,
            Row::Inbox(b, i) => s.add_inbox(id, &b.segment(), &i.to, &i.hash(), &i.to_value().to_bytes())?,
            Row::KeyPackage(tag, client, k) => s.add_key_package(id, tag, client, &k.to_value().to_bytes())?,
            Row::Item(i) => {
                s.allowing_items(|| s.put_sync(id, &i.app, &i.name, i.version, &i.secret, &i.to_value().to_bytes()))?;
            }
            Row::Batch(app, b) => {
                let (j, seq) = (journal_of(journals, app)?, s.bump(id)?);
                s.put_batch(j.row.id, seq, &b.to_value().to_bytes())?;
                j.last.insert(b.writer, (b.id, seq));
                j.row.head = seq;
            }
            Row::Snapshot(app, snapshot, replaces) => {
                let (j, upto) = (journal_of(journals, app)?, s.bump(id)?);
                let snapshot = aza::journal::Sealed { upto, ..snapshot.clone() };
                s.put_snapshot(j.row.id, upto, &snapshot.chunks, &snapshot.to_value().to_bytes())?;
                (j.row.head, j.row.newest) = (upto, upto);
                if *replaces {
                    j.row.dropped = upto;
                }
            }
            Row::Writer(app, writer, n, last) => {
                let j = journal_of(journals, app)?;
                // Where a batch that isn't here any more was is before all that is.
                let seq = j.last.get(writer).filter(|(id, _)| id == last).map_or(start, |(_, seq)| *seq);
                s.put_writer(j.row.id, writer, &store::WriterRow { n: *n, id: *last, seq })?;
                j.row.head = j.row.head.max(seq);
            }
            Row::Latest(app, time) => journal_of(journals, app)?.row.latest = *time,
        }
        Ok(())
    }

    /// Forgets a move to this node.
    pub(super) fn delete_arrival(&self, s: &Db, id: &Hash, req: &Req) -> R<Reply> {
        self.permit_device(s, Request::MoveJournal, req, id)?;
        s.end_arrival(id)?;
        Ok(Value::null().into())
    }
}
