//! An app's journal on a node, section 9: when a batch is stored, what a reader is sent, what a
//! snapshot lets the node drop, and what a device may write again under a new data secret.
use vstd::prelude::*;

verus! {

// Appending.

/// What a node does with a client's batch number `n`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Append {
    /// It is the client's next batch.
    Store,
    /// It is the client's last batch, sent again: already stored.
    Same,
    /// That number is taken by another batch.
    Position,
    /// The client has sent batches the node doesn't hold: the node lost them.
    Rewound,
}

/// `last` is the number of the newest batch stored from the client (0 if none), and `same`
/// whether that batch's `id` is this one's.
pub open spec fn spec_append(last: u64, n: u64, same: bool) -> Append {
    if n > last {
        if n - last == 1 { Append::Store } else { Append::Rewound }
    } else if n == last && n > 0 && same {
        Append::Same
    } else {
        Append::Position
    }
}

pub fn append(last: u64, n: u64, same: bool) -> (r: Append)
    ensures
        r == spec_append(last, n, same),
{
    if n > last {
        if n - last == 1 { Append::Store } else { Append::Rewound }
    } else if n == last && n > 0 && same {
        Append::Same
    } else {
        Append::Position
    }
}

/// The ids of a client's stored batches after it sent `(n, id)`.
pub open spec fn sent(stored: Seq<nat>, n: u64, id: nat) -> Seq<nat> {
    let same = stored.len() > 0 && stored.last() == id;
    if spec_append(stored.len() as u64, n, same) == Append::Store { stored.push(id) } else { stored }
}

/// A batch sent again after a lost answer is stored exactly once, and only ever at its own
/// number, so a client's batches are numbered 1, 2, 3… with none missing.
pub proof fn lemma_sent_twice_stored_once(stored: Seq<nat>, n: u64, id: nat)
    requires
        stored.len() < u64::MAX,
    ensures
        sent(sent(stored, n, id), n, id) == sent(stored, n, id),
        sent(stored, n, id) != stored ==> n == stored.len() + 1 && sent(stored, n, id)[n - 1] == id,
        n == stored.len() + 1 ==> spec_append(sent(stored, n, id).len() as u64, n, true) == Append::Same,
{
}

// Eras.

/// A stretch of an identity's positions given out by one run of a node, from `first` to the one
/// before the next era's. Each run starts its own the first time it gives out a position, under a
/// random `id`. A cursor names the era its position is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Era {
    pub id: u128,
    pub first: u64,
}

pub open spec fn eras_ok(es: Seq<Era>, head: u64) -> bool {
    &&& forall|i: int, j: int| 0 <= i < j < es.len() ==> (#[trigger] es[i]).first < (#[trigger] es[j]).first
    &&& forall|i: int| 0 <= i < es.len() ==> (#[trigger] es[i]).first <= head
}

/// The last position of era `i`.
pub open spec fn end(es: Seq<Era>, head: u64, i: int) -> int {
    if i + 1 < es.len() { es[i + 1].first - 1 } else { head as int }
}

pub open spec fn within(es: Seq<Era>, head: u64, id: u128, seq: u64, i: int) -> bool {
    0 <= i < es.len() && es[i].id == id && es[i].first <= seq && seq <= end(es, head, i)
}

/// The node gave out position `seq` in era `id`, and still knows it did.
pub open spec fn spec_knows(es: Seq<Era>, head: u64, id: u128, seq: u64) -> bool {
    exists|i: int| #[trigger] within(es, head, id, seq, i)
}

pub fn knows(es: &Vec<Era>, head: u64, id: u128, seq: u64) -> (r: bool)
    requires
        eras_ok(es@, head),
    ensures
        r == spec_knows(es@, head, id, seq),
{
    let mut i: usize = 0;
    while i < es.len()
        invariant
            i <= es.len(),
            eras_ok(es@, head),
            forall|k: int| 0 <= k < i ==> !#[trigger] within(es@, head, id, seq, k),
        decreases es.len() - i,
    {
        let before_next = if i + 1 < es.len() { seq < es[i + 1].first } else { seq <= head };
        if es[i].id == id && es[i].first <= seq && before_next {
            assert(within(es@, head, id, seq, i as int));
            return true;
        }
        assert(!within(es@, head, id, seq, i as int));
        i = i + 1;
    }
    false
}

/// The era position `seq` is from.
pub fn era_of(es: &Vec<Era>, head: u64, seq: u64) -> (id: u128)
    requires
        eras_ok(es@, head),
        es.len() > 0,
        es[0].first == 0,
        seq <= head,
    ensures
        spec_knows(es@, head, id, seq),
{
    let mut i: usize = es.len() - 1;
    while es[i].first > seq
        invariant
            i < es.len(),
            es[0].first == 0,
            eras_ok(es@, head),
            seq <= head,
            i + 1 < es.len() ==> seq < es[i + 1].first,
        decreases i,
    {
        i = i - 1;
    }
    assert(within(es@, head, es[i as int].id, seq, i as int));
    es[i].id
}

/// A node is put back from an older copy (its first `n` eras, up to position `at`) and goes on
/// from there: it has started new eras, `later`, the first right after the copy's last position.
/// Then a cursor from before the copy still holds, and one the copy doesn't reach is known to be
/// no good, however far the node has gone on since. Nobody has to tell the node or its readers.
pub proof fn lemma_restored(es: Seq<Era>, head: u64, n: int, at: u64, later: Seq<Era>, now: u64, id: u128, seq: u64)
    requires
        eras_ok(es, head),
        0 < n <= es.len(),
        eras_ok(es.take(n), at),
        at <= head,
        // What the copy lacks came after it.
        forall|i: int| n <= i < es.len() ==> (#[trigger] es[i]).first > at,
        eras_ok(es.take(n) + later, now),
        later.len() == 0 ==> now == at,
        later.len() > 0 ==> later[0].first == at + 1,
        // Eras' names are random, so no two are the same.
        forall|i: int, j: int| 0 <= i < es.len() && 0 <= j < later.len() ==> (#[trigger] es[i]).id != (#[trigger] later[j]).id,
        spec_knows(es, head, id, seq),
    ensures
        spec_knows(es.take(n) + later, now, id, seq) <==> seq <= at,
{
    let all = es.take(n) + later;
    let k = choose|k: int| #[trigger] within(es, head, id, seq, k);
    if seq <= at {
        assert(k < n);
        assert(all[k] == es[k]);
        if k + 1 < n {
            assert(all[k + 1] == es[k + 1]);
        } else if later.len() > 0 {
            assert(all[k + 1] == later[0]);
        }
        assert(within(all, now, id, seq, k));
    } else if spec_knows(all, now, id, seq) {
        let i = choose|i: int| #[trigger] within(all, now, id, seq, i);
        if i >= n {
            assert(all[i] == later[i - n]);
            assert(es[k].id != later[i - n].id);
        } else {
            assert(all[i] == es[i]);
            if i + 1 < n {
                assert(all[i + 1] == es.take(n)[i + 1]);
            } else if later.len() > 0 {
                assert(all[i + 1] == later[0]);
            }
            assert(false);
        }
    }
}

// Reading.

/// What a node still holds of a journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The newest position.
    pub head: u64,
    /// The position the newest snapshot covers up to; 0 if there is none.
    pub newest: u64,
    /// Batches up to here may have been dropped. The snapshot before the newest, if it is kept,
    /// covers up to exactly here.
    pub dropped: u64,
}

impl Kept {
    pub open spec fn ok(self) -> bool {
        self.dropped <= self.newest <= self.head
    }

    /// The batch at `seq`, if there was one, is still held.
    pub open spec fn holds(self, seq: u64) -> bool {
        self.dropped < seq <= self.head
    }
}

/// How a node answers a reader: with the snapshot that covers up to `snapshot`, or none if that is
/// 0, then every entry after `from`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub snapshot: u64,
    pub from: u64,
}

/// Where a reader really stands: at its cursor if the node knows it (`knows`), else at the start.
pub open spec fn standing(k: Kept, since: u64, known: bool) -> u64 {
    if known && since <= k.head { since } else { 0 }
}

/// `older` asks for the snapshot before the newest, by a reader that can't open that one.
pub fn plan(k: &Kept, since: u64, known: bool, older: bool) -> (p: Plan)
    requires
        k.ok(),
    ensures
        // Nothing is missed: whatever lies after where the reader stands is in the snapshot or
        // still held and sent after it.
        forall|seq: u64| standing(*k, since, known) < seq <= k.head ==>
            seq <= p.snapshot || (p.from < seq && #[trigger] k.holds(seq)),
        // Nothing is sent twice.
        p.snapshot > 0 ==> p.from == p.snapshot,
        p.snapshot == 0 ==> p.from == standing(*k, since, known),
        // The snapshot is one there is, sent only to who needs it.
        p.snapshot == 0 || p.snapshot == k.newest || (older && p.snapshot == k.dropped),
        p.snapshot > 0 ==> standing(*k, since, known) == 0 || standing(*k, since, known) < k.dropped,
{
    let at = if known && since <= k.head { since } else { 0 };
    if k.newest > 0 && (at == 0 || at < k.dropped) {
        let snapshot = if older && k.dropped > 0 { k.dropped } else { k.newest };
        Plan { snapshot, from: snapshot }
    } else {
        Plan { snapshot: 0, from: at }
    }
}

/// How much of what follows goes in one answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    /// How many entries.
    pub count: usize,
    /// The cursor the reader continues from.
    pub cursor: u64,
}

/// Cuts the entries after `from` (their positions and sizes, in order) to about `limit` bytes.
/// `None` if they aren't in order between `from` and `head`.
pub fn cut(seqs: &Vec<u64>, sizes: &Vec<u64>, from: u64, head: u64, limit: u64) -> (r: Option<Cut>)
    requires
        seqs.len() == sizes.len(),
        from <= head,
    ensures
        r matches Some(c) ==> {
            &&& c.count <= seqs.len()
            &&& from <= c.cursor <= head
            // The cursor passes exactly the entries that were sent: none is skipped.
            &&& forall|i: int| 0 <= i < c.count ==> #[trigger] seqs[i] <= c.cursor
            &&& forall|i: int| c.count <= i < seqs.len() ==> #[trigger] seqs[i] > c.cursor
            // Every answer gets somewhere.
            &&& seqs.len() > 0 ==> c.count > 0
            &&& c.count == seqs.len() ==> c.cursor == head
        },
        r is None ==> exists|i: int| 0 <= i < seqs.len() && (
            #[trigger] seqs[i] <= from || seqs[i] > head || (i > 0 && seqs[i] <= seqs[i - 1])),
{
    let n = seqs.len();
    let mut i: usize = 0;
    let mut total: u64 = 0;
    let mut count: usize = 0;
    let mut open = true;
    while i < n
        invariant
            i <= n == seqs.len() == sizes.len(),
            from <= head,
            count <= i,
            i == 0 ==> open,
            open ==> count == i,
            i > 0 ==> count > 0,
            forall|a: int| 0 <= a < i ==> from < #[trigger] seqs[a] <= head,
            forall|a: int, b: int| 0 <= a < b < i ==> #[trigger] seqs[a] < #[trigger] seqs[b],
        decreases n - i,
    {
        let prev = if i == 0 { from } else { seqs[i - 1] };
        if seqs[i] <= prev || seqs[i] > head {
            return None;
        }
        if open {
            let next = if sizes[i] > u64::MAX - total { u64::MAX } else { total + sizes[i] };
            if i > 0 && next > limit {
                open = false;
            } else {
                total = next;
                count = i + 1;
            }
        }
        i = i + 1;
    }
    let cursor = if count == n { head } else { seqs[count - 1] };
    Some(Cut { count, cursor })
}

// Snapshots.

/// Takes a snapshot covering up to `upto`, made by a client that knew the one covering up to
/// `base`: only if that is still the newest, and only of what the node holds. The node may then
/// drop what the snapshot before covered, so whoever is past that still reads entry by entry. When
/// the account is `full` it drops all the new one covers.
pub fn snapshot(k: &Kept, base: u64, upto: u64, full: bool) -> (r: Option<Kept>)
    requires
        k.ok(),
    ensures
        r is Some <==> base == k.newest && k.newest < upto <= k.head,
        r matches Some(after) ==> {
            &&& after.ok()
            &&& after.head == k.head && after.newest == upto
            &&& after.dropped == if full { upto } else { k.newest }
            // What goes is covered by the new snapshot, and unless room is short by the one
            // before it too.
            &&& forall|seq: u64| k.holds(seq) && !(#[trigger] after.holds(seq)) ==> seq <= upto && (full || seq <= k.newest)
        },
{
    if base == k.newest && k.newest < upto && upto <= k.head {
        Some(Kept { head: k.head, newest: upto, dropped: if full { upto } else { k.newest } })
    } else {
        None
    }
}

// Clocks.

/// Whether a node takes a batch whose latest stamp is `time`: no more than `skew` ahead of its
/// clock, or no later than one it took before. So a clock that was wrong once stops nobody after:
/// by `merge::Clock::tick` a client's next stamp has the latest time it has read, or the time now.
pub fn timely(time: u64, now: u64, latest: u64, skew: u64) -> (r: bool)
    ensures
        r <==> time <= latest || time <= now + skew,
{
    time <= latest || time <= now || time - now <= skew
}

// Replacing the data secret.

/// What a node compares before a device's copy of a sealed batch or snapshot replaces the stored
/// one.
pub struct RewriteFacts {
    /// Everything but the secret, nonce, ciphertext and size is the stored one's.
    pub same_entry: bool,
    /// The stored one is already under the current data secret.
    pub stored_current: bool,
    /// The new one is.
    pub new_current: bool,
}

/// A device only ever moves an entry forward, to the current secret, and only once: so an
/// interrupted replacement can be run again, and two devices doing it can't undo each other.
pub open spec fn spec_rewrites(f: RewriteFacts) -> bool {
    f.same_entry && f.new_current && !f.stored_current
}

pub fn rewrites(f: &RewriteFacts) -> (r: bool)
    ensures
        r == spec_rewrites(*f),
{
    f.same_entry && f.new_current && !f.stored_current
}

} // verus!
