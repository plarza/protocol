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

// Reading.

/// What a node still holds of a journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The newest position.
    pub head: u64,
    /// The position the newest snapshot covers up to; 0 if there is none.
    pub newest: u64,
    /// Batches up to here may have been dropped.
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

/// How a node answers a reader: with the newest snapshot or without, then every entry after
/// `from`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub snapshot: bool,
    pub from: u64,
}

/// Where a reader really stands: at the start if its cursor is from another epoch, or from
/// beyond what the node holds, which means the node lost what the reader saw.
pub open spec fn standing(k: Kept, since: u64, same_epoch: bool) -> u64 {
    if same_epoch && since <= k.head { since } else { 0 }
}

pub fn plan(k: &Kept, since: u64, same_epoch: bool) -> (p: Plan)
    requires
        k.ok(),
    ensures
        // Nothing is missed: whatever the reader hasn't seen is in the snapshot or still held
        // and sent after it.
        forall|seq: u64| standing(*k, since, same_epoch) < seq <= k.head ==>
            (p.snapshot && seq <= k.newest) || (p.from < seq && #[trigger] k.holds(seq)),
        // Nothing is sent twice.
        p.snapshot ==> p.from == k.newest && k.newest > 0,
        !p.snapshot ==> p.from == standing(*k, since, same_epoch),
        // A snapshot is only sent to who needs it.
        p.snapshot ==> standing(*k, since, same_epoch) == 0 || standing(*k, since, same_epoch) < k.dropped,
{
    let at = if same_epoch && since <= k.head { since } else { 0 };
    if k.newest > 0 && (at == 0 || at < k.dropped) {
        Plan { snapshot: true, from: k.newest }
    } else {
        Plan { snapshot: false, from: at }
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
/// drop what the snapshot before covered, so whoever is past that still reads entry by entry.
pub fn snapshot(k: &Kept, base: u64, upto: u64) -> (r: Option<Kept>)
    requires
        k.ok(),
    ensures
        r is Some <==> base == k.newest && k.newest < upto <= k.head,
        r matches Some(after) ==> {
            &&& after.ok()
            &&& after == (Kept { head: k.head, newest: upto, dropped: k.newest })
            // What goes is covered by two snapshots.
            &&& forall|seq: u64| k.holds(seq) && !(#[trigger] after.holds(seq)) ==> seq <= k.newest && seq <= upto
        },
{
    if base == k.newest && k.newest < upto && upto <= k.head {
        Some(Kept { head: k.head, newest: upto, dropped: k.newest })
    } else {
        None
    }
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
