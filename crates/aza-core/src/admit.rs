//! Which uploaded changes a node keeps (section 11). A log has room for a fixed number of changes,
//! shared out so that whoever fills their part leaves the others theirs: a thief can't keep the
//! master from repairing the identity, nor devices the master added separately from signing out
//! the stolen one, and a stranger can't make a log of their own that takes long to read.
//!
//! - What an ordinary device signs counts toward its **owner**. A device is its own owner if the
//!   master added it, or if it has a **seat**: the first `SEATS` devices that ordinary devices add
//!   get one, for good. Any other counts toward the owner of the device that added it. So devices a
//!   thief adds share a few rooms at most, and none is one the person's own devices have.
//! - An owner has room for `BY_OWNER` changes, and all owners together for `ORDINARY`. An owner's
//!   first sign-out of each device that counts (section 5.4, step 4) has room of its own: `OUTS_BY_OWNER`
//!   and `OUTS`. A thief has at most one owner and all the seats, which is about half of each.
//! - The master has room for `MASTER` changes, and for `REPAIRS` that remove a device, announce a
//!   secret or hand the role on, which nobody else can use.
//! - A `genesis` change that isn't the identity's, or a `set-master` that doesn't reveal the next
//!   key of a link, is refused: anyone can sign one with a key of their own. A `set-master` that
//!   does counts toward that link, so competing handoffs still reach the log.
//! - An `add-device` that wouldn't be applied is refused, and a `set-home` that isn't the master's.
use crate::log::*;
use crate::spec::*;
use vstd::prelude::*;

verus! {

pub const SEATS: u64 = 8;
pub const BY_OWNER: u64 = 128;
pub const ORDINARY: u64 = 2048;
pub const OUTS_BY_OWNER: u64 = 32;
pub const OUTS: u64 = 512;
pub const MASTER: u64 = 512;
pub const REPAIRS: u64 = 512;

/// The first link, from the `k`-th on, whose `next` is `h`.
pub open spec fn link_with_next(cs: Seq<Change>, links: Seq<usize>, h: Seq<u8>, k: int) -> Option<int>
    decreases links.len() - k,
{
    if k < 0 || k >= links.len() {
        None
    } else if next_of(cs[links[k] as int].body) == h {
        Some(links[k] as int)
    } else {
        link_with_next(cs, links, h, k + 1)
    }
}

/// Who signed change i: the device `by` names, or for a `set-master` the link whose next key it
/// reveals.
pub open spec fn signer(cs: Seq<Change>, links: Seq<usize>, i: int) -> Option<int> {
    match cs[i].body {
        Body::SetMaster { reveal, .. } => link_with_next(cs, links, reveal@, 0),
        _ => match cs[i].by {
            By::Change(j) => Some(j as int),
            _ => None,
        },
    }
}

/// Which room a change takes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Room {
    Repair,
    Master,
    /// An owner's first sign-out of a device.
    Out(usize),
    /// Anything else an owner's devices sign.
    Own(usize),
}

/// What is known of the log: its changes, the links of the master chain, which changes are the
/// master's, which are applied and which are sign-outs that count.
pub struct Log {
    pub cs: Seq<Change>,
    pub links: Seq<usize>,
    pub mc: Seq<bool>,
    pub applied: Seq<bool>,
    pub outs: Seq<bool>,
}

impl Log {
    /// Change j is an `add-device` an ordinary device signed.
    pub open spec fn adds(self, j: int) -> bool {
        self.cs[j].body is AddDevice && !self.mc[j]
    }

    /// How many of those are kept among the first `k` changes.
    pub open spec fn added(self, kept: Seq<bool>, k: int) -> nat
        decreases k,
    {
        if k <= 0 {
            0
        } else {
            self.added(kept, k - 1) + if kept[k - 1] && self.adds(k - 1) { 1nat } else { 0nat }
        }
    }

    /// Device s has a seat, given which of the first i changes are kept.
    pub open spec fn seat(self, kept: Seq<bool>, i: int, s: int) -> bool {
        0 <= s < i && kept[s] && self.adds(s) && self.added(kept, s) < SEATS
    }

    /// Whom device s counts toward, looking back at most `fuel` devices.
    pub open spec fn owner(self, kept: Seq<bool>, i: int, s: int, fuel: nat) -> int
        decreases fuel,
    {
        if fuel == 0 || !self.adds(s) || self.seat(kept, i, s) {
            s
        } else {
            match self.cs[s].by {
                By::Change(j) => self.owner(kept, i, j as int, (fuel - 1) as nat),
                _ => s,
            }
        }
    }

    /// Whom change i counts toward, by what is kept before it.
    pub open spec fn owner_of(self, kept: Seq<bool>, i: int) -> Option<int> {
        match signer(self.cs, self.links, i) {
            Some(s) => Some(self.owner(kept, i, s, self.cs.len())),
            None => None,
        }
    }

    /// Change i is a sign-out that counts, by a device of owner o, of device d.
    pub open spec fn out(self, kept: Seq<bool>, i: int, o: int, d: usize) -> bool {
        self.outs[i] && self.owner_of(kept, i) == Some(o) && self.cs[i].body == (Body::SignOut { device: Some(d) })
    }

    /// The room change i takes, given which of the changes before it are kept; `None` if it is
    /// refused whatever room there is.
    pub open spec fn room(self, kept: Seq<bool>, i: int) -> Option<Room> {
        if self.mc[i] {
            match self.cs[i].body {
                Body::RemoveDevice { .. } | Body::NewSecret | Body::SetMaster { .. } | Body::Genesis { .. } => Some(Room::Repair),
                _ => Some(Room::Master),
            }
        } else if self.cs[i].body is Genesis || self.cs[i].body is SetHome || (self.cs[i].body is AddDevice && !self.applied[i]) {
            None
        } else {
            match self.owner_of(kept, i) {
                None => None,
                Some(o) => if self.first_out(kept, i, o) { Some(Room::Out(o as usize)) } else { Some(Room::Own(o as usize)) },
            }
        }
    }

    pub open spec fn first_out(self, kept: Seq<bool>, i: int, o: int) -> bool {
        match self.cs[i].body {
            Body::SignOut { device: Some(d) } => self.outs[i] && forall|j: int| 0 <= j < i ==> !(kept[j] && #[trigger] self.out(kept, j, o, d)),
            _ => false,
        }
    }

    /// How many of the first `k` changes are kept and take room that `f` picks.
    pub open spec fn taken(self, kept: Seq<bool>, f: spec_fn(Room) -> bool, k: int) -> nat
        decreases k,
    {
        if k <= 0 {
            0
        } else {
            let j = k - 1;
            self.taken(kept, f, j) + match self.room(kept, j) {
                Some(r) => if kept[j] && f(r) { 1nat } else { 0nat },
                None => 0nat,
            }
        }
    }

    /// Whether there is room for uploaded change i, given what is kept of the changes before it.
    pub open spec fn admits(self, kept: Seq<bool>, i: int) -> bool {
        match self.room(kept, i) {
            None => false,
            Some(Room::Repair) => self.taken(kept, is_repair(), i) < REPAIRS,
            Some(Room::Master) => self.taken(kept, is_master(), i) < MASTER,
            Some(Room::Out(o)) => (self.taken(kept, is_out_by(o), i) < OUTS_BY_OWNER && self.taken(kept, is_out(), i) < OUTS)
                || self.has_own(kept, o, i),
            Some(Room::Own(o)) => self.has_own(kept, o, i),
        }
    }

    pub open spec fn has_own(self, kept: Seq<bool>, o: usize, i: int) -> bool {
        self.taken(kept, is_own_by(o), i) < BY_OWNER && self.taken(kept, is_own(), i) < ORDINARY
    }

    /// What a node holds of the first `k` changes: those it stored already, and the uploaded ones
    /// it keeps, decided in order.
    pub open spec fn decisions(self, stored: Seq<bool>, fresh: Seq<bool>, k: nat) -> Seq<bool>
        decreases k,
    {
        if k == 0 {
            Seq::empty()
        } else {
            let prev = self.decisions(stored, fresh, (k - 1) as nat);
            let i = (k - 1) as int;
            prev.push(stored[i] || (fresh[i] && self.admits(prev, i)))
        }
    }
}

pub open spec fn is_repair() -> spec_fn(Room) -> bool {
    |r: Room| r is Repair
}

pub open spec fn is_master() -> spec_fn(Room) -> bool {
    |r: Room| r is Master
}

pub open spec fn is_out() -> spec_fn(Room) -> bool {
    |r: Room| r is Out
}

pub open spec fn is_own() -> spec_fn(Room) -> bool {
    |r: Room| r is Own
}

pub open spec fn is_out_by(o: usize) -> spec_fn(Room) -> bool {
    |r: Room| r == Room::Out(o)
}

pub open spec fn is_own_by(o: usize) -> spec_fn(Room) -> bool {
    |r: Room| r == Room::Own(o)
}

/// Whom a change counts toward depends only on decisions before it.
proof fn lemma_added_prefix(l: Log, a: Seq<bool>, b: Seq<bool>, k: int)
    requires
        forall|j: int| 0 <= j < k ==> a[j] == b[j],
    ensures
        l.added(a, k) == l.added(b, k),
    decreases k,
{
    if k > 0 {
        lemma_added_prefix(l, a, b, k - 1);
    }
}

proof fn lemma_owner_prefix(l: Log, a: Seq<bool>, b: Seq<bool>, i: int, s: int, fuel: nat)
    requires
        forall|j: int| 0 <= j < i ==> a[j] == b[j],
    ensures
        l.owner(a, i, s, fuel) == l.owner(b, i, s, fuel),
        l.seat(a, i, s) == l.seat(b, i, s),
    decreases fuel,
{
    if 0 <= s < i {
        lemma_added_prefix(l, a, b, s);
    }
    if fuel > 0 {
        if let By::Change(j) = l.cs[s].by {
            lemma_owner_prefix(l, a, b, i, j as int, (fuel - 1) as nat);
        }
    }
}

proof fn lemma_owner_of_prefix(l: Log, a: Seq<bool>, b: Seq<bool>, i: int)
    requires
        forall|j: int| 0 <= j < i ==> a[j] == b[j],
    ensures
        l.owner_of(a, i) == l.owner_of(b, i),
{
    if let Some(s) = signer(l.cs, l.links, i) {
        lemma_owner_prefix(l, a, b, i, s, l.cs.len());
    }
}

/// So does the room it takes.
proof fn lemma_room_prefix(l: Log, a: Seq<bool>, b: Seq<bool>, i: int)
    requires
        0 <= i,
        forall|j: int| 0 <= j < i ==> a[j] == b[j],
    ensures
        l.room(a, i) == l.room(b, i),
{
    lemma_owner_of_prefix(l, a, b, i);
    if let Some(o) = l.owner_of(a, i) {
        if let Body::SignOut { device: Some(d) } = l.cs[i].body {
            assert forall|j: int| 0 <= j < i implies #[trigger] l.out(a, j, o, d) == l.out(b, j, o, d) by {
                lemma_owner_of_prefix(l, a, b, j);
            }
            assert(l.first_out(a, i, o) == l.first_out(b, i, o)) by {
                if l.first_out(a, i, o) {
                    assert forall|j: int| 0 <= j < i implies !(b[j] && #[trigger] l.out(b, j, o, d)) by {
                        assert(l.out(a, j, o, d) == l.out(b, j, o, d));
                    }
                }
                if l.first_out(b, i, o) {
                    assert forall|j: int| 0 <= j < i implies !(a[j] && #[trigger] l.out(a, j, o, d)) by {
                        assert(l.out(a, j, o, d) == l.out(b, j, o, d));
                    }
                }
            }
        }
    }
}

proof fn lemma_taken_prefix(l: Log, a: Seq<bool>, b: Seq<bool>, f: spec_fn(Room) -> bool, k: int)
    requires
        forall|j: int| 0 <= j < k ==> a[j] == b[j],
    ensures
        l.taken(a, f, k) == l.taken(b, f, k),
    decreases k,
{
    if k > 0 {
        lemma_taken_prefix(l, a, b, f, k - 1);
        lemma_room_prefix(l, a, b, k - 1);
    }
}

proof fn lemma_taken_le(l: Log, kept: Seq<bool>, f: spec_fn(Room) -> bool, k: int)
    ensures
        l.taken(kept, f, k) <= if k > 0 { k } else { 0 },
    decreases k,
{
    if k > 0 {
        lemma_taken_le(l, kept, f, k - 1);
    }
}

proof fn lemma_decisions_len(l: Log, stored: Seq<bool>, fresh: Seq<bool>, k: nat)
    ensures
        l.decisions(stored, fresh, k).len() == k,
    decreases k,
{
    if k > 0 {
        lemma_decisions_len(l, stored, fresh, (k - 1) as nat);
    }
}

/// Whatever an ordinary device, or anyone but the master, has filled a log with, there is room for
/// the master's repairs: only those take it.
pub proof fn lemma_repairs_have_room(l: Log, kept: Seq<bool>, i: int)
    requires
        l.room(kept, i) == Some(Room::Repair),
        l.taken(kept, is_repair(), i) < REPAIRS,
    ensures
        l.admits(kept, i),
        l.mc[i],
{
}

/// A device with a seat keeps it, whatever is uploaded later, and is its own owner: what others
/// sign never counts toward it unless it added them and no seat was left.
pub proof fn lemma_seats_last(l: Log, a: Seq<bool>, b: Seq<bool>, i: int, k: int, s: int)
    requires
        i <= k,
        forall|j: int| 0 <= j < i ==> a[j] == b[j],
        l.seat(a, i, s),
    ensures
        l.seat(b, k, s),
        l.owner(b, k, s, l.cs.len()) == s,
{
    lemma_added_prefix(l, a, b, s);
}

/// One owner's devices take at most their part, however many of them there are and whoever signed
/// them out in between: the bound looks at the owner alone.
pub proof fn lemma_owner_is_bounded(l: Log, fresh: Seq<bool>, o: usize, k: nat)
    ensures
        ({
            let none = Seq::new(k, |j: int| false);
            l.taken(l.decisions(none, fresh, k), is_own_by(o), k as int) <= BY_OWNER
        }),
    decreases k,
{
    if k > 0 {
        let i = (k - 1) as int;
        let (long, short) = (Seq::new(k, |j: int| false), Seq::new(i as nat, |j: int| false));
        lemma_same_decisions(l, long, short, fresh, i as nat);
        lemma_owner_is_bounded(l, fresh, o, i as nat);
        let prev = l.decisions(long, fresh, i as nat);
        let now = l.decisions(long, fresh, k);
        lemma_decisions_len(l, long, fresh, i as nat);
        assert forall|j: int| 0 <= j < i implies now[j] == prev[j] by {}
        lemma_taken_prefix(l, now, prev, is_own_by(o), i);
        lemma_room_prefix(l, now, prev, i);
        assert(now[i] == (long[i] || (fresh[i] && l.admits(prev, i))));
    }
}

proof fn lemma_same_decisions(l: Log, a: Seq<bool>, b: Seq<bool>, fresh: Seq<bool>, k: nat)
    requires
        forall|j: int| 0 <= j < k ==> a[j] == b[j],
    ensures
        l.decisions(a, fresh, k) == l.decisions(b, fresh, k),
    decreases k,
{
    if k > 0 {
        lemma_same_decisions(l, a, b, fresh, (k - 1) as nat);
    }
}

fn signer_x(cs: &Vec<Change>, links: &Vec<usize>, i: usize) -> (r: Option<usize>)
    requires
        i < cs.len(),
        valid(cs@),
        forall|k: int| 0 <= k < links.len() ==> (links[k] as int) < cs.len(),
    ensures
        r matches Some(s) ==> (s as int) < cs.len() && signer(cs@, links@, i as int) == Some(s as int),
        r is None ==> signer(cs@, links@, i as int) is None,
{
    match &cs[i].body {
        Body::SetMaster { reveal, .. } => {
            assert(signer(cs@, links@, i as int) == link_with_next(cs@, links@, reveal@, 0));
            let mut k: usize = 0;
            while k < links.len()
                invariant
                    k <= links.len(),
                    forall|q: int| 0 <= q < links.len() ==> (links[q] as int) < cs.len(),
                    link_with_next(cs@, links@, reveal@, 0) == link_with_next(cs@, links@, reveal@, k as int),
                    signer(cs@, links@, i as int) == link_with_next(cs@, links@, reveal@, 0),
                decreases links.len() - k,
            {
                if eq32(&next_of_x(&cs[links[k]].body), reveal) {
                    assert(link_with_next(cs@, links@, reveal@, k as int) == Some(links[k as int] as int));
                    return Some(links[k]);
                }
                k = k + 1;
            }
            None
        },
        _ => match cs[i].by {
            By::Change(j) => {
                assert(change_ok(cs@[i as int], cs.len() as nat));
                Some(j)
            },
            _ => None,
        },
    }
}

fn owner_x(cs: &Vec<Change>, mc: &Vec<bool>, seats: &Vec<bool>, s: usize, Ghost(l): Ghost<Log>, Ghost(kept): Ghost<Seq<bool>>, Ghost(i): Ghost<int>) -> (o: usize)
    requires
        valid(cs@),
        l.cs == cs@,
        l.mc == mc@,
        mc.len() == cs.len(),
        seats.len() == cs.len(),
        forall|d: int| 0 <= d < cs.len() ==> #[trigger] seats[d] == l.seat(kept, i, d),
        s < cs.len(),
    ensures
        o < cs.len(),
        o as int == l.owner(kept, i, s as int, cs.len() as nat),
{
    let mut at = s;
    let mut fuel = cs.len();
    while fuel > 0
        invariant
            valid(cs@),
            l.cs == cs@,
            l.mc == mc@,
            mc.len() == cs.len(),
            seats.len() == cs.len(),
            forall|d: int| 0 <= d < cs.len() ==> #[trigger] seats[d] == l.seat(kept, i, d),
            at < cs.len(),
            fuel <= cs.len(),
            l.owner(kept, i, s as int, cs.len() as nat) == l.owner(kept, i, at as int, fuel as nat),
        decreases fuel,
    {
        assert(change_ok(cs@[at as int], cs.len() as nat));
        assert(seats[at as int] == l.seat(kept, i, at as int));
        let added = match &cs[at].body {
            Body::AddDevice { .. } => true,
            _ => false,
        };
        if mc[at] || !added || seats[at] {
            return at;
        }
        match cs[at].by {
            By::Change(j) => {
                at = j;
            },
            _ => return at,
        }
        fuel = fuel - 1;
    }
    at
}

/// Which changes a node holds once an upload is decided. `stored` marks the changes it already
/// holds; `fresh` the uploaded ones whose signatures it checked. Both describe the log read with
/// every one of them, of which `counts` marks the sign-outs that count.
#[verifier::rlimit(100)]
pub fn admit(cs: &Vec<Change>, links: &Vec<usize>, master_change: &Vec<bool>, applied: &Vec<bool>, counts: &Vec<bool>, stored: &Vec<bool>, fresh: &Vec<bool>) -> (kept: Vec<bool>)
    requires
        valid(cs@),
        forall|k: int| 0 <= k < links.len() ==> (links[k] as int) < cs.len(),
        master_change.len() == cs.len(),
        applied.len() == cs.len(),
        counts.len() == cs.len(),
        stored.len() == cs.len(),
        fresh.len() == cs.len(),
    ensures
        kept@ == (Log { cs: cs@, links: links@, mc: master_change@, applied: applied@, outs: counts@ }).decisions(stored@, fresh@, cs.len() as nat),
{
    let n = cs.len();
    let ghost l = Log { cs: cs@, links: links@, mc: master_change@, applied: applied@, outs: counts@ };
    let mut kept: Vec<bool> = Vec::new();
    // How much of each owner's room is taken, and of each room in all.
    let mut own_by: Vec<u64> = Vec::new();
    let mut out_by: Vec<u64> = Vec::new();
    let mut seats: Vec<bool> = Vec::new();
    while own_by.len() < n
        invariant
            own_by.len() <= n,
            out_by.len() == own_by.len(),
            seats.len() == own_by.len(),
            forall|s: int| 0 <= s < own_by.len() ==> own_by[s] == 0 && out_by[s] == 0 && !seats[s],
        decreases n - own_by.len(),
    {
        own_by.push(0);
        out_by.push(0);
        seats.push(false);
    }
    let mut own: u64 = 0;
    let mut out: u64 = 0;
    let mut master: u64 = 0;
    let mut repairs: u64 = 0;
    // Devices ordinary devices added.
    let mut added: u64 = 0;
    // Every kept sign-out that counts, as (owner, device signed out).
    let mut outs: Vec<(usize, usize)> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n == cs.len() == master_change.len() == applied.len() == counts.len() == stored.len() == fresh.len() <= MAX_CHANGES,
            valid(cs@),
            forall|k: int| 0 <= k < links.len() ==> (links[k] as int) < cs.len(),
            l == (Log { cs: cs@, links: links@, mc: master_change@, applied: applied@, outs: counts@ }),
            kept@ == l.decisions(stored@, fresh@, i as nat),
            kept.len() == i,
            own_by.len() == n,
            out_by.len() == n,
            seats.len() == n,
            forall|s: int| 0 <= s < n ==> #[trigger] seats[s] == l.seat(kept@, i as int, s),
            added as nat == l.added(kept@, i as int),
            added <= i,
            forall|s: usize| s < n ==> #[trigger] own_by[s as int] as nat == l.taken(kept@, is_own_by(s), i as int),
            forall|s: usize| s < n ==> #[trigger] out_by[s as int] as nat == l.taken(kept@, is_out_by(s), i as int),
            own as nat == l.taken(kept@, is_own(), i as int),
            out as nat == l.taken(kept@, is_out(), i as int),
            master as nat == l.taken(kept@, is_master(), i as int),
            repairs as nat == l.taken(kept@, is_repair(), i as int),
            forall|o: usize, d: usize| o < n ==> (#[trigger] outs@.contains((o, d)) <==> exists|j: int| 0 <= j < i && kept[j] && #[trigger] l.out(kept@, j, o as int, d)),
        decreases n - i,
    {
        let ghost prev = kept@;
        proof {
            lemma_decisions_len(l, stored@, fresh@, i as nat);
            lemma_taken_le(l, prev, is_own(), i as int);
            lemma_taken_le(l, prev, is_out(), i as int);
            lemma_taken_le(l, prev, is_master(), i as int);
            lemma_taken_le(l, prev, is_repair(), i as int);
        }
        let who: Option<usize> = match signer_x(cs, links, i) {
            Some(s) => Some(owner_x(cs, master_change, &seats, s, Ghost(l), Ghost(kept@), Ghost(i as int))),
            None => None,
        };
        assert(who matches Some(o) ==> o < n && l.owner_of(prev, i as int) == Some(o as int));
        assert(who is None ==> l.owner_of(prev, i as int) is None);
        // The (owner, device) of a sign-out that counts, if this is one.
        let signs_out: Option<(usize, usize)> = match (&cs[i].body, who) {
            (Body::SignOut { device: Some(d) }, Some(o)) => if counts[i] { Some((o, *d)) } else { None },
            _ => None,
        };
        let mut first = false;
        if let Some((o, d)) = signs_out {
            first = true;
            let mut q: usize = 0;
            while q < outs.len()
                invariant
                    q <= outs.len(),
                    first == forall|r: int| 0 <= r < q ==> outs@[r] != (o, d),
                decreases outs.len() - q,
            {
                if outs[q].0 == o && outs[q].1 == d {
                    first = false;
                }
                q = q + 1;
            }
            proof {
                if first {
                    assert(!outs@.contains((o, d)));
                    assert forall|j: int| 0 <= j < i implies !(prev[j] && #[trigger] l.out(prev, j, o as int, d)) by {}
                } else {
                    let r = choose|r: int| 0 <= r < outs.len() && outs@[r] == (o, d);
                    assert(outs@.contains((o, d)));
                }
                assert(first == l.first_out(prev, i as int, o as int));
            }
        }
        let room: Option<Room> = if master_change[i] {
            match &cs[i].body {
                Body::RemoveDevice { .. } | Body::NewSecret | Body::SetMaster { .. } | Body::Genesis { .. } => Some(Room::Repair),
                _ => Some(Room::Master),
            }
        } else {
            let never = match &cs[i].body {
                Body::Genesis { .. } | Body::SetHome => true,
                Body::AddDevice { .. } => !applied[i],
                _ => false,
            };
            match who {
                Some(o) if !never => if first { Some(Room::Out(o)) } else { Some(Room::Own(o)) },
                _ => None,
            }
        };
        assert(room == l.room(prev, i as int));
        let admitted = match room {
            None => false,
            Some(Room::Repair) => repairs < REPAIRS,
            Some(Room::Master) => master < MASTER,
            Some(Room::Out(o)) => (out_by[o] < OUTS_BY_OWNER && out < OUTS) || (own_by[o] < BY_OWNER && own < ORDINARY),
            Some(Room::Own(o)) => own_by[o] < BY_OWNER && own < ORDINARY,
        };
        assert(admitted == l.admits(prev, i as int));
        let keep = stored[i] || (fresh[i] && admitted);
        kept.push(keep);
        proof {
            assert(kept@ =~= l.decisions(stored@, fresh@, (i + 1) as nat));
            assert forall|j: int| 0 <= j < i implies prev[j] == kept@[j] by {}
            lemma_room_prefix(l, prev, kept@, i as int);
            lemma_taken_prefix(l, prev, kept@, is_own(), i as int);
            lemma_taken_prefix(l, prev, kept@, is_out(), i as int);
            lemma_taken_prefix(l, prev, kept@, is_master(), i as int);
            lemma_taken_prefix(l, prev, kept@, is_repair(), i as int);
            assert forall|s: usize| s < n implies l.taken(prev, is_own_by(s), i as int) == #[trigger] l.taken(kept@, is_own_by(s), i as int)
                && l.taken(kept@, is_own_by(s), i as int) <= i by {
                lemma_taken_prefix(l, prev, kept@, is_own_by(s), i as int);
                lemma_taken_le(l, kept@, is_own_by(s), i as int);
            }
            assert forall|s: usize| s < n implies l.taken(prev, is_out_by(s), i as int) == #[trigger] l.taken(kept@, is_out_by(s), i as int)
                && l.taken(kept@, is_out_by(s), i as int) <= i by {
                lemma_taken_prefix(l, prev, kept@, is_out_by(s), i as int);
                lemma_taken_le(l, kept@, is_out_by(s), i as int);
            }
        }
        let ghost (own_before, out_before) = (own_by@, out_by@);
        if keep {
            match room {
                Some(Room::Repair) => {
                    repairs = repairs + 1;
                },
                Some(Room::Master) => {
                    master = master + 1;
                },
                Some(Room::Out(o)) => {
                    assert(own_before[o as int] as nat == l.taken(prev, is_own_by(o), i as int));
                    assert(out_before[o as int] as nat == l.taken(kept@, is_out_by(o), i as int));
                    out = out + 1;
                    out_by.set(o, out_by[o] + 1);
                },
                Some(Room::Own(o)) => {
                    assert(own_before[o as int] as nat == l.taken(kept@, is_own_by(o), i as int));
                    own = own + 1;
                    own_by.set(o, own_by[o] + 1);
                },
                None => {},
            }
        }
        proof {
            assert forall|s: usize| s < n implies #[trigger] own_by[s as int] as nat == l.taken(kept@, is_own_by(s), i + 1) by {
                assert(own_before[s as int] as nat == l.taken(kept@, is_own_by(s), i as int));
            }
            assert forall|s: usize| s < n implies #[trigger] out_by[s as int] as nat == l.taken(kept@, is_out_by(s), i + 1) by {
                assert(out_before[s as int] as nat == l.taken(kept@, is_out_by(s), i as int));
            }
        }
        let ghost old_outs = outs@;
        if keep {
            if let Some(p) = signs_out {
                outs.push(p);
            }
        }
        proof {
            assert forall|j: int, o: int, d: usize| 0 <= j <= i implies #[trigger] l.out(kept@, j, o, d) == l.out(prev, j, o, d) by {
                lemma_owner_of_prefix(l, prev, kept@, j);
            }
            assert forall|o: usize, d: usize| o < n implies (#[trigger] outs@.contains((o, d)) <==> exists|j: int| 0 <= j < i + 1 && kept[j] && #[trigger] l.out(kept@, j, o as int, d)) by {
                let here = keep && l.out(kept@, i as int, o as int, d);
                assert(here == (keep && signs_out == Some((o, d))));
                let before = exists|j: int| 0 <= j < i && prev[j] && #[trigger] l.out(prev, j, o as int, d);
                assert(old_outs.contains((o, d)) == before);
                if keep && signs_out is Some {
                    let p = signs_out->Some_0;
                    assert(outs@ == old_outs.push(p));
                    if outs@.contains((o, d)) {
                        let r = choose|r: int| 0 <= r < outs.len() && outs@[r] == (o, d);
                        if r < old_outs.len() {
                            assert(old_outs[r] == (o, d));
                        }
                    }
                    if old_outs.contains((o, d)) {
                        let r = choose|r: int| 0 <= r < old_outs.len() && old_outs[r] == (o, d);
                        assert(outs@[r] == (o, d));
                    }
                    if p == (o, d) {
                        assert(outs@[old_outs.len() as int] == (o, d));
                    }
                } else {
                    assert(outs@ == old_outs);
                }
                if exists|j: int| 0 <= j < i + 1 && kept[j] && #[trigger] l.out(kept@, j, o as int, d) {
                    let j = choose|j: int| 0 <= j < i + 1 && kept[j] && #[trigger] l.out(kept@, j, o as int, d);
                    if j < i {
                        assert(prev[j] && l.out(prev, j, o as int, d));
                    }
                }
                if before {
                    let j = choose|j: int| 0 <= j < i && prev[j] && #[trigger] l.out(prev, j, o as int, d);
                    assert(kept[j] && l.out(kept@, j, o as int, d));
                }
            }
        }
        let ghost old_seats = seats@;
        let adds = match &cs[i].body {
            Body::AddDevice { .. } => !master_change[i],
            _ => false,
        };
        proof {
            lemma_added_prefix(l, prev, kept@, i as int);
        }
        if keep && adds {
            if added < SEATS {
                seats.set(i, true);
            }
            added = added + 1;
        }
        proof {
            assert forall|s: int| 0 <= s < n implies #[trigger] seats@[s] == l.seat(kept@, i + 1, s) by {
                assert(old_seats[s] == l.seat(prev, i as int, s));
                if s < i {
                    lemma_added_prefix(l, prev, kept@, s);
                }
            }
        }
        i = i + 1;
    }
    kept
}

} // verus!
