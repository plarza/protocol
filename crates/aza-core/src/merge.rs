//! Merging an app's data field by field, section 9: the order of stamps, the clock that makes
//! them, and the proof that devices which have seen the same changes hold the same values.
use crate::cbor::*;
use crate::sort::*;
use vstd::prelude::*;

verus! {

/// When a field was set, by a hybrid logical clock: milliseconds since 1970, a count that tells
/// apart changes in one millisecond, and who made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Stamp {
    pub time: u64,
    pub count: u32,
    pub writer: u64,
}

/// A change to one field: its stamp and the value it sets.
pub struct Field {
    pub stamp: Stamp,
    pub value: Seq<u8>,
}

pub open spec fn tick_lt(a: Stamp, b: Stamp) -> bool {
    a.time < b.time || (a.time == b.time && a.count < b.count)
}

pub open spec fn stamp_lt(a: Stamp, b: Stamp) -> bool {
    tick_lt(a, b) || (a.time == b.time && a.count == b.count && a.writer < b.writer)
}

/// Stamps decide; the values themselves decide between equal stamps, which only a client that
/// breaks the rules (or an item, section 9) makes, so even then every device agrees.
pub open spec fn field_lt(a: Field, b: Field) -> bool {
    stamp_lt(a.stamp, b.stamp) || (a.stamp == b.stamp && lex_lt(a.value, b.value))
}

/// Whether `a` replaces `b`.
pub fn wins(a: &Stamp, a_value: &[u8], b: &Stamp, b_value: &[u8]) -> (r: bool)
    ensures
        r == field_lt(Field { stamp: *b, value: b_value@ }, Field { stamp: *a, value: a_value@ }),
{
    if a.time != b.time {
        b.time < a.time
    } else if a.count != b.count {
        b.count < a.count
    } else if a.writer != b.writer {
        b.writer < a.writer
    } else {
        lex_less(b_value, a_value)
    }
}

/// What a device holds for a field after taking a change.
pub open spec fn take(held: Option<Field>, c: Field) -> Option<Field> {
    match held {
        None => Some(c),
        Some(h) => if field_lt(h, c) { Some(c) } else { held },
    }
}

/// What a device holds after taking changes one by one.
pub open spec fn merged(cs: Seq<Field>) -> Option<Field>
    decreases cs.len(),
{
    if cs.len() == 0 {
        None
    } else {
        take(merged(cs.drop_last()), cs.last())
    }
}

proof fn lemma_field_trans(a: Field, b: Field, c: Field)
    requires
        field_lt(a, b),
        field_lt(b, c),
    ensures
        field_lt(a, c),
{
    if a.stamp == b.stamp && b.stamp == c.stamp {
        lemma_lex_transitive(a.value, b.value, c.value);
    }
}

proof fn lemma_field_total(a: Field, b: Field)
    ensures
        a == b || field_lt(a, b) || field_lt(b, a),
        !(field_lt(a, b) && field_lt(b, a)),
        !field_lt(a, a),
{
    lemma_lex_irreflexive(a.value);
    if a.stamp == b.stamp {
        if a.value != b.value {
            lemma_lex_total(a.value, b.value);
        }
        if lex_lt(a.value, b.value) {
            lemma_lex_asymmetric(a.value, b.value);
        }
    }
}

/// What is held is one of the changes, and none of them beats it.
proof fn lemma_merged_is_greatest(cs: Seq<Field>)
    ensures
        cs.len() == 0 <==> merged(cs) is None,
        cs.len() > 0 ==> cs.contains(merged(cs).unwrap()),
        forall|i: int| 0 <= i < cs.len() ==> !field_lt(merged(cs).unwrap(), #[trigger] cs[i]),
    decreases cs.len(),
{
    if cs.len() > 0 {
        let before = cs.drop_last();
        lemma_merged_is_greatest(before);
        let m = merged(cs).unwrap();
        assert(cs[cs.len() - 1] == cs.last());
        if before.len() > 0 {
            let h = merged(before).unwrap();
            let k = choose|k: int| 0 <= k < before.len() && before[k] == h;
            assert(cs[k] == h);
        }
        assert forall|i: int| 0 <= i < cs.len() implies !field_lt(m, #[trigger] cs[i]) by {
            lemma_field_total(cs.last(), cs.last());
            if i < cs.len() - 1 {
                assert(before[i] == cs[i]);
                let h = merged(before).unwrap();
                if field_lt(h, cs.last()) && field_lt(cs.last(), cs[i]) {
                    lemma_field_trans(h, cs.last(), cs[i]);
                }
            }
        }
    }
}

/// Section 9's promise: devices that have seen the same changes to a field, in any order and
/// each any number of times, hold the same value.
pub proof fn lemma_devices_agree(a: Seq<Field>, b: Seq<Field>)
    requires
        forall|f: Field| a.contains(f) <==> b.contains(f),
    ensures
        merged(a) == merged(b),
{
    lemma_merged_is_greatest(a);
    lemma_merged_is_greatest(b);
    if a.len() > 0 {
        assert(a.contains(a[0]));
        let ma = merged(a).unwrap();
        assert(b.contains(ma));
        let mb = merged(b).unwrap();
        assert(a.contains(mb));
        let i = choose|i: int| 0 <= i < a.len() && a[i] == mb;
        let j = choose|j: int| 0 <= j < b.len() && b[j] == ma;
        assert(!field_lt(ma, a[i]));
        assert(!field_lt(mb, b[j]));
        lemma_field_total(ma, mb);
    } else if b.len() > 0 {
        assert(b.contains(b[0]));
        assert(a.contains(b[0]));
    }
}

/// Makes stamps later than every stamp it has made or been shown, whatever the machine's clock
/// does.
pub struct Clock {
    pub time: u64,
    pub count: u32,
    pub writer: u64,
}

impl Clock {
    /// The clock has reached `s`.
    pub open spec fn reached(self, s: Stamp) -> bool {
        s.time < self.time || (s.time == self.time && s.count <= self.count)
    }

    pub fn new(writer: u64) -> (c: Clock)
        ensures
            c.writer == writer,
    {
        Clock { time: 0, count: 0, writer }
    }

    /// Takes in a stamp someone made.
    pub fn observe(&mut self, s: &Stamp)
        ensures
            final(self).writer == old(self).writer,
            final(self).reached(*s),
            forall|t: Stamp| old(self).reached(t) ==> #[trigger] final(self).reached(t),
    {
        if s.time > self.time {
            self.time = s.time;
            self.count = s.count;
        } else if s.time == self.time && s.count > self.count {
            self.count = s.count;
        }
    }

    /// The next stamp, at `now` milliseconds since 1970 or just after the last. `None` only at
    /// the end of the last millisecond a `u64` holds.
    pub fn tick(&mut self, now: u64) -> (r: Option<Stamp>)
        ensures
            final(self).writer == old(self).writer,
            forall|t: Stamp| old(self).reached(t) ==> #[trigger] final(self).reached(t),
            r matches Some(s) ==> {
                &&& s.writer == old(self).writer
                &&& s.time >= now && s.time >= 1
                // Never further ahead than now or what it was shown, until the count runs out.
                &&& old(self).count < u32::MAX ==> s.time <= now || s.time <= old(self).time || s.time == 1
                &&& final(self).reached(s)
                &&& forall|t: Stamp| #[trigger] old(self).reached(t) ==> stamp_lt(t, s)
            },
            r is None ==> old(self).time == u64::MAX && old(self).count == u32::MAX,
    {
        let now = if now == 0 { 1 } else { now };
        if now > self.time {
            self.time = now;
            self.count = 0;
        } else if self.count < u32::MAX {
            self.count = self.count + 1;
        } else if self.time < u64::MAX {
            self.time = self.time + 1;
            self.count = 0;
        } else {
            return None;
        }
        Some(Stamp { time: self.time, count: self.count, writer: self.writer })
    }
}

impl Stamp {
    /// The stamp of what an item (section 9) held at `version`: a later version beats an earlier
    /// one, and every stamp a clock makes beats both.
    pub fn of_item(version: u64) -> (s: Stamp)
        ensures
            s.time == 0,
            version <= u32::MAX ==> s.count == version,
    {
        Stamp { time: 0, count: if version > u32::MAX as u64 { u32::MAX } else { version as u32 }, writer: 0 }
    }
}

} // verus!

// Outside `verus!`: the same order as `stamp_lt`, for sorting.
impl Ord for Stamp {
    fn cmp(&self, other: &Stamp) -> std::cmp::Ordering {
        (self.time, self.count, self.writer).cmp(&(other.time, other.count, other.writer))
    }
}

impl PartialOrd for Stamp {
    fn partial_cmp(&self, other: &Stamp) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
