//! An identity, read from its change log (section 5.4) by the verified core.
use crate::change::{Body, Change};
use crate::crypto::{Hash, fingerprint};
use crate::error::{Error, Result};
use crate::work::{MIN_WORK, cached_work};
use aza_core::log as core;
use std::collections::HashMap;

/// A device of an identity, as the log describes it.
#[derive(Clone, Debug)]
pub struct Device {
    pub id: Hash,
    pub key: Vec<u8>,
    pub enc: Vec<u8>,
    /// `add-device` label; masters have none.
    pub label: Option<String>,
    /// A link of the master chain.
    pub master: bool,
    /// Current at the end of the log.
    pub current: bool,
}

/// The most changes `prev` names in one that isn't the master's repair (section 11).
pub const MAX_PREV: usize = 1 << 8;

#[derive(Clone)]
pub struct Identity {
    pub id: Hash,
    changes: Vec<Change>,
    by_hash: HashMap<Hash, usize>,
    by_device: HashMap<Hash, usize>,
    /// The log as the verified core reads it, and what it worked out.
    core: std::sync::Arc<(Vec<core::Change>, core::Reading)>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity({}, {} changes)", crate::node::hex(&self.id[..8]), self.changes.len())
    }
}

impl Identity {
    /// Reads an identity's log. Changes for other identities, and duplicates, are ignored.
    pub fn read(id: Hash, changes: impl IntoIterator<Item = Change>) -> Result<Identity> {
        Identity::read_with_work(id, changes, MIN_WORK)
    }

    /// Reads a log, requiring at least `min_work` (a node's admission price). Copies of one
    /// change that differ only in `sig` are one change, and the reading keeps a copy whose
    /// signature is valid.
    pub fn read_with_work(id: Hash, changes: impl IntoIterator<Item = Change>, min_work: u32) -> Result<Identity> {
        Identity::read_known(id, Vec::new(), changes, min_work)
    }

    /// The same for a log of which some changes were `known` before, their signatures checked then
    /// against the same log: a change's signer never changes, so they aren't checked again.
    pub fn read_known(
        id: Hash,
        known: impl IntoIterator<Item = Change>,
        changes: impl IntoIterator<Item = Change>,
        min_work: u32,
    ) -> Result<Identity> {
        let mut checked = 0;
        let mut list: Vec<Change> = Vec::new();
        let mut copies: Vec<Vec<Change>> = Vec::new();
        let mut by_hash: HashMap<Hash, usize> = HashMap::new();
        for (c, before) in known.into_iter().map(|c| (c, true)).chain(changes.into_iter().map(|c| (c, false))) {
            let ours = match c.body {
                Body::Genesis { .. } => c.hash() == id,
                _ => c.identity == Some(id),
            };
            if !ours {
                continue;
            }
            match by_hash.get(&c.hash()) {
                Some(&i) => copies[i].push(c),
                None => {
                    by_hash.insert(c.hash(), list.len());
                    list.push(c);
                    copies.push(Vec::new());
                    if before {
                        checked = list.len();
                    }
                }
            }
        }
        let genesis = *by_hash.get(&id).ok_or(Error::NoIdentity)?;
        let mut by_device: HashMap<Hash, usize> = HashMap::new();
        for (i, c) in list.iter().enumerate() {
            if c.device_key().is_some() {
                by_device.entry(c.hash()).or_insert(i);
            }
        }
        // The verified core resolves every hash to an index and names the key each change must be
        // signed with; it checks the two sort orders it is given rather than trusting them.
        use aza_core::resolve::{Raw, RawBody, Signer};
        let raws: Vec<Raw> = list
            .iter()
            .map(|c| Raw {
                hash: c.hash(),
                id: c.hash(),
                prev: c.prev.clone(),
                by: c.by,
                body: match &c.body {
                    Body::Genesis { key, next, .. } => RawBody::Genesis {
                        key: fingerprint(key),
                        next: *next,
                        work_ok: c.hash() == id && cached_work(&id, &c.signing_bytes()) >= min_work.max(MIN_WORK),
                    },
                    Body::AddDevice { key, .. } => RawBody::AddDevice { key: fingerprint(key) },
                    Body::SignOut { device, .. } => RawBody::SignOut { device: *device },
                    Body::RemoveDevice { device, keep, .. } => RawBody::RemoveDevice { device: *device, keep: *keep },
                    Body::SetMaster { reveal, key, next, .. } => {
                        RawBody::SetMaster { reveal: fingerprint(reveal), key: fingerprint(key), next: *next }
                    }
                    Body::SetHandle { .. } => RawBody::SetHandle,
                    Body::SetHome { .. } => RawBody::SetHome,
                    Body::RevokeClient { .. } => RawBody::RevokeClient,
                    Body::NewSecret { .. } => RawBody::NewSecret,
                    Body::Future => RawBody::Future,
                    Body::Invalid => RawBody::Invalid,
                },
            })
            .collect();
        let mut sorted_hash: Vec<usize> = (0..list.len()).collect();
        sorted_hash.sort_by_key(|&i| list[i].hash());
        let mut sorted_id: Vec<usize> = (0..list.len()).filter(|&i| list[i].device_key().is_some()).collect();
        sorted_id.sort_by_key(|&i| (list[i].hash(), i));
        let (mut input, signers) =
            aza_core::resolve::resolve(&raws, &sorted_hash, &sorted_id).ok_or(Error::NoIdentity)?;
        for (i, signer) in signers.iter().enumerate() {
            let key = match signer {
                Signer::Own => list[i].own_signer(),
                Signer::Device(j) => list[*j].device_key(),
                Signer::Nobody => None,
            };
            let Some(key) = key.map(<[u8]>::to_vec) else { continue };
            if i < checked {
                input[i].sig_ok = true;
                continue;
            }
            if !list[i].verify_with(&key)
                && let Some(valid) = copies[i].iter().find(|c| c.verify_with(&key))
            {
                list[i] = valid.clone();
            }
            input[i].sig_ok = list[i].verify_with(&key);
        }
        let reading = core::read(&input, genesis).ok_or(Error::NoIdentity)?;
        Ok(Identity { id, changes: list, by_hash, by_device, core: std::sync::Arc::new((input, reading)) })
    }

    fn reading(&self) -> &core::Reading {
        &self.core.1
    }

    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    pub fn change(&self, hash: &Hash) -> Option<&Change> {
        self.by_hash.get(hash).map(|&i| &self.changes[i])
    }

    fn index(&self, hash: &Hash) -> Option<usize> {
        self.by_hash.get(hash).copied()
    }

    /// The log can be used for everything, not only for signing sign-outs and removals.
    pub fn readable(&self) -> bool {
        !self.reading().unreadable
    }

    pub fn require_readable(&self) -> Result<()> {
        if self.readable() { Ok(()) } else { Err(Error::Unreadable) }
    }

    pub fn has_master_conflict(&self) -> bool {
        self.reading().conflict
    }

    pub fn is_discarded(&self, hash: &Hash) -> bool {
        self.index(hash).is_some_and(|i| self.reading().discarded[i])
    }

    pub fn is_applied(&self, hash: &Hash) -> bool {
        self.index(hash).is_some_and(|i| self.reading().applied[i])
    }

    pub fn is_master_change(&self, hash: &Hash) -> bool {
        self.index(hash).is_some_and(|i| self.reading().master_change[i])
    }

    /// Changes in reading order (discarded changes left out).
    pub fn reading_order(&self) -> impl Iterator<Item = &Change> {
        self.reading().order.iter().map(|&i| &self.changes[i])
    }

    fn device_at(&self, i: usize) -> Option<Device> {
        let c = &self.changes[i];
        let (key, enc) = (c.device_key()?, c.device_enc()?);
        let master = self.reading().link[i].is_some();
        if !master && !matches!(c.body, Body::AddDevice { .. }) {
            return None;
        }
        Some(Device {
            id: c.hash(),
            key: key.to_vec(),
            enc: enc.to_vec(),
            label: match &c.body {
                Body::AddDevice { label, .. } => Some(label.clone()),
                _ => None,
            },
            master,
            current: self.reading().current[i],
        })
    }

    /// A device of this identity, current or not, discarded or not.
    pub fn device(&self, id: &Hash) -> Option<Device> {
        self.device_at(*self.by_device.get(id)?)
    }

    /// Every device the log brings in, including ones no longer current.
    pub fn devices(&self) -> Vec<Device> {
        let mut seen = std::collections::HashSet::new();
        (0..self.changes.len()).filter_map(|i| self.device_at(i)).filter(|d| seen.insert(d.id)).collect()
    }

    pub fn current_devices(&self) -> Vec<Device> {
        self.devices().into_iter().filter(|d| d.current).collect()
    }

    pub fn current_ordinary_devices(&self) -> Vec<Device> {
        self.devices().into_iter().filter(|d| d.current && !d.master).collect()
    }

    pub fn is_current(&self, device: &Hash) -> bool {
        self.device(device).is_some_and(|d| d.current)
    }

    /// The current master, unless the chain ended in a master conflict.
    pub fn master(&self) -> Option<Device> {
        if self.reading().conflict {
            return None;
        }
        self.device_at(*self.reading().links.last()?)
    }

    /// The signing key of a device, taken from the change that brought it in even if that
    /// change is discarded.
    pub fn device_key_any(&self, id: &Hash) -> Option<&[u8]> {
        self.changes[*self.by_device.get(id)?].device_key()
    }

    pub fn handle(&self) -> Option<String> {
        match &self.changes[self.reading().handle?].body {
            Body::SetHandle { handle } => handle.clone(),
            _ => None,
        }
    }

    /// The home node before the one it has now.
    pub fn previous_home(&self) -> Option<String> {
        let now = self.home();
        let homes = self.reading_order().filter(|c| self.is_applied(&c.hash())).filter_map(|c| match &c.body {
            Body::SetHome { node } => Some(node.clone()),
            _ => None,
        });
        homes.filter(|h| Some(h) != now.as_ref()).last()
    }

    pub fn home(&self) -> Option<String> {
        match &self.changes[self.reading().home?].body {
            Body::SetHome { node } => Some(node.clone()),
            _ => None,
        }
    }

    /// The change that says so.
    pub fn home_change(&self) -> Option<Hash> {
        Some(self.changes[self.reading().home?].hash())
    }

    /// Every node that was a home, the newest first, but for `node`: any of them may know of a
    /// change one that doesn't answer can't tell.
    pub fn other_homes(&self, node: &str) -> Vec<String> {
        let mut all: Vec<String> = Vec::new();
        for c in self.reading_order().filter(|c| self.is_applied(&c.hash())) {
            if let Body::SetHome { node } = &c.body {
                all.retain(|n| n != node);
                all.push(node.clone());
            }
        }
        all.retain(|n| n != node);
        all.reverse();
        all
    }

    /// The name of the current data secret.
    pub fn current_secret(&self) -> Hash {
        self.changes[self.reading().secret].hash()
    }

    /// The `check` of a data secret readers may open: the first one or one an applied
    /// `new-secret` change announced.
    pub fn secret_check(&self, name: &Hash) -> Option<Hash> {
        let i = self.index(name)?;
        if !self.reading().announced[i] {
            return None;
        }
        match &self.changes[i].body {
            Body::Genesis { check, .. } | Body::NewSecret { check } => Some(*check),
            _ => None,
        }
    }

    /// Every data secret readers may open, oldest first in reading order.
    pub fn announced_secrets(&self) -> Vec<Hash> {
        self.reading().order.iter().filter(|&&i| self.reading().announced[i]).map(|&i| self.changes[i].hash()).collect()
    }

    /// The log has a revocation of this client key fingerprint.
    pub fn is_revoked(&self, client: &Hash) -> bool {
        self.changes.iter().enumerate().any(|(i, c)| {
            self.reading().revocation[i] && matches!(&c.body, Body::RevokeClient { client: f } if f == client)
        })
    }

    /// Changes that no other change lists in `prev`, for the `prev` of a new change. Changes
    /// this software can't read are never listed (section 13).
    pub fn heads(&self) -> Vec<Hash> {
        self.heads_excluding(&[])
    }

    /// The heads a change that is no repair lists: at most `MAX_PREV` of them, first those that know
    /// the devices it is by and about. A thief can make more, and a node would refuse a change that
    /// names them all. The next change takes in more of them.
    pub fn heads_for(&self, devices: &[Hash]) -> Vec<Hash> {
        let mut heads = self.heads();
        if heads.len() > MAX_PREV {
            let known = |h: &Hash| devices.iter().filter(|d| *d == h || self.is_ancestor(d, h)).count();
            heads.sort_by_key(|h| std::cmp::Reverse(known(h)));
            heads.truncate(MAX_PREV);
            heads.sort();
        }
        heads
    }

    /// Heads of the log once `disowned` changes and everything descending from them are left
    /// out, for a handoff after a theft (section 4). Decided by the verified `aza_core::heads`.
    pub fn heads_excluding(&self, disowned: &[Hash]) -> Vec<Hash> {
        let excluded: Vec<bool> =
            self.changes.iter().map(|c| matches!(c.body, Body::Future) || disowned.contains(&c.hash())).collect();
        let (input, reading) = &*self.core;
        let flags = aza_core::heads::heads(input, &reading.anc, &excluded);
        let mut heads: Vec<Hash> =
            (0..self.changes.len()).filter(|&i| flags[i]).map(|i| self.changes[i].hash()).collect();
        heads.sort();
        heads
    }

    /// Which of the `fresh` changes a node keeps, given the ones it holds already (section 11,
    /// decided by the verified `aza_core::admit`).
    pub fn admit(&self, held: &std::collections::HashSet<Hash>, fresh: &std::collections::HashSet<Hash>) -> Vec<Hash> {
        let (input, reading) = &*self.core;
        let flags = |set: &std::collections::HashSet<Hash>| -> Vec<bool> {
            self.changes.iter().map(|c| set.contains(&c.hash())).collect()
        };
        let kept = aza_core::admit::admit(
            input,
            &reading.links,
            &reading.master_change,
            &reading.applied,
            &reading.sign_out.iter().map(Option::is_some).collect(),
            &flags(held),
            &flags(fresh),
        );
        (0..self.changes.len())
            .filter(|&i| kept[i] && fresh.contains(&self.changes[i].hash()))
            .map(|i| self.changes[i].hash())
            .collect()
    }

    /// Whether a change is the master's and repairs the identity, which a log has room of its own
    /// for (section 11).
    pub fn is_repair(&self, hash: &Hash) -> bool {
        self.is_master_change(hash)
            && self.change(hash).is_some_and(|c| {
                matches!(
                    c.body,
                    Body::RemoveDevice { .. } | Body::NewSecret { .. } | Body::SetMaster { .. } | Body::Genesis { .. }
                )
            })
    }

    /// Whether change `a` is an ancestor of change `b`.
    pub fn is_ancestor(&self, a: &Hash, b: &Hash) -> bool {
        let (Some(ai), Some(bi)) = (self.index(a), self.index(b)) else { return false };
        self.reading().anc[bi].get(ai)
    }

    /// The `add-device` change of a device and every change it signed, newest last.
    pub fn changes_by(&self, device: &Hash) -> Vec<&Change> {
        self.changes.iter().filter(|c| c.by.as_ref() == Some(device)).collect()
    }

    /// Whether records made through device `device`'s approvals stay valid through endorsements
    /// (section 10, rules 3 and 4, decided by the verified `aza_core::endorse`). `proved` says
    /// whether the record has an inclusion proof for an endorsing change against its root.
    pub fn endorsement_holds(&self, device: &Hash, proved: impl Fn(&Hash, &Hash) -> bool) -> bool {
        let Some(&d) = self.by_device.get(device) else { return false };
        let endorsing = aza_core::endorse::endorsing(self.reading(), d);
        let proven: Vec<bool> = self
            .changes
            .iter()
            .map(|c| match &c.body {
                Body::SignOut { endorse: Some(root), .. }
                | Body::RemoveDevice { endorse: Some(root), .. }
                | Body::SetMaster { endorse: Some(root), .. } => proved(&c.hash(), root),
                _ => false,
            })
            .collect();
        aza_core::endorse::endorsement_counts(endorsing, &proven)
    }

    /// Sign-outs that count, as (sign-out change, signed-out device).
    pub fn sign_outs(&self) -> Vec<(Hash, Hash)> {
        (0..self.changes.len())
            .filter_map(|i| self.reading().sign_out[i].map(|d| (self.changes[i].hash(), self.changes[d].hash())))
            .collect()
    }

    /// Master removals, as (removal change, removed device).
    pub fn removals(&self) -> Vec<(Hash, Hash)> {
        (0..self.changes.len())
            .filter_map(|i| self.reading().removal[i].map(|d| (self.changes[i].hash(), self.changes[d].hash())))
            .collect()
    }

    /// The device IDs of every link of the master chain, oldest first.
    pub fn master_chain(&self) -> Vec<Hash> {
        self.reading().links.iter().map(|&i| self.changes[i].hash()).collect()
    }

    /// The `next` of the current master's link, if there is a master.
    pub fn master_next(&self) -> Option<Hash> {
        let i = *self.reading().links.last()?;
        match &self.changes[i].body {
            Body::Genesis { next, .. } | Body::SetMaster { next, .. } => Some(*next),
            _ => None,
        }
    }
}
