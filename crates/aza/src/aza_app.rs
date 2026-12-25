//! The aza app: the only program that handles device keys. It creates identities, adds devices,
//! approves sign-ins, and keeps envelopes, secrets and approvals in order.
use crate::Value;
use crate::backup::{self, Contents};
use crate::certificate::{self, AZA_APP, Certificate, Grant, PUBLISH, READ, RECEIVE, Request};
use crate::change::{Body, Change, Unsigned, now};
use crate::crypto::{self, EncKey, Hash, SigningKey, fingerprint, sha256};
use crate::data::{self, Envelope, Kind, SyncItem, app_key, contact_tag, secret_check};
use crate::error::{Error, Result};
use crate::identity::{Device, Identity};
use crate::journal::{Place, Rewrite, Stored, log_digest};
use crate::message::{Acceptance, ContactRequest, InboxItem};
use crate::moving::{self, Arrival, Departure, Row, Settle};
use crate::node::{Inbox, NodeClient, PairingKeys, PairingReply, Signer};
use crate::profile::{self, Picture, Profile};
use crate::record::{Endorsement, Record};
use crate::saved::{self, StorageKey};
use crate::work::{MIN_WORK, work};
use std::collections::{BTreeMap, HashMap, HashSet};

// This response comes from the app hosting the request, not the account node.
fn check_qr_status(status: reqwest::StatusCode) -> Result<()> {
    match status {
        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::GONE => {
            Err(Error::Refused("this sign-in code is no longer valid".into()))
        }
        s if s.is_success() => Ok(()),
        _ => Err(Error::Refused(format!("the sign-in app answered {}", status.as_u16()))),
    }
}

#[test]
fn expired_qr_is_not_a_node_outage() {
    use reqwest::StatusCode;
    for status in [StatusCode::NOT_FOUND, StatusCode::GONE] {
        assert!(matches!(check_qr_status(status), Err(Error::Refused(m)) if m.contains("no longer valid")));
    }
    assert!(check_qr_status(StatusCode::OK).is_ok());
}

/// The most certificates the aza app keeps in effect per identity.
pub const MAX_APPROVALS: usize = 64;
/// Sync item names the aza app keeps under its own app ID.
const APPROVALS: &str = "approvals";

/// A certificate in effect, and the label of the request it answered.
#[derive(Clone, Debug)]
pub struct Approval {
    pub certificate: Certificate,
    pub label: Option<String>,
}

const CONTACT: &str = "contact";
/// The profile record a device was using when it signed itself out.
const PROFILE: &str = "profile";

/// A device's private keys and its device ID.
#[derive(Clone, Debug)]
pub struct Keys {
    pub id: Hash,
    pub key: SigningKey,
    pub enc: EncKey,
}

/// A contact secret and its generation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContactSecret {
    pub secret: Hash,
    pub generation: u64,
}

/// What a move to another node couldn't take along.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Moved {
    /// Chunks of files the old home lists but doesn't have whole: app and name. An app that still
    /// has such a file puts it again.
    pub lost_chunks: Vec<(String, Hash)>,
    /// Rows left out: damaged, or nothing of this identity's.
    pub damaged: u64,
}

/// Which records a sign-out, removal or handoff endorses.
#[derive(Clone, Debug, Default)]
pub enum Endorse {
    /// No endorsement.
    #[default]
    None,
    /// For each name, the newest version made through the ended device's approvals, leaving out
    /// the record hashes listed (so the version before shows again).
    AllExcept(Vec<Hash>),
}

/// Signs the handoff a provider makes when a person takes control (section 8.2).
pub trait HandoffSigner {
    /// The provider's next public key.
    fn next_public_key(&self, identity: &Hash) -> Result<Vec<u8>>;
    /// Signs exactly this `set-master` change with the next key.
    fn sign_handoff(&self, identity: &Hash, change: &Unsigned) -> Result<Change>;
}

/// The outcome of taking control from a provider.
#[derive(Debug)]
pub struct TookControl {
    /// The new master and next keys, to save into one backup file.
    pub master: Keys,
    pub next: SigningKey,
    /// Approvals the provider's master had signed, which stopped working.
    pub provider_approvals: Vec<Certificate>,
    /// Devices removed because the person didn't recognise them.
    pub removed: Vec<Hash>,
    /// Machines whose devices the provider's handoff left out; each joins again with new keys.
    pub lost: Vec<Device>,
    /// Master changes the published handoff treats differently from the one asked for.
    pub differing: Vec<Hash>,
}

/// A new device waiting to be added through pairing.
pub struct Pairing {
    pub url: String,
    pub qr: String,
    key: SigningKey,
    enc: EncKey,
}

/// What a new device shows before joining: it joins only once the person confirms.
pub struct Joined {
    pub identity: Hash,
    pub name: Option<String>,
    /// The log's handle, only if its DNS record names this identity (section 6).
    pub handle: Option<String>,
    app: AzaApp,
}

impl Joined {
    pub fn confirm(self) -> AzaApp {
        self.app
    }
}

/// A request another machine showed as a QR code, fetched and checked once: what the person is
/// shown is what is approved.
#[derive(Clone, Debug)]
pub struct Asked {
    pub request: Request,
    /// The app's server says the code was made on another network than this one (`aza-asked-from`).
    /// Never the opposite: that it wasn't is as true for a stranger in the same café.
    pub elsewhere: bool,
}

impl Pairing {
    /// Everything to go on with after the app was closed, for the operating system's keychain only.
    #[cfg(feature = "keychain")]
    pub fn save_for_keychain(&self) -> Vec<u8> {
        Value::map([
            ("url", self.url.as_str().into()),
            ("qr", self.qr.as_str().into()),
            ("key", self.key.secret().to_vec().into()),
            ("enc", self.enc.secret().to_vec().into()),
        ])
        .to_bytes()
    }

    #[cfg(feature = "keychain")]
    pub fn load_from_keychain(bytes: &[u8]) -> Result<Pairing> {
        let read = || {
            let v = Value::from_bytes(bytes)?;
            Some(Pairing {
                url: v.get("url")?.as_text()?.into(),
                qr: v.get("qr")?.as_text()?.into(),
                key: SigningKey::from_bytes(v.get("key")?.as_bytes()?)?,
                enc: EncKey::from_bytes(v.get("enc")?.as_bytes()?)?,
            })
        };
        read().ok_or(Error::Malformed("saved pairing"))
    }

    /// Makes this machine's keys and stores the public ones on a node for ten minutes; `qr` is
    /// what the QR code shows: the pairing URL and the keys' hash.
    pub async fn start(node: &str, label: &str) -> Result<Pairing> {
        let key = SigningKey::generate();
        let enc = EncKey::generate();
        let keys = PairingKeys { key: key.public().to_vec(), enc: enc.public().to_vec(), label: label.into() };
        let url = NodeClient::new(node)?.post_pairing(&keys).await?;
        let qr = certificate::qr_payload(&url, &keys.hash());
        Ok(Pairing { url, qr, key, enc })
    }

    /// Takes the approving device's reply, then checks the log and returns what to confirm.
    /// `NotFound` until another device has approved; ask again.
    pub async fn finish(&self, resolver: &impl crate::handle::Resolver) -> Result<Joined> {
        let sealed = NodeClient::get_pairing_reply(&self.url).await?.ok_or(Error::NotFound("pairing reply".into()))?;
        let plain = self.enc.open(&sealed).ok_or(Error::Malformed("pairing reply"))?;
        let reply = PairingReply::from_value(&Value::from_bytes(&plain).ok_or(Error::Malformed("pairing reply"))?)?;
        let node = NodeClient::new(&reply.node)?;
        let log = Identity::read(reply.identity, node.get_log(&reply.identity).await?)?;
        let device = log.device(&reply.device).ok_or(Error::NotFound("the add-device change".into()))?;
        if !device.current || device.key != self.key.public() || device.enc != self.enc.public() {
            return Err(Error::Refused("the log doesn't add this machine's keys".into()));
        }
        let keys = Keys { id: reply.device, key: self.key.clone(), enc: self.enc.clone() };
        let mut app = AzaApp::with(reply.identity, node, keys, log)?;
        app.hold_secrets().await?;
        let name = app.profile().await?.and_then(|p| p.name().map(str::to_string));
        let handle = match app.log.handle() {
            Some(h) if crate::handle::verify(resolver, &h, &reply.identity).await => Some(h),
            _ => None,
        };
        Ok(Joined { identity: reply.identity, name, handle, app })
    }
}

/// The aza app on one machine, for one identity.
pub struct AzaApp {
    pub identity: Hash,
    node: NodeClient,
    device: Keys,
    /// The current master's keys, while this session holds them.
    master: Option<Keys>,
    /// The master's next key, while this session holds it.
    next: Option<SigningKey>,
    log: Identity,
    secrets: HashMap<Hash, Hash>,
    /// The last profile record this app saw readers use, to sign again if its device stops
    /// being current.
    known_profile: Option<Profile>,
    /// The image of the picture in the profile this app uses, to upload again if it's missing.
    known_picture: Option<Vec<u8>>,
    /// The aza app's own items as this device last read or wrote them, with their versions: what
    /// they are rebuilt from if the node holds an older one, or one that doesn't open.
    own: BTreeMap<String, (u64, Value)>,
    /// The node lacked changes this device had: it was put back from an older copy.
    restored: bool,
    /// The devices that were current when this app last looked, to notice one that stops being
    /// current (`upkeep`).
    known_current: Vec<Hash>,
    /// The home node hasn't been told that it is: a move to it was interrupted.
    moving: bool,
}

impl AzaApp {
    fn with(identity: Hash, node: NodeClient, device: Keys, log: Identity) -> Result<AzaApp> {
        Ok(AzaApp {
            identity,
            node,
            device,
            master: None,
            next: None,
            log,
            secrets: HashMap::new(),
            known_profile: None,
            known_picture: None,
            own: BTreeMap::new(),
            restored: false,
            known_current: Vec::new(),
            moving: false,
        })
    }

    /// Creates an identity: the master and its next key, the first data secret, a contact secret,
    /// and a device for this machine. `min_work` is the home node's admission price.
    pub async fn create(node: &str, label: &str, min_work: u32) -> Result<AzaApp> {
        let mut app = AzaApp::create_inner(node, Some(label), min_work).await?;
        app.write_contact_secrets(&[ContactSecret { secret: crypto::random(), generation: 1 }]).await?;
        app.save_approvals(&[]).await?;
        Ok(app)
    }

    /// Creates an identity whose master a provider holds: the master is its only device until
    /// the person's phones are added (section 8.2).
    pub async fn create_hosted(node: &str, min_work: u32) -> Result<AzaApp> {
        let mut app = AzaApp::create_inner(node, None, min_work).await?;
        app.write_contact_secrets(&[ContactSecret { secret: crypto::random(), generation: 1 }]).await?;
        app.save_approvals(&[]).await?;
        Ok(app)
    }

    async fn create_inner(node_url: &str, label: Option<&str>, min_work: u32) -> Result<AzaApp> {
        let node = NodeClient::new(node_url)?;
        let master_key = SigningKey::generate();
        let master_enc = EncKey::generate();
        let next = SigningKey::generate();
        let secret: Hash = crypto::random();
        let target = min_work.max(MIN_WORK);
        let (key, enc, next_fp, check) =
            (master_key.public().to_vec(), master_enc.public().to_vec(), next.fingerprint(), secret_check(&secret));
        // Each try runs Argon2id over 64 MiB: off the async executor.
        let genesis = tokio::task::spawn_blocking(move || {
            (0u64..)
                .map(|counter| Unsigned {
                    identity: None,
                    prev: Vec::new(),
                    time: now(),
                    by: None,
                    body: Body::Genesis { key: key.clone(), enc: enc.clone(), next: next_fp, counter, check },
                })
                .find(|u| work(&u.signing_bytes()) >= target)
                .expect("some counter has enough work")
        })
        .await
        .expect("proof of work doesn't panic")
        .sign(&master_key);
        let id = genesis.hash();
        let master = Keys { id, key: master_key, enc: master_enc };
        let mut changes = vec![genesis.clone()];
        let sign = |body: Body, changes: &mut Vec<Change>| {
            let c = Unsigned {
                identity: Some(id),
                prev: vec![changes.last().unwrap().hash()],
                time: now(),
                by: Some(id),
                body,
            }
            .sign(&master.key);
            changes.push(c);
        };
        let device = match label {
            Some(label) => {
                let key = SigningKey::generate();
                let enc = EncKey::generate();
                let body =
                    Body::AddDevice { key: key.public().to_vec(), enc: enc.public().to_vec(), label: label.into() };
                sign(body, &mut changes);
                Keys { id: changes.last().unwrap().hash(), key, enc }
            }
            None => master.clone(),
        };
        sign(Body::SetHome { node: node_url.into() }, &mut changes);
        node.post_log(&id, &changes).await?;
        let log = Identity::read(id, changes)?;
        let mut app = AzaApp::with(id, node, device, log)?;
        app.master = Some(master);
        app.next = Some(next);
        app.secrets.insert(id, secret);
        app.write_secret_envelopes(&id, &secret).await?;
        Ok(app)
    }

    pub fn device(&self) -> &Keys {
        &self.device
    }

    /// Everything this aza app keeps between launches: the device's private keys, the master's
    /// and next key if this session holds them, the data secrets it has opened and the change
    /// log, encrypted under `key`. Keep `key` apart from what it encrypts.
    pub fn seal(&self, key: &StorageKey) -> Vec<u8> {
        saved::seal(key, "aza saved app v1", &self.plain())
    }

    /// An aza app saved with `seal`. Works offline: the change log it kept is read again.
    pub fn open(sealed: &[u8], key: &StorageKey) -> Result<AzaApp> {
        AzaApp::from_plain(&saved::open(key, "aza saved app v1", sealed)?)
    }

    /// The same, unencrypted, only for the operating system's keychain, which keeps it where only
    /// the aza app can read it. Never write it anywhere else.
    #[cfg(feature = "keychain")]
    pub fn save_for_keychain(&self) -> Vec<u8> {
        self.plain()
    }

    /// An aza app saved with `save_for_keychain`.
    #[cfg(feature = "keychain")]
    pub fn load_from_keychain(bytes: &[u8]) -> Result<AzaApp> {
        AzaApp::from_plain(bytes)
    }

    fn plain(&self) -> Vec<u8> {
        let keys = |k: &Keys| {
            Value::map([
                ("id", k.id.into()),
                ("key", k.key.secret().to_vec().into()),
                ("enc", k.enc.secret().to_vec().into()),
            ])
        };
        let mut m: Vec<(&str, Value)> = vec![
            ("identity", self.identity.into()),
            ("node", self.node.url.as_str().into()),
            ("device", keys(&self.device)),
            ("log", Value::Array(self.log.changes().iter().map(|c| c.to_value().clone()).collect())),
            (
                "secrets",
                Value::Array(
                    self.secrets
                        .iter()
                        .map(|(n, s)| Value::map([("name", (*n).into()), ("secret", (*s).into())]))
                        .collect(),
                ),
            ),
        ];
        if let Some(master) = &self.master {
            m.push(("master", keys(master)));
        }
        if let Some(next) = &self.next {
            m.push(("next", next.secret().to_vec().into()));
        }
        if let Some(p) = &self.known_profile {
            m.push(("profile", p.to_value().clone()));
        }
        if let Some(p) = &self.known_picture {
            m.push(("picture", p.clone().into()));
        }
        let own = |(name, (version, value)): (&String, &(u64, Value))| {
            Value::map([("name", name.as_str().into()), ("version", (*version).into()), ("value", value.clone())])
        };
        m.push(("own", Value::Array(self.own.iter().map(own).collect())));
        m.push(("restored", self.restored.into()));
        m.push(("current", Value::Array(self.known_current.iter().map(|d| (*d).into()).collect())));
        Value::map(m).to_bytes()
    }

    fn from_plain(bytes: &[u8]) -> Result<AzaApp> {
        let bad = || Error::Malformed("saved aza app");
        let v = Value::from_bytes(bytes).ok_or_else(bad)?;
        let keys = |k: &Value| -> Option<Keys> {
            Some(Keys {
                id: k.get("id")?.as_hash()?,
                key: SigningKey::from_bytes(k.get("key")?.as_bytes()?)?,
                enc: EncKey::from_bytes(k.get("enc")?.as_bytes()?)?,
            })
        };
        let identity = v.get("identity").and_then(Value::as_hash).ok_or_else(bad)?;
        let changes = v
            .get("log")
            .and_then(Value::as_array)
            .ok_or_else(bad)?
            .iter()
            .map(|c| Change::from_value(c.clone()))
            .collect::<Result<Vec<_>>>()?;
        let node = NodeClient::new(v.get("node").and_then(Value::as_text).ok_or_else(bad)?)?;
        let device = v.get("device").and_then(keys).ok_or_else(bad)?;
        let mut app = AzaApp::with(identity, node, device, Identity::read(identity, changes)?)?;
        app.master = match v.get("master") {
            None => None,
            Some(m) => Some(keys(m).ok_or_else(bad)?),
        };
        app.next = match v.get("next") {
            None => None,
            Some(n) => Some(SigningKey::from_bytes(n.as_bytes().ok_or_else(bad)?).ok_or_else(bad)?),
        };
        for s in v.get("secrets").and_then(Value::as_array).ok_or_else(bad)? {
            app.secrets.insert(
                s.get("name").and_then(Value::as_hash).ok_or_else(bad)?,
                s.get("secret").and_then(Value::as_hash).ok_or_else(bad)?,
            );
        }
        app.known_profile = match v.get("profile") {
            None => None,
            Some(p) => Some(Profile::from_value(p.clone())?),
        };
        app.known_picture = v.get("picture").and_then(Value::as_bytes).map(<[u8]>::to_vec);
        // Not in what older versions saved.
        for o in v.get("own").and_then(Value::as_array).unwrap_or_default() {
            let part = |key: &str| o.get(key).ok_or_else(bad);
            let name = part("name")?.as_text().ok_or_else(bad)?.to_string();
            app.own.insert(name, (part("version")?.as_u64().ok_or_else(bad)?, part("value")?.clone()));
        }
        app.restored = v.get("restored").and_then(Value::as_bool).unwrap_or(false);
        app.known_current = v
            .get("current")
            .and_then(Value::as_array)
            .ok_or_else(bad)?
            .iter()
            .map(|d| d.as_hash().ok_or_else(bad))
            .collect::<Result<_>>()?;
        Ok(app)
    }

    pub fn log(&self) -> &Identity {
        &self.log
    }

    pub fn node(&self) -> &NodeClient {
        &self.node
    }

    pub fn holds_master(&self) -> bool {
        self.master.is_some()
    }

    /// The keys this app acts with: its own device while it is current, otherwise the master's
    /// if this session holds them (to repair things after this device was signed out).
    fn active(&self) -> &Keys {
        if self.log.is_current(&self.device.id) {
            return &self.device;
        }
        match &self.master {
            Some(m) if self.log.is_current(&m.id) => m,
            _ => &self.device,
        }
    }

    fn signer(&self) -> Signer {
        let k = self.active();
        Signer { identity: self.identity, by: k.id, key: k.key.clone() }
    }

    fn master_keys(&self) -> Result<&Keys> {
        self.master.as_ref().ok_or(Error::Refused("this needs the master: open its backup file".into()))
    }

    /// Downloads the newest log from the home node, following any move to another home node.
    pub async fn refresh(&mut self) -> Result<&Identity> {
        for _ in 0..4 {
            let digest = log_digest(self.log.changes());
            let new = match self.node.get_log_if_new(&self.identity, &digest).await {
                // It may not be the home any more, or never have been a real one.
                Err(Error::Network(e)) => {
                    if self.follow_other_homes().await? {
                        continue;
                    } else {
                        return Err(Error::Network(e));
                    }
                }
                new => new?,
            };
            let here = Some(self.node.url.clone());
            let mut theirs = self.log.home();
            let mut lacking = Vec::new();
            if !new.is_empty() {
                let known: HashSet<Hash> = new.iter().map(Change::hash).collect();
                lacking = self.log.changes().iter().filter(|c| !known.contains(&c.hash())).cloned().collect();
                theirs = Identity::read(self.identity, new.iter().cloned())?.home();
                self.log = Identity::read(self.identity, new.into_iter().chain(self.log.changes().iter().cloned()))?;
            }
            // A node put back from an older copy has forgotten changes, a removal perhaps: it gets
            // them again. One that is only moved to lacks what makes it the home, and that is sent
            // last (`settle_move`).
            if !lacking.is_empty() && theirs == self.log.home() {
                // Known before it's sent: stopped or unanswered here, the node may have them and lack
                // nothing next time.
                let before = std::mem::replace(&mut self.restored, true);
                match self.node.post_log(&self.identity, &lacking).await {
                    Ok(()) => {}
                    Err(e @ Error::Network(_)) => return Err(e),
                    // Some it won't take: whether it took others shows in what it has.
                    Err(_) => {
                        let now = self.node.get_log(&self.identity).await?.len();
                        self.restored = before || now + lacking.len() > self.log.changes().len();
                    }
                }
            }
            // The home the log names is one once it says so itself, or it could be here alone that
            // someone put the log.
            self.moving = here.is_some() && self.log.home() == here && {
                theirs != here
                    || !self.log.other_homes(&self.node.url).is_empty() && self.node.is_arriving(&self.identity).await?
            };
            match self.log.home() {
                Some(home) if home != self.node.url => self.node = NodeClient::new(&home)?,
                _ => break,
            }
        }
        Ok(&self.log)
    }

    /// Asks the homes before for a newer log. True if that names another home than now.
    async fn follow_other_homes(&mut self) -> Result<bool> {
        for home in self.log.other_homes(&self.node.url) {
            let Ok(changes) = NodeClient::new(&home)?.get_log(&self.identity).await else { continue };
            self.log = Identity::read(self.identity, self.log.changes().iter().cloned().chain(changes))?;
            if let Some(home) = self.log.home().filter(|h| *h != self.node.url) {
                self.node = NodeClient::new(&home)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Signs and uploads a change, after downloading the newest log so as not to leave out
    /// legitimate changes it hadn't seen yet.
    async fn sign_change(&mut self, body: Body, as_master: bool) -> Result<Change> {
        self.refresh_home().await?;
        if !matches!(body, Body::SignOut { .. } | Body::RemoveDevice { .. }) {
            self.log.require_readable()?;
        }
        let keys = if as_master { self.master_keys()?.clone() } else { self.device.clone() };
        // A repair names every head, however many a thief made.
        let repairs = as_master && matches!(body, Body::RemoveDevice { .. } | Body::NewSecret { .. });
        let prev = match &body {
            _ if repairs => self.log.heads(),
            Body::SignOut { device, .. } => self.log.heads_for(&[keys.id, *device]),
            _ => self.log.heads_for(&[keys.id]),
        };
        let change =
            Unsigned { identity: Some(self.identity), prev, time: now(), by: Some(keys.id), body }.sign(&keys.key);
        self.upload(std::slice::from_ref(&change)).await?;
        Ok(change)
    }

    /// `refresh`, and finishes a move first: what is signed now has to count at the node clients ask.
    async fn refresh_home(&mut self) -> Result<()> {
        self.refresh().await?;
        self.finish_move().await.map(drop)
    }

    async fn upload(&mut self, changes: &[Change]) -> Result<()> {
        self.node.post_log(&self.identity, changes).await?;
        self.tell_other_homes(changes).await?;
        self.refresh().await?;
        Ok(())
    }

    /// Whoever still asks a home before this one learns of a change there, and one that says it took
    /// a change and didn't can't keep it from everyone.
    async fn tell_other_homes(&self, changes: &[Change]) -> Result<()> {
        for home in self.log.other_homes(&self.node.url) {
            let old = NodeClient::new(&home)?;
            let told = old.post_log(&self.identity, changes);
            let _ = tokio::time::timeout(std::time::Duration::from_secs(8), told).await;
        }
        Ok(())
    }

    // Backups.

    /// The master's keys and its next key as one backup file.
    pub fn backup_master(&self, password: &str) -> Result<Vec<u8>> {
        let m = self.master_keys()?;
        backup::write(
            &Contents {
                identity: self.identity,
                key: m.key.clone(),
                enc: m.enc.clone(),
                next: self.next.clone(),
                node: self.node.url.clone(),
                secrets: self.secrets.iter().map(|(n, s)| (*n, *s)).collect(),
            },
            password,
        )
    }

    /// This device as a backup file.
    pub fn backup_device(&self, password: &str) -> Result<Vec<u8>> {
        let d = &self.device;
        backup::write(
            &Contents {
                identity: self.identity,
                key: d.key.clone(),
                enc: d.enc.clone(),
                next: None,
                node: self.node.url.clone(),
                secrets: Vec::new(),
            },
            password,
        )
    }

    /// Deletes the master's keys and next key from this machine, once they are backed up.
    pub fn forget_master(&mut self) {
        self.master = None;
        self.next = None;
    }

    /// Opens the master's backup file for this session, with its next key.
    pub async fn open_master(&mut self, file: &[u8], password: &str) -> Result<()> {
        let c = backup::open(file, password)?;
        self.refresh().await?;
        let master = self.log.master().ok_or(Error::Refused("the identity has no master".into()))?;
        if c.identity != self.identity || master.key != c.key.public() {
            return Err(Error::Refused("that backup file isn't this identity's current master".into()));
        }
        self.master = Some(Keys { id: master.id, key: c.key, enc: c.enc });
        self.next = c.next;
        Ok(())
    }

    /// Opens a master's backup file on a machine with no device, and adds the machine as a new
    /// device; the master's keys are forgotten afterwards.
    pub async fn restore(file: &[u8], password: &str, label: &str) -> Result<AzaApp> {
        let mut app = AzaApp::recover(file, password).await?;
        app.join_here(label).await?;
        Ok(app)
    }

    /// Opens a master's backup file on a machine with no device, as the master itself: to look at
    /// the devices and remove any that shouldn't be there, which a thief may have added until no
    /// more fit. `join_here` then makes this machine a device.
    pub async fn recover(file: &[u8], password: &str) -> Result<AzaApp> {
        let c = backup::open(file, password)?;
        let node = NodeClient::new(&c.node)?;
        let log = Identity::read(c.identity, node.get_log(&c.identity).await?)?;
        let master = log.master().ok_or(Error::Refused("the identity has no master".into()))?;
        if master.key != c.key.public() {
            return Err(Error::Refused("that backup file isn't the current master".into()));
        }
        let keys = Keys { id: master.id, key: c.key, enc: c.enc };
        let mut app = AzaApp::with(c.identity, node, keys.clone(), log)?;
        app.master = Some(keys);
        app.next = c.next;
        app.secrets.extend(c.secrets);
        app.refresh().await?;
        // Before a device that signed it is removed: `join_here` signs it again.
        app.profile().await?;
        Ok(app)
    }

    /// Adds this machine as a device, after `recover`, and forgets the master's keys.
    pub async fn join_here(&mut self, label: &str) -> Result<()> {
        if self.master.as_ref().is_none_or(|m| m.id != self.device.id) {
            return Err(Error::Refused("this machine is a device already".into()));
        }
        let (key, enc) = (SigningKey::generate(), EncKey::generate());
        let id = self.add_device_keys(key.public(), enc.public(), label, true).await?;
        self.device = Keys { id, key, enc };
        self.forget_master();
        // The machine is a device now, whatever comes of this: `upkeep` tries again.
        let _ = self.take_over_profile().await;
        Ok(())
    }

    // Devices.

    async fn add_device_keys(&mut self, key: &[u8], enc: &[u8], label: &str, as_master: bool) -> Result<Hash> {
        self.refresh_home().await?;
        // Signed all the same, it would count as soon as there is room, with keys nobody kept.
        if self.log.current_ordinary_devices().len() as u64 >= aza_core::log::MAX_DEVICES as u64 {
            return Err(Error::Refused("the identity is at 64 devices: remove one first".into()));
        }
        let body = Body::AddDevice { key: key.to_vec(), enc: enc.to_vec(), label: label.into() };
        let change = self.sign_change(body, as_master).await?;
        let id = change.hash();
        if !self.log.is_current(&id) {
            return Err(Error::Refused("the new device isn't current; is the identity at 64 devices?".into()));
        }
        for name in self.log.announced_secrets() {
            if let Ok(secret) = self.data_secret(&name).await {
                let env = self.envelope(Kind::DataSecret, name, id, enc, &secret, None)?;
                self.node.post_envelopes(&self.identity, &[env], &self.signer()).await?;
            }
        }
        Ok(id)
    }

    /// Approves a new device from its pairing QR code: signs its `add-device`, seals it an
    /// envelope of the data secret, and replies telling it which identity it joined.
    pub async fn approve_pairing(&mut self, qr: &str) -> Result<Hash> {
        let (url, hash) = certificate::parse_qr_payload(qr)?;
        let keys = NodeClient::fetch_pairing(&url, &hash).await?;
        let as_master = self.device.id == self.master.as_ref().map_or([0; 32], |m| m.id);
        let id = self.add_device_keys(&keys.key, &keys.enc, &keys.label, as_master).await?;
        let reply = PairingReply { identity: self.identity, node: self.node.url.clone(), device: id };
        let sealed = crypto::seal(&keys.enc, &reply.to_value().to_bytes()).ok_or(Error::Malformed("pairing keys"))?;
        NodeClient::put_pairing_reply(&url, &sealed).await?;
        Ok(id)
    }

    /// Signs out an ordinary device; everything it signed that this device hadn't seen stops
    /// counting. Its envelopes are replaced and its tags bound again.
    ///
    /// A device may sign itself out. It can't sign anything afterwards, so the other devices
    /// replace its envelopes, tags and profile record when they next see the log (`upkeep`), and
    /// this app should then delete its keys.
    ///
    /// While this session holds the master, a device signing itself out does that work itself,
    /// as the master, so it can be the last device to leave and the master's backup file still
    /// brings everything back.
    pub async fn sign_out(&mut self, device: &Hash, endorse: Endorse) -> Result<Change> {
        self.hold_secrets().await?;
        let leaving = *device == self.device.id;
        if leaving {
            self.profile().await?;
            self.leave_profile().await?;
        }
        let (root, endorsement) = self.endorsement_for(device, &endorse).await?;
        let change = self.sign_change(Body::SignOut { device: *device, endorse: root }, false).await?;
        self.attach_endorsements(&change, endorsement).await?;
        if !leaving {
            self.after_device_ended().await?;
        } else if self.master.is_some() {
            self.after_device_ended().await?;
            self.keep_profile_current().await?;
        }
        Ok(change)
    }

    /// Keeps this identity's shared state in order after changes other devices made: when a
    /// device stopped being current since this app last looked (one that signed itself out, say),
    /// writes envelopes again, binds tags again and signs the profile record again if it was
    /// that device's. Run it after `refresh` from time to time.
    pub async fn upkeep(&mut self) -> Result<()> {
        self.refresh().await?;
        if !self.log.is_current(&self.device.id) {
            return Ok(());
        }
        self.finish_move().await?;
        if self.restored {
            // The node has the changes again. Now what went with them: envelopes, tags, and items
            // under a secret it didn't know was replaced.
            self.reseal().await?;
            self.bind_tags().await?;
            self.reencrypt_stale().await?;
            self.restored = false;
        }
        let current: Vec<Hash> = self.log.current_devices().iter().map(|d| d.id).collect();
        if self.known_current.iter().any(|d| !current.contains(d)) {
            self.after_device_ended().await?;
        }
        self.take_over_profile().await?;
        self.known_current = current;
        Ok(())
    }

    /// Removes an ordinary device for good with the master, keeping its changes up to `keep`,
    /// then replaces the data secret.
    pub async fn remove_device(&mut self, device: &Hash, keep: Option<Hash>, endorse: Endorse) -> Result<Change> {
        self.master_keys()?;
        self.hold_secrets().await?;
        let (root, endorsement) = self.endorsement_for(device, &endorse).await?;
        self.refresh_home().await?;
        let add = self.log.change(device).ok_or(Error::NotFound("that device's add-device change".into()))?.hash();
        let mut prev = self.log.heads();
        if !prev.contains(&add) && !prev.iter().any(|h| self.log.is_ancestor(&add, h)) {
            prev.push(add);
        }
        let master = self.master_keys()?.clone();
        let change = Unsigned {
            identity: Some(self.identity),
            prev,
            time: now(),
            by: Some(master.id),
            body: Body::RemoveDevice { device: *device, keep, endorse: root },
        }
        .sign(&master.key);
        self.upload(std::slice::from_ref(&change)).await?;
        self.attach_endorsements(&change, endorsement).await?;
        self.replace_data_secret().await?;
        self.after_device_ended().await?;
        Ok(change)
    }

    /// The changes an ordinary device signed, for picking `keep` before a removal.
    pub fn changes_by(&self, device: &Hash) -> Vec<&Change> {
        self.log.changes_by(device)
    }

    /// After a device stops being current: new envelopes from secrets this device holds, and
    /// every tag bound again.
    async fn after_device_ended(&mut self) -> Result<()> {
        self.reseal().await?;
        self.bind_tags().await
    }

    pub async fn set_handle(&mut self, handle: Option<&str>) -> Result<Change> {
        if let Some(h) = handle
            && !crate::handle::is_handle(h)
        {
            return Err(Error::Malformed("handle"));
        }
        self.sign_change(Body::SetHandle { handle: handle.map(str::to_string) }, false).await
    }

    pub async fn revoke_client(&mut self, client: &Hash) -> Result<Change> {
        let change = self.sign_change(Body::RevokeClient { client: *client }, false).await?;
        let approvals: Vec<Approval> =
            self.approval_list().await?.into_iter().filter(|a| a.certificate.client_fp() != *client).collect();
        self.save_approvals(&approvals).await?;
        Ok(change)
    }

    // Data secrets and envelopes.

    fn envelope(
        &self,
        kind: Kind,
        secret: Hash,
        holder: Hash,
        enc: &[u8],
        contents: &Hash,
        generation: Option<u64>,
    ) -> Result<Envelope> {
        let k = self.active();
        Envelope::make(self.identity, kind, secret, holder, enc, contents, generation, k.id, &k.key)
    }

    /// Opens every data secret this device can, while the envelopes' signers are still current,
    /// so it can seal them again after a sign-out, removal or handoff.
    pub async fn hold_secrets(&mut self) -> Result<()> {
        self.refresh().await?;
        for name in self.log.announced_secrets() {
            let _ = self.data_secret(&name).await;
        }
        Ok(())
    }

    /// Opens a data secret from this device's envelope.
    pub async fn data_secret(&mut self, name: &Hash) -> Result<Hash> {
        if let Some(s) = self.secrets.get(name)
            && self.log.secret_check(name) == Some(secret_check(s))
        {
            return Ok(*s);
        }
        let k = self.active().clone();
        let envs = self.node.get_envelopes(&self.identity, &k.id, &self.signer()).await?;
        let s = data::open_data_secret(&envs, &self.log, &k.id, &k.enc, name)?;
        self.secrets.insert(*name, s);
        Ok(s)
    }

    async fn write_secret_envelopes(&mut self, name: &Hash, secret: &Hash) -> Result<()> {
        let mut envs = Vec::new();
        for d in self.log.current_devices() {
            envs.push(self.envelope(Kind::DataSecret, *name, d.id, &d.enc, secret, None)?);
        }
        self.node.post_envelopes(&self.identity, &envs, &self.signer()).await
    }

    /// Writes envelopes again for every current device and approved client, from the secrets
    /// this device holds, replacing any signed by devices that stopped being current.
    pub async fn reseal(&mut self) -> Result<()> {
        self.refresh().await?;
        let mut envs = Vec::new();
        let mut secrets = Vec::new();
        for name in self.log.announced_secrets() {
            if let Ok(s) = self.data_secret(&name).await {
                secrets.push((name, s));
            }
        }
        for d in self.log.current_devices() {
            for (name, s) in &secrets {
                envs.push(self.envelope(Kind::DataSecret, *name, d.id, &d.enc, s, None)?);
            }
        }
        let contacts = self.contact_secrets().await.unwrap_or_default();
        for cert in self.approvals().await? {
            if cert.check(&self.log).is_err() {
                continue;
            }
            envs.extend(self.client_envelopes(&cert, &secrets, &contacts)?);
        }
        if !envs.is_empty() {
            self.node.post_envelopes(&self.identity, &envs, &self.signer()).await?;
        }
        Ok(())
    }

    fn client_envelopes(
        &self,
        cert: &Certificate,
        secrets: &[(Hash, Hash)],
        contacts: &[ContactSecret],
    ) -> Result<Vec<Envelope>> {
        let mut envs = Vec::new();
        let Some(enc) = &cert.enc else { return Ok(envs) };
        if cert.has(READ) {
            for (name, s) in secrets {
                envs.push(self.envelope(Kind::AppKey, *name, cert.client_fp(), enc, &app_key(s, &cert.app), None)?);
            }
        }
        if cert.has(RECEIVE) {
            for c in contacts {
                let tag = contact_tag(&c.secret, &cert.app);
                envs.push(self.envelope(
                    Kind::ContactTag,
                    sha256(&c.secret),
                    cert.client_fp(),
                    enc,
                    &tag,
                    Some(c.generation),
                )?);
            }
        }
        Ok(envs)
    }

    /// Replaces the data secret with the master: announces a new one, writes envelopes for every
    /// current device and `read` client, and re-encrypts all sync data under the new app keys.
    pub async fn replace_data_secret(&mut self) -> Result<Hash> {
        let master = self.master_keys()?.clone();
        self.refresh_home().await?;
        let mut old = HashMap::new();
        for name in self.log.announced_secrets() {
            if let Ok(s) = self.data_secret(&name).await {
                old.insert(name, s);
            }
        }
        let secret: Hash = crypto::random();
        let change = Unsigned {
            identity: Some(self.identity),
            prev: self.log.heads(),
            time: now(),
            by: Some(master.id),
            body: Body::NewSecret { check: secret_check(&secret) },
        }
        .sign(&master.key);
        let name = change.hash();
        // Its envelopes go first: were it announced and this stopped, nobody could write until the
        // master came back, and this is the only place that holds it.
        let mut envs = Vec::new();
        for d in self.log.current_devices() {
            envs.push(self.envelope(Kind::DataSecret, name, d.id, &d.enc, &secret, None)?);
        }
        for cert in self.approvals().await?.iter().filter(|c| c.has(READ) && c.check(&self.log).is_ok()) {
            envs.extend(self.client_envelopes(cert, &[(name, secret)], &[])?);
        }
        self.node.post_envelopes(&self.identity, &envs, &self.signer()).await?;
        self.upload(&[change]).await?;
        if self.log.current_secret() != name {
            return Err(Error::Refused("the new secret wasn't applied".into()));
        }
        self.secrets.insert(name, secret);
        self.reseal().await?;
        for app in self.apps_with_data().await? {
            self.reencrypt(&app, &old, &name, &secret).await?;
        }
        Ok(name)
    }

    /// Seals everything an app stored under an older secret again under this one, item by item and
    /// batch by batch, a portion of the journal at a time. What doesn't decrypt is left as it is.
    async fn reencrypt(&mut self, app: &str, old: &HashMap<Hash, Hash>, name: &Hash, secret: &Hash) -> Result<()> {
        let (at, new) = (Place { identity: self.identity, app }, app_key(secret, app));
        let key = |s: &Hash| old.get(s).filter(|_| s != name).map(|o| app_key(o, app));
        let mut since = 0;
        loop {
            let portion = self.node.get_portion(at, since, &self.signer()).await?;
            let mut rewrite = Rewrite::default();
            for entry in portion.entries {
                match entry {
                    Stored::Item(seq, i) => {
                        let Some(k) = key(&i.secret) else { continue };
                        let Ok(plain) = i.open(&k) else { continue };
                        let next = SyncItem::seal(self.identity, app, &i.name, i.version + 1, *name, &new, &plain);
                        rewrite.entries.push(Stored::Item(seq, next));
                    }
                    Stored::Batch(seq, b) => {
                        let next = key(&b.secret).and_then(|k| b.reseal(at, &k, *name, &new));
                        rewrite.entries.extend(next.map(|b| Stored::Batch(seq, b)));
                    }
                }
            }
            rewrite.snapshots =
                (portion.snapshots.iter()).filter_map(|s| s.reseal(at, &key(&s.secret)?, *name, &new)).collect();
            if !rewrite.entries.is_empty() || !rewrite.snapshots.is_empty() {
                self.node.post_rewrite(at, &rewrite, &self.signer()).await?;
            }
            if !portion.more {
                return Ok(());
            }
            since = portion.cursor;
        }
    }

    /// Every app with data on the home node.
    async fn apps_with_data(&self) -> Result<Vec<String>> {
        Ok(self.node.get_departure(&self.identity, &self.signer()).await?.apps)
    }

    // The aza app's own sync data: approvals and contact secrets.

    /// The aza app's own item of a name, a list, with its version. One that doesn't open, which any
    /// device can store, stops nothing: this device's copy stands in for it. The same copy adds
    /// what a node put back from an older one has forgotten.
    async fn read_own(&mut self, name: &str) -> Result<Option<(u64, Value)>> {
        let items = self.node.get_sync(&self.identity, AZA_APP, 0, &self.signer()).await?.items;
        self.take_own(SyncItem::latest(items), name).await
    }

    /// The same, from the aza app's items already read.
    async fn take_own(&mut self, items: Vec<SyncItem>, name: &str) -> Result<Option<(u64, Value)>> {
        let kept = self.own.get(name).cloned();
        let Some(item) = items.into_iter().find(|i| i.name == name) else {
            return Ok(kept.map(|(_, value)| (0, value)));
        };
        let opened = match self.data_secret(&item.secret).await {
            Err(e @ (Error::Network(_) | Error::Node { .. })) => return Err(e),
            Err(_) => None,
            Ok(secret) => item.open(&app_key(&secret, AZA_APP)).ok().and_then(|p| Value::from_bytes(&p)),
        };
        let value = match (opened.filter(|v| v.as_array().is_some()), kept) {
            (Some(v), Some((version, kept))) if version > item.version => {
                let mut all = v.as_array().unwrap_or_default().to_vec();
                all.extend(
                    kept.as_array()
                        .unwrap_or_default()
                        .iter()
                        .filter(|k| !all.contains(k))
                        .cloned()
                        .collect::<Vec<_>>(),
                );
                Value::Array(all)
            }
            (Some(v), _) => {
                self.own.insert(name.into(), (item.version, v.clone()));
                v
            }
            (None, kept) => kept.map_or(Value::Array(Vec::new()), |(_, v)| v),
        };
        Ok(Some((item.version, value)))
    }

    async fn write_own(&mut self, name: &str, version: u64, value: &Value) -> Result<()> {
        let current = self.log.current_secret();
        let secret = self.data_secret(&current).await?;
        let key = app_key(&secret, AZA_APP);
        let item = SyncItem::seal(self.identity, AZA_APP, name, version, current, &key, &value.to_bytes());
        self.node.put_sync(&item, &self.signer()).await?;
        self.own.insert(name.into(), (version, value.clone()));
        Ok(())
    }

    /// The certificates in effect, shared by every device through the aza app's sync data.
    pub async fn approvals(&mut self) -> Result<Vec<Certificate>> {
        Ok(self.approval_list().await?.into_iter().map(|a| a.certificate).collect())
    }

    /// The certificates in effect, each with the label its request carried: the `approvals`
    /// item, a list of `{certificate, label}` (section 7).
    pub async fn approval_list(&mut self) -> Result<Vec<Approval>> {
        let read = self.read_own(APPROVALS).await?;
        Ok(self.approvals_in(read.as_ref()))
    }

    fn approvals_in(&self, read: Option<&(u64, Value)>) -> Vec<Approval> {
        let Some((_, v)) = read else { return Vec::new() };
        // What isn't an approval stops none that is.
        let one = |a: &Value| {
            Some(Approval {
                certificate: Certificate::from_value(a.get("certificate")?.clone()).ok()?,
                label: a.get("label").and_then(Value::as_text).map(str::to_string),
            })
        };
        // This device's older copy may still have one that was revoked since.
        let all = v.as_array().unwrap_or_default().iter().filter_map(one);
        all.filter(|a| !self.log.is_revoked(&a.certificate.client_fp())).collect()
    }

    async fn save_approvals(&mut self, approvals: &[Approval]) -> Result<()> {
        let version = self.read_own(APPROVALS).await?.map_or(0, |(v, _)| v);
        self.save_approvals_after(version, approvals).await
    }

    async fn save_approvals_after(&mut self, version: u64, approvals: &[Approval]) -> Result<()> {
        let list = Value::Array(
            approvals
                .iter()
                .map(|a| {
                    let mut m = vec![("certificate", a.certificate.to_value().clone())];
                    if let Some(l) = &a.label {
                        m.push(("label", l.as_str().into()));
                    }
                    Value::map(m)
                })
                .collect(),
        );
        self.write_own(APPROVALS, version + 1, &list).await
    }

    /// Every contact secret with its generation, oldest first.
    pub async fn contact_secrets(&mut self) -> Result<Vec<ContactSecret>> {
        let Some((_, v)) = self.read_own(CONTACT).await? else { return Ok(Vec::new()) };
        let mut list: Vec<ContactSecret> = v
            .as_array()
            .ok_or(Error::Malformed("contact secrets"))?
            .iter()
            .filter_map(|c| {
                Some(ContactSecret { secret: c.get("secret")?.as_hash()?, generation: c.get("generation")?.as_u64()? })
            })
            .collect();
        list.sort_by_key(|c| c.generation);
        Ok(list)
    }

    async fn write_contact_secrets(&mut self, list: &[ContactSecret]) -> Result<()> {
        let version = self.read_own(CONTACT).await?.map_or(0, |(v, _)| v);
        let value = Value::Array(
            list.iter()
                .map(|c| Value::map([("secret", c.secret.into()), ("generation", c.generation.into())]))
                .collect(),
        );
        self.write_own(CONTACT, version + 1, &value).await
    }

    /// The newest contact secret, to share as a QR code or link.
    pub async fn contact_secret(&mut self) -> Result<ContactSecret> {
        self.contact_secrets().await?.pop().ok_or(Error::NotFound("contact secret".into()))
    }

    /// Binds every tag of every app with a `receive` client to its app, marking each app's newest
    /// tag current, on the home node.
    pub async fn bind_tags(&mut self) -> Result<()> {
        let contacts = self.contact_secrets().await?;
        let apps = self.receive_apps().await?;
        for app in &apps {
            for c in &contacts {
                let newest = Some(c) == contacts.last();
                let tag = contact_tag(&c.secret, app);
                if !newest {
                    self.node.put_tag(&self.identity, &tag, app, false, &self.signer()).await?;
                }
            }
            if let Some(c) = contacts.last() {
                self.node.put_tag(&self.identity, &contact_tag(&c.secret, app), app, true, &self.signer()).await?;
            }
        }
        Ok(())
    }

    async fn receive_apps(&mut self) -> Result<Vec<String>> {
        let mut apps: Vec<String> =
            self.approvals().await?.iter().filter(|c| c.has(RECEIVE)).map(|c| c.app.clone()).collect();
        apps.sort();
        apps.dedup();
        Ok(apps)
    }

    /// Replaces the contact secret: commits a new one with the next generation, marks each app's
    /// new tag current, writes new tag envelopes and removes key packages under old tags.
    pub async fn replace_contact_secret(&mut self) -> Result<ContactSecret> {
        let mut list = self.contact_secrets().await?;
        let generation = list.last().map_or(1, |c| c.generation + 1);
        let new = ContactSecret { secret: crypto::random(), generation };
        list.push(new);
        self.write_contact_secrets(&list).await?;
        self.finish_contact_replacement().await?;
        Ok(new)
    }

    /// Finishes a contact secret replacement, also after one was interrupted.
    pub async fn finish_contact_replacement(&mut self) -> Result<()> {
        let list = self.contact_secrets().await?;
        self.bind_tags().await?;
        self.reseal().await?;
        let apps = self.receive_apps().await?;
        for app in &apps {
            for c in &list[..list.len().saturating_sub(1)] {
                self.node.delete_key_packages(&self.identity, &contact_tag(&c.secret, app), &self.signer()).await?;
            }
        }
        if let Some(p) = self.profile().await?
            && p.contact().is_some()
        {
            let newest = list.last().ok_or(Error::NotFound("contact secret".into()))?.secret;
            self.update_profile(|f| f.with("contact", newest.into())).await?;
        }
        Ok(())
    }

    // Certificates.

    /// Approves a certificate request: signs the certificate, adds it to the approvals, and
    /// writes the client's envelopes.
    pub async fn approve(&mut self, request: &Request) -> Result<Certificate> {
        request.validate()?;
        // The newest log and the aza app's own items, asked for at once, and the items only once.
        let (node, signer, identity) = (self.node.clone(), self.signer(), self.identity);
        let (log, page) = tokio::join!(self.refresh(), node.get_sync(&identity, AZA_APP, 0, &signer));
        log?;
        let read = if self.node.url == node.url {
            self.take_own(SyncItem::latest(page?.items), APPROVALS).await?
        } else {
            self.read_own(APPROVALS).await?
        };
        self.log.require_readable()?;
        let mut approvals = self.approvals_in(read.as_ref());
        approvals.retain(|a| a.certificate.check(&self.log).is_ok());
        // A client's key is public, and its certificate goes on counting whatever is approved after
        // it. So one that is approved for an app is nobody else's, and an entry makes way only for
        // one that says all it said: a client asking again because its answer got lost.
        if approvals.iter().any(|a| a.certificate.client == request.client && a.certificate.app != request.app) {
            return Err(Error::Refused("this client key is another app's".into()));
        }
        approvals.retain(|Approval { certificate: c, .. }| {
            c.client != request.client || c.enc != request.enc || !c.scopes.iter().all(|s| request.scopes.contains(s))
        });
        if approvals.len() >= MAX_APPROVALS {
            return Err(Error::Refused("64 approvals are already in effect".into()));
        }
        let home = self.log.home().ok_or(Error::NotFound("home node".into()))?;
        let grant = Grant {
            identity: self.identity,
            node: home,
            app: request.app.clone(),
            client: request.client.clone(),
            enc: request.enc.clone(),
            scopes: request.scopes.clone(),
        };
        let cert = Certificate::sign(grant, now(), self.device.id, &self.device.key)?;
        approvals.push(Approval { certificate: cert.clone(), label: request.label.clone() });
        // On the list before anything can use it: what is approved can always be revoked.
        self.save_approvals_after(read.map_or(0, |(version, _)| version), &approvals).await?;
        let mut secrets = Vec::new();
        for name in self.log.announced_secrets() {
            if let Ok(s) = self.data_secret(&name).await {
                secrets.push((name, s));
            }
        }
        let contacts = if cert.has(RECEIVE) { self.contact_secrets().await? } else { Vec::new() };
        let envs = self.client_envelopes(&cert, &secrets, &contacts)?;
        if !envs.is_empty() {
            self.node.post_envelopes(&self.identity, &envs, &self.signer()).await?;
        }
        if cert.has(RECEIVE) {
            self.bind_tags().await?;
        }
        Ok(cert)
    }

    /// The same-machine path: approves `aza:approve#req=…` and returns the return URL with the
    /// certificate appended, for the operating system to open.
    pub async fn approve_url(&mut self, url: &str) -> Result<String> {
        let request = Request::from_approve_url(url)?;
        let cert = self.approve(&request).await?;
        Ok(certificate::return_with_certificate(&request.return_url, &cert))
    }

    /// The request a QR code from another machine names: fetched from the app's well-known URL
    /// and checked against the QR code's hash and the app it names.
    pub async fn qr_request(qr: &str) -> Result<Request> {
        Ok(Self::asked(qr).await?.request)
    }

    /// `qr_request`, with what the app's server says about where the code was made.
    pub async fn asked(qr: &str) -> Result<Asked> {
        let (url, hash) = certificate::parse_qr_payload(qr)?;
        let parsed = url::Url::parse(&url).map_err(|_| Error::Malformed("request URL"))?;
        if parsed.scheme() != "https" || !parsed.path().starts_with("/.well-known/aza/request/") {
            return Err(Error::Refused("request URL isn't an app's well-known request".into()));
        }
        let response = crate::node::send(crate::node::http().get(&url), Vec::new()).await?;
        check_qr_status(response.status())?;
        let elsewhere = response.headers().get("aza-asked-from").is_some_and(|v| v == "elsewhere");
        let bytes = crate::node::bytes(response).await?;
        if sha256(&bytes) != hash {
            return Err(Error::Refused("request doesn't match the QR code".into()));
        }
        let request = Request::from_value(&Value::from_bytes(&bytes).ok_or(Error::Malformed("request"))?)?;
        if parsed.host_str() != Some(request.app.as_str()) {
            return Err(Error::Refused("request isn't hosted by its app".into()));
        }
        request.validate()?;
        Ok(Asked { request, elsewhere })
    }

    /// The other-machine path: fetches the request the QR code names (`qr_request`), approves it
    /// and posts the certificate to its return URL.
    pub async fn approve_qr(&mut self, qr: &str) -> Result<Certificate> {
        self.approve_asked(&Self::qr_request(qr).await?).await
    }

    /// The same for a request already fetched and shown.
    pub async fn approve_asked(&mut self, request: &Request) -> Result<Certificate> {
        let cert = self.approve(request).await?;
        Self::deliver(request, &cert).await?;
        Ok(cert)
    }

    /// Hands a certificate to the server of the app that asked. It is in effect and on the list of
    /// approvals before, whatever comes of this.
    pub async fn deliver(request: &Request, cert: &Certificate) -> Result<()> {
        let post = crate::node::http().post(&request.return_url).header("content-type", "application/cbor");
        check_qr_status(crate::node::send(post, cert.to_bytes()).await?.status())
    }

    // Profile.

    /// The profile record readers use.
    pub async fn profile(&mut self) -> Result<Option<Profile>> {
        let records = self.node.get_profile(&self.identity).await?;
        let p = profile::choose(&records, &self.log).cloned();
        if p.is_some() {
            self.known_profile = p.clone();
        }
        Ok(p)
    }

    /// Signs a new profile version with this device, starting from the record readers use.
    pub async fn update_profile(&mut self, edit: impl FnOnce(Value) -> Value) -> Result<Profile> {
        self.refresh().await?;
        let records = self.node.get_profile(&self.identity).await?;
        if profile::choose(&records, &self.log).is_none() {
            self.recall_profile().await?;
        }
        let base = profile::choose(&records, &self.log).or(self.known_profile.as_ref());
        let fields = edit(base.map_or_else(|| Value::Map(Vec::new()), |p| p.fields.clone()));
        let version = records
            .iter()
            .filter(|p| p.signature_valid(&self.log) && self.log.is_current(&p.by))
            .map(|p| p.version)
            .chain(base.map(|p| p.version))
            .max()
            .unwrap_or(0)
            + 1;
        let k = self.active().clone();
        let p = Profile::sign(self.identity, version, fields, k.id, &k.key)?;
        self.node.put_profile(&p, &self.signer()).await?;
        self.known_profile = Some(p.clone());
        Ok(p)
    }

    pub async fn set_name(&mut self, name: &str) -> Result<Profile> {
        if name.chars().count() > 64 {
            return Err(Error::Refused("a name is at most 64 characters".into()));
        }
        self.update_profile(|f| f.with("name", name.into())).await
    }

    pub async fn set_picture(&mut self, image: &[u8], r#type: &str) -> Result<Profile> {
        if image.len() > profile::MAX_PICTURE || !profile::PICTURE_TYPES.contains(&r#type) {
            return Err(Error::Refused("pictures are PNG, JPEG, WebP or AVIF up to 256 KiB".into()));
        }
        let hash = self.node.put_blob(&self.identity, image, &self.signer()).await?;
        self.known_picture = Some(image.to_vec());
        let pic = Picture { hash, r#type: r#type.into(), size: image.len() as u64 };
        self.update_profile(|f| f.with("picture", pic.to_value())).await
    }

    /// Publishes (or withdraws) the contact secret in the profile.
    pub async fn publish_contact(&mut self, publish: bool) -> Result<Profile> {
        let secret = self.contact_secret().await?.secret;
        self.update_profile(|f| if publish { f.with("contact", secret.into()) } else { f.without("contact") }).await
    }

    /// Notes the profile record readers use now, or finds the last one there was, and signs it again
    /// if its device is gone.
    async fn take_over_profile(&mut self) -> Result<()> {
        if self.profile().await?.is_none() {
            self.recall_profile().await?;
        }
        self.keep_profile_current().await
    }

    /// Leaves the profile record for whichever device comes next, among the aza app's own items: a
    /// node drops it with the device that signed it, and there may be no other to sign it again.
    async fn leave_profile(&mut self) -> Result<()> {
        let Some(p) = self.known_profile.clone() else { return Ok(()) };
        let left = Value::Array(vec![p.to_value().clone()]);
        for _ in 0..4 {
            let version = match self.read_own(PROFILE).await {
                Ok(held) => held.map_or(0, |(v, _)| v),
                Err(e @ Error::Network(_)) => return Err(e),
                Err(_) => return Ok(()),
            };
            match self.write_own(PROFILE, version + 1, &left).await {
                Err(e @ Error::Network(_)) => return Err(e),
                // Another device was first with this version.
                Err(Error::Node { status: 409, .. }) => {}
                // Signing out goes first, where the node has no room for one.
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    /// Takes up the record a device left when it signed itself out, if this one knows of none. What
    /// a device that others signed out or removed has left there isn't taken.
    async fn recall_profile(&mut self) -> Result<()> {
        if self.known_profile.is_some() {
            return Ok(());
        }
        let Some((_, left)) = self.read_own(PROFILE).await? else { return Ok(()) };
        let itself = |device: &Hash| {
            let by = |change: &Hash| self.log.change(change).and_then(|c| c.by);
            self.log.sign_outs().iter().any(|(change, out)| out == device && by(change) == Some(*device))
        };
        let records = left.as_array().unwrap_or_default().iter().filter_map(|v| Profile::from_value(v.clone()).ok());
        self.known_profile =
            records.filter(|p| p.signature_valid(&self.log) && itself(&p.by)).max_by_key(|p| p.version);
        Ok(())
    }

    /// If the record readers use was signed by a device that is no longer current, signs it again
    /// with this device.
    pub async fn keep_profile_current(&mut self) -> Result<()> {
        self.refresh().await?;
        let records = self.node.get_profile(&self.identity).await?;
        let in_use = profile::choose(&records, &self.log);
        let stale = match (&self.known_profile, in_use) {
            (Some(known), None) => !self.log.is_current(&known.by),
            (Some(known), Some(used)) => known.version > used.version,
            _ => false,
        };
        if stale {
            self.update_profile(|f| f).await?;
        }
        // Each device keeps a copy of the picture and uploads it again if it's missing.
        if let (Some(p), Some(image)) =
            (self.known_profile.as_ref().and_then(Profile::picture), self.known_picture.clone())
            && p.matches(&image, &p.r#type)
            && self.node.get_blob(&self.identity, &p.hash).await?.is_none()
        {
            self.node.put_blob(&self.identity, &image, &self.signer()).await?;
        }
        Ok(())
    }

    /// Re-encrypts any sync item still under an older data secret, for example after an
    /// interrupted replacement.
    pub async fn reencrypt_stale(&mut self) -> Result<()> {
        self.hold_secrets().await?;
        let current = self.log.current_secret();
        let secret = self.data_secret(&current).await?;
        let old: HashMap<Hash, Hash> = self.secrets.clone();
        for app in self.apps_with_data().await? {
            self.reencrypt(&app, &old, &current, &secret).await?;
        }
        Ok(())
    }

    // Endorsements.

    /// Builds the endorsement for records made through `device`'s approvals.
    async fn endorsement_for(
        &mut self,
        device: &Hash,
        policy: &Endorse,
    ) -> Result<(Option<Hash>, Option<(Endorsement, Vec<Record>)>)> {
        let Endorse::AllExcept(leave_out) = policy else { return Ok((None, None)) };
        let mut apps: Vec<String> =
            self.approvals().await?.iter().filter(|c| c.has(PUBLISH)).map(|c| c.app.clone()).collect();
        apps.sort();
        apps.dedup();
        let mut kept: BTreeMap<(String, String), Record> = BTreeMap::new();
        for app in apps {
            let page = self.node.get_records(&self.identity, &app, 0).await?;
            for r in page.items {
                if r.certificate.by != *device || leave_out.contains(&r.leaf()) || r.identity != self.identity {
                    continue;
                }
                let key = (r.app.clone(), r.name.clone());
                if kept.get(&key).is_none_or(|k| k.version < r.version) {
                    kept.insert(key, r);
                }
            }
        }
        if kept.is_empty() {
            return Ok((None, None));
        }
        let records: Vec<Record> = kept.into_values().collect();
        let tree = Endorsement::new(records.iter().map(Record::leaf).collect());
        Ok((Some(tree.root()), Some((tree, records))))
    }

    async fn attach_endorsements(
        &mut self,
        change: &Change,
        endorsement: Option<(Endorsement, Vec<Record>)>,
    ) -> Result<()> {
        let Some((tree, records)) = endorsement else { return Ok(()) };
        for r in records {
            if let Some(proof) = tree.proof(&r.leaf(), change.hash()) {
                self.node.put_endorsed(&r, &proof, &self.signer()).await?;
            }
        }
        Ok(())
    }

    // The master role.

    /// Hands the master role on with the next key: brings in fresh master keys and a fresh next
    /// key. `disowned` lists changes signed with a stolen master key; everything descending from
    /// them is left out of `prev`. Replaces the data and contact secrets afterwards.
    pub async fn hand_off(&mut self, disowned: &[Hash], endorse: Endorse) -> Result<(Keys, SigningKey)> {
        let next = self.next.clone().ok_or(Error::Refused("this needs the next key: open its backup file".into()))?;
        self.hold_secrets().await?;
        if self.log.master_next() != Some(next.fingerprint()) {
            return Err(Error::Refused("that isn't the current master's next key".into()));
        }
        let old_master = self.log.master().ok_or(Error::Refused("the identity has no master".into()))?.id;
        let (root, endorsement) = self.endorsement_for(&old_master, &endorse).await?;
        let key = SigningKey::generate();
        let enc = EncKey::generate();
        let new_next = SigningKey::generate();
        let unsigned = Unsigned {
            identity: Some(self.identity),
            prev: self.log.heads_excluding(disowned),
            time: now(),
            by: None,
            body: Body::SetMaster {
                reveal: next.public().to_vec(),
                key: key.public().to_vec(),
                enc: enc.public().to_vec(),
                next: new_next.fingerprint(),
                endorse: root,
            },
        };
        let change = unsigned.sign(&next);
        self.upload(std::slice::from_ref(&change)).await?;
        let master = Keys { id: change.hash(), key, enc };
        if self.log.master().map(|m| m.id) != Some(master.id) {
            return Err(Error::Conflict(
                "the handoff didn't become the next link; was the next key used before?".into(),
            ));
        }
        if self.device.id == old_master {
            self.device = master.clone();
        }
        self.master = Some(master.clone());
        self.next = Some(new_next.clone());
        self.attach_endorsements(&change, endorsement).await?;
        self.replace_data_secret().await?;
        self.replace_contact_secret().await?;
        Ok((master, new_next))
    }

    /// Takes control of an identity a provider hosts (section 8.2). `recognised` decides which
    /// current devices the person keeps; the rest are removed with the new master.
    pub async fn take_control(
        &mut self,
        provider: &impl HandoffSigner,
        recognised: impl Fn(&Device) -> bool,
    ) -> Result<TookControl> {
        self.hold_secrets().await?;
        let next_public = provider.next_public_key(&self.identity)?;
        if self.log.master_next() != Some(fingerprint(&next_public)) {
            return Err(Error::Refused("the provider's next key doesn't match the master's next".into()));
        }
        let provider_master = self.log.master().ok_or(Error::Refused("the identity has no master".into()))?.id;
        let before = self.log.current_ordinary_devices();
        let key = SigningKey::generate();
        let enc = EncKey::generate();
        let new_next = SigningKey::generate();
        let unsigned = Unsigned {
            identity: Some(self.identity),
            prev: self.log.heads(),
            time: now(),
            by: None,
            body: Body::SetMaster {
                reveal: next_public.clone(),
                key: key.public().to_vec(),
                enc: enc.public().to_vec(),
                next: new_next.fingerprint(),
                endorse: None,
            },
        };
        let change = provider.sign_handoff(&self.identity, &unsigned)?;
        if change.signing_bytes() != unsigned.signing_bytes() || !change.verify_with(&next_public) {
            return Err(Error::Refused("the provider signed a different handoff".into()));
        }
        // If the provider already published a handoff to these keys with a different prev, that
        // one is the link: uploading ours as well would be a master conflict.
        self.refresh().await?;
        if self.log.master().is_none_or(|m| m.key != key.public()) {
            self.upload(std::slice::from_ref(&change)).await?;
        }
        let link = self
            .log
            .master()
            .filter(|m| m.key == key.public())
            .ok_or(Error::Conflict("the handoff didn't become the next link".into()))?;
        let master = Keys { id: link.id, key, enc };
        self.master = Some(master.clone());
        self.next = Some(new_next.clone());
        let differing = if link.id == change.hash() {
            Vec::new()
        } else {
            self.differing_master_changes(&provider_master, &unsigned.prev, &link.id)
        };
        // Devices whose additions the provider left out of the handoff's prev are discarded; the
        // new master removes each for good and this machine joins again with new keys.
        let mut lost = Vec::new();
        for d in &before {
            if !self.log.is_current(&d.id) {
                self.remove_with_add_in_prev(&d.id).await?;
                lost.push(d.clone());
            }
        }
        if !self.log.is_current(&self.device.id) {
            let label =
                before.iter().find(|d| d.id == self.device.id).and_then(|d| d.label.clone()).unwrap_or_default();
            let (key, enc) = (SigningKey::generate(), EncKey::generate());
            let id = self.add_device_keys(key.public(), enc.public(), &label, true).await?;
            self.device = Keys { id, key, enc };
            lost.retain(|d| d.label.as_deref() != Some(label.as_str()));
        }
        let mut removed = Vec::new();
        for d in self.log.current_ordinary_devices() {
            if d.id != self.device.id && !recognised(&d) {
                self.remove_with_add_in_prev(&d.id).await?;
                removed.push(d.id);
            }
        }
        self.replace_data_secret().await?;
        self.replace_contact_secret().await?;
        let provider_approvals = self.approvals().await?.into_iter().filter(|c| c.by == provider_master).collect();
        Ok(TookControl { master, next: new_next, provider_approvals, removed, lost, differing })
    }

    /// Removes a device with the master, with its `add-device` change in `prev`.
    async fn remove_with_add_in_prev(&mut self, device: &Hash) -> Result<()> {
        let master = self.master_keys()?.clone();
        let mut prev = self.log.heads();
        if self.log.change(device).is_some() && !prev.iter().any(|h| h == device || self.log.is_ancestor(device, h)) {
            prev.push(*device);
        }
        let change = Unsigned {
            identity: Some(self.identity),
            prev,
            time: now(),
            by: Some(master.id),
            body: Body::RemoveDevice { device: *device, keep: None, endorse: None },
        }
        .sign(&master.key);
        self.upload(&[change]).await
    }

    /// Master changes of the outgoing master that the published handoff treats differently from
    /// the one asked for: left out of its ancestors, or slipped in.
    fn differing_master_changes(&self, old_master: &Hash, asked_prev: &[Hash], link: &Hash) -> Vec<Hash> {
        let in_asked = |h: &Hash| asked_prev.iter().any(|p| p == h || self.log.is_ancestor(h, p));
        let link_change = self.log.changes().iter().find(|c| c.hash() == *link).map(Change::hash);
        let in_link = |h: &Hash| link_change.is_some_and(|l| self.log.is_ancestor(h, &l));
        self.log
            .changes()
            .iter()
            .filter(|c| c.by.as_ref() == Some(old_master) || c.hash() == *old_master)
            .map(Change::hash)
            .filter(|h| in_asked(h) != in_link(h))
            .collect()
    }

    /// The current master's next public key, for a provider to hand to a person taking control.
    pub fn next_public_key(&self) -> Result<Vec<u8>> {
        Ok(self.next.as_ref().ok_or(Error::Refused("this session doesn't hold the next key".into()))?.public().to_vec())
    }

    /// Signs a handoff exactly as asked, revealing the next key. Each next key signs one handoff.
    pub fn sign_handoff(&mut self, unsigned: &Unsigned) -> Result<Change> {
        let next = self.next.take().ok_or(Error::Refused("this session doesn't hold the next key".into()))?;
        match &unsigned.body {
            Body::SetMaster { reveal, .. } if *reveal == next.public() && unsigned.identity == Some(self.identity) => {}
            _ => {
                self.next = Some(next);
                return Err(Error::Refused("that isn't a handoff revealing this next key".into()));
            }
        }
        self.master = None;
        Ok(unsigned.clone().sign(&next))
    }

    // Moving.

    /// Moves everything to a new home node, which takes the master. That one says first whether it takes it; then the
    /// `set-home` is signed, from which on the old one takes nothing new; then everything is
    /// copied, and put in place whole. Until it is, apps can read but not write. Stopped at any
    /// point, `finish_move` (which `upkeep` calls, on any device) starts the copy again, and
    /// `cancel_move` goes back.
    pub async fn move_home(&mut self, new_node: &str) -> Result<Moved> {
        let target = NodeClient::new(new_node)?;
        let master = self.master_keys()?.clone();
        self.refresh().await?;
        if self.moving {
            let moved = self.finish_move().await?;
            if self.node.url == target.url {
                return Ok(moved.unwrap_or_default());
            }
        }
        if self.node.url == target.url {
            return Err(Error::Refused("this node is the identity's home already".into()));
        }
        self.announce(&self.node.clone(), &target).await?;
        let set_home = Unsigned {
            identity: Some(self.identity),
            prev: self.log.heads_for(&[master.id]),
            time: now(),
            by: Some(master.id),
            body: Body::SetHome { node: target.url.clone() },
        };
        let set_home = [set_home.sign(&master.key)];
        self.node.post_log(&self.identity, &set_home).await?;
        self.tell_other_homes(&set_home).await?;
        self.refresh().await?;
        Ok(self.finish_move().await?.unwrap_or_default())
    }

    /// Whether a move hasn't finished: the home the log names doesn't have everything yet.
    pub fn moving(&self) -> bool {
        self.moving
    }

    /// Finishes an interrupted move, from the start. Does nothing if there is none.
    pub async fn finish_move(&mut self) -> Result<Option<Moved>> {
        if !self.moving {
            return Ok(None);
        }
        let old = self.log.previous_home().ok_or(Error::NotFound("the home before this one".into()))?;
        let old = NodeClient::new(&old)?;
        // What was signed at the old home meanwhile comes along.
        let changes = old.get_log(&self.identity).await?;
        self.log = Identity::read(self.identity, self.log.changes().iter().cloned().chain(changes))?;
        if self.log.home().as_ref() != Some(&self.node.url) {
            self.refresh().await?;
            return if self.moving { Err(Error::Refused("the move changed: try again".into())) } else { Ok(None) };
        }
        let target = self.node.clone();
        let arrival = match self.announce(&old, &target).await {
            // Another device finished it since.
            Err(Error::Node { status: 409, .. }) => {
                self.refresh().await?;
                return Ok(None);
            }
            arrival => arrival?,
        };
        let moved = self.copy(&old, &target, &arrival).await?;
        self.bind_tags().await?;
        Ok(Some(moved))
    }

    /// Finishes an interrupted move without the home before, if that is gone for good, and all it
    /// held with it but what clients still have.
    pub async fn finish_move_without_old_home(&mut self) -> Result<()> {
        if !self.moving {
            return Ok(());
        }
        let target = self.node.clone();
        let arrival = self.announce_as(Departure::default(), &target).await?;
        self.settle_move(&target, &arrival, &[], true).await?;
        self.bind_tags().await
    }

    /// Ends an interrupted move by making the home before the home again, which takes the master. It
    /// still has everything.
    pub async fn cancel_move(&mut self) -> Result<()> {
        if !self.moving {
            return Ok(());
        }
        let master = self.master_keys()?.clone();
        let old = self.log.previous_home().ok_or(Error::NotFound("the home before this one".into()))?;
        let (old, target) = (NodeClient::new(&old)?, self.node.clone());
        let back = Unsigned {
            identity: Some(self.identity),
            prev: self.log.heads_for(&[master.id]),
            time: now(),
            by: Some(master.id),
            body: Body::SetHome { node: old.url.clone() },
        };
        old.post_log(&self.identity, &[back.sign(&master.key)]).await?;
        let _ = target.delete_arrival(&self.identity, &self.signer()).await;
        self.node = old;
        self.refresh().await.map(drop)
    }

    /// Asks a node whether it takes what another holds. Nothing changes for anyone.
    async fn announce(&self, old: &NodeClient, target: &NodeClient) -> Result<Arrival> {
        if old.url == target.url {
            return Err(Error::Refused("a node can't be moved to itself".into()));
        }
        self.announce_as(old.get_departure(&self.identity, &self.signer()).await?, target).await
    }

    async fn announce_as(&self, what: Departure, target: &NodeClient) -> Result<Arrival> {
        let home = self.log.reading_order().filter(|c| self.sets_home(c, target)).last().map(Change::hash);
        // Without what makes the node the home: that comes last.
        let home = home.filter(|_| self.log.home().as_ref() == Some(&target.url));
        let after = |c: &Change| home.is_some_and(|h| c.hash() == h || self.log.is_ancestor(&h, &c.hash()));
        let log = self.log.changes().iter().filter(|c| !after(c)).cloned().collect();
        let Departure { size, counter, .. } = what;
        let arrival = Arrival { id: crypto::random(), size, counter, log, home };
        target.post_arrival(&self.identity, &arrival, &self.signer()).await?;
        Ok(arrival)
    }

    fn sets_home(&self, c: &Change, to: &NodeClient) -> bool {
        self.log.is_applied(&c.hash()) && matches!(&c.body, Body::SetHome { node } if *node == to.url)
    }

    async fn settle_move(&mut self, target: &NodeClient, to: &Arrival, parts: &[Hash], without: bool) -> Result<()> {
        let sent: HashSet<Hash> = to.log.iter().map(Change::hash).collect();
        let log = self.log.changes().iter().filter(|c| !sent.contains(&c.hash())).cloned().collect();
        let settle = Settle { parts: parts.len() as u64, digest: moving::digest(parts), without, log };
        target.post_settle(&self.identity, &to.id, &settle, &self.signer()).await?;
        self.refresh().await?;
        if self.moving { Err(Error::Refused("the new home didn't take the move".into())) } else { Ok(()) }
    }

    /// Copies everything the identity has on one node to another, chunks first. What is damaged
    /// there, or made up by the node, is left out and counted: it would be no use here either.
    async fn copy(&mut self, old: &NodeClient, target: &NodeClient, arrival: &Arrival) -> Result<Moved> {
        let signer = self.signer();
        let mut moved = Moved::default();
        let mut here: HashMap<String, HashSet<Hash>> = HashMap::new();
        for app in old.get_departure(&self.identity, &signer).await?.apps {
            let chunks = self.copy_chunks(old, target, &app, &mut moved).await?;
            here.insert(app, chunks);
        }
        let (mut parts, mut after) = (Vec::new(), None);
        // Apps with a snapshot left out: the next one there is replaces all before it.
        let mut without = HashSet::new();
        loop {
            let leaving = old.get_leaving(&self.identity, after.as_deref(), &signer).await?;
            let mut rows = Vec::with_capacity(leaving.rows.len());
            for v in leaving.rows {
                let Some(row) = Row::from_value(&v).ok().filter(|r| r.sound(&self.log, crate::change::now_ms())) else {
                    moved.damaged += 1;
                    continue;
                };
                match row {
                    Row::Snapshot(app, s, replaces) => {
                        if !s.chunks.iter().all(|c| here.get(&app).is_some_and(|h| h.contains(c))) {
                            moved.damaged += 1;
                            if replaces {
                                without.insert(app);
                            }
                            continue;
                        }
                        let replaces = replaces || without.remove(&app);
                        rows.push(Row::Snapshot(app, s, replaces).to_value());
                    }
                    _ => rows.push(v),
                }
            }
            parts.push(target.put_part(&self.identity, &arrival.id, parts.len() as u64, rows, &signer).await?);
            match leaving.next {
                Some(next) if after.as_ref() != Some(&next) => after = Some(next),
                Some(_) => return Err(Error::Damaged("the old home's list doesn't end".into())),
                None => break,
            }
        }
        self.settle_move(target, arrival, &parts, false).await?;
        Ok(moved)
    }

    /// Copies an app's chunks, and returns those that are at the new home.
    async fn copy_chunks(
        &self,
        old: &NodeClient,
        target: &NodeClient,
        app: &str,
        moved: &mut Moved,
    ) -> Result<HashSet<Hash>> {
        let (at, signer) = (Place { identity: self.identity, app }, self.signer());
        let mut here = target.get_chunks(at, &signer).await?;
        for chunk in old.get_chunks(at, &signer).await? {
            if here.contains(&chunk) {
                continue;
            }
            let got = match old.get_chunk(at, &chunk.name, &signer).await {
                Err(Error::NotFound(_)) => None,
                got => Some(got?).filter(|c| sha256(c) == chunk.name),
            };
            match got {
                Some(ciphertext) => {
                    target.put_chunk(at, &chunk.name, ciphertext, chunk.file, &signer).await?;
                    here.push(chunk);
                }
                None if chunk.file => moved.lost_chunks.push((app.into(), chunk.name)),
                None => {}
            }
        }
        Ok(here.into_iter().map(|c| c.name).collect())
    }

    // Contact requests.

    /// Contact requests waiting in the requests inbox, checked against each sender's log.
    pub async fn contact_requests(&mut self) -> Result<Vec<(Hash, ContactRequest)>> {
        let page = self.node.get_inbox(&self.identity, Inbox::Requests, &self.device.id, 0, &self.signer()).await?;
        let mut out = Vec::new();
        for item in page.items {
            let Some(plain) = self.device.enc.open(&item.sealed) else { continue };
            let Some(v) = Value::from_bytes(&plain) else { continue };
            let Ok(req) = ContactRequest::from_value(v) else { continue };
            let Ok(sender_node) = NodeClient::new(&req.node) else { continue };
            let Ok(changes) = sender_node.get_log(&req.identity).await else { continue };
            let Ok(sender) = Identity::read(req.identity, changes) else { continue };
            if req.check(&sender, &self.identity, now()).is_ok() {
                out.push((item.hash(), req));
            }
        }
        Ok(out)
    }

    /// Accepts a contact request: sends the requesting client this identity's newest tag for the
    /// app, sealed to its encryption key, through the sender's own inbox.
    pub async fn accept_contact_request(&mut self, item: &Hash, req: &ContactRequest) -> Result<()> {
        let c = self.contact_secret().await?;
        let tag = contact_tag(&c.secret, &req.app);
        let acceptance =
            Acceptance::sign(self.identity, &req.app, tag, c.generation, req.time, self.device.id, &self.device.key)?;
        let enc = req.certificate.enc.as_ref().ok_or(Error::Malformed("contact request certificate"))?;
        let inbox_item = InboxItem::seal(req.certificate.client_fp(), enc, &acceptance.to_value().to_bytes())?;
        NodeClient::new(&req.node)?.post_inbox(&req.identity, Inbox::Tag(req.tag), &inbox_item).await?;
        self.node.delete_inbox(&self.identity, Inbox::Requests, &self.device.id, item, &self.signer()).await
    }

    pub async fn decline_contact_request(&mut self, item: &Hash) -> Result<()> {
        self.node.delete_inbox(&self.identity, Inbox::Requests, &self.device.id, item, &self.signer()).await
    }
}
