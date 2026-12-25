//! Swift bindings for the aza client library. `scripts/build-swift.sh` builds them into the
//! `AzaKit` package under `swift/`.
//!
//! - `AzaClient`: one client of one app, such as Coach or Jarvis. Asks the aza app for a
//!   certificate, signs in, syncs the app's journal and files, and handles records and messages.
//!   Rust linked into the same library, such as aza-sync, takes `AzaClient::journal`.
//! - `AzaDevice`: the aza app's side, which holds a device's keys and approves requests.
//! - `AzaPairing`: a new machine joining an identity.
//!
//! Identity IDs, fingerprints and item hashes cross as lowercase hex. Saved state (`save`, `load`)
//! includes private keys: keep it in the Keychain.
use aza::Value;
use aza::aza_app::{AzaApp, Endorse, Pairing};
use aza::client::Client;
use aza::journal::{self, FileRef, Journal};
use aza::node::hex;
use std::sync::Arc;
use tokio::sync::Mutex;

uniffi::setup_scaffolding!("aza_kit");

/// Its `Display` is exported, so in Swift an error's `localizedDescription` reads as a sentence.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi::export(Display)]
pub enum AzaError {
    #[error("malformed: {message}")]
    Malformed { message: String },
    #[error("refused: {message}")]
    Refused { message: String },
    #[error("not found: {message}")]
    NotFound { message: String },
    /// Someone else wrote first: read again, merge, and write the next version.
    #[error("conflict: {message}")]
    Conflict { message: String },
    #[error("the node answered {status}{}", if message.is_empty() { String::new() } else { format!(": {message}") })]
    Node { status: u16, message: String },
    #[error("can't reach the node: {message}")]
    Network { message: String },
    #[error("wrong password or damaged backup file")]
    BadPassword,
    #[error("the change log has a change this version can't read; update the app")]
    Unreadable,
    #[error("no identity")]
    NoIdentity,
    #[error("damaged: {message}")]
    Damaged { message: String },
    #[error("file: {message}")]
    File { message: String },
    /// Reading stopped, because something the person asked for goes first. Read again after it.
    #[error("stopped for something more urgent")]
    Stopped,
    /// The request was read too long ago to sign: read it again.
    #[error("this request was read too long ago")]
    Stale,
    /// Approved, in effect and on the list, but the app's server didn't take the certificate, so
    /// nobody has it. Approve again, or revoke it.
    #[error("approved, but the app didn't get it: {message}")]
    Undelivered { message: String },
}

impl From<aza::Error> for AzaError {
    fn from(e: aza::Error) -> Self {
        use aza::Error as E;
        match e {
            E::Malformed(m) => AzaError::Malformed { message: m.into() },
            E::BadSignature(m) => AzaError::Refused { message: format!("invalid signature on {m}") },
            E::NoIdentity => AzaError::NoIdentity,
            E::Unreadable => AzaError::Unreadable,
            E::Refused(m) => AzaError::Refused { message: m },
            E::NotFound(m) => AzaError::NotFound { message: m },
            E::Conflict(m) => AzaError::Conflict { message: m },
            E::Node { status: 409, message } => AzaError::Conflict { message },
            E::Node { status, message } => AzaError::Node { status, message },
            E::Network(m) => AzaError::Network { message: m },
            E::BadPassword => AzaError::BadPassword,
            E::File(m) => AzaError::File { message: m },
            E::Damaged(m) => AzaError::Damaged { message: m },
        }
    }
}

type R<T> = Result<T, AzaError>;

fn unhex(s: &str) -> R<[u8; 32]> {
    aza::node::parse_hex32(s).ok_or(AzaError::Malformed { message: "expected 64 lowercase hex digits".into() })
}

/// A batch to store: `n` is one more than the last this client stored, or the same again to send
/// the same data again; `time` that of the latest stamp in it, in milliseconds since 1970.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AzaAppend {
    pub n: u64,
    pub time: u64,
    pub data: Vec<u8>,
}

/// What became of an `AzaAppend` (`aza::journal::Appended`).
#[derive(Debug, Clone, uniffi::Enum)]
pub enum AzaAppended {
    Stored { seq: u64 },
    Position { last: u64 },
    Rewound { last: u64 },
    Clock { now: u64 },
    Full,
}

/// One entry of an app's journal, decrypted.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum AzaEntry {
    Batch { seq: u64, writer: String, n: u64, time: u64, data: Vec<u8> },
    Item { seq: u64, name: String, version: u64, data: Vec<u8> },
    Unreadable { seq: u64 },
}

/// What a journal holds after a cursor (`aza::journal::Page`). Apply `snapshot`, then `entries`,
/// and keep `cursor` with what they changed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AzaPage {
    pub snapshot: Option<Vec<Vec<u8>>>,
    pub entries: Vec<AzaEntry>,
    pub cursor: Vec<u8>,
    pub more: bool,
    pub append: Option<AzaAppended>,
    pub last_n: u64,
    pub rewound: bool,
    pub base: u64,
    pub tail_batches: u64,
    pub tail_bytes: u64,
}

impl AzaPage {
    async fn of(p: journal::Page) -> R<AzaPage> {
        let entry = |e| match e {
            journal::Entry::Batch { seq, writer, n, time, data } => {
                AzaEntry::Batch { seq, writer: hex(&writer), n, time, data }
            }
            journal::Entry::Item { seq, name, version, data } => AzaEntry::Item { seq, name, version, data },
            journal::Entry::Unreadable { seq } => AzaEntry::Unreadable { seq },
        };
        let snapshot = match p.snapshot {
            Some(s) => Some(s.parts().await?),
            None => None,
        };
        Ok(AzaPage {
            snapshot,
            entries: p.entries.into_iter().map(entry).collect(),
            cursor: p.cursor.to_bytes(),
            more: p.more,
            append: p.append.map(|a| match a {
                journal::Appended::Stored { seq } => AzaAppended::Stored { seq },
                journal::Appended::Position { last } => AzaAppended::Position { last },
                journal::Appended::Rewound { last } => AzaAppended::Rewound { last },
                journal::Appended::Clock { now } => AzaAppended::Clock { now },
                journal::Appended::Full => AzaAppended::Full,
            }),
            last_n: p.last_n,
            rewound: p.rewound,
            base: p.base,
            tail_batches: p.tail.batches,
            tail_bytes: p.tail.bytes,
        })
    }
}

fn cursor(saved: Option<Vec<u8>>) -> R<journal::Cursor> {
    Ok(saved.map_or(Ok(journal::Cursor::START), |b| journal::Cursor::from_bytes(&b))?)
}

/// An open watch on an app's journal.
#[derive(uniffi::Object)]
pub struct AzaWatch {
    inner: Mutex<journal::Watch>,
}

#[uniffi::export(async_runtime = "tokio")]
impl AzaWatch {
    /// The journal's newest position, once there is something new. An error means the watch is
    /// over: sync, then open another.
    pub async fn next(&self) -> R<u64> {
        Ok(self.inner.lock().await.next().await?)
    }
}

/// What others see of an identity (section 6). `handle` is set only once its DNS record checks out.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProfileInfo {
    pub identity: String,
    pub name: Option<String>,
    pub handle: Option<String>,
    pub picture_hash: Option<String>,
    pub picture_type: Option<String>,
}

/// A signed sign-in: the certificate and the client's signature over the app's challenge.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SignIn {
    pub certificate: Vec<u8>,
    pub proof: Vec<u8>,
}

/// A public record's version readers take. `content` is its CBOR, or `None` for a tombstone.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RecordInfo {
    pub name: String,
    pub version: u64,
    pub content: Option<Vec<u8>>,
}

/// A message in a client's inbox.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MessageInfo {
    pub item: String,
    pub inbox: String,
    pub plaintext: Vec<u8>,
}

/// One device of an identity.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DeviceInfo {
    pub id: String,
    pub label: Option<String>,
    pub master: bool,
    pub current: bool,
    /// When it was added, in seconds since 1970, by the clock of the device that added it.
    pub added: u64,
    /// The device that added it; none for the first master.
    pub by: Option<String>,
}

/// One change a device signed, to show before removing it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ChangeInfo {
    /// What `remove_device` takes as `keep`.
    pub id: String,
    /// When, in seconds since 1970, as the device that signed it says.
    pub time: u64,
    /// `add-device`, `sign-out`, `revoke-client`, `set-handle`, …
    pub kind: String,
    /// The device it added or signed out, the client it revoked, or the handle it set.
    pub subject: Option<String>,
}

/// A sign-in someone asks for, fetched and checked: what is shown is what `approve` signs.
#[derive(uniffi::Object)]
pub struct AzaRequest {
    request: aza::certificate::Request,
    elsewhere: bool,
    /// Another machine showed it, so the certificate goes to the app's server.
    posts: bool,
    /// By the wall clock, which goes on while the phone sleeps.
    read: std::time::SystemTime,
}

/// How long a request may be looked at before it is signed: as long as an app's server keeps it.
const FRESH: std::time::Duration = std::time::Duration::from_secs(512);

impl AzaRequest {
    fn new(request: aza::certificate::Request, elsewhere: bool, posts: bool) -> Arc<Self> {
        Arc::new(AzaRequest { request, elsewhere, posts, read: std::time::SystemTime::now() })
    }

    /// A clock set back since counts as too long: nothing is known then.
    fn fresh_at(&self, now: std::time::SystemTime) -> bool {
        now.duration_since(self.read).is_ok_and(|d| d <= FRESH)
    }
}

#[test]
fn a_request_read_long_ago_is_not_fresh() {
    let (_, request) = Client::new("coach.aza.network", &["sign-in"], "https://coach.aza.network/aza").unwrap();
    let r = AzaRequest::new(request, false, true);
    let second = std::time::Duration::from_secs(1);
    assert!(r.fresh_at(r.read) && r.fresh_at(r.read + FRESH));
    assert!(!r.fresh_at(r.read + FRESH + second) && !r.fresh_at(r.read - second));
}

#[uniffi::export(async_runtime = "tokio")]
impl AzaRequest {
    /// From `aza:approve#req=…`, opened by an app on this phone.
    #[uniffi::constructor]
    pub fn from_url(url: String) -> R<Arc<Self>> {
        let request = aza::certificate::Request::from_approve_url(&url)?;
        request.validate()?;
        Ok(AzaRequest::new(request, false, false))
    }

    /// From a QR code another machine shows.
    #[uniffi::constructor]
    pub async fn from_qr(qr: String) -> R<Arc<Self>> {
        let asked = AzaApp::asked(&qr).await?;
        Ok(AzaRequest::new(asked.request, asked.elsewhere, true))
    }

    pub fn info(&self) -> ApprovalInfo {
        asked(self.request.clone())
    }

    /// The code was made on another network than this phone's: ask once more. When it's false,
    /// nothing is known, so never say that the networks are the same.
    pub fn elsewhere(&self) -> bool {
        self.elsewhere
    }
}

/// An app approval: in effect, or asked for.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ApprovalInfo {
    pub app: String,
    pub client: String,
    pub scopes: Vec<String>,
    /// The client's name for the machine it runs on, if its request gave one.
    pub label: Option<String>,
    /// When it was approved, in seconds since 1970; none while only asked for.
    pub time: Option<u64>,
    /// The device that approved it; none while only asked for.
    pub by: Option<String>,
}

fn asked(r: aza::certificate::Request) -> ApprovalInfo {
    ApprovalInfo {
        app: r.app,
        client: hex(&aza::crypto::fingerprint(&r.client)),
        scopes: r.scopes,
        label: r.label,
        time: None,
        by: None,
    }
}

/// A contact request waiting for the person to accept or decline.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ContactRequestInfo {
    pub item: String,
    pub sender: String,
    pub app: String,
    pub note: Option<String>,
}

async fn profile_of(node: &aza::node::NodeClient, log: &aza::identity::Identity) -> R<ProfileInfo> {
    let records = node.get_profile(&log.id).await?;
    let p = aza::profile::choose(&records, log);
    let handle = match log.handle() {
        Some(h) if aza::handle::verify(&aza::handle::DohResolver::default(), &h, &log.id).await => Some(h),
        _ => None,
    };
    let pic = p.and_then(|p| p.picture());
    Ok(ProfileInfo {
        identity: hex(&log.id),
        name: p.and_then(|p| p.name().map(str::to_string)),
        handle,
        picture_hash: pic.as_ref().map(|p| hex(&p.hash)),
        picture_type: pic.map(|p| p.r#type),
    })
}

/// One client of one app.
#[derive(uniffi::Object)]
pub struct AzaClient {
    inner: Mutex<Client>,
    request_url: Option<String>,
}

#[uniffi::export(async_runtime = "tokio")]
impl AzaClient {
    /// A new client of `app` asking for `scopes` (`sign-in`, `read`, `write`, `publish`,
    /// `receive`). `return_url` must be `https://<app>/…` and a verified app link to this app.
    /// `label` names this machine for the aza app, such as "MacBook Pro".
    #[uniffi::constructor(default(label = None))]
    pub fn new(app: String, scopes: Vec<String>, return_url: String, label: Option<String>) -> R<Arc<Self>> {
        let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
        let (client, request) = Client::with_label(&app, &scopes, &return_url, label.as_deref())?;
        Ok(Arc::new(AzaClient { inner: Mutex::new(client), request_url: Some(request.approve_url()) }))
    }

    /// A client saved with `save`.
    #[uniffi::constructor]
    pub fn load(saved: Vec<u8>) -> R<Arc<Self>> {
        Ok(Arc::new(AzaClient { inner: Mutex::new(Client::load_from_keychain(&saved)?), request_url: None }))
    }

    /// `aza:approve#req=…`: open it so the aza app approves this client. Only on a new client.
    pub fn approve_url(&self) -> Option<String> {
        self.request_url.clone()
    }

    pub async fn save(&self) -> Vec<u8> {
        self.inner.lock().await.save_for_keychain()
    }

    pub async fn app(&self) -> String {
        self.inner.lock().await.app.clone()
    }

    /// The identity ID once signed in.
    pub async fn identity(&self) -> Option<String> {
        self.inner.lock().await.identity().ok().map(|i| hex(&i))
    }

    pub async fn fingerprint(&self) -> String {
        hex(&self.inner.lock().await.fingerprint())
    }

    /// Takes the return URL the aza app opened (`…#aza=…`) and uploads the certificate.
    pub async fn receive(&self, url: String) -> R<()> {
        self.inner.lock().await.receive_certificate_url(&url).await?;
        Ok(())
    }

    /// Reads the newest change log.
    pub async fn refresh(&self) -> R<()> {
        self.inner.lock().await.refresh().await?;
        Ok(())
    }

    /// Signs an app server's 32-byte sign-in challenge.
    pub async fn sign_in(&self, challenge: Vec<u8>) -> R<SignIn> {
        let challenge: [u8; 32] =
            challenge.try_into().map_err(|_| AzaError::Malformed { message: "challenge must be 32 bytes".into() })?;
        let (cert, proof) = self.inner.lock().await.sign_in(&challenge)?;
        Ok(SignIn { certificate: cert.to_bytes(), proof })
    }

    /// The signed-in identity's profile.
    pub async fn profile(&self) -> R<ProfileInfo> {
        let log = self.inner.lock().await.refresh().await?;
        let node = aza::node::NodeClient::new(&log.home().ok_or(AzaError::NoIdentity)?)?;
        profile_of(&node, &log).await
    }

    /// The profile picture's image, checked against its hash.
    pub async fn picture(&self) -> R<Option<Vec<u8>>> {
        let log = self.inner.lock().await.refresh().await?;
        let node = aza::node::NodeClient::new(&log.home().ok_or(AzaError::NoIdentity)?)?;
        let records = node.get_profile(&log.id).await?;
        let Some(pic) = aza::profile::choose(&records, &log).and_then(|p| p.picture()) else { return Ok(None) };
        Ok(node.get_blob(&log.id, &pic.hash).await?)
    }

    /// Stores `append`, if given, and reads what follows `cursor`, in one request. No cursor
    /// starts from the beginning.
    pub async fn sync(&self, cursor: Option<Vec<u8>>, append: Option<AzaAppend>) -> R<AzaPage> {
        let append = append.as_ref().map(|a| journal::Append { n: a.n, time: a.time, data: &a.data });
        AzaPage::of(self.journal().await?.sync(&self::cursor(cursor)?, append).await?).await
    }

    /// Tells of changes after `cursor` as other clients store them. Sync first.
    pub async fn watch(&self, cursor: Option<Vec<u8>>) -> R<Arc<AzaWatch>> {
        let watch = self.journal().await?.watch(&self::cursor(cursor)?).await?;
        Ok(Arc::new(AzaWatch { inner: Mutex::new(watch) }))
    }

    /// Stores `parts` in place of everything up to `cursor`, for devices that start later. `base`
    /// is that of the page `cursor` is from. False if another client's snapshot was first.
    pub async fn snapshot(&self, cursor: Vec<u8>, base: u64, parts: Vec<Vec<u8>>) -> R<bool> {
        let cursor = journal::Cursor::from_bytes(&cursor)?;
        let outcome = self.journal().await?.snapshot(&cursor, base, parts).await?;
        Ok(outcome == journal::SnapshotOutcome::Stored)
    }

    /// Stores a file; returns the reference that opens it, to keep in a batch.
    pub async fn put_file(&self, path: String) -> R<Vec<u8>> {
        Ok(self.journal().await?.put_file(path.as_ref()).await?.to_bytes())
    }

    /// Writes a file to `path`, going on from where an earlier try stopped.
    pub async fn get_file(&self, file: Vec<u8>, path: String) -> R<()> {
        Ok(self.journal().await?.get_file(&FileRef::from_bytes(&file)?, path.as_ref()).await?)
    }

    /// Up to `length` bytes of a file from `offset`.
    pub async fn read_file(&self, file: Vec<u8>, offset: u64, length: u32) -> R<Vec<u8>> {
        Ok(self.journal().await?.read_file(&FileRef::from_bytes(&file)?, offset, length as usize).await?)
    }

    /// Deletes files nothing refers to any more.
    pub async fn drop_files(&self, files: Vec<Vec<u8>>) -> R<()> {
        let files = files.iter().map(|f| FileRef::from_bytes(f)).collect::<aza::Result<Vec<_>>>()?;
        Ok(self.journal().await?.drop_files(&files).await?)
    }

    /// Publishes a public record (`content` is deterministic CBOR), or a tombstone with `None`.
    /// Returns its version.
    pub async fn publish(&self, name: String, content: Option<Vec<u8>>) -> R<u64> {
        let content = match content {
            None => None,
            Some(b) => Some(
                Value::from_bytes(&b)
                    .ok_or(AzaError::Malformed { message: "content must be deterministic CBOR".into() })?,
            ),
        };
        Ok(self.inner.lock().await.publish(&name, content).await?.version)
    }

    /// This app's public records for the signed-in identity: the version readers take of each name.
    pub async fn records(&self) -> R<Vec<RecordInfo>> {
        let mut c = self.inner.lock().await;
        let all = c.records().await?;
        let log = c.refresh().await?;
        Ok(aza::record::current_versions(&all, &log)
            .into_iter()
            .map(|r| RecordInfo {
                name: r.name.clone(),
                version: r.version,
                content: r.content.as_ref().map(Value::to_bytes),
            })
            .collect())
    }

    /// Registers under every contact tag this client holds (a `receive` client).
    pub async fn register(&self) -> R<()> {
        self.inner.lock().await.register().await?;
        Ok(())
    }

    /// Publishes MLS key packages: `keys[i]` is the MLS signature key of `packages[i]`.
    pub async fn publish_key_packages(&self, keys: Vec<Vec<u8>>, packages: Vec<Vec<u8>>) -> R<()> {
        let pairs: Vec<(Vec<u8>, Vec<u8>)> = keys.into_iter().zip(packages).collect();
        self.inner.lock().await.publish_key_packages(&pairs).await?;
        Ok(())
    }

    /// Messages under every tag this client holds.
    pub async fn inbox(&self) -> R<Vec<MessageInfo>> {
        Ok(self
            .inner
            .lock()
            .await
            .inbox()
            .await?
            .into_iter()
            .map(|m| MessageInfo { item: hex(&m.item), inbox: m.inbox.segment(), plaintext: m.plaintext })
            .collect())
    }

    pub async fn delete_message(&self, inbox: String, item: String) -> R<()> {
        let inbox = aza::node::Inbox::parse(&inbox).ok_or(AzaError::Malformed { message: "inbox".into() })?;
        let m = aza::client::Message { inbox, item: unhex(&item)?, plaintext: Vec::new() };
        self.inner.lock().await.delete_message(&m).await?;
        Ok(())
    }

    pub async fn send_contact_request(&self, recipient: String, recipient_node: String, note: Option<String>) -> R<()> {
        self.inner.lock().await.send_contact_request(&unhex(&recipient)?, &recipient_node, note.as_deref()).await?;
        Ok(())
    }
}

impl AzaClient {
    /// The journal of a signed-in client, for Rust in the same library. Its calls don't wait for
    /// each other or for this client's.
    pub async fn journal(&self) -> R<Journal> {
        Ok(self.inner.lock().await.journal()?)
    }
}

/// The aza app's side: one device of one identity.
#[derive(uniffi::Object)]
pub struct AzaDevice {
    inner: Mutex<AzaApp>,
    /// How many calls the person waits for are waiting for `inner`; reading makes way for them.
    urgent: tokio::sync::watch::Sender<usize>,
}

impl AzaDevice {
    fn wrap(app: AzaApp) -> Arc<Self> {
        Arc::new(AzaDevice { inner: Mutex::new(app), urgent: tokio::sync::watch::Sender::new(0) })
    }

    /// For what the person asked for: takes its turn before any reading, and stops one under way.
    async fn first(&self) -> tokio::sync::MutexGuard<'_, AzaApp> {
        struct Waiting<'a>(&'a tokio::sync::watch::Sender<usize>);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.send_modify(|n| *n -= 1);
            }
        }
        self.urgent.send_modify(|n| *n += 1);
        let _waiting = Waiting(&self.urgent);
        self.inner.lock().await
    }

    /// For reading, which may stop anywhere.
    async fn reading<T>(&self, work: impl AsyncFnOnce(&mut AzaApp) -> R<T>) -> R<T> {
        let mut urgent = self.urgent.subscribe();
        let work = async { work(&mut *self.inner.lock().await).await };
        tokio::select! {
            biased;
            _ = urgent.wait_for(|n| *n > 0) => Err(AzaError::Stopped),
            done = work => done,
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl AzaDevice {
    /// Creates an identity on `node` with a device for this machine called `label`. The master
    /// and its next key stay in this session until `backup_master` and `forget_master`.
    #[uniffi::constructor]
    pub async fn create(node: String, label: String) -> R<Arc<Self>> {
        Ok(AzaDevice::wrap(AzaApp::create(&node, &label, aza::work::MIN_WORK).await?))
    }

    #[uniffi::constructor]
    pub fn load(saved: Vec<u8>) -> R<Arc<Self>> {
        Ok(AzaDevice::wrap(AzaApp::load_from_keychain(&saved)?))
    }

    /// Adds this machine as a new device by opening the master's backup file.
    #[uniffi::constructor]
    pub async fn restore(master_backup: Vec<u8>, password: String, label: String) -> R<Arc<Self>> {
        Ok(AzaDevice::wrap(AzaApp::restore(&master_backup, &password, &label).await?))
    }

    /// Opens the master's backup file without adding this machine yet: `devices` shows what is
    /// there, `remove_device` takes out what the person doesn't know, and `join_here` makes this
    /// machine a device. For after a theft, when there may be no room for one more.
    #[uniffi::constructor]
    pub async fn recover(master_backup: Vec<u8>, password: String) -> R<Arc<Self>> {
        Ok(AzaDevice::wrap(AzaApp::recover(&master_backup, &password).await?))
    }

    /// Makes this machine a device after `recover`. Save it then.
    pub async fn join_here(&self, label: String) -> R<()> {
        Ok(self.first().await.join_here(&label).await?)
    }

    pub async fn save(&self) -> Vec<u8> {
        self.inner.lock().await.save_for_keychain()
    }

    pub async fn identity(&self) -> String {
        hex(&self.inner.lock().await.identity)
    }

    pub async fn device_id(&self) -> String {
        hex(&self.inner.lock().await.device().id)
    }

    pub async fn holds_master(&self) -> bool {
        self.inner.lock().await.holds_master()
    }

    /// Reads the newest log and keeps the identity in order (`upkeep`): after a device has
    /// signed itself out, its envelopes, tags and profile record are replaced.
    pub async fn refresh(&self) -> R<()> {
        self.reading(async |app| Ok(app.upkeep().await?)).await
    }

    pub async fn devices(&self) -> Vec<DeviceInfo> {
        let app = self.inner.lock().await;
        let log = app.log();
        log.devices()
            .into_iter()
            .map(|d| {
                let change = log.change(&d.id);
                DeviceInfo {
                    id: hex(&d.id),
                    label: d.label,
                    master: d.master,
                    current: d.current,
                    added: change.map_or(0, |c| c.time),
                    by: change.and_then(|c| c.by).map(|b| hex(&b)),
                }
            })
            .collect()
    }

    /// What a device signed, oldest first: pick the last one to trust, and pass it to
    /// `remove_device`.
    pub async fn changes(&self, device: String) -> R<Vec<ChangeInfo>> {
        use aza::change::Body;
        let app = self.inner.lock().await;
        Ok(app
            .changes_by(&unhex(&device)?)
            .into_iter()
            .map(|c| ChangeInfo {
                id: hex(&c.hash()),
                time: c.time,
                kind: c.body.type_name().into(),
                subject: match &c.body {
                    Body::AddDevice { .. } => Some(hex(&c.hash())),
                    Body::SignOut { device, .. } | Body::RemoveDevice { device, .. } => Some(hex(device)),
                    Body::RevokeClient { client } => Some(hex(client)),
                    Body::SetHandle { handle } => handle.clone(),
                    _ => None,
                },
            })
            .collect())
    }

    /// Approves a request: for one opened on this phone, the return URL to open; for one from
    /// another machine nothing, as its app's server has the certificate.
    pub async fn approve(&self, request: Arc<AzaRequest>) -> R<Option<String>> {
        let mut app = self.first().await;
        // After waiting for the lock: what counts is when it's signed.
        if !request.fresh_at(std::time::SystemTime::now()) {
            return Err(AzaError::Stale);
        }
        let cert = app.approve(&request.request).await?;
        if request.posts {
            drop(app);
            return match AzaApp::deliver(&request.request, &cert).await {
                Ok(()) => Ok(None),
                Err(e) => Err(AzaError::Undelivered { message: e.to_string() }),
            };
        }
        Ok(Some(aza::certificate::return_with_certificate(&request.request.return_url, &cert)))
    }

    /// The approvals in effect: those whose approving device is still current and whose client
    /// hasn't been revoked.
    pub async fn approvals(&self) -> R<Vec<ApprovalInfo>> {
        let (list, log) = self.reading(async |app| Ok((app.approval_list().await?, app.log().clone()))).await?;
        Ok(list
            .into_iter()
            .filter(|a| a.certificate.check(&log).is_ok())
            .map(|a| ApprovalInfo {
                app: a.certificate.app.clone(),
                client: hex(&a.certificate.client_fp()),
                scopes: a.certificate.scopes.clone(),
                label: a.label,
                time: Some(a.certificate.time),
                by: Some(hex(&a.certificate.by)),
            })
            .collect())
    }

    pub async fn revoke_client(&self, client: String) -> R<()> {
        self.first().await.revoke_client(&unhex(&client)?).await?;
        Ok(())
    }

    /// The label of the device a pairing QR code is from, to show before approving it.
    pub async fn describe_pairing(&self, qr: String) -> R<String> {
        let (url, hash) = aza::certificate::parse_qr_payload(&qr)?;
        Ok(aza::node::NodeClient::fetch_pairing(&url, &hash).await?.label)
    }

    /// Approves a new device from its pairing QR code; returns its device ID.
    pub async fn approve_pairing(&self, qr: String) -> R<String> {
        Ok(hex(&self.first().await.approve_pairing(&qr).await?))
    }

    /// Signs out a device, endorsing every post made through its approvals.
    pub async fn sign_out(&self, device: String) -> R<()> {
        self.first().await.sign_out(&unhex(&device)?, Endorse::AllExcept(Vec::new())).await?;
        Ok(())
    }

    pub async fn profile(&self) -> R<ProfileInfo> {
        self.reading(async |a| {
            a.refresh().await?;
            let log = a.log().clone();
            profile_of(a.node(), &log).await
        })
        .await
    }

    /// The profile picture's image, checked against its hash.
    pub async fn picture(&self) -> R<Option<Vec<u8>>> {
        self.reading(async |a| {
            let records = a.node().get_profile(&a.identity).await?;
            let Some(pic) = aza::profile::choose(&records, a.log()).and_then(|p| p.picture()) else { return Ok(None) };
            Ok(a.node().get_blob(&a.identity, &pic.hash).await?)
        })
        .await
    }

    pub async fn set_name(&self, name: String) -> R<()> {
        self.first().await.set_name(&name).await?;
        Ok(())
    }

    pub async fn set_picture(&self, image: Vec<u8>, image_type: String) -> R<()> {
        self.first().await.set_picture(&image, &image_type).await?;
        Ok(())
    }

    pub async fn set_handle(&self, handle: Option<String>) -> R<()> {
        self.first().await.set_handle(handle.as_deref()).await?;
        Ok(())
    }

    /// The master's keys and its next key as one password-protected backup file.
    pub async fn backup_master(&self, password: String) -> R<Vec<u8>> {
        Ok(self.inner.lock().await.backup_master(&password)?)
    }

    /// Deletes the master's keys from this machine, once its backup file is saved.
    pub async fn forget_master(&self) {
        self.inner.lock().await.forget_master();
    }

    /// Opens the master's backup file for this session, to make repairs.
    pub async fn open_master(&self, file: Vec<u8>, password: String) -> R<()> {
        self.first().await.open_master(&file, &password).await?;
        Ok(())
    }

    /// Removes a device for good with the master, keeping its changes up to `keep`.
    pub async fn remove_device(&self, device: String, keep: Option<String>) -> R<()> {
        let keep = match keep {
            Some(k) => Some(unhex(&k)?),
            None => None,
        };
        self.first().await.remove_device(&unhex(&device)?, keep, Endorse::AllExcept(Vec::new())).await?;
        Ok(())
    }

    /// Seals under the current data secret whatever an interrupted replacement, or one by an older
    /// aza app, left under an earlier one. Reads everything the account holds.
    pub async fn reencrypt_stale(&self) -> R<()> {
        self.reading(async |app| Ok(app.reencrypt_stale().await?)).await
    }

    pub async fn contact_requests(&self) -> R<Vec<ContactRequestInfo>> {
        Ok(self
            .inner
            .lock()
            .await
            .contact_requests()
            .await?
            .into_iter()
            .map(|(item, r)| ContactRequestInfo {
                item: hex(&item),
                sender: hex(&r.identity),
                app: r.app,
                note: r.note,
            })
            .collect())
    }

    pub async fn accept_contact_request(&self, item: String) -> R<()> {
        let mut a = self.inner.lock().await;
        let item = unhex(&item)?;
        let (_, req) = a
            .contact_requests()
            .await?
            .into_iter()
            .find(|(i, _)| *i == item)
            .ok_or(AzaError::NotFound { message: "contact request".into() })?;
        a.accept_contact_request(&item, &req).await?;
        Ok(())
    }
}

/// A new machine joining an identity: show `qr`, then call `finish` until another device has
/// approved it.
#[derive(uniffi::Object)]
pub struct AzaPairing {
    inner: Pairing,
}

#[uniffi::export(async_runtime = "tokio")]
impl AzaPairing {
    #[uniffi::constructor]
    pub async fn start(node: String, label: String) -> R<Arc<Self>> {
        Ok(Arc::new(AzaPairing { inner: Pairing::start(&node, &label).await? }))
    }

    /// A pairing saved with `save`: the app was closed while its code was showing.
    #[uniffi::constructor]
    pub fn load(saved: Vec<u8>) -> R<Arc<Self>> {
        Ok(Arc::new(AzaPairing { inner: Pairing::load_from_keychain(&saved)? }))
    }

    pub fn save(&self) -> Vec<u8> {
        self.inner.save_for_keychain()
    }

    pub fn qr(&self) -> String {
        self.inner.qr.clone()
    }

    /// Whose identity this machine joined, once another device has approved; `NotFound` until
    /// then. Show it, and keep the device (`confirm`) only if the person says it's theirs.
    pub async fn finish(&self) -> R<Arc<AzaJoined>> {
        let joined = self.inner.finish(&aza::handle::DohResolver::default()).await?;
        Ok(Arc::new(AzaJoined {
            identity: hex(&joined.identity),
            name: joined.name.clone(),
            handle: joined.handle.clone(),
            joined: std::sync::Mutex::new(Some(joined)),
        }))
    }
}

/// A machine that joined an identity, before the person confirms it's theirs. `verified_handle`
/// is set only once its DNS record names the identity. (Not `handle`: every Swift object of
/// UniFFI's already has a `handle`.)
#[derive(uniffi::Object)]
pub struct AzaJoined {
    identity: String,
    name: Option<String>,
    handle: Option<String>,
    joined: std::sync::Mutex<Option<aza::aza_app::Joined>>,
}

#[uniffi::export]
impl AzaJoined {
    pub fn identity(&self) -> String {
        self.identity.clone()
    }

    pub fn name(&self) -> Option<String> {
        self.name.clone()
    }

    pub fn verified_handle(&self) -> Option<String> {
        self.handle.clone()
    }

    /// The person confirmed: this machine's device, to save. Works once.
    pub fn confirm(&self) -> R<Arc<AzaDevice>> {
        let joined =
            self.joined.lock().unwrap().take().ok_or(AzaError::NotFound { message: "already confirmed".into() })?;
        Ok(AzaDevice::wrap(joined.confirm()))
    }
}

/// Whether a handle's `_aza` DNS record names this identity.
#[uniffi::export(async_runtime = "tokio")]
pub async fn verify_handle(handle: String, identity: String) -> bool {
    let Ok(id) = unhex(&identity) else { return false };
    aza::handle::verify(&aza::handle::DohResolver::default(), &handle, &id).await
}
