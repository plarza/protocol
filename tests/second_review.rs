//! What a second independent review found (2026-12-25), each as a test that passes only without
//! the defect. Attacks on the node as a whole are in `crates/aza-node/tests`.
use aza::aza_app::{AzaApp, Endorse};
use aza::certificate::{READ, WRITE};
use aza::change::{Body, Change, Unsigned, now};
use aza::client::Client;
use aza::crypto::{EncKey, Hash, SigningKey};
use aza::data::SyncItem;
use aza::journal::{Appended, Batch, Cursor, Entry, MAX_PART, Place, Sealed, SnapshotOutcome, SyncRequest};
use aza::moving::{Arrival, Row, Settle};
use aza::node::{NodeClient, Signer, hex};
use aza::saved::StorageKey;
use aza::{Error, Value};
use aza_node::Config;
use aza_tests::{Gate, node, node_with, note, read, write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const APP: &str = "notes.example";

async fn client(app: &mut AzaApp, id: &str) -> Client {
    let (mut c, req) = Client::new(id, &[READ, WRITE], &format!("https://{id}/aza")).unwrap();
    c.receive_certificate_url(&app.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
    c
}

/// A client of the released library (AzaKit 0.5.3).
async fn old_client(app: &mut AzaApp, id: &str) -> aza_old::client::Client {
    use aza_old::certificate::{READ, WRITE};
    let (mut c, req) = aza_old::client::Client::new(id, &[READ, WRITE], &format!("https://{id}/aza")).unwrap();
    c.receive_certificate_url(&app.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
    c
}

fn device(a: &AzaApp) -> Signer {
    Signer { identity: a.identity, by: a.device().id, key: a.device().key.clone() }
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

struct Folder(PathBuf);
impl Folder {
    fn new(name: &str) -> Folder {
        let dir = std::env::temp_dir().join(format!("aza-second-{name}-{}", hex(&aza::crypto::random::<8>())));
        std::fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }
    fn copy(&self, from: &str, to: &str) {
        for end in ["", "-wal"] {
            let _ = std::fs::remove_file(self.0.join(format!("{to}{end}")));
            let _ = std::fs::copy(self.0.join(format!("{from}{end}")), self.0.join(format!("{to}{end}")));
        }
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn listen(port: u16) -> tokio::net::TcpListener {
    loop {
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => return l,
            Err(_) => tokio::time::sleep(Duration::from_millis(32)).await,
        }
    }
}

struct Running(String, tokio::sync::oneshot::Sender<()>, u16);
async fn start(db: &Path, port: u16) -> Running {
    let listener = listen(port).await;
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let config = Config { db: Some(db.to_str().unwrap().into()), ..Config::new(&url) };
    let (stop, stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(aza_node::serve_until(config, listener, async { drop(stopped.await) }));
    Running(url, stop, port)
}

async fn released(db: Option<&Path>, port: u16) -> (String, tokio::task::JoinHandle<()>) {
    let listener = listen(port).await;
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let mut config = aza_node_old::Config::new(&url);
    config.db = db.map(|d| d.to_str().unwrap().into());
    let task = tokio::spawn(async move { drop(aza_node_old::serve(config, listener).await) });
    (url, task)
}

fn set_home(a: &AzaApp, to: &str) -> aza::change::Change {
    let master = aza::backup::open(&a.backup_master("pw").unwrap(), "pw").unwrap();
    Unsigned {
        identity: Some(a.identity),
        prev: a.log().heads(),
        time: now(),
        by: Some(a.log().master().unwrap().id),
        body: Body::SetHome { node: to.into() },
    }
    .sign(&master.key)
}

fn status<T: std::fmt::Debug>(r: Result<T, Error>) -> u16 {
    match r {
        Err(Error::Node { status, .. }) => status,
        r => panic!("expected a node error, got {r:?}"),
    }
}

async fn batches(n: &NodeClient, a: &AzaApp) -> usize {
    let (at, me) = (Place { identity: a.identity, app: APP }, device(a));
    let (mut since, mut count) = (0, 0);
    loop {
        let p = n.get_portion(at, since, &me).await.unwrap();
        count += p.entries.len();
        if !p.more {
            return count;
        }
        since = p.cursor;
    }
}

/// 2. One stolen device fills no more than its own part of the log, whatever devices it adds and
/// signs out; the person's own devices go on, and the master removes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_thief_fills_only_its_own_part_of_a_log() {
    let url = node().await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let mut b = {
        let pairing = aza::aza_app::Pairing::start(&url, "B").await.unwrap();
        a.approve_pairing(&pairing.qr).await.unwrap();
        pairing.finish(&aza_tests::FakeDns::default()).await.unwrap().confirm()
    };
    let (n, id, stolen) = (a.node().clone(), a.identity, a.device().id);
    let before = n.get_log(&id).await.unwrap().len();
    let mut head = a.log().heads()[0];
    let (mut by, mut key) = (stolen, a.device().key.clone());
    let mut refused = 0;
    for _ in 0..16 {
        let mut all = Vec::new();
        let sign = |body, by: Hash, key: &SigningKey, head: &mut Hash| {
            let c = Unsigned { identity: Some(id), prev: vec![*head], time: now(), by: Some(by), body }.sign(key);
            *head = c.hash();
            c
        };
        for i in 0..126 {
            let body = Body::SetHandle { handle: Some(format!("a{i}.com")) };
            all.push(sign(body, by, &key, &mut head));
        }
        let (k, e) = (SigningKey::generate(), EncKey::generate());
        let body = Body::AddDevice { key: k.public().to_vec(), enc: e.public().to_vec(), label: "x".into() };
        let add: Change = sign(body, by, &key, &mut head);
        let out = sign(Body::SignOut { device: by, endorse: None }, add.hash(), &k, &mut head);
        (by, key) = (add.hash(), k);
        all.extend([add, out]);
        refused += usize::from(n.post_log(&id, &all).await.is_err());
    }
    // The thief has the stolen device's room and that of the seats it took: B has one.
    use aza::aza_core::admit::{BY_OWNER, OUTS_BY_OWNER, SEATS};
    let held = n.get_log(&id).await.unwrap().len();
    assert!(refused > 0 && held <= before + (SEATS * (BY_OWNER + OUTS_BY_OWNER)) as usize, "{held}");
    // B signs every one of the thief's devices out, and goes on as if nothing had happened.
    b.refresh().await.unwrap();
    let theirs: Vec<Hash> = b.log().current_ordinary_devices().iter().map(|d| d.id).collect();
    assert!(theirs.len() > 1);
    let own = b.device().id;
    for d in theirs.iter().filter(|d| **d != own) {
        b.sign_out(d, Endorse::None).await.unwrap();
    }
    assert_eq!(b.log().current_ordinary_devices().len(), 1);
    for i in 0..4 {
        b.set_handle(Some(&format!("mine{i}.com"))).await.unwrap();
    }
    let c = client(&mut b, APP).await;
    write(&c, "a", b"1").await.unwrap();
    b.revoke_client(&c.fingerprint()).await.unwrap();
}

/// 2. Nor with hundreds of changes side by side, which an honest change can't all name; nor with
/// sign-outs, its own devices' included. The master repairs it all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_thief_s_heads_and_sign_outs_stop_nobody() {
    let url = node().await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let pairing = aza::aza_app::Pairing::start(&url, "B").await.unwrap();
    let stolen = a.approve_pairing(&pairing.qr).await.unwrap();
    let b = pairing.finish(&aza_tests::FakeDns::default()).await.unwrap().confirm();
    let (n, id) = (a.node().clone(), a.identity);
    let base = b.log().heads();
    let sign = |body, by: Hash, key: &SigningKey, prev: Vec<Hash>| {
        Unsigned { identity: Some(id), prev, time: now(), by: Some(by), body }.sign(key)
    };
    // Every device the thief can add, then every other change it has room for, all side by side.
    let mut all = Vec::new();
    for _ in 0..64 {
        let (k, e) = (SigningKey::generate(), EncKey::generate());
        let body = Body::AddDevice { key: k.public().to_vec(), enc: e.public().to_vec(), label: "x".into() };
        let add = sign(body, b.device().id, &b.device().key, base.clone());
        all.push(add.clone());
        all.push(sign(
            Body::SignOut { device: add.hash(), endorse: None },
            b.device().id,
            &b.device().key,
            vec![add.hash()],
        ));
        for i in 0..32u8 {
            all.push(sign(Body::RevokeClient { client: [i; 32] }, add.hash(), &k, vec![add.hash()]));
        }
    }
    for part in all.chunks(512) {
        let _ = n.post_log(&id, part).await;
    }
    a.refresh().await.unwrap();
    assert!(a.log().heads().len() > aza::identity::MAX_PREV, "{}", a.log().heads().len());
    a.set_handle(Some("mine.com")).await.unwrap();
    a.sign_out(&stolen, Endorse::None).await.unwrap();
    assert!(!a.log().is_current(&stolen));
    a.remove_device(&stolen, None, Endorse::None).await.unwrap();
    assert_eq!(a.log().current_ordinary_devices().len(), 1);
    a.set_handle(Some("still.com")).await.unwrap();
}

/// Passes on `rate` bytes a second towards the node, for all connections together.
async fn slow_uplink(to: String, rate: usize, front: tokio::net::TcpListener) {
    let next = Arc::new(tokio::sync::Mutex::new(tokio::time::Instant::now()));
    while let Ok((client, _)) = front.accept().await {
        let node = TcpStream::connect(&to).await.unwrap();
        let ((mut cr, mut cw), (mut nr, mut nw)) = (client.into_split(), node.into_split());
        let next = next.clone();
        tokio::spawn(async move {
            let mut b = vec![0; 1 << 13];
            while let Ok(n @ 1..) = cr.read(&mut b).await {
                let at = {
                    let mut next = next.lock().await;
                    *next = (*next).max(tokio::time::Instant::now()) + Duration::from_secs_f64(n as f64 / rate as f64);
                    *next
                };
                tokio::time::sleep_until(at).await;
                if nw.write_all(&b[..n]).await.is_err() {
                    return;
                }
            }
        });
        tokio::spawn(async move { drop(tokio::io::copy(&mut nr, &mut cw).await) });
    }
}

/// 3. A slow uplink stores a file, and what was sent before a failure stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_uplink_stores_a_file() {
    let (front, back) = (listen(0).await, listen(0).await);
    let url = format!("http://{}", front.local_addr().unwrap());
    let to = back.local_addr().unwrap().to_string();
    tokio::spawn(aza_node::serve(Config::new(&url), back));
    // 1 Mbit/s: a chunk takes 34 seconds, and all of it longer than a request once had.
    tokio::spawn(slow_uplink(to, 1 << 17, front));
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    let data = noise(3 * MAX_PART, 9);
    let file = j.put_bytes(&data).await.unwrap();
    assert_eq!(j.files().await.unwrap().len(), 3);
    assert!(j.read_file(&file, 0, data.len()).await.unwrap() == data);
}

/// 4. A full node takes the parts of the snapshot that makes room.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_node_takes_the_parts_that_make_room() {
    let url = node_with(|c| c.max_total = Some(2_000_000)).await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    // Three times over: what a snapshot replaces makes room for the next.
    for round in 0..3u64 {
        let mut n = 0;
        while write(&c, "same", &noise(100_000, round * 100 + n)).await.unwrap() != Appended::Full {
            n += 1;
        }
        assert!(n > 3, "{n}");
        let page = j.sync(&Cursor::START, None).await.unwrap();
        let parts = vec![note("same", &noise(100_000, n)), note("other", &noise(100_000, round))];
        assert_eq!(j.snapshot(&page.cursor, page.base, parts).await.unwrap(), SnapshotOutcome::Stored, "{round}");
        assert!(matches!(write(&c, "same", b"x").await.unwrap(), Appended::Stored { .. }), "{round}");
    }
    // But not more than what the snapshot lets go of.
    while write(&c, "same", &noise(100_000, 1)).await.unwrap() != Appended::Full {}
    let page = j.sync(&Cursor::START, None).await.unwrap();
    let parts = (0..40).map(|i| note("huge", &noise(100_000, 1000 + i))).collect();
    assert_eq!(status(j.snapshot(&page.cursor, page.base, parts).await), 413);
}

async fn begin(a: &AzaApp, from: &NodeClient, to: &NodeClient, id: Hash) -> Arrival {
    let d = from.get_departure(&a.identity, &device(a)).await.unwrap();
    let log = a.log().changes().to_vec();
    let arrival = Arrival { id, size: d.size, counter: d.counter, log, home: None };
    to.post_arrival(&a.identity, &arrival, &device(a)).await.unwrap();
    arrival
}

/// 5. Two devices moving at once: the later one goes on, whole; the earlier can add nothing.
#[tokio::test(flavor = "multi_thread")]
async fn two_devices_moving_at_once_mix_nothing() {
    let (old, new) = (node().await, node().await);
    let mut a = AzaApp::create(&old, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    for i in 0..7u8 {
        write(&c, &format!("n{i}"), &noise(3 << 20, i.into())).await.unwrap();
    }
    let (from, to, me) = (NodeClient::new(&old).unwrap(), NodeClient::new(&new).unwrap(), device(&a));
    let (first, second) = ([1; 32], [2; 32]);
    begin(&a, &from, &to, first).await;
    from.post_log(&a.identity, &[set_home(&a, &new)]).await.unwrap();
    let one = from.get_leaving(&a.identity, None, &me).await.unwrap();
    let two = from.get_leaving(&a.identity, one.next.as_deref(), &me).await.unwrap();
    assert!(two.next.is_some());
    let mut hashes = vec![to.put_part(&a.identity, &first, 0, one.rows.clone(), &me).await.unwrap()];
    // Sent again because the answer was lost: no harm. Out of order: refused.
    to.put_part(&a.identity, &first, 0, one.rows.clone(), &me).await.unwrap();
    assert_eq!(status(to.put_part(&a.identity, &first, 2, two.rows.clone(), &me).await), 400);
    // The other device starts.
    begin(&a, &from, &to, second).await;
    assert_eq!(status(to.put_part(&a.identity, &first, 1, two.rows.clone(), &me).await), 409);
    hashes.push(to.put_part(&a.identity, &second, 0, one.rows, &me).await.unwrap());
    let settle = |parts: &[Hash]| Settle {
        parts: parts.len() as u64,
        digest: aza::moving::digest(parts),
        without: false,
        log: vec![set_home(&a, &new)],
    };
    // Neither the first's end nor one that counts parts it didn't send.
    assert_eq!(status(to.post_settle(&a.identity, &first, &settle(&hashes[..1]), &me).await), 409);
    assert_eq!(status(to.post_settle(&a.identity, &second, &settle(&hashes), &me).await), 400);
    assert!(write(&c, "later", b"x").await.is_err(), "nobody writes until the move is finished");
    // Then the app looks after itself.
    a.upkeep().await.unwrap();
    assert!(!a.moving());
    assert_eq!(batches(&to, &a).await, 7);
    // The first is still at it, and is told.
    assert_eq!(status(to.put_part(&a.identity, &second, 1, two.rows, &me).await), 409);
    write(&c, "later", b"x").await.unwrap();
    assert_eq!(read(&c).await.unwrap().len(), 8);
}

/// 5. Both at once through the app itself, from what each had saved.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_finished_twice_at_once_is_whole() {
    let (old, new) = (Gate::node().await, node().await);
    let mut a = AzaApp::create(&old.url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    for i in 0..5u8 {
        write(&c, &format!("n{i}"), &noise(3 << 20, i.into())).await.unwrap();
    }
    old.shut_after("POST", "/log/");
    assert!(a.move_home(&new).await.is_err());
    old.open();
    let key = StorageKey::generate();
    let saved = a.seal(&key);
    let (mut a, mut b) = (AzaApp::open(&saved, &key).unwrap(), AzaApp::open(&saved, &key).unwrap());
    let _ = tokio::join!(a.upkeep(), b.upkeep());
    a.upkeep().await.unwrap();
    b.upkeep().await.unwrap();
    assert!(!a.moving() && !b.moving());
    assert_eq!(read(&c).await.unwrap().len(), 5);
    // Finishing it once more changes nothing that was written since.
    write(&c, "later", b"x").await.unwrap();
    AzaApp::open(&saved, &key).unwrap().upkeep().await.unwrap();
    assert_eq!(read(&c).await.unwrap().len(), 6);
}

/// 6. Until a move is finished neither home takes an item, so none is lost.
#[tokio::test(flavor = "multi_thread")]
async fn items_are_refused_while_an_identity_moves() {
    let (old, new) = (Gate::node().await, node().await);
    let mut a = AzaApp::create(&old.url, "A", 6).await.unwrap();
    let mut one = old_client(&mut a, "items.example").await;
    let mut two = old_client(&mut a, "items.example").await;
    one.write("x", 1, b"first").await.unwrap();
    old.shut_after("POST", "/log/");
    assert!(a.move_home(&new).await.is_err());
    old.open();
    assert!(one.write("x", 2, b"at the old home").await.is_err());
    assert!(two.write("x", 2, b"at the new home").await.is_err());
    assert!(two.write("y", 1, b"at the new home").await.is_err());
    a.upkeep().await.unwrap();
    two.write("x", 2, b"after").await.unwrap();
    one.write("y", 1, b"after").await.unwrap();
    let all = one.read_all().await.unwrap();
    let all: Vec<_> = all.iter().map(|i| (i.name.as_str(), i.version, i.data.as_slice())).collect();
    assert_eq!(all, [("x", 2, &b"after"[..]), ("y", 1, b"after")]);
}

/// 7. A lost snapshot part or a damaged book doesn't stop a move, and the node notices both.
#[tokio::test(flavor = "multi_thread")]
async fn damage_stops_no_move() {
    let dir = Folder::new("lost");
    let running = start(&dir.0.join("node.db"), 0).await;
    let mut a = AzaApp::create(&running.0, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    write(&c, "a", b"1").await.unwrap();
    let folder = dir.0.join("node.db.chunks").join(hex(&a.identity)).join(APP);
    let books = [noise(100_000, 3), noise(100_000, 5)];
    let damaged = j.put_bytes(&books[0]).await.unwrap();
    let whole = j.put_bytes(&books[1]).await.unwrap();
    let file = folder.join(hex(&damaged.chunks()[0].name));
    let mut b = std::fs::read(&file).unwrap();
    b[5] ^= 1;
    std::fs::write(&file, b).unwrap();
    let page = j.sync(&Cursor::START, None).await.unwrap();
    let parts = vec![note("a", &noise(100_000, 4))];
    assert_eq!(j.snapshot(&page.cursor, page.base, parts).await.unwrap(), SnapshotOutcome::Stored);
    for f in std::fs::read_dir(&folder).unwrap() {
        let f = f.unwrap().path();
        if [&damaged, &whole].iter().all(|b| f != folder.join(hex(&b.chunks()[0].name))) {
            std::fs::remove_file(f).unwrap();
        }
    }
    write(&c, "b", b"2").await.unwrap();
    // The batches the lost snapshot covered are still there, and are what a new device gets.
    assert_eq!(read(&c).await.unwrap().len(), 2);
    let new = node().await;
    let moved = a.move_home(&new).await.unwrap();
    assert_eq!(moved.lost_chunks, [(APP.to_string(), damaged.chunks()[0].name)]);
    assert_eq!(moved.damaged, 1);
    assert_eq!(read(&c).await.unwrap().len(), 2);
    assert!(j.read_file(&whole, 0, 100_000).await.unwrap() == books[1]);
    // The app sees which file isn't there, and puts it again.
    assert_eq!(j.files().await.unwrap().len(), 1);
    j.put_bytes(&books[0]).await.unwrap();
    assert!(j.read_file(&damaged, 0, 100_000).await.unwrap() == books[0]);
}

type Spoil = Arc<dyn Fn(&str, Vec<u8>) -> Vec<u8> + Send + Sync>;

/// A node that changes its answers.
async fn hostile(spoil: Spoil) -> String {
    let (front, back) = (listen(0).await, listen(0).await);
    let url = format!("http://{}", front.local_addr().unwrap());
    let to = format!("http://{}", back.local_addr().unwrap());
    tokio::spawn(aza_node::serve(Config::new(&url), back));
    let pass = move |request: axum::extract::Request| {
        let (to, spoil) = (to.clone(), spoil.clone());
        async move {
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, 1 << 25).await.unwrap();
            let path = parts.uri.path_and_query().unwrap().to_string();
            let mut ask = reqwest::Client::new().request(parts.method.clone(), format!("{to}{path}")).body(body);
            for (k, v) in parts.headers.iter().filter(|(k, _)| k.as_str().starts_with("aza-")) {
                ask = ask.header(k, v);
            }
            let got = ask.send().await.unwrap();
            let status = got.status();
            let mut bytes = got.bytes().await.unwrap().to_vec();
            if status.is_success() {
                bytes = spoil(&path, bytes);
            }
            (status, bytes)
        }
    };
    let app = axum::Router::new().fallback(pass);
    tokio::spawn(async move { axum::serve(front, app).await });
    url
}

/// 8. Whatever a hostile old home adds to what it holds, the new one gives out positions of its
/// own, keeps nothing nobody can read, and the identity can move on.
#[tokio::test(flavor = "multi_thread")]
async fn a_hostile_old_home_spoils_nothing() {
    let spoil: Spoil = Arc::new(|path, bytes| {
        if !path.contains("/departures/") {
            return bytes;
        }
        let v = Value::from_bytes(&bytes).unwrap();
        let Some(rows) = v.get("rows").and_then(Value::as_array) else {
            return v.with("counter", (u64::MAX >> 1).into()).to_bytes();
        };
        let mut rows = rows.to_vec();
        let id = rows.iter().find_map(|r| match Row::from_value(r) {
            Ok(Row::Certificate(c)) => Some(c.identity),
            _ => None,
        });
        if let Some(id) = id {
            let at = Place { identity: id, app: APP };
            for i in 0..16 {
                rows.push(
                    Row::Item(SyncItem::seal(id, APP, &format!("junk{i}"), 1, [1; 32], &[2; 32], b"x")).to_value(),
                );
            }
            let batch = Batch::seal(at, [3; 32], 1, [4; 32], u64::MAX, [1; 32], &[2; 32], b"junk");
            rows.push(Row::Batch(APP.into(), batch).to_value());
            let snapshot = Sealed::seal(at, [3; 32], u64::MAX, Vec::new(), [1; 32], &[2; 32], b"junk");
            rows.push(Row::Snapshot(APP.into(), snapshot, true).to_value());
            rows.push(Row::Latest(APP.into(), u64::MAX).to_value());
            rows.push(Row::Writer(APP.into(), [5; 32], u64::MAX, [6; 32]).to_value());
            rows.push("nothing a node says".into());
        }
        v.with("rows", Value::Array(rows)).to_bytes()
    });
    let (old, new, third) = (hostile(spoil).await, node().await, node().await);
    let mut a = AzaApp::create(&old, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    for i in 0..3 {
        write(&c, &format!("n{i}"), b"1").await.unwrap();
    }
    let moved = a.move_home(&new).await.unwrap();
    assert_eq!(moved.damaged, 21);
    write(&c, "later", b"1").await.unwrap();
    assert_eq!(read(&c).await.unwrap().len(), 4);
    assert_eq!(a.move_home(&third).await.unwrap(), Default::default());
    write(&c, "again", b"1").await.unwrap();
    assert_eq!(read(&c).await.unwrap().len(), 5);
}

/// 8. An entry under a secret nobody announced doesn't stop a reader.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_secret_stops_no_reader() {
    let spoil: Spoil = Arc::new(|path, bytes| if path.contains("/journal/") { with_junk(&bytes) } else { bytes });
    let mut a = AzaApp::create(&hostile(spoil).await, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let page = c.journal().unwrap().sync(&Cursor::START, None).await.unwrap();
    assert!(matches!(page.entries.as_slice(), [Entry::Unreadable { seq: 1 }]));
}

fn with_junk(bytes: &[u8]) -> Vec<u8> {
    let v = Value::from_bytes(bytes).unwrap();
    let item = SyncItem::seal([0; 32], APP, "junk", 1, [1; 32], &[2; 32], b"x");
    let entry = Value::map([("seq", 1u64.into()), ("item", item.to_value())]);
    v.with("entries", Value::Array(vec![entry])).to_bytes()
}

/// 9. Rolled back, the node takes no old app's item for an app that has a journal.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_rolled_back_takes_no_edit_that_would_lose() {
    let dir = Folder::new("rollback");
    let db = dir.0.join("node.db");
    let Running(url, stop, port) = start(&db, 0).await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let mut old = old_client(&mut a, APP).await;
    let mut other = old_client(&mut a, "items.example").await;
    let c = client(&mut a, APP).await;
    old.write("a", 1, b"1").await.unwrap();
    other.write("a", 1, b"1").await.unwrap();
    write(&c, "a", b"2").await.unwrap();
    assert!(old.write("a", 2, b"3").await.is_err());
    stop.send(()).unwrap();
    let (_, task) = released(Some(&db), port).await;
    assert!(old.write("a", 2, b"3").await.is_err());
    assert!(old.write("b", 1, b"3").await.is_err());
    other.write("a", 2, b"3").await.unwrap();
    task.abort();
    let _running = start(&db, port).await;
    assert_eq!(read(&c).await.unwrap()["a"], b"2");
}

/// 10. The released aza app moves an account with many items here.
#[tokio::test(flavor = "multi_thread")]
async fn the_released_aza_app_moves_a_large_account_here() {
    let (from, to) = (released(None, 0).await.0, node().await);
    let mut a = aza_old::aza_app::AzaApp::create(&from, "A", 6).await.unwrap();
    let secret = a.log().current_secret();
    let me = aza_old::node::Signer { identity: a.identity, by: a.device().id, key: a.device().key.clone() };
    for i in 0..1200 {
        let name = format!("i{i}");
        let item = aza_old::data::SyncItem::seal(a.identity, "timeline.example", &name, 1, secret, &[0; 32], b"x");
        a.node().put_sync(&item, &me).await.unwrap();
    }
    // Everything goes over. What makes it the home it signs with a device, and that takes the
    // master now (the third review, 1): this node refuses it, and the app says so.
    assert!(a.move_home(&to).await.is_err());
    let there = aza_old::node::NodeClient::new(&to).unwrap();
    let all = there.get_sync(&a.identity, "timeline.example", 0, &me).await.unwrap();
    assert_eq!(all.items.len(), 1200);
}

/// 11. A node put back from an older copy keeps a file that was dropped then and is needed now.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_node_waits_before_it_deletes() {
    let dir = Folder::new("sweep");
    let db = dir.0.join("node.db");
    let Running(url, stop, port) = start(&db, 0).await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    let file = j.put_bytes(b"a book").await.unwrap();
    let gone = j.put_bytes(b"another").await.unwrap();
    j.drop_files(&[file.clone(), gone.clone()]).await.unwrap();
    dir.copy("node.db", "backup.db");
    assert!(j.keep_files(std::slice::from_ref(&file)).await.unwrap());
    let folder = dir.0.join("node.db.chunks").join(hex(&a.identity)).join(APP);
    let at = |f: &aza::journal::FileRef| folder.join(hex(&f.chunks()[0].name));
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = std::fs::remove_file(dir.0.join("node.db-shm"));
    dir.copy("backup.db", "node.db");
    // Two days later.
    let later = |sql: &str| rusqlite::Connection::open(&db).unwrap().execute_batch(sql).unwrap();
    later("UPDATE chunks SET made = made - 172800");
    later("UPDATE facts SET value = value - 172800");
    let Running(_, stop, _) = start(&db, port).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(at(&file).exists() && at(&gone).exists());
    assert!(j.keep_files(std::slice::from_ref(&file)).await.unwrap());
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // A node that never stopped being used deletes what nothing kept.
    later("UPDATE chunks SET made = made - 172800");
    let _running = start(&db, port).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(at(&file).exists() && !at(&gone).exists());
}

/// 12. A change signed while a move waits to be finished counts at once.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_finishes_a_move_first() {
    let (old, new) = (Gate::node().await, node().await);
    let mut a = AzaApp::create(&old.url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    write(&c, "a", b"1").await.unwrap();
    let key = StorageKey::generate();
    let saved = a.seal(&key);
    old.shut_after("POST", "/log/");
    assert!(a.move_home(&new).await.is_err());
    old.open();
    let mut b = AzaApp::open(&saved, &key).unwrap();
    b.revoke_client(&c.fingerprint()).await.unwrap();
    assert!(!b.moving());
    let (at, me) = (Place { identity: a.identity, app: APP }, c.signer().unwrap());
    let there = NodeClient::new(&new).unwrap();
    assert_eq!(status(there.post_journal(at, &SyncRequest::default(), &me).await), 403);
}

/// A move that can't be finished is taken back, and nothing is lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_is_taken_back() {
    let (old, new) = (Gate::node().await, node().await);
    let mut a = AzaApp::create(&old.url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    write(&c, "a", b"1").await.unwrap();
    old.shut_after("POST", "/log/");
    assert!(a.move_home(&new).await.is_err());
    old.open();
    a.refresh().await.unwrap();
    assert!(a.moving());
    a.cancel_move().await.unwrap();
    assert!(!a.moving());
    assert_eq!(a.node().url, old.url);
    write(&c, "b", b"2").await.unwrap();
    // And it can be tried again.
    a.move_home(&new).await.unwrap();
    assert_eq!(read(&c).await.unwrap().len(), 2);
}

/// The home before is gone for good: the new one starts from what the clients still have.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_ends_without_the_old_home() {
    let (old, new) = (Gate::node().await, node().await);
    let mut a = AzaApp::create(&old.url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    write(&c, "a", b"1").await.unwrap();
    old.shut_after("POST", "/log/");
    assert!(a.move_home(&new).await.is_err());
    old.open();
    a.refresh().await.unwrap();
    old.shut_after("GET", "/log/");
    assert!(a.finish_move().await.is_err());
    a.finish_move_without_old_home().await.unwrap();
    assert!(!a.moving());
}

/// A client that signed in after the backup goes on with a node put back from it.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_node_learns_of_newer_clients() {
    let dir = Folder::new("newer");
    let db = dir.0.join("node.db");
    let Running(url, stop, port) = start(&db, 0).await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let first = client(&mut a, APP).await;
    write(&first, "a", b"1").await.unwrap();
    dir.copy("node.db", "backup.db");
    let c = client(&mut a, APP).await;
    write(&c, "b", b"2").await.unwrap();
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = std::fs::remove_file(dir.0.join("node.db-shm"));
    dir.copy("backup.db", "node.db");
    let _running = start(&db, port).await;
    let page = c.journal().unwrap().sync(&Cursor::START, None).await.unwrap();
    assert_eq!((page.entries.len(), page.last_n), (1, 0));
    write(&c, "c", b"3").await.unwrap();
    assert_eq!(read(&first).await.unwrap().len(), 2);
}

/// A snapshot's parts are made one at a time, and fetched one at a time.
#[tokio::test(flavor = "multi_thread")]
async fn snapshot_parts_come_one_at_a_time() {
    let mut a = AzaApp::create(&node().await, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    write(&c, "a", b"1").await.unwrap();
    let page = j.sync(&Cursor::START, None).await.unwrap();
    let part = |i: usize| Ok(note(&format!("n{i}"), &noise(50_000, i as u64)));
    assert_eq!(j.snapshot_with(&page.cursor, page.base, 9, part).await.unwrap(), SnapshotOutcome::Stored);
    let snapshot = j.sync(&Cursor::START, None).await.unwrap().snapshot.unwrap();
    assert_eq!((snapshot.len(), snapshot.upto()), (9, page.cursor.seq()));
    assert_eq!(snapshot.part(7).await.unwrap(), part(7).unwrap());
    assert!(matches!(snapshot.part(9).await, Err(Error::NotFound(_))));
    assert_eq!(snapshot.parts().await.unwrap().len(), 9);
}
