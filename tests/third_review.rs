//! What a third independent review found (2026-12-25): a stolen device, and a node put back from a
//! backup. Each is a test that passes only without the defect.
use aza::aza_app::{AzaApp, Endorse, Pairing};
use aza::certificate::{READ, WRITE};
use aza::change::{Body, Change, Unsigned, now};
use aza::client::Client;
use aza::crypto::{EncKey, Hash, SigningKey};
use aza::data::SyncItem;
use aza::identity::Identity;
use aza::journal::Place;
use aza::moving::{Arrival, Settle, digest};
use aza::node::{NodeClient, Signer};
use aza::saved::StorageKey;
use aza_tests::{FakeDns, Gate, node, read, write};
use std::time::Duration;

const APP: &str = "notes.example";
/// Where nothing listens.
const DEAD: &str = "http://127.0.0.1:9";

async fn client(app: &mut AzaApp, id: &str) -> Client {
    let (mut c, req) = Client::new(id, &[READ, WRITE], &format!("https://{id}/aza")).unwrap();
    c.receive_certificate_url(&app.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
    c
}
fn device(a: &AzaApp) -> Signer {
    Signer { identity: a.identity, by: a.device().id, key: a.device().key.clone() }
}
async fn join(a: &mut AzaApp, url: &str, label: &str) -> AzaApp {
    let p = Pairing::start(url, label).await.unwrap();
    a.approve_pairing(&p.qr).await.unwrap();
    p.finish(&FakeDns::default()).await.unwrap().confirm()
}
fn sign(id: Hash, by: Hash, key: &SigningKey, prev: Vec<Hash>, body: Body) -> Change {
    Unsigned { identity: Some(id), prev, time: now(), by: Some(by), body }.sign(key)
}
fn home(url: &str) -> Body {
    Body::SetHome { node: url.into() }
}
/// A phone made with the identity (the one stolen), a laptop, a signed-in app with data, and the master's file.
struct Person {
    phone: AzaApp,
    laptop: AzaApp,
    notes: Client,
    file: Vec<u8>,
    h: NodeClient,
}
async fn person(url: &str) -> Person {
    let mut phone = AzaApp::create(url, "phone", 6).await.unwrap();
    let file = phone.backup_master("pw").unwrap();
    phone.forget_master();
    let mut laptop = join(&mut phone, url, "laptop").await;
    laptop.upkeep().await.unwrap();
    let notes = client(&mut laptop, APP).await;
    write(&notes, "a", b"one").await.unwrap();
    write(&notes, "b", b"two").await.unwrap();
    Person { phone, laptop, notes, file, h: NodeClient::new(url).unwrap() }
}

async fn log_at(n: &NodeClient, id: &Hash) -> Identity {
    Identity::read(*id, n.get_log(id).await.unwrap()).unwrap()
}

/// The laptop takes the phone out with the master's file, and everything goes on.
async fn repairs(p: &mut Person) {
    let stolen = p.phone.device().id;
    p.laptop.open_master(&p.file, "pw").await.unwrap();
    let keep = Some(p.laptop.device().id);
    p.laptop.remove_device(&stolen, keep, Endorse::None).await.unwrap();
    p.laptop.upkeep().await.unwrap();
    assert!(!log_at(&p.h, &p.phone.identity).await.is_current(&stolen));
    write(&p.notes, "after", b"the repair").await.unwrap();
    assert_eq!(read(&p.notes).await.unwrap()["a"], b"one");
}

/// 1. A stolen device can't name another home, dead or its own; nor does anyone follow one that
/// is in a log all the same.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_master_names_a_home() {
    let (url, evil) = (node().await, node().await);
    for to in [DEAD, &evil] {
        let mut p = person(&url).await;
        let (id, me) = (p.phone.identity, device(&p.phone));
        let away = sign(id, me.by, &me.key, p.phone.log().heads(), home(to));
        assert!(p.h.post_log(&id, std::slice::from_ref(&away)).await.is_err());
        let all = p.h.get_log(&id).await.unwrap();
        assert!(!all.iter().any(|c| c.hash() == away.hash()));
        assert_eq!(Identity::read(id, all.into_iter().chain([away])).unwrap().home().as_ref(), Some(&url));
        assert!(p.phone.move_home(&evil).await.is_err());
        write(&p.notes, "c", b"three").await.unwrap();
        repairs(&mut p).await;
        AzaApp::restore(&p.file, "pw", "new").await.unwrap();
    }
}

/// 1. Where the home doesn't answer, a home before may know of a newer one.
#[tokio::test(flavor = "multi_thread")]
async fn a_home_that_dies_is_left_behind() {
    let (first, second, third) = (node().await, Gate::node().await, node().await);
    let mut p = person(&first).await;
    p.laptop.open_master(&p.file, "pw").await.unwrap();
    p.laptop.move_home(&second.url).await.unwrap();
    assert_eq!(read(&p.notes).await.unwrap().len(), 2);
    p.phone.refresh().await.unwrap();
    let key = StorageKey::generate();
    let (saved, saved_notes) = (p.phone.seal(&key), p.notes.seal(&key));
    p.laptop.move_home(&third).await.unwrap();
    // The second is gone for good, and these two last heard that it is the home.
    let mut phone = AzaApp::open(&saved, &key).unwrap();
    let notes = Client::open(&saved_notes, &key).unwrap();
    second.die();
    phone.refresh().await.unwrap();
    assert_eq!(phone.node().url, third);
    write(&notes, "c", b"three").await.unwrap();
    assert_eq!(read(&notes).await.unwrap().len(), 3);
}

/// 2 and 3. A move to the real home that anyone but the master started stops nothing and erases
/// nothing, whether or not the identity ever moved before.
#[tokio::test(flavor = "multi_thread")]
async fn a_thief_starts_no_move_to_the_home() {
    for moved in [false, true] {
        let (first, url) = (node().await, node().await);
        let mut p = person(if moved { &first } else { &url }).await;
        p.laptop.open_master(&p.file, "pw").await.unwrap();
        if moved {
            p.laptop.move_home(&url).await.unwrap();
            write(&p.notes, "after the move", b"three").await.unwrap();
            p.h = NodeClient::new(&url).unwrap();
        }
        let before = read(&p.notes).await.unwrap();
        let (id, me) = (p.phone.identity, device(&p.phone));
        let log = p.h.get_log(&id).await.unwrap();
        let away = sign(id, me.by, &me.key, p.phone.log().heads(), home(DEAD));
        let _ = p.h.post_log(&id, std::slice::from_ref(&away)).await;
        for home in [None, Some(away.hash())] {
            let arrival = Arrival { id: [9; 32], size: 0, counter: 0, log: log.clone(), home };
            assert!(p.h.post_arrival(&id, &arrival, &me).await.is_err());
        }
        let nothing = Settle { parts: 0, digest: digest(&[]), without: false, log: vec![away] };
        assert!(p.h.post_settle(&id, &[9; 32], &nothing, &me).await.is_err());
        assert_eq!(read(&p.notes).await.unwrap(), before);
        repairs(&mut p).await;
        assert_eq!(read(&p.notes).await.unwrap().len(), before.len() + 1);
    }
}

/// 2. Even with the master's key stolen, a move to the home ends with the `set-home` it began
/// after: once a handoff discards that, the node is the home it was, with all it held.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_ends_with_its_set_home() {
    let url = node().await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    write(&c, "a", b"one").await.unwrap();
    let stolen = aza::backup::open(&a.backup_master("pw").unwrap(), "pw").unwrap();
    let (id, me, n) = (a.identity, device(&a), a.node().clone());
    let before = a.log().heads();
    let away = sign(id, a.log().master().unwrap().id, &stolen.key, before.clone(), home(DEAD));
    n.post_log(&id, std::slice::from_ref(&away)).await.unwrap();
    let log = n.get_log(&id).await.unwrap();
    let arrival = Arrival { id: [9; 32], size: 0, counter: 0, log, home: None };
    n.post_arrival(&id, &arrival, &me).await.unwrap();
    assert!(n.is_arriving(&id).await.unwrap());
    // The next key's handoff, straight to the node, as from a provider.
    let (key, enc, next) = (SigningKey::generate(), EncKey::generate(), SigningKey::generate());
    let reveal = stolen.next.unwrap();
    let body = Body::SetMaster {
        reveal: reveal.public().to_vec(),
        key: key.public().to_vec(),
        enc: enc.public().to_vec(),
        next: next.fingerprint(),
        endorse: None,
    };
    let prev = before;
    let handoff = Unsigned { identity: Some(id), prev, time: now(), by: None, body }.sign(&reveal);
    n.post_log(&id, &[handoff]).await.unwrap();
    assert_eq!(log_at(&n, &id).await.home(), Some(url));
    assert!(!n.is_arriving(&id).await.unwrap());
    let nothing = Settle { parts: 0, digest: digest(&[]), without: false, log: Vec::new() };
    assert!(n.post_settle(&id, &[9; 32], &nothing, &me).await.is_err());
    assert_eq!(read(&c).await.unwrap()["a"], b"one");
}

type Stop = tokio::sync::oneshot::Sender<()>;

async fn start(db: &std::path::Path, port: u16) -> (Stop, tokio::task::JoinHandle<()>, u16) {
    let listener = loop {
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => break l,
            Err(_) => tokio::time::sleep(Duration::from_millis(32)).await,
        }
    };
    let port = listener.local_addr().unwrap().port();
    let mut config = aza_node::Config::new(&format!("http://127.0.0.1:{port}"));
    config.db = Some(db.to_str().unwrap().into());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = aza_node::serve_until(config, listener, async { drop(stopped.await) });
    (stop, tokio::spawn(async { drop(served.await) }), port)
}

/// 4. A node put back from a backup learns again what it forgot, from whoever asks first: a device
/// or an app. The phone that was ended stays out, and apps go on.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_node_is_told_of_removals() {
    for (master, app_first) in [(false, false), (false, true), (true, false), (true, true)] {
        let dir = std::env::temp_dir().join(format!("aza-third-{}-{master}-{app_first}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("node.db");
        let (stop, task, port) = start(&db, 0).await;
        let url = format!("http://127.0.0.1:{port}");
        let mut laptop = AzaApp::create(&url, "laptop", 6).await.unwrap();
        let phone = join(&mut laptop, &url, "phone").await;
        let (c, gone) = (client(&mut laptop, APP).await, client(&mut laptop, "gone.example").await);
        write(&c, "a", b"1").await.unwrap();
        laptop.upkeep().await.unwrap();
        drop(stop);
        task.await.unwrap();
        for end in ["", "-wal"] {
            let _ = std::fs::copy(dir.join(format!("node.db{end}")), dir.join(format!("copy{end}")));
        }
        let (stop, task, _) = start(&db, port).await;
        let (n, me) = (NodeClient::new(&url).unwrap(), device(&phone));
        let at = Place { identity: phone.identity, app: APP };
        if master {
            laptop.remove_device(&me.by, None, Endorse::None).await.unwrap();
        } else {
            laptop.sign_out(&me.by, Endorse::None).await.unwrap();
        }
        laptop.revoke_client(&gone.fingerprint()).await.unwrap();
        // An app approved since, too.
        let late = client(&mut laptop, "late.example").await;
        write(&c, "b", b"2").await.unwrap();
        drop(stop);
        task.await.unwrap();
        for end in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(dir.join(format!("node.db{end}")));
            let _ = std::fs::copy(dir.join(format!("copy{end}")), dir.join(format!("node.db{end}")));
        }
        let (_stop, _task, _) = start(&db, port).await;
        if app_first {
            write(&c, "c", b"3").await.unwrap();
        } else {
            laptop.upkeep().await.unwrap();
        }
        assert!(n.get_portion(at, 0, &me).await.is_err(), "the phone stays out");
        assert!(read(&gone).await.is_err(), "and so does the app that was revoked");
        laptop.upkeep().await.unwrap();
        write(&c, "d", b"4").await.unwrap();
        write(&late, "x", b"1").await.unwrap();
        assert_eq!(laptop.approvals().await.unwrap().len(), 2);
        // A new app reads what was written under the newer secret.
        let new = client(&mut laptop, APP).await;
        assert_eq!(read(&new).await.unwrap()["d"], b"4");
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// 5. With every slot taken, the backup file still opens, and removes who took them.
#[tokio::test(flavor = "multi_thread")]
async fn the_backup_file_opens_with_every_slot_taken() {
    let url = node().await;
    let mut phone = AzaApp::create(&url, "phone", 6).await.unwrap();
    let file = phone.backup_master("pw").unwrap();
    phone.forget_master();
    let c = client(&mut phone, APP).await;
    write(&c, "a", b"1").await.unwrap();
    let (id, me, n) = (phone.identity, device(&phone), phone.node().clone());
    let mut prev = phone.log().heads();
    let mut all = Vec::new();
    for _ in 0..63 {
        let (k, e) = (SigningKey::generate(), EncKey::generate());
        let body = Body::AddDevice { key: k.public().to_vec(), enc: e.public().to_vec(), label: "x".into() };
        let add = sign(id, me.by, &me.key, prev, body);
        prev = vec![add.hash()];
        all.push(add);
    }
    n.post_log(&id, &all).await.unwrap();
    assert!(AzaApp::restore(&file, "pw", "new phone").await.is_err());
    let mut a = AzaApp::recover(&file, "pw").await.unwrap();
    assert_eq!(a.log().current_ordinary_devices().len(), 64);
    a.remove_device(&me.by, None, Endorse::None).await.unwrap();
    let left: Vec<_> = a.log().current_ordinary_devices().into_iter().map(|d| (d.label, d.id == me.by)).collect();
    assert_eq!(left, [], "and with it all it added");
    a.join_here("new phone").await.unwrap();
    assert!(!a.holds_master() && a.join_here("again").await.is_err());
    a.upkeep().await.unwrap();
    let c = client(&mut a, APP).await;
    assert_eq!(read(&c).await.unwrap()["a"], b"1");
}

/// 6. Junk in the aza app's own items stops no repair, and is written over.
#[tokio::test(flavor = "multi_thread")]
async fn junk_in_the_aza_app_s_items_stops_no_repair() {
    let url = node().await;
    let mut p = person(&url).await;
    let (id, me) = (p.phone.identity, device(&p.phone));
    let secret = p.phone.log().current_secret();
    let contact = p.laptop.contact_secret().await.unwrap();
    let real = p.phone.data_secret(&secret).await.unwrap();
    let own = aza::data::app_key(&real, "aza.network");
    // Once under no key, and once under the right one but no list.
    for key in [[0; 32], own] {
        for name in ["approvals", "contact"] {
            let items = p.h.get_sync(&id, "aza.network", 0, &me).await.unwrap().items;
            let version = SyncItem::latest(items).iter().find(|i| i.name == name).unwrap().version;
            let junk = SyncItem::seal(id, "aza.network", name, version + 1, secret, &key, b"\x01");
            p.h.put_sync(&junk, &me).await.unwrap();
        }
        let approvals = p.laptop.approvals().await.unwrap();
        assert_eq!(approvals.len(), 1, "the laptop has its own copy");
    }
    repairs(&mut p).await;
    assert_ne!(p.laptop.log().current_secret(), secret);
    assert_eq!(p.laptop.contact_secret().await.unwrap(), contact);
    let other = client(&mut p.laptop, "new.example").await;
    write(&other, "x", b"1").await.unwrap();
    p.laptop.replace_data_secret().await.unwrap();
    p.laptop.replace_contact_secret().await.unwrap();
    p.laptop.revoke_client(&p.notes.fingerprint()).await.unwrap();
    assert_eq!(p.laptop.approvals().await.unwrap().len(), 1);
}

/// 3. The master's backup file opens the data itself, whatever became of the envelopes.
#[tokio::test(flavor = "multi_thread")]
async fn the_backup_file_holds_the_data_secret() {
    let url = node().await;
    let a = AzaApp::create(&url, "A", 6).await.unwrap();
    let c = aza::backup::open(&a.backup_master("pw").unwrap(), "pw").unwrap();
    let name = a.log().current_secret();
    assert_eq!(c.secrets.iter().map(|(n, _)| *n).collect::<Vec<_>>(), [name]);
    assert_eq!(a.log().secret_check(&name), Some(aza::data::secret_check(&c.secrets[0].1)));
    // The released app opens it too, and its own files open here.
    aza_old::backup::open(&a.backup_master("pw").unwrap(), "pw").unwrap();
    let old = aza_old::aza_app::AzaApp::create(&url, "A", 6).await.unwrap();
    assert!(aza::backup::open(&old.backup_master("pw").unwrap(), "pw").unwrap().secrets.is_empty());
}

/// 8. A stolen master key fills no log so that the handoff that ends it doesn't fit: names nobody
/// knows take no room.
#[tokio::test(flavor = "multi_thread")]
async fn a_stolen_master_key_stops_no_handoff() {
    let url = node().await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let c = aza::backup::open(&a.backup_master("pw").unwrap(), "pw").unwrap();
    let (id, master, n) = (a.identity, a.log().master().unwrap().id, a.node().clone());
    let base = a.log().heads();
    let mut first = None;
    for i in 0..5u32 {
        let new = |k: u32| {
            let prev = first.map_or(base.clone(), |f| vec![f]);
            sign(
                id,
                master,
                &c.key,
                prev,
                Body::NewSecret { check: aza::crypto::sha256(&(i * 1000 + k).to_be_bytes()) },
            )
        };
        let all: Vec<Change> = (0..128).map(new).collect();
        first.get_or_insert(all[0].hash());
        let _ = n.post_log(&id, &all).await;
    }
    let mut prev = base.clone();
    prev.extend((0..100_000u32).map(|j| aza::crypto::sha256(&j.to_be_bytes())));
    let huge = sign(id, master, &c.key, prev, Body::NewSecret { check: [1; 32] });
    assert!(n.post_log(&id, &[huge]).await.is_err());
    a.refresh().await.unwrap();
    a.hand_off(&[first.unwrap()], Endorse::None).await.unwrap();
    assert_ne!(a.log().master().unwrap().id, master);
}
