//! What an independent review found (2026-12-25), each as a test that passes only without the
//! defect. Memory and watches are tested in `crates/aza-node`.
use aza::aza_app::AzaApp;
use aza::certificate::{READ, WRITE};
use aza::change::{Body, Unsigned, now, now_ms};
use aza::client::Client;
use aza::journal::{Append, Appended, Cursor, FileRef, Gap, MAX_COUNT, MAX_PART, Place, SnapshotOutcome};
use aza::node::{NodeClient, Signer, hex};
use aza::saved::StorageKey;
use aza::{Error, merge};
use aza_node::Config;
use aza_tests::{Gate, Notes, node, node_with, note, read, write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const APP: &str = "notes.example";

async fn client(app: &mut AzaApp, id: &str) -> Client {
    let (mut c, req) = Client::new(id, &[READ, WRITE], &format!("https://{id}/aza")).unwrap();
    c.receive_certificate_url(&app.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
    c
}

fn device(a: &AzaApp) -> Signer {
    Signer { identity: a.identity, by: a.device().id, key: a.device().key.clone() }
}

fn status<T: std::fmt::Debug>(r: Result<T, Error>) -> u16 {
    match r {
        Err(Error::Node { status, .. }) => status,
        r => panic!("expected a node error, got {r:?}"),
    }
}

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let dir = std::env::temp_dir().join(format!("aza-{name}-{}", hex(&aza::crypto::random::<8>())));
        std::fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    /// Copies a database as it is on the disk.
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

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    };
    (0..len).map(|_| next()).collect()
}

struct Running(String, tokio::sync::oneshot::Sender<()>, u16);

async fn start(db: &Path, port: u16) -> Running {
    let listener = loop {
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => break l,
            Err(_) => tokio::time::sleep(Duration::from_millis(32)).await,
        }
    };
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let config = Config { db: Some(db.to_str().unwrap().into()), ..Config::new(&url) };
    let (stop, stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(aza_node::serve_until(config, listener, async { drop(stopped.await) }));
    Running(url, stop, port)
}

fn chunks_of(dir: &Folder, a: &AzaApp) -> PathBuf {
    dir.0.join("node.db.chunks").join(hex(&a.identity)).join(APP)
}

fn parts(n: &Notes) -> Vec<Vec<u8>> {
    n.notes.iter().map(|(k, v)| note(k, v)).collect()
}

/// 1. A node put back from an older copy tells every device that had read past it, however far
/// others have written since and though the device that wrote what was lost never comes back.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_restore_no_device_misses_anything() {
    let dir = Folder::new("restore");
    let db = dir.0.join("node.db");
    let Running(url, stop, port) = start(&db, 0).await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let [phone, mac, pad] = [client(&mut a, APP).await, client(&mut a, APP).await, client(&mut a, APP).await];
    write(&phone, "kept", b"1").await.unwrap();
    let mut before = Notes::default();
    before.read(&pad).await.unwrap();
    dir.copy("node.db", "backup.db");
    write(&phone, "lost1", b"2").await.unwrap();
    write(&phone, "lost2", b"3").await.unwrap();
    let mut m = Notes::default();
    m.read(&mac).await.unwrap();
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = std::fs::remove_file(dir.0.join("node.db-shm"));
    dir.copy("backup.db", "node.db");
    let Running(_, stop, _) = start(&db, port).await;
    for i in 0..3 {
        write(&pad, &format!("new{i}"), b"x").await.unwrap();
    }
    // A snapshot of what was read before the restore is refused.
    let j = mac.journal().unwrap();
    let stale = j.snapshot(&m.cursor(), 0, parts(&m)).await.unwrap();
    assert_eq!(stale, SnapshotOutcome::Stale);
    let page = j.sync(&m.cursor(), None).await.unwrap();
    assert!(page.rewound);
    m.apply(page);
    let truth = read(&pad).await.unwrap();
    assert!(truth.iter().all(|(k, v)| m.notes.get(k) == Some(v)));
    // One who had read nothing that was lost isn't told, nor anyone when a node only restarts.
    let page = pad.journal().unwrap().sync(&before.cursor(), None).await.unwrap();
    assert!(!page.rewound && page.entries.len() == 3);
    before.apply(page);
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _running = start(&db, port).await;
    write(&pad, "after", b"a restart").await.unwrap();
    let page = pad.journal().unwrap().sync(&before.cursor(), None).await.unwrap();
    assert!(!page.rewound && page.entries.len() == 1);
}

/// 2. What a chunk's row says counts for nothing without its file: it is taken again, and a
/// snapshot that lost a part neither locks new devices out nor is passed on to the next.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_chunk_is_put_back() {
    let dir = Folder::new("chunk");
    let running = start(&dir.0.join("node.db"), 0).await;
    let mut a = AzaApp::create(&running.0, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    let at = chunks_of(&dir, &a);
    let data = noise(MAX_PART + 9, 1);
    let file = j.put_bytes(&data).await.unwrap();
    let first = at.join(hex(&file.chunks()[0].name));
    for damage in [None, Some(vec![0u8; 3]), Some(vec![0u8; MAX_PART + 16])] {
        match damage {
            None => std::fs::remove_file(&first).unwrap(),
            Some(bytes) => std::fs::write(&first, bytes).unwrap(),
        }
        assert!(j.read_file(&file, 0, 10).await.is_err());
        // Damage of the same size shows only when it is read: whoever has the file sends the
        // chunk itself.
        let sealed = aza::journal::seal_chunk(&file_key(&mut a).await, &data[..MAX_PART]).1;
        let me = c.signer().unwrap();
        let place = Place { identity: a.identity, app: APP };
        a.node().put_chunk(place, &file.chunks()[0].name, sealed, true, &me).await.unwrap();
        assert_eq!(j.read_file(&file, 0, 10).await.unwrap(), data[..10]);
    }
    std::fs::remove_file(&first).unwrap();
    assert_eq!(j.files().await.unwrap().len(), 1, "files() goes by the disk");
    assert!(!j.keep_files(std::slice::from_ref(&file)).await.unwrap());
    j.put_bytes(&data).await.unwrap();
    assert!(j.keep_files(std::slice::from_ref(&file)).await.unwrap());

    let big = |i: u64| note(&format!("p{i}"), &noise(100_000, 10 + i));
    write(&c, "a", b"1").await.unwrap();
    let page = j.sync(&Cursor::START, None).await.unwrap();
    let old = vec![big(0), big(1), note("a", b"1")];
    assert_eq!(j.snapshot(&page.cursor, page.base, old).await.unwrap(), SnapshotOutcome::Stored);
    write(&c, "a", b"2").await.unwrap();
    let page = j.sync(&page.cursor, None).await.unwrap();
    let before: Vec<_> = std::fs::read_dir(&at).unwrap().map(|f| f.unwrap().path()).collect();
    let new = vec![big(0), big(1), big(2), note("a", b"2")];
    assert_eq!(j.snapshot(&page.cursor, page.base, new.clone()).await.unwrap(), SnapshotOutcome::Stored);
    // A part only the newest has is lost: a new device starts from the one before.
    for f in std::fs::read_dir(&at).unwrap().map(|f| f.unwrap().path()).filter(|f| !before.contains(f)) {
        std::fs::remove_file(f).unwrap();
    }
    let notes = read(&c).await.unwrap();
    assert_eq!((notes["a"].as_slice(), notes.len()), (&b"2"[..], 3));
    // And the next snapshot of the same parts brings it back.
    write(&c, "b", b"3").await.unwrap();
    let page = j.sync(&page.cursor, None).await.unwrap();
    assert_eq!(j.snapshot(&page.cursor, page.base, new).await.unwrap(), SnapshotOutcome::Stored);
    assert_eq!(read(&c).await.unwrap().len(), 4);
}

/// The app key of the account's current data secret.
async fn file_key(a: &mut AzaApp) -> aza::crypto::Hash {
    let secret = a.log().current_secret();
    aza::data::app_key(&a.data_secret(&secret).await.unwrap(), APP)
}

/// 3. Files that reach their limit stop files and nothing else, and are dropped at any time.
#[tokio::test(flavor = "multi_thread")]
async fn files_never_take_room_from_anything_else() {
    let url = node_with(|c| (c.max_total, c.max_files) = (Some(8_000_000), Some(2_000_000))).await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let mut b = AzaApp::create(&url, "B", 6).await.unwrap();
    let (c, other) = (client(&mut a, APP).await, client(&mut b, "other.example").await);
    let j = c.journal().unwrap();
    let file = j.put_bytes(&noise(1_900_000, 3)).await.unwrap();
    assert_eq!(status(j.put_bytes(&noise(200_000, 4)).await), 413);
    let secret = b.log().current_secret();
    let item = aza::data::SyncItem::seal(b.identity, "other.example", "i", 1, secret, &[0; 32], b"x");
    b.node().put_sync(&item, &other.signer().unwrap()).await.unwrap();
    assert!(matches!(write(&c, "a", b"1").await.unwrap(), Appended::Stored { .. }));
    let page = j.sync(&Cursor::START, None).await.unwrap();
    let big = vec![note("a", &noise(200_000, 5))];
    assert_eq!(j.snapshot(&page.cursor, page.base, big).await.unwrap(), SnapshotOutcome::Stored);
    j.drop_files(std::slice::from_ref(&file)).await.unwrap();
    assert!(j.files().await.unwrap().is_empty());
}

/// 3. A node that is full altogether still lets files go and still takes what makes room.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_node_still_makes_room() {
    let url = node_with(|c| c.max_total = Some(1_000_000)).await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    let file = j.put_bytes(b"a book").await.unwrap();
    let mut n = 0;
    while write(&c, "same", &noise(50_000, n)).await.unwrap() != Appended::Full {
        n += 1;
    }
    j.drop_files(std::slice::from_ref(&file)).await.unwrap();
    let page = j.sync(&Cursor::START, None).await.unwrap();
    assert_eq!(j.snapshot(&page.cursor, page.base, vec![note("same", b"x")]).await.unwrap(), SnapshotOutcome::Stored);
    assert!(matches!(write(&c, "same", b"y").await.unwrap(), Appended::Stored { .. }));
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

/// 6. A move stopped at any point goes on from there, whether the app looks after itself or the
/// person moves again, and loses nothing written meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_move_is_finished() {
    for (again, stop) in [
        (true, ("POST", "/import/")),
        (false, ("PUT", "/chunks/")),
        (true, ("POST", "/log/")),
        (false, ("GET", "/log/")),
    ] {
        let (old, new) = (Gate::node().await, Gate::node().await);
        let mut a = AzaApp::create(&old.url, "A", 6).await.unwrap();
        let c = client(&mut a, APP).await;
        // More than one portion, so that a first one alone is not the journal.
        for i in 0..5u8 {
            write(&c, &format!("n{i}"), &noise(3 << 20, i.into())).await.unwrap();
        }
        let file = c.journal().unwrap().put_bytes(b"a book").await.unwrap();
        let key = StorageKey::generate();
        let saved = a.seal(&key);
        // Stopped when the new node, or for the log the old one, has answered.
        let gate = if stop.0 == "POST" && stop.1 == "/log/" { &old } else { &new };
        gate.shut_after(stop.0, stop.1);
        let first = a.move_home(&new.url).await;
        let done = first.is_ok();
        old.open();
        new.open();
        // The app is started again, from what it had saved before all this.
        let mut a = AzaApp::open(&saved, &key).unwrap();
        a.refresh().await.unwrap();
        let on_the_way = a.moving();
        if again {
            a.move_home(&new.url).await.unwrap();
        } else {
            a.upkeep().await.unwrap();
        }
        if a.log().home().as_deref() != Some(new.url.as_str()) {
            assert!(!done && !on_the_way, "nothing was signed, and all is as it was");
            assert_eq!(batches(a.node(), &a).await, 5);
            continue;
        }
        assert!(!a.moving());
        assert_eq!(batches(&NodeClient::new(&new.url).unwrap(), &a).await, 5, "{stop:?}");
        assert_eq!(batches(&NodeClient::new(&old.url).unwrap(), &a).await, 5, "the old home keeps its copy");
        assert!(matches!(write(&c, "later", b"x").await.unwrap(), Appended::Stored { .. }));
        assert_eq!(read(&c).await.unwrap().len(), 6);
        assert_eq!(c.journal().unwrap().read_file(&file, 0, 9).await.unwrap(), b"a book");
    }
}

/// 6. The reviewer's own steps: `set-home` reached only the old home, and a batch is only there.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_that_lost_its_end_brings_everything_along() {
    let (old, new) = (node().await, node().await);
    let mut a = AzaApp::create(&old, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    for i in 0..5u8 {
        write(&c, &format!("n{i}"), &noise(3 << 20, i.into())).await.unwrap();
    }
    let me = device(&a);
    let (from, to) = (NodeClient::new(&old).unwrap(), NodeClient::new(&new).unwrap());
    let export = from.get_export(&a.identity, &me).await.unwrap();
    to.post_import(&a.identity, &export, &me).await.unwrap();
    for app in &export.apps {
        let (at, mut since) = (Place { identity: a.identity, app }, 0);
        loop {
            let p = from.get_portion(at, since, &me).await.unwrap();
            to.post_portion(at, &p, &me).await.unwrap();
            if !p.more {
                break;
            }
            since = p.cursor;
        }
    }
    write(&c, "meanwhile", b"on the old node").await.unwrap();
    let change = Unsigned {
        identity: Some(a.identity),
        prev: a.log().heads(),
        time: now(),
        by: Some(a.device().id),
        body: Body::SetHome { node: new.clone() },
    }
    .sign(&a.device().key);
    from.post_log(&a.identity, std::slice::from_ref(&change)).await.unwrap();
    assert!(write(&c, "later", b"x").await.is_err(), "nobody writes until the move is finished");
    // A first portion alone changes nothing at the new home.
    let at = Place { identity: a.identity, app: APP };
    let first = to.get_portion(at, 0, &me).await.unwrap();
    assert!(first.more);
    to.post_portion(at, &first, &me).await.unwrap();
    assert_eq!(batches(&to, &a).await, 5);
    a.move_home(&new).await.unwrap();
    assert_eq!(batches(&to, &a).await, 6);
    write(&c, "later", b"x").await.unwrap();
    assert_eq!(read(&c).await.unwrap().len(), 7);
}

/// 7. The old home takes no more files: a client that hasn't heard of the move follows it.
#[tokio::test(flavor = "multi_thread")]
async fn files_follow_a_move() {
    let (old, new) = (node().await, node().await);
    let mut a = AzaApp::create(&old, "A", 6).await.unwrap();
    let (c, other) = (client(&mut a, APP).await, client(&mut a, APP).await);
    write(&c, "a", b"1").await.unwrap();
    let j = c.journal().unwrap();
    let before = j.put_bytes(b"an older book").await.unwrap();
    a.move_home(&new).await.unwrap();
    let place = Place { identity: a.identity, app: APP };
    let (nc, me) = (NodeClient::new(&old).unwrap(), c.signer().unwrap());
    let sealed = b"anything".to_vec();
    let direct = nc.put_chunk(place, &aza::crypto::sha256(&sealed), sealed, true, &me).await;
    assert_eq!(status(direct), aza::journal::MOVED);
    // One chunk, and several.
    for data in [b"a book".to_vec(), noise(MAX_PART + 7, 2)] {
        let file = j.put_bytes(&data).await.unwrap();
        write(&c, "book", &file.to_bytes()).await.unwrap();
        let record = FileRef::from_bytes(&read(&other).await.unwrap()["book"]).unwrap();
        assert!(other.journal().unwrap().read_file(&record, 0, data.len()).await.unwrap() == data);
    }
    let late = client(&mut a, APP).await;
    assert_eq!(late.journal().unwrap().read_file(&before, 0, 20).await.unwrap(), b"an older book");
    assert_eq!(j.files().await.unwrap().len(), 4);
}

/// 8. Numbers no journal comes to are refused, by the device that carries them and by the node.
#[tokio::test(flavor = "multi_thread")]
async fn a_hostile_old_home_cannot_spoil_the_new_one() {
    let (old, new) = (node().await, node().await);
    let mut a = AzaApp::create(&old, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    write(&c, "a", b"1").await.unwrap();
    write(&c, "b", b"2").await.unwrap();
    let (me, at) = (device(&a), Place { identity: a.identity, app: "junk.example" });
    let (from, to) = (NodeClient::new(&old).unwrap(), NodeClient::new(&new).unwrap());
    let export = from.get_export(&a.identity, &me).await.unwrap();
    to.post_import(&a.identity, &export, &me).await.unwrap();
    let good = from.get_portion(Place { identity: a.identity, app: APP }, 0, &me).await.unwrap();
    assert!(good.sound(0));
    let spoil: [fn(&mut aza::journal::Portion); 7] = [
        |p| p.cursor = i64::MAX as u64,
        |p| p.cursor = 1,
        |p| p.entries.reverse(),
        |p| p.dropped = 5,
        |p| p.writers[0].n = MAX_COUNT + 1,
        |p| p.runs[0].first = u64::MAX,
        |p| p.first = false,
    ];
    for (i, spoil) in spoil.iter().enumerate() {
        let mut p = good.clone();
        spoil(&mut p);
        assert!(!p.sound(0), "{i}");
        assert_eq!(status(to.post_portion(at, &p, &me).await), 400, "{i}");
    }
    a.move_home(&new).await.unwrap();
    assert!(matches!(write(&c, "c", b"3").await.unwrap(), Appended::Stored { .. }));
    assert_eq!(read(&c).await.unwrap().len(), 3);
}

/// 9. Once a batch from a day ahead was taken, the stamps the merge rule makes from it are taken
/// too, and nothing later is.
#[tokio::test(flavor = "multi_thread")]
async fn a_clock_once_ahead_stops_nobody() {
    let dir = Folder::new("clock");
    let db = dir.0.join("node.db");
    let running = start(&db, 0).await;
    let mut a = AzaApp::create(&running.0, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    write(&c, "a", b"1").await.unwrap();
    let ahead = now_ms() + 86_400_000;
    let send = async |n, time| {
        let data = note("a", b"2");
        j.sync(&Cursor::START, Some(Append { n, time, data: &data })).await.unwrap().append.unwrap()
    };
    assert!(matches!(send(2, ahead).await, Appended::Clock { .. }));
    // As if the node had taken it while its own clock was wrong.
    let sql = rusqlite::Connection::open(&db).unwrap();
    sql.execute("UPDATE journals SET latest = ?1", [ahead as i64]).unwrap();
    let mut clock = merge::Clock::new(1);
    clock.observe(&merge::Stamp { time: ahead, count: 7, writer: 9 });
    for n in 2..6 {
        let stamp = clock.tick(j.now()).unwrap();
        assert_eq!(stamp.time, ahead);
        assert!(matches!(send(n, stamp.time).await, Appended::Stored { .. }));
    }
    assert!(matches!(send(6, ahead + 1).await, Appended::Clock { .. }));
}

/// 10. A full account stores the snapshot that makes room, and goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_account_makes_room() {
    let url = node_with(|c| c.quota = 200_000).await;
    let mut a = AzaApp::create(&url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    let mut n = 0;
    while write(&c, "same", &noise(1000, n)).await.unwrap() != Appended::Full {
        n += 1;
    }
    let page = j.sync(&Cursor::START, None).await.unwrap();
    let last = noise(32_000, 1);
    let snapshot = j.snapshot(&page.cursor, page.base, vec![note("same", &last)]).await.unwrap();
    assert_eq!(snapshot, SnapshotOutcome::Stored);
    assert!(read(&c).await.unwrap()["same"] == last);
    for i in 0..16 {
        assert!(matches!(write(&c, "same", &noise(1000, i)).await.unwrap(), Appended::Stored { .. }));
    }
}

/// 11. What a partial download holds is checked before it is gone on from.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_partial_download_is_fetched_again() {
    let mut a = AzaApp::create(&node().await, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    let j = c.journal().unwrap();
    let data = noise(2 * MAX_PART + 100, 4);
    let file = j.put_bytes(&data).await.unwrap();
    let dir = Folder::new("partial");
    let to = dir.0.join("song");
    let part = dir.0.join(format!("song.{}.part", hex(&aza::crypto::sha256(&file.to_bytes())[..8])));
    let good = &data[..MAX_PART];
    let left = [
        vec![0; MAX_PART],
        good.to_vec(),
        [good, &vec![0; MAX_PART]].concat(),
        [good, &[1, 2, 3]].concat(),
        vec![7; 3 * MAX_PART],
        data.clone(),
    ];
    for (i, left) in left.iter().enumerate() {
        std::fs::write(&part, left).unwrap();
        j.get_file(&file, &to).await.unwrap();
        assert!(std::fs::read(&to).unwrap() == data, "{i}");
    }
}

/// 12. A dropped file stays for a while, and a device that needs it keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn a_drop_leaves_what_another_device_just_stored() {
    let dir = Folder::new("drop");
    let db = dir.0.join("node.db");
    let running = start(&db, 0).await;
    let mut a = AzaApp::create(&running.0, "A", 6).await.unwrap();
    let (x, y) = (client(&mut a, APP).await, client(&mut a, APP).await);
    let (jx, jy) = (x.journal().unwrap(), y.journal().unwrap());
    let sql = rusqlite::Connection::open(&db).unwrap();
    let days_pass = || sql.execute("UPDATE chunks SET made = made - 172800", []).unwrap();
    let data = noise(MAX_PART + 100, 6);
    let old = jx.put_bytes(&data).await.unwrap();
    days_pass();
    let new = jy.put_bytes(&data).await.unwrap();
    jx.drop_files(&[old]).await.unwrap();
    assert!(jy.read_file(&new, 0, 10).await.is_ok());
    assert!(jx.files().await.unwrap().is_empty());
    // Its record arrives, and it is kept again, for good.
    assert!(jx.keep_files(std::slice::from_ref(&new)).await.unwrap());
    days_pass();
    let page = jx.sync(&Cursor::START, None).await.unwrap();
    write(&x, "a", b"1").await.unwrap();
    let sweep = async || {
        let page = jx.sync(&page.cursor, None).await.unwrap();
        jx.snapshot(&page.cursor, page.base, vec![note("a", b"1")]).await.unwrap()
    };
    assert_eq!(sweep().await, SnapshotOutcome::Stored);
    assert!(jy.read_file(&new, 0, 10).await.is_ok());
    // Dropped and left for two days, it goes.
    jx.drop_chunks(&new.chunks().iter().map(|c| c.name).collect::<Vec<_>>()).await.unwrap();
    days_pass();
    write(&x, "a", b"2").await.unwrap();
    assert_eq!(sweep().await, SnapshotOutcome::Stored);
    assert!(jy.read_file(&new, 0, 10).await.is_err());
}

/// 14. A batch withheld and two in the wrong order show in the page they are missing from.
#[tokio::test(flavor = "multi_thread")]
async fn missing_batches_show() {
    let dir = Folder::new("withheld");
    let db = dir.0.join("node.db");
    let running = start(&db, 0).await;
    let mut a = AzaApp::create(&running.0, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    for i in 1..=4 {
        write(&c, &format!("n{i}"), b"x").await.unwrap();
    }
    let j = c.journal().unwrap();
    assert!(j.sync(&Cursor::START, None).await.unwrap().gaps.is_empty());
    let sql = rusqlite::Connection::open(&db).unwrap();
    let mut seqs = sql.prepare("SELECT seq FROM batches ORDER BY seq").unwrap();
    let seqs: Vec<i64> = seqs.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    sql.execute("DELETE FROM batches WHERE seq = ?1", [seqs[1]]).unwrap();
    for (from, to) in [(seqs[2], 1000), (seqs[3], seqs[2]), (1000, seqs[3])] {
        sql.execute("UPDATE batches SET seq = ?2 WHERE seq = ?1", [from, to]).unwrap();
    }
    let writer = c.fingerprint();
    let gaps = j.sync(&Cursor::START, None).await.unwrap().gaps;
    assert_eq!(gaps, [Gap { writer, after: 1, next: 4 }, Gap { writer, after: 4, next: 3 }]);
}

/// 15. Going back to an app with the released library keeps the sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn the_released_library_opens_what_this_one_saved() {
    let mut a = AzaApp::create(&node().await, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    c.journal().unwrap().sync(&Cursor::START, None).await.unwrap();
    let key = StorageKey::generate();
    let old_key = aza_old::saved::StorageKey::from_bytes(key.bytes()).unwrap();
    let mut old = aza_old::client::Client::open(&c.seal(&key), &old_key).unwrap();
    assert_eq!(old.identity().unwrap(), a.identity);
    old.write("n", 1, b"x").await.unwrap();
    assert_eq!(old.read_all().await.unwrap().len(), 1);
    aza_old::aza_app::AzaApp::open(&a.seal(&key), &old_key).unwrap();
}

/// The older defect: a new data secret is announced only once everyone's envelopes are stored, so
/// stopping right after leaves nobody unable to write.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_data_secret_is_never_announced_without_its_envelopes() {
    let gate = Gate::node().await;
    let mut a = AzaApp::create(&gate.url, "A", 6).await.unwrap();
    let c = client(&mut a, APP).await;
    write(&c, "a", b"1").await.unwrap();
    let before = a.log().current_secret();
    gate.shut_after("POST", "/log/");
    assert!(a.replace_data_secret().await.is_err());
    gate.open();
    assert!(matches!(write(&c, "b", b"2").await.unwrap(), Appended::Stored { .. }));
    let after = c.log().unwrap().current_secret();
    assert_ne!(before, after);
    assert_eq!(read(&c).await.unwrap().len(), 2);
    a.reencrypt_stale().await.unwrap();
    assert_eq!(read(&c).await.unwrap().len(), 2);
}
