//! App journals, end to end: syncing, sending again, snapshots, files, watches, moving, new
//! secrets, a node restored from an old copy, and data that was there before journals.
use aza::aza_app::{AzaApp, Endorse, Pairing};
use aza::certificate::{READ, WRITE};
use aza::client::Client;
use aza::journal::{Append, Appended, Cursor, Entry, FileRef, MAX_PART, SnapshotOutcome};
use aza::merge::Stamp;
use aza::node::{NodeClient, Signer};
use aza::{Error, Value};
use aza_node::Config;
use aza_tests::{Notes, note, read, write};
use std::time::Duration;

const APP: &str = "notes.example";

async fn client(app: &mut AzaApp, id: &str, scopes: &[&str]) -> Client {
    let (mut c, req) = Client::new(id, scopes, &format!("https://{id}/aza")).unwrap();
    let returned = app.approve_url(&req.approve_url()).await.unwrap();
    c.receive_certificate_url(&returned).await.unwrap();
    c
}

fn status(e: Error) -> u16 {
    match e {
        Error::Node { status, .. } => status,
        e => panic!("expected a node error, got {e:?}"),
    }
}

fn device(a: &AzaApp) -> Signer {
    Signer { identity: a.identity, by: a.device().id, key: a.device().key.clone() }
}

/// A folder of this test's own.
fn folder(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("aza-{name}-{}", aza::node::hex(&aza::crypto::random::<8>())));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Bytes that don't repeat, so chunks differ.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    };
    (0..len).map(|_| next()).collect()
}

/// A node whose database is `db`, that can be stopped.
async fn node_at(db: &std::path::Path, port: u16) -> (String, tokio::sync::oneshot::Sender<()>, u16) {
    let mut tries = 0;
    let listener = loop {
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => break l,
            Err(e) if tries == 64 => panic!("{e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(32)).await,
        }
        tries += 1;
    };
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let config = Config { db: Some(db.to_str().unwrap().into()), ..Config::new(&url) };
    let (stop, stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(aza_node::serve_until(config, listener, async { drop(stopped.await) }));
    (url, stop, port)
}

#[tokio::test(flavor = "multi_thread")]
async fn two_clients_sync_and_neither_is_sent_its_own_batch() {
    let node = aza_tests::node().await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let (phone, mac) = (client(&mut a, APP, &[READ, WRITE]).await, client(&mut a, APP, &[READ, WRITE]).await);
    let (p, m) = (phone.journal().unwrap(), mac.journal().unwrap());
    let one = note("a", b"from the phone");
    let page = p.sync(&Cursor::START, Some(Append { n: 1, time: p.now(), data: &one })).await.unwrap();
    assert!(matches!(page.append, Some(Appended::Stored { .. })));
    assert!(page.entries.is_empty() && !page.more && page.last_n == 1);
    // The Mac reads it with the request that stores its own.
    let two = note("b", b"from the mac");
    let theirs = m.sync(&Cursor::START, Some(Append { n: 1, time: m.now(), data: &two })).await.unwrap();
    let [Entry::Batch { writer, n: 1, data, .. }] = &theirs.entries[..] else { panic!("{:?}", theirs.entries) };
    assert_eq!((data, *writer), (&one, phone.fingerprint()));
    // From its cursor, the phone is sent only what is new.
    let next = p.sync(&page.cursor, None).await.unwrap();
    assert!(matches!(&next.entries[..], [Entry::Batch { data, .. }] if *data == two));
    let idle = p.sync(&next.cursor, None).await.unwrap();
    assert!(idle.entries.is_empty() && idle.cursor == next.cursor);
    assert_eq!(idle.tail.batches, 2);
    assert_eq!(Cursor::from_bytes(&idle.cursor.to_bytes()).unwrap(), idle.cursor);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_sent_again_is_stored_once() {
    let node = aza_tests::node().await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let c = client(&mut a, APP, &[READ, WRITE]).await;
    let j = c.journal().unwrap();
    let data = note("a", b"1");
    let send = |n, data| {
        let append = Append { n, time: j.now(), data };
        let j = &j;
        async move { j.sync(&Cursor::START, Some(append)).await.unwrap() }
    };
    let first = send(1, &data).await.append;
    let again = send(1, &data).await;
    assert_eq!(again.append, first, "the same place, though the ciphertext differs");
    assert_eq!(read(&c).await.unwrap().len(), 1);
    // Sent again after the data secret was replaced, it is still the same batch.
    a.replace_data_secret().await.unwrap();
    assert_eq!(send(1, &data).await.append, first);
    // Other data can't take its number, and says which is next.
    let other = note("a", b"2");
    assert_eq!(send(1, &other).await.append, Some(Appended::Position { last: 1 }));
    assert_eq!(send(0, &other).await.append, Some(Appended::Position { last: 1 }));
    assert!(matches!(send(2, &other).await.append, Some(Appended::Stored { .. })));
    // Sixteen at once with one number: one is stored.
    let third: Vec<Vec<u8>> = (0..16u8).map(|i| note("c", &[i])).collect();
    let outcomes = futures(third.iter().map(|d| send(3, d))).await;
    let stored = outcomes.iter().filter(|p| matches!(p.append, Some(Appended::Stored { .. }))).count();
    assert_eq!(stored, 1);
    // A stamp from the future is refused, with the node's time to go by.
    let late = Append { n: 4, time: j.now() + 600_000, data: &other };
    assert!(matches!(j.sync(&Cursor::START, Some(late)).await.unwrap().append, Some(Appended::Clock { .. })));
}

async fn futures<T>(all: impl Iterator<Item = impl Future<Output = T>>) -> Vec<T> {
    use futures_util::StreamExt;
    futures_util::stream::iter(all).buffer_unordered(16).collect().await
}

#[tokio::test(flavor = "multi_thread")]
async fn scopes_apps_and_revocation_hold_for_journals() {
    let node = aza_tests::node().await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let writer = client(&mut a, APP, &[READ, WRITE]).await;
    let reader = client(&mut a, APP, &[READ]).await;
    write(&writer, "a", b"1").await.unwrap();
    assert_eq!(read(&reader).await.unwrap()["a"], b"1");
    let nc = a.node().clone();
    let ours = aza::journal::Place { identity: a.identity, app: APP };
    let keep = aza::journal::KeepRequest::default();
    let reading = reader.signer().unwrap();
    assert_eq!(status(write(&reader, "a", b"2").await.unwrap_err()), 403);
    assert_eq!(status(nc.post_chunks(ours, &keep, &reading).await.unwrap_err()), 403);
    assert_eq!(
        status(nc.put_chunk(ours, &aza::crypto::sha256(b"x"), b"x".to_vec(), true, &reading).await.unwrap_err()),
        403
    );
    let j = reader.journal().unwrap();
    let cursor = j.sync(&Cursor::START, None).await.unwrap().cursor;
    assert_eq!(status(j.snapshot(&cursor, 0, Vec::new()).await.unwrap_err()), 403);
    // Clients move nothing and write nothing again: devices do.
    assert_eq!(status(nc.get_portion(ours, 0, &writer.signer().unwrap()).await.unwrap_err()), 403);
    let rewrite = aza::journal::Rewrite::default();
    assert_eq!(status(nc.post_rewrite(ours, &rewrite, &writer.signer().unwrap()).await.unwrap_err()), 403);
    // Another app's client sees none of it.
    let other = client(&mut a, "other.example", &[READ, WRITE]).await;
    let theirs = other.signer().unwrap();
    assert_eq!(status(nc.get_chunks(ours, &theirs).await.unwrap_err()), 403);
    assert_eq!(status(nc.watch_journal(ours, 0, &theirs).await.unwrap_err()), 403);
    let request = aza::journal::SyncRequest::default();
    assert_eq!(status(nc.post_journal(ours, &request, &theirs).await.unwrap_err()), 403);
    // A batch in another client's name.
    let secret = a.log().current_secret();
    let forged = aza::journal::Batch::seal(ours, reader.fingerprint(), 1, [0; 32], 0, secret, &[0; 32], b"x");
    let request = aza::journal::SyncRequest { append: Some(forged), ..Default::default() };
    assert_eq!(status(nc.post_journal(ours, &request, &writer.signer().unwrap()).await.unwrap_err()), 403);
    // The home node takes no journal from elsewhere, not even from a device.
    let portion = nc.get_portion(ours, 0, &device(&a)).await.unwrap();
    assert_eq!(status(nc.post_portion(ours, &portion, &device(&a)).await.unwrap_err()), 403);
    a.revoke_client(&writer.fingerprint()).await.unwrap();
    assert_eq!(status(read(&writer).await.unwrap_err()), 403);
    assert_eq!(status(write(&writer, "a", b"3").await.unwrap_err()), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_starts_from_the_snapshot() {
    let node = aza_tests::node().await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let c = client(&mut a, APP, &[READ, WRITE]).await;
    let j = c.journal().unwrap();
    for i in 0..8u8 {
        write(&c, &format!("n{i}"), &[i]).await.unwrap();
    }
    let mut behind = Notes::default();
    behind.read(&c).await.unwrap();
    let page = j.sync(&behind.cursor(), None).await.unwrap();
    let parts = |n: &Notes| n.notes.iter().map(|(k, v)| note(k, v)).collect::<Vec<_>>();
    assert_eq!(j.snapshot(&page.cursor, page.base, parts(&behind)).await.unwrap(), SnapshotOutcome::Stored);
    // Someone who had the same idea is told it is done.
    assert_eq!(j.snapshot(&page.cursor, page.base, parts(&behind)).await.unwrap(), SnapshotOutcome::Stale);
    write(&c, "n8", &[8]).await.unwrap();
    let fresh = j.sync(&Cursor::START, None).await.unwrap();
    assert_eq!((fresh.snapshot.as_ref().unwrap().parts.len(), fresh.entries.len()), (8, 1));
    assert_eq!(fresh.tail.batches, 1);
    assert!(!fresh.rewound);
    // Whoever is only a little behind reads on entry by entry, past this snapshot and the next.
    let old = behind.clone();
    let page = j.sync(&behind.cursor(), None).await.unwrap();
    assert!(page.snapshot.is_none() && page.entries.len() == 1);
    behind.apply(page.clone());
    assert_eq!(j.snapshot(&page.cursor, page.base, parts(&behind)).await.unwrap(), SnapshotOutcome::Stored);
    write(&c, "n9", &[9]).await.unwrap();
    let page = j.sync(&old.cursor(), None).await.unwrap();
    assert!(page.snapshot.is_none() && page.entries.len() == 2);
    // Two snapshots behind, it starts over from the newest.
    let mut early = Notes::default();
    let start = a.node().get_portion(aza::journal::Place { identity: a.identity, app: APP }, 0, &device(&a)).await;
    assert_eq!(start.unwrap().snapshots.len(), 2, "one is kept in reserve");
    early.read(&c).await.unwrap();
    assert_eq!(early.notes.len(), 10);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_parts_that_changed_are_sent_again() {
    let dir = folder("parts");
    let (node, _stop, _) = node_at(&dir.join("node.db"), 0).await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let c = client(&mut a, APP, &[READ, WRITE]).await;
    let j = c.journal().unwrap();
    let mut parts: Vec<Vec<u8>> = (0..4).map(|i| note(&format!("p{i}"), &noise(1 << 20, i))).collect();
    let on_disk = || {
        let dir = dir.join("node.db.chunks").join(aza::node::hex(&a.identity)).join(APP);
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().file_name()).collect();
        names.sort();
        names
    };
    write(&c, "a", b"1").await.unwrap();
    let page = j.sync(&Cursor::START, None).await.unwrap();
    assert_eq!(j.snapshot(&page.cursor, page.base, parts.clone()).await.unwrap(), SnapshotOutcome::Stored);
    let before = on_disk();
    assert_eq!(before.len(), 4);
    let mut now = before.clone();
    for round in 0..3 {
        write(&c, "a", b"2").await.unwrap();
        parts[3] = note("p3", &noise(1 << 20, 100 + round));
        let page = j.sync(&page.cursor, None).await.unwrap();
        assert_eq!(j.snapshot(&page.cursor, page.base, parts.clone()).await.unwrap(), SnapshotOutcome::Stored);
        now = on_disk();
        assert!(before.iter().filter(|n| now.contains(n)).count() >= 3, "three stay as they were");
    }
    assert!(now.len() <= 8);
    let mut fresh = Notes::default();
    fresh.read(&c).await.unwrap();
    assert_eq!(note("p3", &fresh.notes["p3"]), parts[3]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn files_are_stored_apart_read_in_part_and_dropped() {
    let node = aza_tests::node().await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let c = client(&mut a, APP, &[READ, WRITE]).await;
    let j = c.journal().unwrap();
    let dir = folder("files");
    for len in [0, 1, MAX_PART - 1, MAX_PART, MAX_PART + 1, 5 * MAX_PART + 77] {
        let (from, to) = (dir.join("from"), dir.join("to"));
        let data = noise(len, len as u64);
        std::fs::write(&from, &data).unwrap();
        let file = j.put_file(&from).await.unwrap();
        assert_eq!(file.size(), len as u64);
        let file = FileRef::from_bytes(&file.to_bytes()).unwrap();
        j.get_file(&file, &to).await.unwrap();
        assert!(std::fs::read(&to).unwrap() == data);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "nothing else is left behind");
        for (offset, n) in [(0, 10), (len / 2, 100), (MAX_PART - 5, 10), (len.saturating_sub(3), 100), (len + 1, 4)] {
            let want = data.get(offset..(offset + n).min(len).max(offset)).unwrap_or_default();
            assert!(j.read_file(&file, offset as u64, n).await.unwrap() == want, "{len}: {n} from {offset}");
        }
    }
    let data = noise(2 * MAX_PART + 9, 5);
    let before = j.files().await.unwrap().len();
    let file = j.put_bytes(&data).await.unwrap();
    assert_eq!(j.put_bytes(&data).await.unwrap(), file, "the same bytes make the same chunks");
    assert_eq!(j.files().await.unwrap().len(), before + 3);
    // Another client of the app opens it from the reference alone.
    let other = client(&mut a, APP, &[READ]).await;
    assert!(other.journal().unwrap().read_file(&file, 0, data.len()).await.unwrap() == data);
    j.drop_files(std::slice::from_ref(&file)).await.unwrap();
    assert_eq!(j.files().await.unwrap().len(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_chunk_is_never_taken_for_the_file() {
    let dir = folder("damage");
    let (node, _stop, _) = node_at(&dir.join("node.db"), 0).await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let c = client(&mut a, APP, &[READ, WRITE]).await;
    let j = c.journal().unwrap();
    let file = j.put_bytes(&noise(1000, 1)).await.unwrap();
    let at = dir.join("node.db.chunks").join(aza::node::hex(&a.identity)).join(APP);
    let chunk = at.join(aza::node::hex(&file.chunks()[0].name));
    let mut bytes = std::fs::read(&chunk).unwrap();
    bytes[10] ^= 1;
    std::fs::write(&chunk, bytes).unwrap();
    assert!(j.read_file(&file, 0, 1000).await.is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_watch_tells_of_news_and_ends_with_the_right_to_it() {
    let node = aza_tests::node().await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let (phone, mac) = (client(&mut a, APP, &[READ, WRITE]).await, client(&mut a, APP, &[READ, WRITE]).await);
    let other = client(&mut a, "other.example", &[READ, WRITE]).await;
    let m = mac.journal().unwrap();
    let mut cursor = m.sync(&Cursor::START, None).await.unwrap().cursor;
    let mut watch = m.watch(&cursor).await.unwrap();
    let wait = Duration::from_secs(8);
    for _ in 0..3 {
        write(&other, "x", b"not ours").await.unwrap();
        write(&phone, "a", b"news").await.unwrap();
        let head = tokio::time::timeout(wait, watch.next()).await.unwrap().unwrap();
        let page = m.sync(&cursor, None).await.unwrap();
        assert_eq!((page.head, page.entries.len()), (head, 1));
        cursor = page.cursor;
    }
    // One opened late is told of what it missed at once.
    write(&phone, "a", b"missed").await.unwrap();
    let mut late = m.watch(&cursor).await.unwrap();
    assert!(tokio::time::timeout(wait, late.next()).await.unwrap().unwrap() > cursor.seq());
    // Items written through the old API count too.
    let (secret, id) = (a.log().current_secret(), a.identity);
    let item = aza::data::SyncItem::seal(id, APP, "i", 1, secret, &[0; 32], b"x");
    let before = late.next();
    a.node().put_sync(&item, &phone.signer().unwrap()).await.unwrap();
    tokio::time::timeout(wait, before).await.unwrap().unwrap();
    // The account changed: every watch ends, and only who may opens another.
    a.revoke_client(&mac.fingerprint()).await.unwrap();
    let ended = async { while late.next().await.is_ok() {} };
    tokio::time::timeout(wait, ended).await.unwrap();
    assert_eq!(status(m.watch(&cursor).await.err().unwrap()), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn moving_home_takes_journals_snapshots_and_files_along() {
    let (old, new) = (aza_tests::node().await, aza_tests::node().await);
    let mut a = AzaApp::create(&old, "A", 6).await.unwrap();
    let c = client(&mut a, APP, &[READ, WRITE]).await;
    let j = c.journal().unwrap();
    let secret = a.log().current_secret();
    let key = aza::data::app_key(&a.data_secret(&secret).await.unwrap(), APP);
    let item = aza::data::SyncItem::seal(a.identity, APP, "item", 1, secret, &key, b"from before");
    a.node().put_sync(&item, &c.signer().unwrap()).await.unwrap();
    // More than one answer holds, so it moves in portions.
    for i in 0..4u8 {
        write(&c, &format!("big{i}"), &noise(3 << 20, i as u64)).await.unwrap();
    }
    let mut notes = Notes::default();
    notes.read(&c).await.unwrap();
    let page = j.sync(&notes.cursor(), None).await.unwrap();
    let parts = notes.notes.iter().map(|(k, v)| note(k, v)).collect();
    assert_eq!(j.snapshot(&page.cursor, page.base, parts).await.unwrap(), SnapshotOutcome::Stored);
    let file = j.put_bytes(&noise(MAX_PART + 5, 9)).await.unwrap();
    write(&c, "after", b"the snapshot").await.unwrap();
    let before = read(&c).await.unwrap();
    assert_eq!(before.len(), 6);

    // An aza app that doesn't know journals can't leave them behind by accident.
    let path = format!("{old}/aza/v1/export/{}", aza::node::hex(&a.identity));
    assert_eq!(reqwest::get(path).await.unwrap().status().as_u16(), 401);
    a.move_home(&new).await.unwrap();
    // The client goes along, its place in the journal and its count of batches still good.
    let page = j.sync(&notes.cursor(), None).await.unwrap();
    assert_eq!((page.entries.len(), page.last_n, page.rewound), (1, 5, false));
    assert_eq!(read(&c).await.unwrap(), before);
    assert!(j.read_file(&file, 0, 1 << 23).await.unwrap() == noise(MAX_PART + 5, 9));
    write(&c, "new home", b"works").await.unwrap();
    assert_eq!(read(&c).await.unwrap().len(), 7);
    // The old node takes nothing more: who still asks it is sent on.
    let (nc, at) = (NodeClient::new(&old).unwrap(), aza::journal::Place { identity: a.identity, app: APP });
    let batch = aza::journal::Batch::seal(at, c.fingerprint(), 6, [1; 32], 0, secret, &key, b"late");
    let request = aza::journal::SyncRequest { append: Some(batch), ..Default::default() };
    let reply = nc.post_journal(at, &request, &c.signer().unwrap()).await.unwrap();
    assert_eq!(reply.append, Some(aza::journal::Outcome::Moved));
    // And back again, over what the first node still holds.
    a.move_home(&old).await.unwrap();
    assert_eq!(read(&c).await.unwrap().len(), 7);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_data_secret_covers_batches_and_snapshots() {
    let node = aza_tests::node().await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let pairing = Pairing::start(&node, "Mac").await.unwrap();
    let mac = a.approve_pairing(&pairing.qr).await.unwrap();
    let c = client(&mut a, APP, &[READ, WRITE]).await;
    let j = c.journal().unwrap();
    write(&c, "a", b"1").await.unwrap();
    let page = j.sync(&Cursor::START, None).await.unwrap();
    assert_eq!(j.snapshot(&page.cursor, page.base, vec![note("a", b"1")]).await.unwrap(), SnapshotOutcome::Stored);
    write(&c, "b", b"2").await.unwrap();
    let file = j.put_bytes(b"a book").await.unwrap();
    let cursor = j.sync(&page.cursor, None).await.unwrap().cursor;
    a.remove_device(&mac, None, Endorse::None).await.unwrap();
    let at = aza::journal::Place { identity: a.identity, app: APP };
    let all = a.node().get_portion(at, 0, &device(&a)).await.unwrap();
    let current = a.log().current_secret();
    assert!(all.snapshots.iter().all(|s| s.secret == current));
    assert!(all.entries.iter().all(|e| matches!(e, aza::journal::Stored::Batch(_, b) if b.secret == current)));
    // Nothing is sent again, and everything still opens, files too.
    assert!(j.sync(&cursor, None).await.unwrap().entries.is_empty());
    let notes = read(&c).await.unwrap();
    assert_eq!((&notes["a"][..], &notes["b"][..]), (&b"1"[..], &b"2"[..]));
    assert_eq!(j.read_file(&file, 0, 100).await.unwrap(), b"a book");
    // The client, which last wrote under the old secret, notices with the write itself.
    assert!(matches!(write(&c, "c", b"3").await.unwrap(), Appended::Stored { .. }));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_restored_from_an_old_copy_is_noticed_and_nothing_is_lost() {
    let dir = folder("restore");
    let db = dir.join("node.db");
    let (node, stop, port) = node_at(&db, 0).await;
    let mut a = AzaApp::create(&node, "A", 6).await.unwrap();
    let (phone, mac) = (client(&mut a, APP, &[READ, WRITE]).await, client(&mut a, APP, &[READ, WRITE]).await);
    write(&phone, "kept", b"1").await.unwrap();
    // The database as it is now, and then more.
    let copy = |from: &str, to: &str| {
        for end in ["", "-wal"] {
            let _ = std::fs::remove_file(dir.join(format!("{to}{end}")));
            let _ = std::fs::copy(dir.join(format!("{from}{end}")), dir.join(format!("{to}{end}")));
        }
    };
    copy("node.db", "backup.db");
    write(&phone, "lost", b"2").await.unwrap();
    let mut reader = Notes::default();
    reader.read(&mac).await.unwrap();
    assert_eq!(reader.notes.len(), 2);
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(256)).await;
    let _ = std::fs::remove_file(dir.join("node.db-shm"));
    copy("backup.db", "node.db");
    let (_, _stop, _) = node_at(&db, port).await;

    // The Mac was past what the node holds now, so it starts over, and is told why.
    let m = mac.journal().unwrap();
    let page = m.sync(&reader.cursor(), None).await.unwrap();
    assert!(page.rewound);
    // The phone's next batch shows that one is missing.
    let p = phone.journal().unwrap();
    let next = note("next", b"3");
    let page = p.sync(&Cursor::START, Some(Append { n: 3, time: p.now(), data: &next })).await.unwrap();
    assert_eq!(page.append, Some(Appended::Rewound { last: 1 }));
    // Told so, it sends what is missing, and everyone reads from the start, even whoever's place
    // the new batches would have hidden.
    let lost = note("lost", b"2");
    for (n, data) in [(2, &lost), (3, &next)] {
        let page = p.sync(&page.cursor, Some(Append { n, time: p.now(), data })).await.unwrap();
        assert!(matches!(page.append, Some(Appended::Stored { .. })));
    }
    let page = m.sync(&reader.cursor(), None).await.unwrap();
    assert!(page.rewound && page.entries.len() == 3);
    std::fs::remove_dir_all(dir).unwrap();
}

/// The migration: a database the released node made, with data the released client wrote, opened
/// by this node and read by this client.
#[tokio::test(flavor = "multi_thread")]
async fn data_from_the_released_node_and_client_carries_over() {
    let dir = folder("migrate");
    let db = dir.join("node.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let mut config = aza_node_old::Config::new(&url);
    config.db = Some(db.to_str().unwrap().into());
    let old_node = tokio::spawn(aza_node_old::serve(config, listener));

    let mut old_app = aza_old::aza_app::AzaApp::create(&url, "iPhone", 6).await.unwrap();
    old_app.set_name("mira").await.unwrap();
    let old_client = |name: &'static str| {
        let scopes = [aza_old::certificate::READ, aza_old::certificate::WRITE];
        aza_old::client::Client::new(name, &scopes, &format!("https://{name}/aza")).unwrap()
    };
    let mut clients = Vec::new();
    for name in ["timeline.example", "read.example"] {
        let (mut c, req) = old_client(name);
        c.receive_certificate_url(&old_app.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
        for i in 0..24u64 {
            c.write(&format!("fixes/2026-{i:02}"), 1, &noise(12_000, i)).await.unwrap();
        }
        c.write("fixes/2026-03", 2, b"edited").await.unwrap();
        c.write("empty", 1, b"").await.unwrap();
        clients.push(c);
    }
    let mut wanted = Vec::new();
    for c in &mut clients {
        wanted.push(c.read_all().await.unwrap());
    }
    // Everything they save, as the apps' keychains hold it.
    let key = aza_old::saved::StorageKey::generate();
    let saved: Vec<Vec<u8>> = clients.iter().map(|c| c.seal(&key)).collect();
    let saved_app = old_app.seal(&key);
    old_node.abort();
    tokio::time::sleep(Duration::from_millis(256)).await;

    let (_, stop, _) = node_at(&db, port).await;
    let key = aza::saved::StorageKey::from_bytes(key.bytes()).unwrap();
    let mut app = AzaApp::open(&saved_app, &key).unwrap();
    assert_eq!(app.profile().await.unwrap().unwrap().name(), Some("mira"));
    assert_eq!(app.approvals().await.unwrap().len(), 2);
    for (saved, wanted) in saved.iter().zip(&wanted) {
        // Nobody signs in again.
        let c = Client::open(saved, &key).unwrap();
        let j = c.journal().unwrap();
        let page = j.sync(&Cursor::START, None).await.unwrap();
        assert!(!page.more && page.entries.len() == wanted.len() && page.last_n == 0);
        for w in wanted {
            let is = |e: &&Entry| matches!(e, Entry::Item { name, .. } if *name == w.name);
            let Some(Entry::Item { version, data, .. }) = page.entries.iter().find(is) else { panic!("{}", w.name) };
            assert!(*version == w.version && *data == w.data, "{}", w.name);
        }
        assert!(Stamp::of_item(2) > Stamp::of_item(1));
        // Imported, then covered by a snapshot: the next device doesn't see items at all.
        let mut notes = Notes::default();
        notes.apply(page.clone());
        let parts: Vec<Vec<u8>> = notes.notes.iter().map(|(k, v)| note(k, v)).collect();
        assert_eq!(j.snapshot(&page.cursor, page.base, parts).await.unwrap(), SnapshotOutcome::Stored);
        let page = j.sync(&Cursor::START, None).await.unwrap();
        assert!(page.snapshot.is_some() && page.entries.is_empty());
        write(&c, "new", b"in the journal").await.unwrap();
    }

    // The released client goes on, on the same data, and what it writes shows in the journal.
    let mut timeline = clients.remove(0);
    let again = timeline.read_all().await.unwrap();
    assert_eq!(again, wanted[0]);
    timeline.write("fixes/2026-03", 3, b"by the old version").await.unwrap();
    let c = Client::open(&saved[0], &key).unwrap();
    let page = c.journal().unwrap().sync(&Cursor::START, None).await.unwrap();
    let old = |e: &Entry| matches!(e, Entry::Item { version: 3, data, .. } if data == b"by the old version");
    assert!(page.entries.iter().any(old));

    // Back to the released node on the same database, and forward again: nothing is lost.
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(256)).await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let mut config = aza_node_old::Config::new(&url);
    config.db = Some(db.to_str().unwrap().into());
    let old_node = tokio::spawn(aza_node_old::serve(config, listener));
    timeline.write("fixes/2026-03", 4, b"while rolled back").await.unwrap();
    assert_eq!(timeline.read_all().await.unwrap().len(), again.len());
    old_node.abort();
    tokio::time::sleep(Duration::from_millis(256)).await;
    let (_, _stop, _) = node_at(&db, port).await;
    let mut notes = Notes::default();
    notes.read(&c).await.unwrap();
    assert_eq!(notes.notes["fixes/2026-03"], b"while rolled back");
    assert_eq!(notes.notes["new"], b"in the journal");
    // What the account holds is counted as it is, whichever node wrote it.
    let count = rusqlite_usage(&db);
    assert_eq!(count.0, count.1);
    std::fs::remove_dir_all(dir).unwrap();
}

/// The usage the node keeps, and the same worked out from what is stored.
fn rusqlite_usage(db: &std::path::Path) -> (i64, i64) {
    let c = rusqlite::Connection::open(db).unwrap();
    let tables = ["sync", "certificates", "envelopes", "records", "registrations", "keypackages", "profiles", "blobs"];
    let mut sum = 0;
    for t in tables.iter().chain(&["batches", "snapshots"]) {
        let one = |r: &rusqlite::Row| r.get::<_, i64>(0);
        sum += c.query_row(&format!("SELECT COALESCE(SUM(LENGTH(data)), 0) FROM {t}"), [], one).unwrap();
    }
    (c.query_row("SELECT SUM(data) FROM usage", [], |r| r.get(0)).unwrap(), sum)
}

#[test]
fn a_file_reference_is_checked_when_read() {
    assert!(FileRef::from_bytes(b"junk").is_err());
    let short = Value::map([("size", (MAX_PART as u64 + 1).into()), ("chunks", vec![0u8; 64].into())]);
    assert!(FileRef::from_bytes(&short.to_bytes()).is_err());
    assert!(Cursor::from_bytes(&[0; 23]).is_err());
}
