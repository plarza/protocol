//! Replacing the released node by this one on the same database, and going back: accounts made by
//! the released aza app and clients keep everything and go on, whichever node runs. With
//! `KEEP_DB=<file>` the database they made is left there, for `scripts/rehearse-move.sh`.
use aza::client::Client;
use aza::journal::{Append, Appended, Cursor};
use aza_old::aza_app::AzaApp;
use aza_old::certificate::{PUBLISH, READ, RECEIVE, WRITE};
use aza_old::client::{self as old_client, Client as OldClient};
use aza_tests::{note, read, write};
use std::path::{Path, PathBuf};
use std::time::Duration;

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One node at a time on one database and one address.
struct Place {
    db: PathBuf,
    port: u16,
    running: Option<Box<dyn FnOnce()>>,
}

impl Place {
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    async fn free(&mut self) -> tokio::net::TcpListener {
        if let Some(stop) = self.running.take() {
            stop();
            tokio::time::sleep(Duration::from_millis(512)).await;
        }
        loop {
            match tokio::net::TcpListener::bind(("127.0.0.1", self.port)).await {
                Ok(l) => {
                    self.port = l.local_addr().unwrap().port();
                    return l;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(32)).await,
            }
        }
    }

    async fn released(&mut self) {
        let listener = self.free().await;
        let mut config = aza_node_old::Config::new(&self.url());
        config.db = Some(self.db.to_str().unwrap().into());
        let task = tokio::spawn(aza_node_old::serve(config, listener));
        self.running = Some(Box::new(move || task.abort()));
    }

    async fn this(&mut self) {
        let listener = self.free().await;
        let mut config = aza_node::Config::new(&self.url());
        config.db = Some(self.db.to_str().unwrap().into());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(aza_node::serve_until(config, listener, async { drop(stopped.await) }));
        self.running = Some(Box::new(move || {
            let _ = stop.send(());
        }));
    }
}

/// Someone with everything an account can have, from the released app and clients.
struct Person {
    name: &'static str,
    phone: AzaApp,
    notes: OldClient,
    sauron: OldClient,
    posts: OldClient,
    chat: OldClient,
    tag: [u8; 32],
    /// Whom others send to.
    to: aza_old::certificate::Certificate,
}

const CHAT: &str = "chat.example";

impl Person {
    async fn new(url: &str, name: &'static str) -> Person {
        let mut phone = AzaApp::create(url, "iPhone", 6).await.unwrap();
        phone.set_name(name).await.unwrap();
        phone.set_picture(&[7; 20_000], "image/webp").await.unwrap();
        let mut signed = Vec::new();
        for (app, scopes) in [
            ("notes.example", &[READ, WRITE][..]),
            ("sauron.example", &[READ, WRITE]),
            ("posts.example", &[PUBLISH]),
            (CHAT, &[RECEIVE]),
            ("gone.example", &[READ, WRITE]),
        ] {
            let (mut c, req) = OldClient::new(app, scopes, &format!("https://{app}/aza")).unwrap();
            c.receive_certificate_url(&phone.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
            signed.push(c);
        }
        let [mut notes, mut sauron, mut posts, mut chat, gone] = <[OldClient; 5]>::try_from(signed).ok().unwrap();
        for i in 0..64 {
            notes.write(&format!("n{i}"), 1, format!("{name} {i}").as_bytes()).await.unwrap();
        }
        sauron.write("orders", 1, b"none").await.unwrap();
        // A client revoked, a device signed out, and all data under a new secret.
        phone.revoke_client(&gone.fingerprint()).await.unwrap();
        let pairing = aza_old::aza_app::Pairing::start(url, "Mac").await.unwrap();
        let mac = phone.approve_pairing(&pairing.qr).await.unwrap();
        phone.sign_out(&mac, aza_old::aza_app::Endorse::None).await.unwrap();
        phone.replace_data_secret().await.unwrap();
        posts.publish("posts/1", Some("hello".into())).await.unwrap();
        chat.register().await.unwrap();
        let packages: Vec<_> = (0..3u8).map(|i| (vec![i; 32], vec![i; 300])).collect();
        chat.publish_key_packages(&packages).await.unwrap();
        let tag = aza_old::data::contact_tag(&phone.contact_secret().await.unwrap().secret, CHAT);
        let first = old_client::fetch_key_packages(url, &phone.identity, CHAT, &tag).await.unwrap().remove(0);
        let to = first.credential.certificate;
        old_client::send_message(url, &phone.identity, &tag, &to, b"waiting").await.unwrap();
        Person { name, phone, notes, sauron, posts, chat, tag, to }
    }

    /// Everything the released app and clients do, on whichever node runs; `round` counts from 1.
    async fn uses_everything(&mut self, url: &str, round: u64, journal: bool) {
        self.phone.upkeep().await.unwrap();
        assert_eq!(self.phone.profile().await.unwrap().unwrap().name(), Some(self.name));
        assert_eq!(self.phone.approvals().await.unwrap().len(), 4);
        assert_eq!(self.phone.log().current_ordinary_devices().len(), 1);
        let notes = self.notes.read_all().await.unwrap();
        assert_eq!(notes.len(), 64);
        assert!(notes.iter().all(|n| n.data.starts_with(self.name.as_bytes())));
        // An app with a journal is updated: its older version reads on, and keeps its edits.
        let version = notes.iter().find(|n| n.name == "n1").unwrap().version;
        let edit = self.notes.write("n1", version + 1, format!("{} again", self.name).as_bytes()).await;
        assert_eq!(edit.is_err(), journal, "{edit:?}");
        // One without goes on as ever.
        let orders = self.sauron.read_all().await.unwrap().remove(0);
        self.sauron.write("orders", orders.version + 1, format!("buy {round}").as_bytes()).await.unwrap();
        self.posts.publish("posts/1", Some(format!("round {round}").as_str().into())).await.unwrap();
        assert_eq!(self.posts.records().await.unwrap().len() as u64, round + 1);
        old_client::send_message(url, &self.phone.identity, &self.tag, &self.to, b"hi").await.unwrap();
        let inbox = self.chat.inbox().await.unwrap();
        assert_eq!(inbox.len() as u64, round + 1);
        assert_eq!(inbox[0].plaintext, b"waiting");
        self.phone.set_name(self.name).await.unwrap();
    }
}

/// The rows of a table, as text.
fn rows(db: &Path, table: &str) -> Vec<String> {
    let db = rusqlite::Connection::open(db).unwrap();
    let mut all = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
    let n = all.column_count();
    let row = |r: &rusqlite::Row| (0..n).map(|i| r.get(i)).collect::<rusqlite::Result<Vec<rusqlite::types::Value>>>();
    let mut rows: Vec<String> = all.query_map([], row).unwrap().map(|r| format!("{:?}", r.unwrap())).collect();
    rows.sort();
    rows
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_is_replaced_and_put_back_and_everyone_goes_on() {
    let dir = Folder(std::env::temp_dir().join(format!("aza-move-over-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let mut place = Place { db: dir.0.join("node.db"), port: 0, running: None };
    place.released().await;
    let url = place.url();
    let mut people = vec![Person::new(&url, "mira").await, Person::new(&url, "tom").await];
    if let Ok(keep) = std::env::var("KEEP_DB") {
        let _ = std::fs::remove_file(&keep);
        rusqlite::Connection::open(&place.db).unwrap().execute("VACUUM INTO ?1", [keep]).unwrap();
    }

    // Opening it changes nothing that was there.
    let tables = ["changes", "sync", "certificates", "envelopes", "records", "inbox", "profiles", "blobs", "tags"];
    let before = tables.map(|t| rows(&place.db, t));
    place.this().await;
    tokio::time::sleep(Duration::from_millis(512)).await;
    assert!(before == tables.map(|t| rows(&place.db, t)));
    for p in &mut people {
        p.uses_everything(&url, 1, false).await;
    }

    // The notes app is updated: what it had saved opens, nobody signs in again, and its data moves
    // to a journal with a snapshot and a file.
    let key = aza_old::saved::StorageKey::generate();
    let new_key = aza::saved::StorageKey::from_bytes(key.bytes()).unwrap();
    let mut updated = Vec::new();
    for p in &people {
        let c = Client::open(&p.notes.seal(&key), &new_key).unwrap();
        let old = read(&c).await.unwrap();
        assert_eq!(old.len(), 64);
        assert_eq!(old["n1"], format!("{} again", p.name).as_bytes());
        let j = c.journal().unwrap();
        let page = j.sync(&Cursor::START, None).await.unwrap();
        let parts = old.iter().map(|(name, data)| note(name, data)).collect();
        j.snapshot(&page.cursor, page.base, parts).await.unwrap();
        let file = j.put_bytes(&vec![p.name.as_bytes()[0]; 5 << 20]).await.unwrap();
        write(&c, "in the journal", p.name.as_bytes()).await.unwrap();
        updated.push((c, file));
    }
    for p in &mut people {
        p.uses_everything(&url, 2, true).await;
    }

    // A copy of all of it is whole, and says so when a chunk is gone.
    let copy = dir.0.join("copy.db");
    rusqlite::Connection::open(&place.db).unwrap().execute("VACUUM INTO ?1", [copy.to_str().unwrap()]).unwrap();
    let (from, to) = (dir.0.join("node.db.chunks"), dir.0.join("copy.db.chunks"));
    assert!(std::process::Command::new("cp").arg("-R").args([&from, &to]).status().unwrap().success());
    let found = aza_node::check(copy.to_str().unwrap()).unwrap();
    assert!(found.is_whole() && found.homes == 0, "{found}");
    assert_eq!((found.accounts, found.snapshots, found.batches, found.chunks), (2, 2, 2, 4));
    std::fs::remove_dir_all(&to).unwrap();
    assert_eq!(aza_node::check(copy.to_str().unwrap()).unwrap().lost, 4);

    // Back to the released node: all it knows goes on, and the updated app keeps what it wrote.
    place.released().await;
    for p in &mut people {
        p.uses_everything(&url, 3, true).await;
    }
    let (first, _) = &updated[0];
    assert!(write(first, "meanwhile", b"kept on the phone").await.is_err());

    // And forward again: nothing of either time is lost, and the updated app sends what it kept.
    place.this().await;
    for (p, (c, file)) in people.iter_mut().zip(&updated) {
        p.uses_everything(&url, 4, true).await;
        let (notes, j) = (read(c).await.unwrap(), c.journal().unwrap());
        assert_eq!((notes.len(), notes["in the journal"].as_slice()), (65, p.name.as_bytes()));
        assert!(j.read_file(file, 0, 8 << 20).await.unwrap() == vec![p.name.as_bytes()[0]; 5 << 20]);
        let data = note("meanwhile", b"kept on the phone");
        let page = j.sync(&Cursor::START, Some(Append { n: 2, time: j.now(), data: &data })).await.unwrap();
        assert!(matches!(page.append, Some(Appended::Stored { .. })) && !page.rewound);
        assert_eq!(read(c).await.unwrap().len(), 66);
    }
}
