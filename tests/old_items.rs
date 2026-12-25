//! Reading an app's old items beside the app in use, on the released node, without writing. Names
//! more nodes to test, programs of other versions, in `OLD_NODES`, separated by commas.
use aza::certificate::{READ, SIGN_IN};
use aza::client::{Client, OldItem};
use aza::node::hex;
use aza_old::aza_app::AzaApp;
use aza_old::certificate::{READ as OLD_READ, WRITE as OLD_WRITE};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const APP: &str = "coach.example";
type Asked = Arc<Mutex<Vec<String>>>;

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Program(Option<std::process::Child>);

impl Drop for Program {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The released node, or the program at `path`, behind something that notes what it is asked.
async fn node(path: Option<&str>, db: &Path, asked: Asked) -> (String, Program) {
    let (front, back) = (free().await, free().await);
    let url = format!("http://{}", front.local_addr().unwrap());
    let to = format!("http://{}", back.local_addr().unwrap());
    let program = match path {
        None => {
            let mut config = aza_node_old::Config::new(&url);
            config.db = Some(db.to_str().unwrap().into());
            tokio::spawn(aza_node_old::serve(config, back));
            Program(None)
        }
        Some(path) => {
            let host = back.local_addr().unwrap().to_string();
            drop(back);
            let mut c = std::process::Command::new(path);
            let child = c.args(["--url", &url, "--listen", &host, "--db"]).arg(db).spawn().unwrap();
            while tokio::net::TcpStream::connect(&host).await.is_err() {
                tokio::time::sleep(Duration::from_millis(32)).await;
            }
            Program(Some(child))
        }
    };
    let pass = move |request: axum::extract::Request| {
        let (to, asked) = (to.clone(), asked.clone());
        async move {
            let (parts, body) = request.into_parts();
            let path = parts.uri.path_and_query().unwrap().to_string();
            asked.lock().unwrap().push(format!("{} {}", parts.method, path.split('/').nth(3).unwrap_or("")));
            let body = axum::body::to_bytes(body, 1 << 25).await.unwrap();
            let mut ask = reqwest::Client::new().request(parts.method, format!("{to}{path}")).body(body);
            for (k, v) in parts.headers.iter().filter(|(k, _)| k.as_str().starts_with("aza-")) {
                ask = ask.header(k, v);
            }
            let got = ask.send().await.unwrap();
            (got.status(), got.bytes().await.unwrap().to_vec())
        }
    };
    tokio::spawn(async move { axum::serve(front, axum::Router::new().fallback(pass)).await });
    (url, program)
}

async fn free() -> tokio::net::TcpListener {
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()
}

/// Every row of every table, but for the nonces of requests.
fn rows(db: &Path) -> BTreeMap<String, Vec<String>> {
    let db = rusqlite::Connection::open(db).unwrap();
    let mut tables =
        db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").unwrap();
    let tables: Vec<String> = tables.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    let all = tables.into_iter().filter(|t| t != "nonces").map(|t| {
        let mut rows = db.prepare(&format!("SELECT * FROM {t}")).unwrap();
        let n = rows.column_count();
        let row =
            |r: &rusqlite::Row| (0..n).map(|i| r.get::<_, rusqlite::types::Value>(i)).collect::<Result<Vec<_>, _>>();
        let mut rows: Vec<String> = rows.query_map([], row).unwrap().map(|r| format!("{:?}", r.unwrap())).collect();
        rows.sort();
        (t, rows)
    });
    all.collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn old_items_are_read_beside_the_app_in_use_and_nothing_is_written() {
    let more = std::env::var("OLD_NODES").unwrap_or_default();
    let more = more.split(',').filter(|p| !p.is_empty()).map(Some);
    for path in std::iter::once(None).chain(more) {
        eprintln!("on {}", path.unwrap_or("the released node"));
        beside(path).await;
    }
}

async fn beside(path: Option<&str>) {
    let dir = Folder(std::env::temp_dir().join(format!("aza-old-items-{}", hex(&aza::crypto::random::<8>()))));
    std::fs::create_dir_all(&dir.0).unwrap();
    let (db, asked) = (dir.0.join("node.db"), Asked::default());
    let (url, _program) = node(path, &db, asked.clone()).await;
    // The account as it is today: released app, released client, a replaced data secret.
    let mut aza = AzaApp::create(&url, "iPhone", 6).await.unwrap();
    let back = format!("https://{APP}/aza");
    let (mut coach, req) = aza_old::client::Client::new(APP, &[OLD_READ, OLD_WRITE], &back).unwrap();
    coach.receive_certificate_url(&aza.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
    for i in 0..40 {
        coach.write(&format!("workouts/{i}"), 1, format!("squats {i}").as_bytes()).await.unwrap();
    }
    aza.replace_data_secret().await.unwrap();
    coach.write("workouts/0", 3, b"squats, again").await.unwrap();
    coach.write("empty", 1, b"").await.unwrap();
    // Two nobody can read: one under a secret that never was, one damaged on the disk.
    let id = aza.identity;
    let me = aza_old::node::Signer { identity: id, by: aza.device().id, key: aza.device().key.clone() };
    let secret = aza.log().current_secret();
    let odd = aza_old::data::SyncItem::seal(id, APP, "odd", 1, secret, &[1; 32], b"another key");
    aza.node().put_sync(&odd, &me).await.unwrap();
    aza.node()
        .put_sync(&aza_old::data::SyncItem::seal(id, APP, "broken", 1, secret, &[1; 32], b"x"), &me)
        .await
        .unwrap();
    let broken = aza::Value::map([("name", "broken".into()), ("version", 1u64.into())]).to_bytes();
    let disk = rusqlite::Connection::open(&db).unwrap();
    disk.busy_timeout(Duration::from_secs(8)).unwrap();
    assert_eq!(disk.execute("UPDATE sync SET data = ?1 WHERE name = 'broken'", [broken]).unwrap(), 1);
    drop(disk);

    // The trial signs in, to read only. What that leaves on the node.
    let before = rows(&db);
    let (mut trial, req) = Client::with_label(APP, &[SIGN_IN, READ], &back, Some("Coach trial")).unwrap();
    trial.receive_certificate_url(&aza.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
    let after = rows(&db);
    let changed: Vec<&str> = after.iter().filter(|(t, r)| before[*t] != **r).map(|(t, _)| t.as_str()).collect();
    assert_eq!(changed, ["certificates", "counters", "envelopes", "sync"]);
    let items = |all: &BTreeMap<String, Vec<String>>| {
        all["sync"].iter().filter(|r| r.contains(APP)).cloned().collect::<Vec<_>>()
    };
    assert_eq!(items(&before), items(&after), "the app's own data is as it was");
    assert_eq!(before["changes"], after["changes"], "no change to the account");

    // It reads, twice, and asks for nothing else.
    asked.lock().unwrap().clear();
    let old = trial.old_items().await.unwrap();
    assert_eq!(trial.old_items().await.unwrap(), old);
    let asked: Vec<String> = std::mem::take(&mut *asked.lock().unwrap());
    assert!(asked.iter().all(|a| ["GET log", "GET envelopes", "GET sync"].contains(&a.as_str())), "{asked:?}");
    assert_eq!(rows(&db), after, "reading leaves nothing behind");
    assert_eq!(old.items.len(), 41);
    let find = |name: &str| old.items.iter().find(|i| i.name == name).cloned();
    let again = OldItem { name: "workouts/0".into(), version: 3, data: b"squats, again".into() };
    assert_eq!(find("workouts/0"), Some(again));
    assert_eq!(find("workouts/7").unwrap().data, b"squats 7");
    assert_eq!(find("empty").unwrap().data, b"");
    let mut unreadable: Vec<_> = old.unreadable.iter().map(|(name, _)| name.as_deref()).collect();
    unreadable.sort();
    assert_eq!(unreadable, [Some("broken"), Some("odd")]);

    // Nor could it write if it tried: the node refuses it.
    let trial_signer = trial.signer().unwrap();
    let nc = aza::node::NodeClient::new(&url).unwrap();
    let item = aza::data::SyncItem::seal(id, APP, "workouts/1", 9, secret, &[0; 32], b"no");
    assert!(matches!(nc.put_sync(&item, &trial_signer).await, Err(aza::Error::Node { status: 403, .. })));
    // A node of today knows no journals.
    let write = aza::journal::Append { n: 1, time: 0, data: b"no" };
    assert!(trial.journal().unwrap().sync(&aza::journal::Cursor::START, Some(write)).await.is_err());
    assert_eq!(rows(&db), after);

    // The app in use goes on.
    coach.write("workouts/1", 3, b"later").await.unwrap();
    assert_eq!(aza.approvals().await.unwrap().len(), 2);
    assert_eq!(trial.old_items().await.unwrap().items.iter().find(|i| i.name == "workouts/1").unwrap().data, b"later");
    // Taking it back: the trial is out, the app in use isn't.
    aza.revoke_client(&trial.fingerprint()).await.unwrap();
    assert!(trial.old_items().await.is_err());
    assert_eq!(aza.approvals().await.unwrap().len(), 1);
    coach.write("workouts/1", 4, b"after").await.unwrap();
}
