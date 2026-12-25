//! The node's peak memory, in a process of its own as it runs in production, where 1 GiB is the
//! most it gets: floods of requests nobody signed, and of an account's own largest ones.
#![cfg(target_os = "linux")]
use aza::aza_app::AzaApp;
use aza::certificate::{READ, WRITE};
use aza::client::Client;
use aza::data::SyncItem;
use aza::node::{Auth, hex};
use std::process::{Child, Command};

const LIMIT_MIB: u64 = 1024;

struct Node(Child, String, std::path::PathBuf);

impl Node {
    fn start() -> Node {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");
        let dir = std::env::temp_dir().join(format!("aza-memory-{port}"));
        std::fs::create_dir_all(&dir).unwrap();
        let (db, port_text) = (dir.join("node.db"), port.to_string());
        // To see how another node does, name its program.
        let bin = std::env::var("AZA_NODE").unwrap_or(env!("CARGO_BIN_EXE_aza-node").into());
        let mut c = Command::new(bin);
        c.args(["--url", &url, "--listen", &format!("127.0.0.1:{port_text}"), "--db"]).arg(db);
        c.env("MALLOC_ARENA_MAX", "2"); // As its unit does.
        let node = Node(c.spawn().unwrap(), url, dir);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            std::thread::sleep(std::time::Duration::from_millis(16));
        }
        node
    }

    fn peak_mib(&self) -> u64 {
        let s = std::fs::read_to_string(format!("/proc/{}/status", self.0.id())).unwrap();
        let line = s.lines().find_map(|l| l.strip_prefix("VmHWM:")).unwrap();
        line.trim().trim_end_matches(" kB").parse::<u64>().unwrap() / 1024
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.2);
    }
}

/// CBOR that takes the most memory for its size: an array of one-byte numbers.
fn heavy(len: usize) -> Vec<u8> {
    let mut b = vec![0x9a];
    b.extend(((len - 5) as u32).to_be_bytes());
    b.resize(len, 0);
    b
}

fn method(path: &str) -> reqwest::Method {
    if path.starts_with("sync") { reqwest::Method::PUT } else { reqwest::Method::POST }
}

async fn flood(n: usize, ask: impl Fn(usize) -> reqwest::RequestBuilder) -> Vec<u16> {
    let all: Vec<_> = (0..n).map(|i| tokio::spawn(ask(i).send())).collect();
    let mut got = Vec::new();
    for t in all {
        // Refused before its body was read, a connection may just close.
        if let Ok(r) = t.await.unwrap() {
            got.push(r.status().as_u16());
            let _ = r.bytes().await;
        }
    }
    got
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes: cargo test --release -p aza-node -- --ignored --nocapture"]
async fn strangers_cannot_make_the_node_take_much_memory() {
    let node = Node::start();
    let app = AzaApp::create(&node.1, "A", 6).await.unwrap();
    let (http, body, id) = (reqwest::Client::new(), heavy(16 << 20), hex(&app.identity));
    let started = node.peak_mib();
    // Of another node only the peak is of interest.
    let other = std::env::var("AZA_NODE").is_ok();
    let someone = "00".repeat(32);
    for path in [
        format!("log/{someone}"),
        format!("log/{id}"),
        format!("sync/{id}/a.example/x"),
        format!("import/{id}"),
        format!("certificates/{id}"),
        format!("envelopes/{id}"),
        format!("inbox/{id}/requests"),
        "pairing".into(),
    ] {
        let got =
            flood(32, |_| http.request(method(&path), format!("{}/aza/v1/{path}", node.1)).body(body.clone())).await;
        assert!(other || got.iter().all(|s| *s >= 400), "{path}: {got:?}");
    }
    let peak = node.peak_mib();
    eprintln!("peak: {started} MiB with one account, {peak} MiB after the floods");
    assert!(other || peak < LIMIT_MIB / 2, "{peak} MiB");
}

/// An account is cheap to make, so its owner is hardly less of a stranger.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes: cargo test --release -p aza-node -- --ignored --nocapture"]
async fn an_account_cannot_either() {
    let node = Node::start();
    let mut app = AzaApp::create(&node.1, "A", 6).await.unwrap();
    let name = "big.example";
    let (mut c, req) = Client::new(name, &[READ, WRITE], "https://big.example/aza").unwrap();
    c.receive_certificate_url(&app.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
    let me = c.signer().unwrap();
    let secret = app.log().current_secret();
    for i in 0..8 {
        let item = SyncItem::seal(app.identity, name, &format!("i{i}"), 1, secret, &[0; 32], &vec![i; 11 << 20]);
        app.node().put_sync(&item, &me).await.unwrap();
    }
    let http = reqwest::Client::new();
    let host = node.1.strip_prefix("http://").unwrap();
    let id = hex(&app.identity);
    // Everything it has, many times at once.
    let path = format!("/aza/v1/sync/{id}/{name}?since=0");
    let whole =
        |_| http.get(format!("{}{path}", node.1)).header("aza-auth", Auth::header(&me, host, "GET", &path, b""));
    assert!(flood(16, whole).await.contains(&200));
    let one = node.peak_mib();
    // What an account stored for anyone to read, asked for by strangers who don't take the answer.
    let blob = vec![7u8; 15 << 20];
    let signer = aza::node::Signer { identity: app.identity, by: app.device().id, key: app.device().key.clone() };
    app.node().put_blob(&app.identity, &blob, &signer).await.expect_err("the account is full");
    let mut other_app = AzaApp::create(&node.1, "B", 6).await.unwrap();
    let hash = {
        let signer = aza::node::Signer {
            identity: other_app.identity,
            by: other_app.device().id,
            key: other_app.device().key.clone(),
        };
        other_app.node().put_blob(&other_app.identity, &blob, &signer).await.unwrap()
    };
    let url = format!("{}/aza/v1/blobs/{}/{}", node.1, hex(&other_app.identity), hex(&hash));
    let mut unread = Vec::new();
    for _ in 0..64 {
        let http = reqwest::Client::new();
        let url = url.clone();
        unread.push(tokio::spawn(async move { http.get(url).send().await }));
    }
    let mut held = Vec::new();
    for u in unread {
        held.extend(u.await.unwrap());
    }
    let two = node.peak_mib();
    drop(held);
    // One huge change, which is refused, and then a log of 80 MB, which only its master signs.
    let mut prev = other_app.log().heads();
    let master = other_app.log().master().unwrap().id;
    let file = other_app.backup_master("pw").unwrap();
    let keys = aza::backup::open(&file, "pw").unwrap();
    let log = format!("{}/aza/v1/log/{}", node.1, hex(&other_app.identity));
    let (key, enc) = (aza::crypto::SigningKey::generate(), aza::crypto::EncKey::generate());
    let mut sign = |i: usize, label: usize| {
        let change = aza::change::Unsigned {
            identity: Some(other_app.identity),
            prev: prev.clone(),
            time: i as u64,
            by: Some(master),
            body: aza::change::Body::AddDevice {
                key: key.public().to_vec(),
                enc: enc.public().to_vec(),
                label: "x".repeat(label),
            },
        }
        .sign(&keys.key);
        if label < 1 << 20 {
            prev = vec![change.hash()];
        }
        change
    };
    let mut got = Vec::new();
    let sizes = std::iter::once((1, 15 << 20)).chain(std::iter::repeat_n((1000, 9_300), 5));
    for (n, label) in sizes {
        let batch = (0..n).map(|i| sign(i, label).to_value().clone()).collect();
        let start = std::time::Instant::now();
        let r = http.post(&log).body(aza::Value::Array(batch).to_bytes()).send().await.unwrap();
        got.push(r.status().as_u16());
        eprintln!("the log took {n} changes: {} in {:?}", got[got.len() - 1], start.elapsed());
    }
    let refused = got[0] == 413 && got[1..].iter().all(|s| *s == 200);
    other_app.forget_master();
    for what in [&log, &format!("{}/aza/v1/profile/{id}", node.1)] {
        for _ in 0..3 {
            let start = std::time::Instant::now();
            let r = http.get(what).send().await.unwrap();
            let (status, bytes) = (r.status(), r.bytes().await.unwrap().len());
            eprintln!("one answer of {bytes} bytes: {status} in {:?}", start.elapsed());
        }
    }
    let start = std::time::Instant::now();
    assert!(flood(32, |_| http.get(&log)).await.contains(&200));
    eprintln!("small: the flood of large answers took {:?}", start.elapsed());
    // Whoever doesn't take an answer keeps nobody else from theirs.
    let small = format!("{}/aza/v1/profile/{id}", node.1);
    let held = reqwest::get(&log).await.unwrap();
    let start = std::time::Instant::now();
    let more: Vec<_> = (0..8).map(|_| tokio::spawn(http.get(&log).send())).collect();
    assert!(flood(8, |_| http.get(&small)).await.iter().all(|s| *s == 200));
    eprintln!("small answers beside unread ones took {:?}", start.elapsed());
    drop((held, more));
    eprintln!("peak: {one} MiB after whole accounts, {two} after unread answers");
    assert!(std::env::var("AZA_NODE").is_ok() || refused, "{got:?}");
    let peak = node.peak_mib();
    eprintln!("peak: {peak} MiB after an account's own floods");
    assert!(std::env::var("AZA_NODE").is_ok() || peak < LIMIT_MIB, "{peak} MiB");
}
