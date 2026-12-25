//! The node's peak memory, in a process of its own as it runs in production, where 1 GiB is the
//! most it gets: floods of requests nobody signed, and of an account's own largest ones.
#![cfg(target_os = "linux")]
use aza::aza_app::AzaApp;
use aza::certificate::{READ, WRITE};
use aza::client::Client;
use aza::data::SyncItem;
use aza::node::{Auth, BODY_HEADER, hex};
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
        // To see how the last released node does, name the benchmark's program, which has it.
        let mut c = match std::env::var("AZA_BENCH") {
            Ok(bench) => {
                let mut c = Command::new(bench);
                c.args(["node", "old", &url, &port_text]).arg(db);
                c
            }
            Err(_) => {
                let mut c = Command::new(env!("CARGO_BIN_EXE_aza-node"));
                c.args(["--url", &url, "--listen", &format!("127.0.0.1:{port}"), "--db"]).arg(db);
                c
            }
        };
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
    // The released node answers some of these otherwise: only its peak is of interest.
    let released = std::env::var("AZA_BENCH").is_ok();
    let someone = "00".repeat(32);
    for path in [
        format!("journal/{someone}/a.example"),
        format!("journal/{id}/a.example"),
        format!("snapshots/{id}/a.example"),
        format!("rewrite/{id}/a.example"),
        format!("import/{id}/a.example"),
        format!("import/{id}"),
        format!("log/{someone}"),
        format!("log/{id}"),
        format!("certificates/{id}"),
        format!("inbox/{id}/requests"),
        "pairing".into(),
    ] {
        let got = flood(32, |_| http.post(format!("{}/aza/v1/{path}", node.1)).body(body.clone())).await;
        assert!(released || got.iter().all(|s| *s >= 400), "{path}: {got:?}");
    }
    // One that looks signed, by a device anyone can name, with a hash that isn't the body's.
    let path = format!("/aza/v1/journal/{id}/a.example");
    let forged =
        aza::node::Signer { identity: app.identity, by: app.device().id, key: aza::crypto::SigningKey::generate() };
    let host = node.1.strip_prefix("http://").unwrap();
    let got = flood(32, |_| {
        let auth = Auth::header(&forged, host, "POST", &path, &body);
        let ask = http.post(format!("{}{path}", node.1)).header("aza-auth", auth);
        ask.header(BODY_HEADER, hex(&aza::crypto::sha256(&body))).body(body.clone())
    });
    let got = got.await;
    assert!(released || got.iter().all(|s| *s == 401 || *s == 413));
    for i in 0..4 {
        let watch = |n: usize| {
            let id = hex(&aza::crypto::sha256(&[i, n as u8, (n >> 8) as u8]));
            http.get(format!("{}/aza/v1/journal/{id}/a.example/watch", node.1))
        };
        assert!(flood(512, watch).await.iter().all(|s| *s == 404));
    }
    let peak = node.peak_mib();
    eprintln!("peak: {started} MiB with one account, {peak} MiB after the floods");
    assert!(released || peak < LIMIT_MIB * 3 / 4, "{peak} MiB");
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
    // Everything it has, many times at once, through the old API and the new.
    let path = format!("/aza/v1/sync/{id}/{name}?since=0");
    let whole =
        |_| http.get(format!("{}{path}", node.1)).header("aza-auth", Auth::header(&me, host, "GET", &path, b""));
    assert!(flood(16, whole).await.contains(&200));
    let j = c.journal().unwrap();
    let pages: Vec<_> = (0..32)
        .map(|_| {
            let j = j.clone();
            tokio::spawn(async move { j.sync(&aza::journal::Cursor::START, None).await.is_ok() })
        })
        .collect();
    for p in pages {
        p.await.unwrap();
    }
    // Bodies it signed that take the most to decode.
    let (path, body) = (format!("/aza/v1/journal/{id}/{name}"), heavy(4 << 20));
    let got = flood(32, |_| {
        let ask =
            http.post(format!("{}{path}", node.1)).header("aza-auth", Auth::header(&me, host, "POST", &path, &body));
        ask.header(BODY_HEADER, hex(&aza::crypto::sha256(&body))).body(body.clone())
    });
    assert!(got.await.iter().all(|s| *s == 400));
    let peak = node.peak_mib();
    eprintln!("peak: {peak} MiB after an account's own floods");
    assert!(peak < LIMIT_MIB, "{peak} MiB");
}
