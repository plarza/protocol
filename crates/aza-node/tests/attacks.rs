//! What someone else's requests go through while a stranger attacks: slow, idle and flooding
//! connections over the API that today's apps use. Name another node's program in `AZA_NODE` to
//! see how that one does, and some of the attacks in `ATTACKS`, separated by commas.
#![cfg(target_os = "linux")]
use aza::aza_app::AzaApp;
use aza::certificate::{READ, WRITE};
use aza::client::Client;
use aza::crypto::SigningKey;
use aza::data::SyncItem;
use aza::node::{Auth, NodeClient, Signer, hex};
use std::process::{Child, Command};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const APP: &str = "victim.example";
/// The largest a blob comes to in a body of 16 MiB.
const BLOB: usize = (16 << 20) - 64;

struct Node(Child, String, String, std::path::PathBuf);

impl Node {
    fn start() -> Node {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (host, dir) = (format!("127.0.0.1:{port}"), std::env::temp_dir().join(format!("aza-attack-{port}")));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = std::env::var("AZA_NODE").unwrap_or(env!("CARGO_BIN_EXE_aza-node").into());
        let url = format!("http://{host}");
        let mut c = Command::new(bin);
        c.args(["--url", &url, "--listen", &host, "--db"]).arg(dir.join("node.db"));
        c.env("MALLOC_ARENA_MAX", "2").stderr(std::process::Stdio::null());
        let node = Node(c.spawn().unwrap(), url, host, dir);
        while std::net::TcpStream::connect(&node.2).is_err() {
            std::thread::sleep(Duration::from_millis(16));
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
        let _ = std::fs::remove_dir_all(&self.3);
    }
}

fn device(a: &AzaApp) -> Signer {
    Signer { identity: a.identity, by: a.device().id, key: a.device().key.clone() }
}

fn master_key(a: &AzaApp) -> SigningKey {
    aza::backup::open(&a.backup_master("pw").unwrap(), "pw").unwrap().key
}

/// Changes only a master signs, one after another.
fn chain(a: &AzaApp, key: &SigningKey, prev: &mut Vec<[u8; 32]>, n: usize) -> Vec<aza::change::Change> {
    let master = a.log().master().unwrap().id;
    let mut sign = |i| {
        let body = aza::change::Body::SetHandle { handle: None };
        let change = aza::change::Unsigned {
            identity: Some(a.identity),
            prev: prev.clone(),
            time: i as u64,
            by: Some(master),
            body,
        }
        .sign(key);
        *prev = vec![change.hash()];
        change
    };
    (0..n).map(&mut sign).collect()
}

fn list(changes: &[aza::change::Change]) -> Vec<u8> {
    aza::Value::Array(changes.iter().map(|c| c.to_value().clone()).collect()).to_bytes()
}

/// A connection that sends a request's head and part of its body, and then nothing.
async fn stall(host: String, path: String, announced: usize, sent: usize) {
    let Ok(mut s) = TcpStream::connect(&host).await else { return };
    let head = format!("POST /aza/v1/{path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {announced}\r\n\r\n");
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(&vec![0; sent]).await;
    std::future::pending::<()>().await;
}

/// One that sends its body a byte at a time.
async fn crumbs(host: String, path: String, bytes: usize) {
    let Ok(mut s) = TcpStream::connect(&host).await else { return };
    let head = format!("POST /aza/v1/{path} HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n");
    let _ = s.write_all(head.as_bytes()).await;
    let some = b"1\r\n0\r\n".repeat(1 << 12);
    for _ in 0..bytes >> 12 {
        if s.write_all(&some).await.is_err() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// One that asks for an answer and takes 64 KiB of it now and then.
async fn sip(host: String, path: String, auth: Option<String>) {
    let Ok(mut s) = TcpStream::connect(&host).await else { return };
    let auth = auth.map(|a| format!("aza-auth: {a}\r\n")).unwrap_or_default();
    let _ = s.write_all(format!("GET /aza/v1/{path} HTTP/1.1\r\nHost: {host}\r\n{auth}\r\n").as_bytes()).await;
    let mut buffer = vec![0; 1 << 16];
    while let Ok(1..) = s.read(&mut buffer).await {
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
    std::future::pending::<()>().await;
}

struct Stranger {
    blobs: AzaApp,
    path: String,
    big: Client,
    big_path: String,
    log: AzaApp,
    held: Vec<u8>,
    second: AzaApp,
}

impl Stranger {
    async fn new(node: &Node, longer: usize) -> Stranger {
        let blobs = AzaApp::create(&node.1, "blobs", 6).await.unwrap();
        let name = blobs.node().put_blob(&blobs.identity, &vec![7u8; BLOB], &device(&blobs)).await.unwrap();
        let path = format!("blobs/{}/{}", hex(&blobs.identity), hex(&name));
        let mut items = AzaApp::create(&node.1, "items", 6).await.unwrap();
        let (mut big, req) = Client::new("big.example", &[READ, WRITE], "https://big.example/aza").unwrap();
        big.receive_certificate_url(&items.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
        for i in 0..4 {
            let secret = items.log().current_secret();
            let name = format!("i{i}");
            let item = SyncItem::seal(items.identity, "big.example", &name, 1, secret, &[0; 32], &vec![i; 11 << 20]);
            items.node().put_sync(&item, &big.signer().unwrap()).await.unwrap();
        }
        let big_path = format!("sync/{}/big.example?since=0", hex(&items.identity));
        let mut accounts = Vec::new();
        let mut held = Vec::new();
        for _ in 0..2 {
            let a = AzaApp::create(&node.1, "log", 6).await.unwrap();
            let (key, mut prev) = (master_key(&a), a.log().heads());
            for _ in 0..longer {
                let changes = chain(&a, &key, &mut prev, 256);
                // As many as the node keeps.
                let _ = a.node().post_log(&a.identity, &changes).await;
                held = list(&changes[..1]);
            }
            accounts.push(a);
        }
        let second = accounts.remove(0);
        Stranger { blobs, path, big, big_path, log: accounts.remove(0), held, second }
    }

    fn attack(&self, node: &Node, kind: &str, all: &mut JoinSet<()>) {
        let (host, id) = (node.2.clone(), hex(&self.blobs.identity));
        let http = reqwest::Client::new();
        let someone = format!("envelopes/{id}");
        match kind {
            "none" => {}
            "512 idle, 64 KiB announced" => {
                (0..512).for_each(|_| drop(all.spawn(stall(host.clone(), someone.clone(), 1 << 16, 0))));
            }
            "64 idle, 16 MiB announced" => {
                (0..64).for_each(|_| drop(all.spawn(stall(host.clone(), someone.clone(), 1 << 24, 0))));
            }
            "64 stalled at 8 of 16 MiB" => {
                (0..64).for_each(|_| drop(all.spawn(stall(host.clone(), someone.clone(), 1 << 24, 1 << 23))));
            }
            "512 stalled at 100 KB" => {
                (0..512).for_each(|_| drop(all.spawn(stall(host.clone(), someone.clone(), 1 << 24, 100_000))));
            }
            "56 slow readers of 16 MB" => {
                (0..56).for_each(|_| drop(all.spawn(sip(host.clone(), self.path.clone(), None))));
            }
            "16 slow readers of 46 MB" => (0..16).for_each(|_| {
                let (path, me) = (self.big_path.clone(), self.big.signer().unwrap());
                let auth = Auth::header(&me, &host, "GET", &format!("/aza/v1/{path}"), b"");
                all.spawn(sip(host.clone(), path, Some(auth)));
            }),
            "16 sending 4 MiB in crumbs" => {
                (0..16).for_each(|_| drop(all.spawn(crumbs(host.clone(), someone.clone(), 1 << 22))));
            }
            "all of these at once" => {
                for kind in ["64 idle, 16 MiB announced", "64 stalled at 8 of 16 MiB", "56 slow readers of 16 MB"] {
                    self.attack(node, kind, all);
                }
                self.attack(node, "16 slow readers of 46 MB", all);
                (0..256).for_each(|_| drop(all.spawn(stall(host.clone(), someone.clone(), 1 << 16, 1 << 15))));
            }
            "64 asking small things" => (0..64).for_each(|_| {
                let (http, url) = (http.clone(), format!("{}/aza/v1/log/{id}", node.1));
                all.spawn(async move {
                    loop {
                        if let Ok(r) = http.get(&url).send().await {
                            let _ = r.bytes().await;
                        }
                    }
                });
            }),
            "16 sending 16 MiB of numbers" => {
                let mut body = vec![0x9a];
                body.extend((BLOB as u32).to_be_bytes());
                body.resize(BLOB + 5, 0);
                (0..16).for_each(|_| {
                    let (http, url, body) = (http.clone(), format!("{}/aza/v1/log/{id}", node.1), body.clone());
                    all.spawn(async move {
                        loop {
                            let _ = http.post(&url).body(body.clone()).send().await;
                        }
                    });
                });
            }
            "4 repeating a change it has" => (0..4).for_each(|_| {
                let url = format!("{}/aza/v1/log/{}", node.1, hex(&self.log.identity));
                let (http, body) = (http.clone(), self.held.clone());
                all.spawn(async move {
                    loop {
                        let _ = http.post(&url).body(body.clone()).send().await;
                    }
                });
            }),
            "4 adding to a long log" => (0..4).for_each(|k| {
                let key = master_key(&self.log);
                let url = format!("{}/aza/v1/log/{}", node.1, hex(&self.log.identity));
                let (http, mut prev) = (http.clone(), self.log.log().heads());
                // Each its own branch, one more change with every request.
                let mut bodies = vec![list(&chain(&self.log, &key, &mut prev, k + 2))];
                bodies.extend((0..512).map(|_| list(&chain(&self.log, &key, &mut prev, 1))));
                all.spawn(async move {
                    for body in bodies.iter().cycle() {
                        let _ = http.post(&url).body(body.clone()).send().await;
                    }
                });
            }),
            "4 reading two long logs" => (0..4).for_each(|i| {
                let who = if i % 2 == 0 { &self.log } else { &self.second };
                let (http, url) = (http.clone(), format!("{}/aza/v1/profile/{}", node.1, hex(&who.identity)));
                all.spawn(async move {
                    loop {
                        let _ = http.get(&url).send().await;
                    }
                });
            }),
            kind => panic!("{kind}"),
        }
    }
}

const ATTACKS: [&str; 14] = [
    "none",
    "512 idle, 64 KiB announced",
    "64 idle, 16 MiB announced",
    "64 stalled at 8 of 16 MiB",
    "512 stalled at 100 KB",
    "56 slow readers of 16 MB",
    "16 slow readers of 46 MB",
    "all of these at once",
    "16 sending 4 MiB in crumbs",
    "64 asking small things",
    "4 repeating a change it has",
    "4 adding to a long log",
    "4 reading two long logs",
    "16 sending 16 MiB of numbers",
];

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes: cargo test --release -p aza-node -- --ignored --nocapture"]
async fn nobody_else_is_kept_waiting() {
    let mut bad = Vec::new();
    let only = std::env::var("ATTACKS").unwrap_or_default();
    for kind in ATTACKS.into_iter().filter(|k| only.is_empty() || only.split(',').any(|o| k.contains(o))) {
        let node = Node::start();
        let stranger = Stranger::new(&node, if kind.contains("log") || kind.contains("change") { 4 } else { 1 }).await;
        let mut victim = AzaApp::create(&node.1, "victim", 6).await.unwrap();
        let (mut c, req) = Client::new(APP, &[READ, WRITE], "https://victim.example/aza").unwrap();
        c.receive_certificate_url(&victim.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
        let (nc, me, id, secret) =
            (NodeClient::new(&node.1).unwrap(), c.signer().unwrap(), victim.identity, victim.log().current_secret());
        let item = |name: &str, version, len| SyncItem::seal(id, APP, name, version, secret, &[0; 32], &vec![3u8; len]);
        nc.put_sync(&item("small", 1, 100), &me).await.unwrap();
        let mut all = JoinSet::new();
        stranger.attack(&node, kind, &mut all);
        tokio::time::sleep(Duration::from_secs(3)).await;
        // What an app does, sixty-four times over; anything over 30 seconds counts as failed.
        let (mut took, mut failed) = (Vec::new(), 0);
        let began = Instant::now();
        for i in 0..64u64 {
            for step in 0..4 {
                let start = Instant::now();
                let done = async {
                    match step {
                        0 => nc.get_log(&id).await.map(drop),
                        1 => nc.get_sync(&id, APP, 0, &me).await.map(drop),
                        2 => nc.put_sync(&item("small", i + 2, 100), &me).await,
                        _ => nc.put_sync(&item(&format!("large{i}"), 1, 100_000), &me).await,
                    }
                };
                match tokio::time::timeout(Duration::from_secs(30), done).await {
                    Ok(Ok(())) => took.push(start.elapsed().as_secs_f64() * 1e3),
                    _ => failed += 1,
                }
            }
            if failed > 3 || began.elapsed() > Duration::from_secs(64) {
                break;
            }
        }
        took.sort_by(f64::total_cmp);
        let at = |q: usize| took.get(took.len().saturating_sub(1) * q / 100).copied().unwrap_or(f64::NAN);
        let peak = node.peak_mib();
        eprintln!("| {kind} | {failed} | {:.1} | {:.0} | {:.0} | {peak} |", at(50), at(98), at(100));
        if failed > 0 || peak >= 1024 {
            bad.push(kind);
        }
        all.shutdown().await;
    }
    assert!(std::env::var("AZA_NODE").is_ok() || bad.is_empty(), "{bad:?}");
}
