//! The processes the benchmark starts: a node, and a client doing one piece of work.
use aza::journal::{Append, Cursor, Page};
use std::io::BufRead;
use std::path::Path;
use std::time::Instant;

const APP: &str = "timeline.example";
const RETURN: &str = "https://timeline.example/aza";
/// A change to one field of a record.
const CHANGE: usize = 256;

/// Invented items in the sizes and numbers of a Timeline account: name and bytes.
fn items() -> Vec<(String, usize)> {
    let mut all = Vec::new();
    // Hours of location fixes; days of motion; whole days since emptied; settings.
    all.extend((0..961).map(|i| (format!("fixes/2026-{:03}/{:02}", i / 24, i % 24), 2_000 + (i * 7_919) % 19_300)));
    all.extend((0..48).map(|i| (format!("motion/2026-{i:03}"), 14_000 + (i * 911) % 32_000)));
    all.extend((0..32).map(|i| (format!("samples/2026-{i:03}"), 8)));
    all.push(("settings".into(), 60));
    all
}

/// Bytes that don't compress or repeat, like packed fixes.
fn noise(len: usize, seed: usize) -> Vec<u8> {
    let mut x = (seed as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend(x.to_le_bytes());
    }
    out.truncate(len);
    out
}

pub async fn node(version: &str, url: &str, port: &str, db: &str) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port.parse().unwrap())).await.expect("the port is free");
    if version == "old" {
        let mut config = aza_node_old::Config::new(url);
        config.db = Some(db.into());
        aza_node_old::serve(config, listener).await.unwrap();
    } else {
        let mut config = aza_node::Config::new(url);
        config.db = Some(db.into());
        aza_node::serve(config, listener).await.unwrap();
    }
}

/// The storage key the prepared clients are saved under. Invented accounts only.
fn key() -> [u8; 32] {
    [7; 32]
}

fn old_client(state: &Path, name: &str) -> aza_old::client::Client {
    let key = aza_old::saved::StorageKey::from_bytes(&key()).unwrap();
    aza_old::client::Client::open(&std::fs::read(state.join(name)).unwrap(), &key).unwrap()
}

fn new_client(state: &Path, name: &str) -> aza::client::Client {
    let key = aza::saved::StorageKey::from_bytes(&key()).unwrap();
    aza::client::Client::open(&std::fs::read(state.join(name)).unwrap(), &key).unwrap()
}

/// Makes what the runs start from: an account with two clients whose data is items, or the same
/// after this library took it in.
pub async fn prepare(step: &str, state: &Path, url: &str) {
    if step == "items" {
        use aza_old::certificate::{READ, WRITE};
        let key = aza_old::saved::StorageKey::from_bytes(&key()).unwrap();
        let mut app = aza_old::aza_app::AzaApp::create(url, "iPhone", 6).await.unwrap();
        for name in ["phone", "mac"] {
            let (mut c, req) = aza_old::client::Client::new(APP, &[READ, WRITE], RETURN).unwrap();
            let approved = app.approve_url(&req.approve_url()).await.unwrap();
            c.receive_certificate_url(&approved).await.unwrap();
            if name == "phone" {
                for (i, (item, len)) in items().into_iter().enumerate() {
                    c.write(&item, 1, &noise(len, i)).await.unwrap();
                }
            }
            std::fs::write(state.join(name), c.seal(&key)).unwrap();
        }
    } else {
        let phone = new_client(state, "phone");
        let j = phone.journal().unwrap();
        let (mut cursor, mut records, mut base) = (Cursor::START, Vec::new(), 0);
        loop {
            let page = j.sync(&cursor, None).await.unwrap();
            (cursor, base) = (page.cursor, base.max(page.base));
            records.extend(page.entries.into_iter().filter_map(|e| match e {
                aza::journal::Entry::Item { data, .. } => Some(data),
                _ => None,
            }));
            if !page.more {
                break;
            }
        }
        // Whole records, as many as fit a part.
        let mut parts: Vec<Vec<u8>> = vec![Vec::new()];
        for r in records {
            if parts.last().unwrap().len() + r.len() > aza::journal::MAX_PART {
                parts.push(Vec::new());
            }
            parts.last_mut().unwrap().extend(r);
        }
        let stored = j.snapshot(&cursor, base, parts).await.unwrap();
        assert_eq!(stored, aza::journal::SnapshotOutcome::Stored);
    }
}

/// Says it is ready, waits to be told to go, and says how many milliseconds the work took.
async fn timed<T>(work: impl Future<Output = T>) -> T {
    let mut line = String::new();
    println!("ready");
    std::io::stdin().lock().read_line(&mut line).unwrap();
    let start = Instant::now();
    let out = work.await;
    println!("{:.3}", start.elapsed().as_secs_f64() * 1e3);
    // Stays until it has been looked at.
    std::io::stdin().lock().read_line(&mut line).unwrap();
    out
}

pub async fn client(version: &str, work: &str, state: &Path) {
    let all: usize = items().iter().map(|(_, n)| n).sum();
    if version == "old" {
        let (mut phone, mut mac) = (old_client(state, "phone"), old_client(state, "mac"));
        match work {
            "full read, stored as items" | "new device" => {
                let got = timed(mac.read_all()).await.unwrap();
                assert_eq!(got.iter().map(|i| i.data.len()).sum::<usize>(), all);
            }
            "nothing changed" => {
                mac.read_all().await.unwrap();
                assert!(timed(mac.read_changes()).await.unwrap().is_empty());
            }
            "receive 1 change" => {
                mac.read_all().await.unwrap();
                phone.write("change", 1, &noise(CHANGE, 1)).await.unwrap();
                assert_eq!(timed(mac.read_changes()).await.unwrap().len(), 1);
            }
            "send 1 change" => {
                phone.write("before", 1, &noise(CHANGE, 1)).await.unwrap();
                timed(phone.write("change", 1, &noise(CHANGE, 1))).await.unwrap();
            }
            _ => {
                phone.write("before", 1, &noise(CHANGE, 1)).await.unwrap();
                let changes: Vec<Vec<u8>> = (0..1024).map(|i| noise(CHANGE, i)).collect();
                timed(async {
                    for (i, c) in changes.iter().enumerate() {
                        phone.write(&format!("change/{i}"), 1, c).await.unwrap();
                    }
                })
                .await;
            }
        }
        return;
    }
    let (phone, mac) = (new_client(state, "phone").journal().unwrap(), new_client(state, "mac").journal().unwrap());
    let bytes = |p: &Page, parts: usize| {
        let entry = |e: &aza::journal::Entry| match e {
            aza::journal::Entry::Batch { data, .. } | aza::journal::Entry::Item { data, .. } => data.len(),
            aza::journal::Entry::Unreadable { .. } => panic!("an entry doesn't open"),
        };
        parts + p.entries.iter().map(entry).sum::<usize>()
    };
    let read = |journal: aza::journal::Journal| async move {
        let (mut cursor, mut got) = (Cursor::START, 0);
        loop {
            let page = journal.sync(&cursor, None).await.unwrap();
            let parts = match &page.snapshot {
                Some(s) => s.parts().await.unwrap().iter().map(Vec::len).sum(),
                None => 0,
            };
            got += bytes(&page, parts);
            cursor = page.cursor;
            if !page.more {
                return (cursor, got);
            }
        }
    };
    let send = |cursor: Cursor, n: u64, data: Vec<u8>| {
        let phone = phone.clone();
        async move {
            let page = phone.sync(&cursor, Some(Append { n, time: phone.now(), data: &data })).await.unwrap();
            assert!(matches!(page.append, Some(aza::journal::Appended::Stored { .. })));
            page.cursor
        }
    };
    match work {
        "full read, stored as items" | "new device" => assert_eq!(timed(read(mac)).await.1, all),
        "nothing changed" => {
            let (cursor, _) = read(mac.clone()).await;
            assert!(timed(mac.sync(&cursor, None)).await.unwrap().entries.is_empty());
        }
        "receive 1 change" => {
            let (cursor, _) = read(mac.clone()).await;
            send(cursor, 1, noise(CHANGE, 1)).await;
            assert_eq!(timed(mac.sync(&cursor, None)).await.unwrap().entries.len(), 1);
        }
        "send 1 change" => {
            let cursor = send(read(phone.clone()).await.0, 1, noise(CHANGE, 1)).await;
            timed(send(cursor, 2, noise(CHANGE, 2))).await;
        }
        _ => {
            let cursor = send(read(phone.clone()).await.0, 1, noise(CHANGE, 1)).await;
            let changes: Vec<Vec<u8>> = (0..1024).map(|i| noise(CHANGE, i)).collect();
            timed(async {
                // Sealing them in one batch is part of the work.
                send(cursor, 2, changes.concat()).await
            })
            .await;
        }
    }
}
