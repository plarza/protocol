//! A device tells a restored node the changes it forgot, and is stopped before it hears that they
//! arrived. What goes with them (envelopes under the secret the node didn't know) must still follow.
use aza::aza_app::{AzaApp, Endorse, Pairing};
use aza::certificate::{READ, WRITE};
use aza::client::Client;
use aza_tests::{FakeDns, read, write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

type Node = (tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<()>);

/// A node of the URL in front of it, on a port of its own.
async fn start(db: &Path, url: &str, port: u16) -> Node {
    let listener = loop {
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => break l,
            Err(_) => tokio::time::sleep(Duration::from_millis(32)).await,
        }
    };
    let mut config = aza_node::Config::new(url);
    config.db = Some(db.to_str().unwrap().into());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = aza_node::serve_until(config, listener, async { drop(stopped.await) });
    (stop, tokio::spawn(async { drop(served.await) }))
}

/// Passes requests on to `port`. While `silent`, a change log that was posted is never answered.
async fn front(port: u16, silent: Arc<AtomicBool>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let pass = move |request: axum::extract::Request| {
        let silent = silent.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, 1 << 25).await.unwrap();
            let url = format!("http://127.0.0.1:{port}{}", parts.uri.path_and_query().unwrap());
            let mut ask = reqwest::Client::new().request(parts.method.clone(), url).body(body);
            for (k, v) in parts.headers.iter().filter(|(k, _)| k.as_str().starts_with("aza-")) {
                ask = ask.header(k, v);
            }
            let got = ask.send().await.unwrap();
            if silent.load(SeqCst) && parts.method == "POST" && parts.uri.path().contains("/log/") {
                std::future::pending::<()>().await;
            }
            (got.status(), got.bytes().await.unwrap().to_vec())
        }
    };
    tokio::spawn(async move { drop(axum::serve(listener, axum::Router::new().fallback(pass)).await) });
    url
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_stopped_while_telling_a_restored_node_finishes_later() {
    let dir = std::env::temp_dir().join(format!("aza-unanswered-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("node.db");
    let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let silent = Arc::new(AtomicBool::new(false));
    let url = front(port, silent.clone()).await;
    let (stop, task) = start(&db, &url, port).await;

    let mut laptop = AzaApp::create(&url, "laptop", 6).await.unwrap();
    let pairing = Pairing::start(&url, "phone").await.unwrap();
    laptop.approve_pairing(&pairing.qr).await.unwrap();
    let phone = pairing.finish(&FakeDns::default()).await.unwrap().confirm();
    let (mut c, asked) = Client::new("coach.example", &[READ, WRITE], "https://coach.example/aza").unwrap();
    c.receive_certificate(laptop.approve(&asked).await.unwrap()).await.unwrap();
    write(&c, "a", b"1").await.unwrap();
    laptop.upkeep().await.unwrap();

    // The backup, then a removal with its new data secret, then the backup is put back.
    drop(stop);
    task.await.unwrap();
    for end in ["", "-wal"] {
        let _ = std::fs::copy(dir.join(format!("node.db{end}")), dir.join(format!("copy{end}")));
    }
    let (stop, task) = start(&db, &url, port).await;
    laptop.remove_device(&phone.device().id, None, Endorse::None).await.unwrap();
    // Done with the phone's leaving: only the restore is left to make it write anything again.
    laptop.upkeep().await.unwrap();
    drop(stop);
    task.await.unwrap();
    for end in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(dir.join(format!("node.db{end}")));
        let _ = std::fs::copy(dir.join(format!("copy{end}")), dir.join(format!("node.db{end}")));
    }
    let (_stop, _task) = start(&db, &url, port).await;

    // Stopped where the node has the changes and the laptop doesn't know it. Then closed and opened.
    silent.store(true, SeqCst);
    assert!(tokio::time::timeout(Duration::from_secs(8), laptop.upkeep()).await.is_err(), "it was waiting");
    silent.store(false, SeqCst);
    let mut laptop = AzaApp::load_from_keychain(&laptop.save_for_keychain()).unwrap();
    laptop.upkeep().await.unwrap();

    write(&c, "b", b"2").await.unwrap();
    let all = read(&c).await.unwrap();
    assert_eq!((&all["a"][..], &all["b"][..]), (&b"1"[..], &b"2"[..]));
    std::fs::remove_dir_all(dir).unwrap();
}
