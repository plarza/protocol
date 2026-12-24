//! The released node and this one, on copies of one database, sent the same signed requests: every
//! request of the API as it was before journals, refused ones included, is answered with the same
//! status, content type and bytes.
use aza_old::Value;
use aza_old::aza_app::AzaApp;
use aza_old::certificate::{PUBLISH, READ, RECEIVE, SIGN_IN, WRITE};
use aza_old::client::Client;
use aza_old::crypto::{SigningKey, sha256};
use aza_old::data::{SyncItem, contact_tag};
use aza_old::message::InboxItem;
use aza_old::node::{Auth, PairingKeys, Signer, hex};
use aza_old::profile::Profile;
use aza_old::record::{InclusionProof, Record};
use std::path::Path;
use std::time::Duration;

async fn client(app: &mut AzaApp, id: &str, scopes: &[&str]) -> Client {
    let (mut c, req) = Client::new(id, scopes, &format!("https://{id}/aza")).unwrap();
    c.receive_certificate_url(&app.approve_url(&req.approve_url()).await.unwrap()).await.unwrap();
    c
}

async fn listen() -> (tokio::net::TcpListener, String) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}

fn old_config(url: &str, db: &Path) -> aza_node_old::Config {
    let mut c = aza_node_old::Config::new(url);
    c.db = Some(db.to_str().unwrap().into());
    c
}

/// Both nodes, and the URL each believes is its own, which signatures name.
struct Both {
    http: reqwest::Client,
    host: String,
    old: String,
    new: String,
    asked: usize,
}

type Answer = (u16, Option<String>, Vec<u8>);

impl Both {
    async fn send(&self, to: &str, method: &str, path: &str, body: &[u8], auth: &Option<String>) -> Answer {
        let mut r = self.http.request(method.parse().unwrap(), format!("{to}{path}")).body(body.to_vec());
        if let Some(a) = auth {
            r = r.header("aza-auth", a);
        }
        let r = r.send().await.unwrap();
        let kind = r.headers().get("content-type").map(|k| k.to_str().unwrap().to_string());
        (r.status().as_u16(), kind, r.bytes().await.unwrap().to_vec())
    }

    /// Sends one request to both and returns the status both gave.
    async fn ask(&mut self, method: &str, path: &str, body: &[u8], by: Option<&Signer>) -> u16 {
        let path = format!("/aza/v1/{path}");
        let auth = by.map(|s| Auth::header(s, &self.host, method, &path, body));
        self.compare(method, &path, body, &auth).await
    }

    async fn compare(&mut self, method: &str, path: &str, body: &[u8], auth: &Option<String>) -> u16 {
        let old = self.send(&self.old, method, path, body, auth).await;
        let new = self.send(&self.new, method, path, body, auth).await;
        let text = |a: &Answer| format!("{} {:?} {:?}", a.0, a.1, Value::from_bytes(&a.2));
        assert!(old == new, "{method} {path}\nreleased: {}\nthis one: {}", text(&old), text(&new));
        self.asked += 1;
        old.0
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_request_is_answered_as_the_released_node_does() {
    let dir = std::env::temp_dir().join(format!("aza-same-{}", hex(&aza_old::crypto::random::<8>())));
    std::fs::create_dir_all(&dir).unwrap();
    let (listener, url) = listen().await;
    let first = tokio::spawn(aza_node_old::serve(old_config(&url, &dir.join("a.db")), listener));
    let mut app = AzaApp::create(&url, "iPhone", 6).await.unwrap();
    app.set_name("mira").await.unwrap();
    let mut notes = client(&mut app, "notes.example", &[READ, WRITE]).await;
    let reader = client(&mut app, "notes.example", &[READ]).await;
    let mut posts = client(&mut app, "posts.example", &[SIGN_IN, PUBLISH]).await;
    let mut chat = client(&mut app, "chat.example", &[RECEIVE]).await;
    let revoked = client(&mut app, "notes.example", &[READ, WRITE]).await;
    app.revoke_client(&revoked.fingerprint()).await.unwrap();
    for i in 0..32u32 {
        notes.write(&format!("item/{i} ü"), 1, &vec![i as u8; (i * i * 40) as usize]).await.unwrap();
    }
    posts.publish("p/1", Some("hello".into())).await.unwrap();
    posts.publish("p/1", None).await.unwrap();
    chat.register().await.unwrap();
    chat.publish_key_packages(&[(b"k".to_vec(), b"p".to_vec()), (b"k2".to_vec(), b"p2".to_vec())]).await.unwrap();
    let tag = contact_tag(&app.contact_secret().await.unwrap().secret, "chat.example");
    first.abort();
    tokio::time::sleep(Duration::from_millis(256)).await;
    for end in ["", "-wal"] {
        let _ = std::fs::copy(dir.join(format!("a.db{end}")), dir.join(format!("b.db{end}")));
    }
    let ((la, old), (lb, new)) = (listen().await, listen().await);
    tokio::spawn(aza_node_old::serve(old_config(&url, &dir.join("a.db")), la));
    let config =
        aza_node::Config { db: Some(dir.join("b.db").to_str().unwrap().into()), ..aza_node::Config::new(&url) };
    tokio::spawn(aza_node::serve(config, lb));
    let host = url.strip_prefix("http://").unwrap().to_string();
    let mut b = Both { http: reqwest::Client::new(), host, old, new, asked: 0 };

    let id = hex(&app.identity);
    let device = Signer { identity: app.identity, by: app.device().id, key: app.device().key.clone() };
    let [n, r, p, c, gone] = [&notes, &reader, &posts, &chat, &revoked].map(|x| x.signer().unwrap());
    let stranger = Signer { identity: app.identity, by: [9; 32], key: SigningKey::generate() };
    let forger = Signer { key: SigningKey::generate(), ..n.clone() };
    let everyone =
        [None, Some(&device), Some(&n), Some(&r), Some(&p), Some(&c), Some(&gone), Some(&stranger), Some(&forger)];
    let (fp, tag_hex) = (hex(&chat.fingerprint()), hex(&tag));

    // Reads, by everyone who might and might not.
    let paths = [
        format!("log/{id}"),
        format!("log/{}", hex(&[1; 32])),
        "log/nonsense".into(),
        format!("sync/{id}/notes.example"),
        format!("sync/{id}/notes.example?since=0"),
        format!("sync/{id}/notes.example?since=20"),
        format!("sync/{id}/notes.example?since=99999"),
        format!("sync/{id}/notes.example?since=x"),
        format!("sync/{id}/empty.example?since=0"),
        format!("sync/{id}/Not-An-App"),
        format!("sync/{}/notes.example", hex(&[1; 32])),
        format!("envelopes/{id}/{}", hex(&notes.fingerprint())),
        format!("envelopes/{id}/{fp}"),
        format!("envelopes/{id}/{}", hex(&app.device().id)),
        format!("records/{id}/posts.example"),
        format!("records/{id}/posts.example?since=1"),
        format!("inbox/{id}/{tag_hex}/{fp}"),
        format!("inbox/{id}/requests/{}", hex(&app.device().id)),
        format!("inbox/{id}/nonsense/{fp}"),
        format!("profile/{id}"),
        format!("blobs/{id}/{}", hex(&[3; 32])),
        format!("export/{id}"),
        "pairing/none".into(),
        "nothing".into(),
        "".into(),
    ];
    for path in &paths {
        for by in everyone {
            b.ask("GET", path, b"", by).await;
        }
    }

    // Items: right, stale, ahead, elsewhere, malformed, by whoever may not, and too large.
    let secret = app.log().current_secret();
    let item = |name: &str, version, data: &[u8]| {
        SyncItem::seal(app.identity, "notes.example", name, version, secret, &[0; 32], data).to_value().to_bytes()
    };
    let at = |name: &str| format!("sync/{id}/notes.example/{name}");
    assert_eq!(b.ask("PUT", &at("new"), &item("new", 1, b"x"), Some(&n)).await, 200);
    assert_eq!(b.ask("PUT", &at("new"), &item("new", 1, b"x"), Some(&n)).await, 409);
    assert_eq!(b.ask("PUT", &at("new"), &item("new", 3, b"x"), Some(&n)).await, 409);
    assert_eq!(b.ask("PUT", &at("new"), &item("new", 2, b""), Some(&device)).await, 200);
    assert_eq!(b.ask("PUT", &at("other"), &item("new", 3, b"x"), Some(&n)).await, 400);
    assert_eq!(b.ask("PUT", &at("a%2fb"), &item("a/b", 1, b"x"), Some(&n)).await, 400);
    assert_eq!(b.ask("PUT", &at("a%2Fb"), &item("a/b", 1, b"x"), Some(&n)).await, 200);
    assert_eq!(b.ask("PUT", &at("new"), b"junk", Some(&n)).await, 400);
    let old_secret = SyncItem::seal(app.identity, "notes.example", "new", 3, [5; 32], &[0; 32], b"x");
    assert_eq!(b.ask("PUT", &at("new"), &old_secret.to_value().to_bytes(), Some(&n)).await, 409);
    for by in everyone {
        b.ask("PUT", &at("who"), &item("who", 9, b"x"), by).await;
    }
    // Public records and their endorsements, and profile records.
    let record = |name: &str, version| {
        let content = Some("more".into());
        Record::sign(posts.certificate().unwrap(), name, version, content, &p.key).unwrap().to_value().to_bytes()
    };
    let record_at = format!("records/{id}/posts.example/p%2F2");
    for by in everyone {
        b.ask("PUT", &record_at, &record("p/2", 1), by).await;
    }
    assert_eq!(b.ask("PUT", &record_at, &record("p/2", 2), Some(&p)).await, 200);
    assert_eq!(b.ask("PUT", &record_at, &record("p/2", 2), Some(&p)).await, 409);
    assert_eq!(b.ask("PUT", &record_at, &record("p/3", 1), Some(&p)).await, 400);
    let proof = InclusionProof { change: app.identity, index: 0, size: 1, path: vec![] }.to_value().to_bytes();
    for by in everyone {
        b.ask("PUT", &format!("{record_at}/1/endorsed"), &proof, by).await;
    }
    let profile = |version| {
        let fields = Value::map([("name", "mira b".into())]);
        Profile::sign(app.identity, version, fields, app.device().id, &app.device().key).unwrap().to_value().to_bytes()
    };
    for by in everyone {
        b.ask("PUT", &format!("profile/{id}"), &profile(9), by).await;
    }
    assert_eq!(b.ask("PUT", &format!("profile/{id}"), &profile(3), Some(&device)).await, 409);

    // An export, taken in again by each: everything it holds is written once more.
    let path = format!("/aza/v1/export/{id}");
    let auth = Some(Auth::header(&device, &b.host, "GET", &path, b""));
    let (200, _, export) = b.send(&b.old, "GET", &path, b"", &auth).await else { panic!("no export") };
    for by in everyone {
        b.ask("POST", &format!("import/{id}"), &export, by).await;
    }
    assert_eq!(b.ask("POST", &format!("import/{id}"), b"junk", Some(&device)).await, 400);
    for path in &paths {
        b.ask("GET", path, b"", Some(&device)).await;
    }

    // Up to the storage limit, which both reach at the same byte.
    let big = vec![1u8; 12 << 20];
    let mut full = false;
    for i in 0..12 {
        full |= b.ask("PUT", &at(&format!("big{i}")), &item(&format!("big{i}"), 1, &big), Some(&n)).await == 413;
    }
    assert!(full);
    assert_eq!(b.ask("PUT", &at("big0"), &item("big0", 2, b"small"), Some(&n)).await, 200);

    // Blobs, tags, registrations, inbox, key packages, certificates, pairing.
    let blob = Value::from(b"a picture".to_vec()).to_bytes();
    let blob_at = format!("blobs/{id}/{}", hex(&sha256(b"a picture")));
    for by in everyone {
        b.ask("PUT", &blob_at, &blob, by).await;
    }
    assert_eq!(b.ask("PUT", &format!("blobs/{id}/{}", hex(&[0; 32])), &blob, Some(&device)).await, 400);
    assert_eq!(b.ask("GET", &blob_at, b"", None).await, 200);
    assert_eq!(b.ask("DELETE", &blob_at, b"", Some(&n)).await, 403);
    assert_eq!(b.ask("DELETE", &blob_at, b"", Some(&device)).await, 200);
    let binding = Value::map([("app", "more.example".into()), ("current", true.into())]).to_bytes();
    for by in everyone {
        b.ask("PUT", &format!("tags/{id}/{}", hex(&[4; 32])), &binding, by).await;
    }
    let certificate = chat.certificate().unwrap().to_bytes();
    for by in everyone {
        b.ask("PUT", &format!("registrations/{id}/{tag_hex}"), &certificate, by).await;
        b.ask("POST", &format!("certificates/{id}"), &certificate, by).await;
        b.ask("POST", &format!("keypackages/{id}/{tag_hex}"), &Value::Array(vec![]).to_bytes(), by).await;
        b.ask("POST", &format!("envelopes/{id}"), &Value::Array(vec![]).to_bytes(), by).await;
    }
    let message = InboxItem { to: chat.fingerprint(), sealed: vec![1; 99] };
    let letter = message.to_value().to_bytes();
    assert_eq!(b.ask("POST", &format!("inbox/{id}/{tag_hex}"), &letter, None).await, 200);
    assert_eq!(b.ask("POST", &format!("inbox/{id}/requests"), &letter, None).await, 403);
    assert_eq!(b.ask("GET", &format!("inbox/{id}/{tag_hex}/{fp}"), b"", Some(&c)).await, 200);
    let read = format!("inbox/{id}/{tag_hex}/{fp}/{}", hex(&message.hash()));
    assert_eq!(b.ask("DELETE", &read, b"", Some(&n)).await, 403);
    assert_eq!(b.ask("DELETE", &read, b"", Some(&c)).await, 200);
    assert_eq!(b.ask("DELETE", &read, b"", Some(&c)).await, 404);
    // Each key package once: two, and then none.
    for _ in 0..3 {
        assert_eq!(b.ask("GET", &format!("keypackages/{id}/{tag_hex}"), b"", None).await, 200);
    }
    for by in everyone {
        b.ask("DELETE", &format!("keypackages/{id}/{tag_hex}"), b"", by).await;
        b.ask("DELETE", &format!("registrations/{id}/{tag_hex}/{fp}"), b"", by).await;
    }
    let keys = PairingKeys { key: vec![0; 3], enc: vec![], label: "x".into() };
    assert_eq!(b.ask("POST", "pairing", &keys.to_value().to_bytes(), None).await, 400);
    // A body without `sealed` is refused before the pairing is looked for; one with it, after.
    assert_eq!(b.ask("PUT", "pairing/none/reply", &binding, None).await, 400);
    assert_eq!(b.ask("PUT", "pairing/none/reply", &letter, None).await, 404);

    // The change log: what is held already, and junk.
    let log = Value::Array(app.log().changes().iter().map(|c| c.to_value().clone()).collect()).to_bytes();
    assert_eq!(b.ask("POST", &format!("log/{id}"), &log, None).await, 200);
    assert_eq!(b.ask("POST", &format!("log/{}", hex(&[1; 32])), &log, None).await, 403);
    assert_eq!(b.ask("POST", &format!("log/{id}"), b"junk", None).await, 400);

    // A request sent again, and headers that are wrong.
    let path = format!("/aza/v1/sync/{id}/notes.example?since=0");
    let once = Some(Auth::header(&n, &b.host, "GET", &path, b""));
    assert_eq!(b.compare("GET", &path, b"", &once).await, 200);
    assert_eq!(b.compare("GET", &path, b"", &once).await, 401);
    let elsewhere = Some(Auth::header(&n, "other.example", "GET", &path, b""));
    assert_eq!(b.compare("GET", &path, b"", &elsewhere).await, 401);
    assert_eq!(b.compare("GET", &path, b"", &Some("junk".into())).await, 401);
    // And after all that, both hold the same.
    for path in &paths {
        for by in [None, Some(&device), Some(&n), Some(&p), Some(&c)] {
            b.ask("GET", path, b"", by).await;
        }
    }
    assert!(b.asked > 400, "{}", b.asked);
    std::fs::remove_dir_all(dir).unwrap();
}
