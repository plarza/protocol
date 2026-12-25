//! Someone signs out of their only device and later opens the backup file on another: the account
//! is as it was, its name, picture and handle included. On this node and on the released one.
use aza::aza_app::{AzaApp, Endorse, Pairing};
use aza::crypto::sha256;
use aza::data::SyncItem;
use aza::node::{NodeClient, Signer};
use aza_tests::FakeDns;

static PICTURE: [u8; 40_000] = [7; 40_000];

async fn released() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(aza_node_old::serve(aza_node_old::Config::new(&url), listener));
    url
}

/// An account as people have it: the master is only in the backup file.
async fn account(node: &str) -> (AzaApp, Vec<u8>) {
    let mut phone = AzaApp::create(node, "iPhone", 6).await.unwrap();
    let file = phone.backup_master("pw").unwrap();
    phone.forget_master();
    phone.set_name("mira").await.unwrap();
    phone.set_picture(&PICTURE, "image/webp").await.unwrap();
    phone.set_handle(Some("mira.example")).await.unwrap();
    (phone, file)
}

/// The account is as it was, for its person and for everyone else.
async fn is_whole(app: &mut AzaApp) {
    let profile = app.profile().await.unwrap().expect("a profile");
    assert_eq!(profile.name(), Some("mira"));
    assert_eq!(profile.by, app.device().id, "signed again by the device there is now");
    let picture = profile.picture().expect("a picture");
    assert_eq!(picture.hash, sha256(&PICTURE));
    let image = app.node().get_blob(&app.identity, &picture.hash).await.unwrap().expect("the image");
    assert!(image == PICTURE);
    assert_eq!(app.log().handle().as_deref(), Some("mira.example"));
}

#[tokio::test(flavor = "multi_thread")]
async fn name_picture_and_handle_survive_the_last_sign_out() {
    for node in [aza_tests::node().await, released().await] {
        let (mut phone, file) = account(&node).await;
        let id = phone.device().id;
        phone.sign_out(&id, Endorse::AllExcept(Vec::new())).await.unwrap();
        // Anyone may ask meanwhile, and then the node drops what the phone had signed.
        assert!(NodeClient::new(&node).unwrap().get_profile(&phone.identity).await.unwrap().is_empty());
        drop(phone);
        is_whole(&mut AzaApp::restore(&file, "pw", "new iPhone").await.unwrap()).await;
        // And again, from the device that was restored.
        let mut second = AzaApp::restore(&file, "pw", "a Mac").await.unwrap();
        second.upkeep().await.unwrap();
        assert_eq!(second.profile().await.unwrap().unwrap().name(), Some("mira"));
    }
}

/// An app that was restored before it could do this puts it right when it next looks after itself.
#[tokio::test(flavor = "multi_thread")]
async fn upkeep_brings_a_profile_back_too() {
    let node = aza_tests::node().await;
    let (mut phone, file) = account(&node).await;
    let id = phone.device().id;
    phone.sign_out(&id, Endorse::None).await.unwrap();
    let mut a = AzaApp::recover(&file, "pw").await.unwrap();
    let pairing = Pairing::start(&node, "new iPhone").await.unwrap();
    a.approve_pairing(&pairing.qr).await.unwrap();
    let mut new = pairing.finish(&FakeDns::default()).await.unwrap().confirm();
    new.upkeep().await.unwrap();
    is_whole(&mut new).await;
}

/// The only phone is lost, and the backup file removes it before the new one joins.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_phone_s_removal_keeps_the_name() {
    let node = aza_tests::node().await;
    let (phone, file) = account(&node).await;
    let mut a = AzaApp::recover(&file, "pw").await.unwrap();
    let last = phone.log().changes_by(&phone.device().id).last().map(|c| c.hash());
    a.remove_device(&phone.device().id, last, Endorse::None).await.unwrap();
    a.join_here("new iPhone").await.unwrap();
    is_whole(&mut a).await;
}

/// A first edit after the restore starts from what was there, not from nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_after_the_restore_keeps_the_rest() {
    let node = aza_tests::node().await;
    let (mut phone, file) = account(&node).await;
    let id = phone.device().id;
    phone.sign_out(&id, Endorse::None).await.unwrap();
    let mut a = AzaApp::recover(&file, "pw").await.unwrap();
    let profile = a.set_name("mira b").await.unwrap();
    assert_eq!((profile.name(), profile.picture().map(|p| p.hash)), (Some("mira b"), Some(sha256(&PICTURE))));
}

/// What a stolen device leaves behind isn't taken for the person's own: it was signed out by
/// another, whose record counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_thief_s_name_isn_t_brought_back() {
    let node = aza_tests::node().await;
    let (mut phone, _) = account(&node).await;
    let pairing = Pairing::start(&node, "Mac").await.unwrap();
    phone.approve_pairing(&pairing.qr).await.unwrap();
    let mut mac = pairing.finish(&FakeDns::default()).await.unwrap().confirm();
    mac.set_name("mira").await.unwrap();
    let last = phone.update_profile(|f| f.with("name", "pwned".into())).await.unwrap();
    // The thief stores that as the last profile, where a device leaving would.
    let (id, secret) = (phone.identity, phone.log().current_secret());
    let key = aza::data::app_key(&phone.data_secret(&secret).await.unwrap(), "aza.network");
    let kept = aza::Value::Array(vec![last.to_value().clone()]).to_bytes();
    let item = SyncItem::seal(id, "aza.network", "profile", 1, secret, &key, &kept);
    let me = Signer { identity: id, by: phone.device().id, key: phone.device().key.clone() };
    phone.node().put_sync(&item, &me).await.unwrap();
    mac.sign_out(&phone.device().id, Endorse::None).await.unwrap();
    mac.upkeep().await.unwrap();
    assert_eq!(mac.profile().await.unwrap().unwrap().name(), Some("mira"));
    let key = aza::saved::StorageKey::generate();
    let mut again = AzaApp::open(&mac.seal(&key), &key).unwrap();
    again.upkeep().await.unwrap();
    assert_eq!(again.profile().await.unwrap().unwrap().name(), Some("mira"));
}

/// Nothing about the profile keeps a device from signing out: not a node without room, nor junk
/// where the record goes, which any device can store.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_out_waits_for_no_profile() {
    let node = aza_tests::node_with(|c| c.quota = 200_000).await;
    let (mut phone, file) = account(&node).await;
    let (id, secret) = (phone.device().id, phone.log().current_secret());
    let me = Signer { identity: phone.identity, by: id, key: phone.device().key.clone() };
    let junk = SyncItem::seal(phone.identity, "aza.network", "profile", 1, secret, &[0; 32], b"junk");
    phone.node().put_sync(&junk, &me).await.unwrap();
    // As much as the account may hold.
    let mut size = 1 << 17;
    while size > 1 << 8 {
        let name = format!("i{size}-{}", aza::node::hex(&aza::crypto::random::<4>()));
        let item = SyncItem::seal(phone.identity, "big.example", &name, 1, secret, &[0; 32], &vec![0; size]);
        if phone.node().put_sync(&item, &me).await.is_err() {
            size /= 2;
        }
    }
    phone.sign_out(&id, Endorse::None).await.unwrap();
    assert!(!phone.log().is_current(&id));
    assert!(AzaApp::recover(&file, "pw").await.is_ok());
}
