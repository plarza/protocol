//! A stolen device can write whatever the aza app stores for itself. Nothing it stores may keep the
//! others from signing it out, or from going on afterwards.
use aza::aza_app::{AzaApp, Endorse, Pairing};
use aza::certificate::{AZA_APP, PUBLISH, READ, RECEIVE, SIGN_IN, WRITE};
use aza::client::Client;
use aza::crypto::random;
use aza::data::{SyncItem, app_key};
use aza::node::Signer;
use aza_tests::FakeDns;

async fn joined(by: &mut AzaApp, node: &str, label: &str) -> AzaApp {
    let pairing = Pairing::start(node, label).await.unwrap();
    // As after the app was closed.
    let pairing = Pairing::load_from_keychain(&pairing.save_for_keychain()).unwrap();
    by.approve_pairing(&pairing.qr).await.unwrap();
    pairing.finish(&FakeDns::default()).await.unwrap().confirm()
}

/// Writes over one of the aza app's items, sealed as the real ones are or under a secret nobody has.
async fn spoil(thief: &mut AzaApp, name: &str, plain: &[u8], known_secret: bool) {
    let signer = Signer { identity: thief.identity, by: thief.device().id, key: thief.device().key.clone() };
    let items = thief.node().get_sync(&thief.identity, AZA_APP, 0, &signer).await.unwrap().items;
    let version = items.iter().filter(|i| i.name == name).map(|i| i.version).max().unwrap_or(0) + 1;
    let current = thief.log().current_secret();
    let secret = if known_secret { thief.data_secret(&current).await.unwrap() } else { random() };
    let item = SyncItem::seal(thief.identity, AZA_APP, name, version, current, &app_key(&secret, AZA_APP), plain);
    thief.node().put_sync(&item, &signer).await.unwrap();
}

async fn signed_out_although_spoiled(plain: &[u8], known_secret: bool) {
    let node = aza_tests::node().await;
    let mut phone = AzaApp::create(&node, "iPhone", 6).await.unwrap();
    let mut thief = joined(&mut phone, &node, "Stolen iPhone").await;
    let scopes = [SIGN_IN, READ, WRITE, PUBLISH, RECEIVE];
    let (_, mac) =
        Client::with_label("coach.aza.network", &scopes, "https://coach.aza.network/aza", Some("Mac")).unwrap();
    phone.approve(&mac).await.unwrap();
    phone.upkeep().await.unwrap();
    // The thief fills its room in the log as well.
    while thief.set_handle(None).await.is_ok() {}
    spoil(&mut thief, "approvals", plain, known_secret).await;
    spoil(&mut thief, "contact", plain, known_secret).await;

    // Kept between launches, and read again before anything was refreshed.
    let mut phone = AzaApp::load_from_keychain(&phone.save_for_keychain()).unwrap();
    let stolen = thief.device().id;
    phone.sign_out(&stolen, Endorse::AllExcept(Vec::new())).await.unwrap();
    assert!(!phone.log().is_current(&stolen));
    phone.upkeep().await.unwrap();
    // What this phone knew is still there, can be revoked, and new approvals work.
    assert_eq!(phone.approval_list().await.unwrap().len(), 1);
    let (_, more) = Client::new("stream.aza.network", &[SIGN_IN], "https://stream.aza.network/aza").unwrap();
    phone.approve(&more).await.unwrap();
    phone.approve(&more).await.unwrap(); // asked again: still one client
    let list = phone.approval_list().await.unwrap();
    assert_eq!(list.iter().map(|a| a.label.as_deref()).collect::<Vec<_>>(), [Some("Mac"), None]);
    phone.revoke_client(&mac_fp(&list[0])).await.unwrap();
    // The master can finish it, with everything under a new secret.
    phone.remove_device(&stolen, Some(stolen), Endorse::AllExcept(Vec::new())).await.unwrap();
    assert_eq!(phone.approval_list().await.unwrap().len(), 1);
}

fn mac_fp(a: &aza::aza_app::Approval) -> [u8; 32] {
    a.certificate.client_fp()
}

#[tokio::test(flavor = "multi_thread")]
async fn rubbish_in_the_items_stops_no_sign_out() {
    signed_out_although_spoiled(&[0xff; 32], true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_value_in_the_items_stops_no_sign_out() {
    signed_out_although_spoiled(&aza::Value::from("nothing").to_bytes(), true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn items_under_a_wrong_key_stop_no_sign_out() {
    signed_out_although_spoiled(b"whatever", false).await;
}
