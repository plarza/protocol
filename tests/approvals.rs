//! Section 7: a request names the machine it comes from, and the list of approvals keeps that name.
use aza::aza_app::AzaApp;
use aza::certificate::{READ, Request, SIGN_IN, WRITE};
use aza::client::Client;

#[tokio::test(flavor = "multi_thread")]
async fn approvals_keep_the_label_of_their_request() {
    let node = aza_tests::node().await;
    let mut phone = AzaApp::create(&node, "iPhone", 6).await.unwrap();

    let (_, mac) =
        Client::with_label("coach.aza.network", &[READ, WRITE], "https://coach.aza.network/aza", Some("MacBook Pro"))
            .unwrap();
    let (_, plain) = Client::new("stream.aza.network", &[SIGN_IN], "https://stream.aza.network/aza").unwrap();
    // Labels of several clients, so their stored order matters.
    let iphones: Vec<_> = (0..4)
        .map(|i| {
            Client::with_label(
                "coach.aza.network",
                &[SIGN_IN],
                "https://coach.aza.network/aza",
                Some(&format!("iPhone {i}")),
            )
            .unwrap()
            .1
        })
        .collect();
    let opened = Request::from_approve_url(&mac.approve_url()).unwrap();
    assert_eq!(opened.label.as_deref(), Some("MacBook Pro"));

    phone.approve_url(&mac.approve_url()).await.unwrap();
    phone.approve_url(&plain.approve_url()).await.unwrap();
    for r in &iphones {
        phone.approve_url(&r.approve_url()).await.unwrap();
    }
    let list = phone.approval_list().await.unwrap();
    let labels: Vec<_> = list.iter().map(|a| a.label.as_deref()).collect();
    assert_eq!(
        labels,
        [Some("MacBook Pro"), None, Some("iPhone 0"), Some("iPhone 1"), Some("iPhone 2"), Some("iPhone 3")]
    );

    // Revoking one client keeps the others' labels.
    let stream = list[1].certificate.client_fp();
    phone.revoke_client(&stream).await.unwrap();
    let list = phone.approval_list().await.unwrap();
    assert_eq!(list.len(), 5);
    assert_eq!(list[0].label.as_deref(), Some("MacBook Pro"));

    // The approvals themselves stay plain certificates, which aza apps without labels can read.
    assert_eq!(phone.approvals().await.unwrap().len(), 5);

    // A label is a short, plain name: never empty, a paragraph, or text that reads backwards.
    for bad in ["", "  ", " Mac", "Mac\nmini", "\u{202E}orP kooBcaM", &"x".repeat(65)] {
        assert!(
            Client::with_label("coach.aza.network", &[SIGN_IN], "https://coach.aza.network/aza", Some(bad)).is_err()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approval_makes_way_only_for_one_that_says_as_much() {
    let node = aza_tests::node().await;
    let mut phone = AzaApp::create(&node, "iPhone", 6).await.unwrap();
    let url = "https://coach.aza.network/aza";
    let (_, wide) = Client::with_label("coach.aza.network", &[SIGN_IN, READ, WRITE], url, Some("Mac")).unwrap();
    phone.approve(&wide).await.unwrap();

    // Its key is public. Another app's request with it is refused, and the real one stays listed.
    let mut thief = wide.clone();
    (thief.app, thief.return_url) = ("coach.example.com".into(), "https://coach.example.com/aza".into());
    assert!(matches!(phone.approve(&thief).await, Err(aza::Error::Refused(_))));
    let apps = |list: &[aza::aza_app::Approval]| {
        list.iter().map(|a| (a.certificate.app.clone(), a.certificate.scopes.len())).collect::<Vec<_>>()
    };
    let coach = |n| ("coach.aza.network".to_string(), n);
    assert_eq!(apps(&phone.approval_list().await.unwrap()), [coach(3)]);

    // Asking for less doesn't hide that the wider certificate still counts.
    let mut narrow = wide.clone();
    narrow.scopes = vec![SIGN_IN.into()];
    phone.approve(&narrow).await.unwrap();
    assert_eq!(apps(&phone.approval_list().await.unwrap()), [coach(3), coach(1)]);
    // Nor does another encryption key.
    let (_, other) = Client::new("coach.aza.network", &[SIGN_IN, READ, WRITE], url).unwrap();
    let mut rekeyed = wide.clone();
    rekeyed.enc = other.enc.clone();
    phone.approve(&rekeyed).await.unwrap();
    assert_eq!(phone.approval_list().await.unwrap().len(), 3);

    // The same again takes its own place.
    phone.approve(&wide).await.unwrap();
    assert_eq!(phone.approval_list().await.unwrap().len(), 2);
    phone.revoke_client(&aza::crypto::fingerprint(&wide.client)).await.unwrap();
    assert!(phone.approval_list().await.unwrap().is_empty());
}
