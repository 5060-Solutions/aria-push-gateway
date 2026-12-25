//! Two gateways in one process, told of each other, and what keeps one phone
//! one device: peer notices and refused push tokens.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::IntoResponse;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::RwLock;

use crate::config::PeerConfig;
use crate::db::{Database, DeviceRecord};
use crate::handoff::HandoffManager;
use crate::lifecycle::{Lifecycle, Timing};
use crate::peers::{Peer, NOTICE_PATH};
use crate::push::mock::{manager_of, MockApns, MockFcm};
use crate::push::{test_device, Alert, IncomingCallExtras, PushManager};
use crate::sip::proxy::ProxyRegistration;
use crate::sip::SipProxyManager;

const SECRET: &str = "lifecycle-test-secret-0123456789abcdef";
const MARGIN: Duration = Duration::from_millis(200);
/// Longer than the margin: what happened this long ago is in the past.
const MOVE: Duration = Duration::from_millis(500);

fn timing() -> Timing {
    Timing {
        margin: MARGIN,
        tick: Duration::from_millis(50),
    }
}

/// A PBX that takes REGISTERs and says nothing.
async fn pbx() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while socket.recv_from(&mut buf).await.is_ok() {}
    });
    port
}

struct Gateway {
    db: Database,
    handoff: Arc<HandoffManager>,
    push: Arc<PushManager>,
    lifecycle: Arc<Lifecycle>,
    addr: SocketAddr,
    /// While set, peers' notices are refused.
    down: Arc<AtomicBool>,
    pbx: u16,
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn gateway(
    listener: TcpListener,
    peers: &[&str],
    db: Database,
    push: PushManager,
) -> Gateway {
    let peers = peers
        .iter()
        .map(|url| {
            Peer::open(&PeerConfig {
                url: (*url).to_string(),
                address: None,
            })
            .unwrap()
        })
        .collect();
    let handoff = Arc::new(HandoffManager::new());
    let push = Arc::new(push);
    let lifecycle = Lifecycle::new(
        db.clone(),
        Arc::new(SipProxyManager::new()),
        push.clone(),
        handoff.clone(),
        peers,
        SECRET.to_string(),
        timing(),
    );
    lifecycle.spawn();
    let down = Arc::new(AtomicBool::new(false));
    let flag = down.clone();
    let router = crate::server::build_router(lifecycle.clone(), SECRET.to_string(), 3600, None)
        .layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                let refused = request.uri().path() == NOTICE_PATH && flag.load(Ordering::SeqCst);
                async move {
                    if refused {
                        axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response()
                    } else {
                        next.run(request).await
                    }
                }
            },
        ));
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    Gateway {
        db,
        handoff,
        push,
        lifecycle,
        addr,
        down,
        pbx: pbx().await,
    }
}

/// Two gateways, each the other's peer.
async fn pair() -> (Gateway, Gateway) {
    let (a_listener, a_url) = listener().await;
    let (b_listener, b_url) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let a = gateway(a_listener, &[&b_url], db, PushManager::new_noop()).await;
    let db = Database::connect_in_memory().await.unwrap();
    let b = gateway(b_listener, &[&a_url], db, PushManager::new_noop()).await;
    (a, b)
}

/// What a phone app registers.
#[derive(Clone)]
struct Phone {
    user: &'static str,
    platform: &'static str,
    token: &'static str,
    sip_user: &'static str,
    bundle: Option<&'static str>,
}

const PHONE: Phone = Phone {
    user: "user",
    platform: "android",
    token: "phone-token",
    sip_user: "1001",
    bundle: None,
};

fn jwt(user: &str) -> String {
    crate::auth::create_token(user, SECRET, 600).unwrap()
}

impl Gateway {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    async fn register(&self, phone: &Phone) -> String {
        let response = reqwest::Client::new()
            .post(self.url("/v1/devices"))
            .bearer_auth(jwt(phone.user))
            .json(&serde_json::json!({
                "platform": phone.platform,
                "push_token": phone.token,
                "bundle_id": phone.bundle,
                "sip_username": phone.sip_user,
                "sip_password": "secret",
                "sip_domain": "127.0.0.1",
                "sip_port": self.pbx,
            }))
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success(), "{}", response.status());
        let body: serde_json::Value = response.json().await.unwrap();
        body["device_id"].as_str().unwrap().to_string()
    }

    async fn heartbeat(&self, user: &str, id: &str) -> u16 {
        reqwest::Client::new()
            .post(self.url(&format!("/v1/devices/{id}/heartbeat")))
            .bearer_auth(jwt(user))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    async fn sign_out(&self, user: &str, id: &str) {
        let status = reqwest::Client::new()
            .delete(self.url(&format!("/v1/devices/{id}")))
            .bearer_auth(jwt(user))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status.as_u16(), 204);
    }

    async fn notice(&self, user: &str, age_ms: u64, phone: &Phone) {
        let status = reqwest::Client::new()
            .post(self.url(NOTICE_PATH))
            .bearer_auth(jwt(user))
            .json(&serde_json::json!({
                "age_ms": age_ms,
                "platform": phone.platform,
                "push_token": phone.token,
                "bundle_id": phone.bundle,
                "sip_username": phone.sip_user,
            }))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status.as_u16(), 204);
    }

    async fn active(&self) -> Vec<String> {
        // The startup read refuses a table that changes under it, which a
        // removal in the background may do: read again.
        let devices = loop {
            if let Ok(devices) = self.db.list_active_devices().await {
                break devices;
            }
        };
        let mut ids: Vec<String> = devices.into_iter().map(|d| d.id).collect();
        ids.sort();
        ids
    }

    async fn pending_notices(&self) -> usize {
        self.db.list_peer_notices().await.unwrap().len()
    }

    /// A call from the PBX ringing on `device_id`: its token, and the PBX's
    /// socket.
    async fn ring(&self, device_id: &str) -> (UdpSocket, String) {
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let registration = Arc::new(RwLock::new(ProxyRegistration::for_test(
            socket,
            "pbx.example.com",
            self.handoff.clone(),
        )));
        let invite = "INVITE sip:1001@127.0.0.1 SIP/2.0\r\n\
            Via: SIP/2.0/UDP 127.0.0.1:40000;branch=z9hG4bK-inv\r\n\
            From: <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
            To: <sip:1001@pbx.example.com>\r\n\
            Call-ID: call-1\r\n\
            CSeq: 1 INVITE\r\n\
            Contact: <sip:2000@127.0.0.1:40000>\r\n\
            Content-Length: 0\r\n\r\n";
        let token = self
            .handoff
            .create_pending_call(
                device_id.to_string(),
                "call-1".into(),
                invite.into(),
                pbx.local_addr().unwrap(),
                registration,
                None,
                String::new(),
                0,
                0,
            )
            .await;
        (pbx, token)
    }
}

async fn until(what: &str, mut check: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !check().await {
        assert!(Instant::now() < deadline, "never happened: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn settled(gateway: &Gateway) {
    until("notices delivered", async || {
        gateway.pending_notices().await == 0
    })
    .await;
}

#[tokio::test]
async fn a_phone_that_left_an_unreachable_instance_is_one_device_when_it_returns() {
    let (a, b) = pair().await;
    a.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    a.down.store(true, Ordering::SeqCst);
    let on_b = b.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await.len(), 1, "A has not been told");
    assert_eq!(b.pending_notices().await, 1);

    a.down.store(false, Ordering::SeqCst);
    until("A retires its copy", async || a.active().await.is_empty()).await;
    settled(&b).await;
    assert_eq!(b.active().await, [on_b]);
}

#[tokio::test]
async fn a_to_b_and_back_leaves_one_device_on_a() {
    let (a, b) = pair().await;
    let first = a.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    let on_b = b.register(&PHONE).await;
    until("A retires", async || a.active().await.is_empty()).await;
    tokio::time::sleep(MOVE).await;

    // Failback: register on A, then remove the registration left on B.
    let back = a.register(&PHONE).await;
    assert_eq!(back, first);
    b.sign_out("user", &on_b).await;
    settled(&a).await;
    settled(&b).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, [back]);
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn removing_the_old_copy_after_failing_back_never_reaches_the_new_one() {
    let (a, b) = pair().await;
    let on_b = b.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    // B hears nothing from A, so it still holds its copy at the sign-out.
    b.down.store(true, Ordering::SeqCst);
    let on_a = a.register(&PHONE).await;
    b.sign_out("user", &on_b).await;
    settled(&b).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, [on_a]);
}

#[tokio::test]
async fn a_stale_notice_and_one_within_the_margin_are_ignored() {
    let (a, _b) = pair().await;
    let id = a.register(&PHONE).await;
    a.notice("user", 60_000, &PHONE).await;
    a.notice("user", 0, &PHONE).await;
    assert_eq!(a.active().await, [id]);
}

#[tokio::test]
async fn a_heartbeat_after_the_move_keeps_the_device() {
    let (a, b) = pair().await;
    let id = a.register(&PHONE).await;
    a.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(MOVE).await;
    b.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.heartbeat("user", &id).await, 204);
    a.down.store(false, Ordering::SeqCst);
    settled(&b).await;
    assert_eq!(a.active().await, [id]);
}

#[tokio::test]
async fn a_ringing_call_is_not_cut_and_the_device_goes_after_it() {
    let (a, b) = pair().await;
    let id = a.register(&PHONE).await;
    let (_pbx, call) = a.ring(&id).await;
    tokio::time::sleep(MOVE).await;
    b.register(&PHONE).await;
    settled(&b).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, [id]);
    assert_eq!(a.handoff.pending_count().await, 1);

    a.handoff.reject_call(&call).await.unwrap();
    until("retired after the call", async || {
        a.active().await.is_empty()
    })
    .await;
}

#[tokio::test]
async fn an_answered_call_is_not_cut_and_the_device_goes_after_it() {
    let (a, b) = pair().await;
    let id = a.register(&PHONE).await;
    let (_pbx, call) = a.ring(&id).await;
    a.handoff
        .accept_call(&call, "v=0\r\n".into())
        .await
        .unwrap();
    tokio::time::sleep(MOVE).await;
    b.register(&PHONE).await;
    settled(&b).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, [id]);

    a.handoff.hangup_call(&call).await.unwrap();
    until("retired after the call", async || {
        a.active().await.is_empty()
    })
    .await;
}

#[tokio::test]
async fn watches_other_apps_and_other_users_are_left_alone() {
    let (a_listener, _) = listener().await;
    let (b_listener, b_url) = listener().await;
    let other_app = || PushManager::new_noop().with_listed_app("com.example.other");
    let db = Database::connect_in_memory().await.unwrap();
    let a = gateway(a_listener, &[&b_url], db, other_app()).await;
    let db = Database::connect_in_memory().await.unwrap();
    let b = gateway(b_listener, &[&a.url("")], db, other_app()).await;

    let watch = b
        .register(&Phone {
            platform: "wearos",
            token: "watch-token",
            ..PHONE
        })
        .await;
    let app = b
        .register(&Phone {
            token: "app-token",
            bundle: Some("com.example.other"),
            ..PHONE
        })
        .await;
    let someone_else = b
        .register(&Phone {
            user: "someone-else",
            ..PHONE
        })
        .await;
    let old = b
        .register(&Phone {
            token: "old-phone",
            ..PHONE
        })
        .await;
    tokio::time::sleep(MOVE).await;
    a.register(&PHONE).await;
    settled(&a).await;

    let mut expected = vec![watch, app, someone_else];
    expected.sort();
    assert_eq!(b.active().await, expected);
    assert!(!expected.contains(&old));
}

#[tokio::test]
async fn a_notice_is_never_passed_on() {
    let passed_on = Arc::new(AtomicUsize::new(0));
    let (recorder, url) = listener().await;
    let count = passed_on.clone();
    let router = axum::Router::new().fallback(move || {
        count.fetch_add(1, Ordering::SeqCst);
        async { axum::http::StatusCode::NO_CONTENT }
    });
    tokio::spawn(async move { axum::serve(recorder, router).await });
    let (l, _) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let a = gateway(l, &[&url], db, PushManager::new_noop()).await;
    a.register(&PHONE).await;
    until("its own registration is told", async || {
        passed_on.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::sleep(MOVE).await;
    // It takes effect here, and goes no further.
    a.notice("user", 0, &PHONE).await;
    assert!(a.active().await.is_empty());
    tokio::time::sleep(MOVE).await;
    assert_eq!(passed_on.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn signing_out_reaches_the_peer_by_id_and_by_token() {
    let (a, b) = pair().await;
    // Copies the peer was never told about, as left by an older build.
    for (user, id) in [("user", "stale-1"), ("other", "stale-2")] {
        let mut device = test_device(id, "android");
        device.user_id = user.into();
        device.push_token = "phone-token".into();
        device.created_at -= chrono::Duration::hours(1);
        device.updated_at -= chrono::Duration::hours(1);
        a.db.upsert_device(&device).await.unwrap();
    }
    b.down.store(false, Ordering::SeqCst);
    let mut old_phone = test_device("on-b", "android");
    old_phone.push_token = "phone-token".into();
    old_phone.updated_at -= chrono::Duration::minutes(1);
    b.db.upsert_device(&old_phone).await.unwrap();

    b.sign_out("user", "on-b").await;
    until("sign-out by id reaches A", async || {
        a.active().await == ["stale-2"]
    })
    .await;

    // By platform and token, with nothing left to remove here.
    let status = reqwest::Client::new()
        .delete(b.url("/v1/devices"))
        .bearer_auth(jwt("other"))
        .json(&serde_json::json!({"platform": "android", "push_token": "phone-token"}))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status.as_u16(), 200);
    until("sign-out by token reaches A", async || {
        a.active().await.is_empty()
    })
    .await;
}

#[tokio::test]
async fn a_notice_reaches_a_peer_at_its_pinned_address() {
    let (peer_listener, _) = listener().await;
    let address = peer_listener.local_addr().unwrap();
    let db = Database::connect_in_memory().await.unwrap();
    let peer = gateway(peer_listener, &[], db, PushManager::new_noop()).await;
    peer.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;

    let pinned = Peer::open(&PeerConfig {
        url: format!("http://gateway.test:{}", address.port()),
        address: Some(address.to_string()),
    })
    .unwrap();
    let notice = crate::peers::WireNotice {
        age_ms: 0,
        notice: crate::peers::Notice {
            platform: PHONE.platform.into(),
            push_token: PHONE.token.into(),
            bundle_id: None,
            sip_username: Some(PHONE.sip_user.into()),
        },
    };
    pinned.deliver(PHONE.user, SECRET, &notice).await.unwrap();
    assert!(peer.active().await.is_empty());
}

#[tokio::test]
async fn a_silent_peer_does_not_delay_registration() {
    // Takes connections into its backlog and never answers.
    let (_silent, url) = listener().await;
    let (l, _) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let a = gateway(l, &[&url], db, PushManager::new_noop()).await;
    let started = Instant::now();
    a.register(&PHONE).await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(a.pending_notices().await, 1);
}

#[tokio::test]
async fn a_newer_notice_replaces_the_older_and_the_peers_cancels_ours() {
    let (_silent, url) = listener().await;
    let (l, _) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let a = gateway(l, &[&url], db, PushManager::new_noop()).await;
    a.register(&PHONE).await;
    let first = a.db.list_peer_notices().await.unwrap()[0].effective_ms;
    tokio::time::sleep(MOVE).await;
    a.register(&PHONE).await;
    let pending = a.db.list_peer_notices().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].effective_ms > first);

    // A notice older than ours leaves ours; a newer one cancels it.
    a.notice("user", 60_000, &PHONE).await;
    assert_eq!(a.pending_notices().await, 1);
    tokio::time::sleep(MOVE).await;
    a.notice("user", 0, &PHONE).await;
    assert_eq!(a.pending_notices().await, 0);
}

#[tokio::test]
async fn a_pending_notice_survives_a_restart_and_is_given_up_after_a_day() {
    let dir = std::env::temp_dir().join(format!("gw-outbox-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let url = format!("sqlite:{}?mode=rwc", dir.join("gateway.db").display());
    let (peer_listener, peer_url) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let peer = gateway(peer_listener, &[], db, PushManager::new_noop()).await;
    let stale = peer.register(&PHONE).await;
    peer.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(MOVE).await;

    let (l, _) = listener().await;
    let first = gateway(
        l,
        &[&peer_url],
        Database::connect(&url).await.unwrap(),
        PushManager::new_noop(),
    )
    .await;
    first.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    // Stopped: nothing of it runs or holds the outbox but the file.
    first.lifecycle.stop();
    assert_eq!(peer.active().await, [stale]);

    peer.down.store(false, Ordering::SeqCst);
    let (l, _) = listener().await;
    let second = gateway(
        l,
        &[&peer_url],
        Database::connect(&url).await.unwrap(),
        PushManager::new_noop(),
    )
    .await;
    until("delivered after the restart", async || {
        peer.active().await.is_empty()
    })
    .await;
    settled(&second).await;

    peer.down.store(true, Ordering::SeqCst);
    second.register(&PHONE).await;
    second
        .db
        .age_peer_notices(Duration::from_secs(25 * 3600))
        .await
        .unwrap();
    until("given up", async || second.pending_notices().await == 0).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ── Refused push tokens ─────────────────────────────────────────────────────

const FCM_UNREGISTERED: &str = r#"{"error":{"code":404,"status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}"#;
const APNS_UNREGISTERED: &str = r#"{"reason":"Unregistered","timestamp":1700000000000}"#;

struct Pushing {
    gateway: Gateway,
    fcm: MockFcm,
    apns: MockApns,
}

async fn pushing() -> Pushing {
    let fcm = MockFcm::start().await;
    let apns = MockApns::start().await;
    let (l, _) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let gateway = gateway(l, &[], db, manager_of(&fcm, &apns)).await;
    Pushing { gateway, fcm, apns }
}

impl Pushing {
    async fn add(&self, device: DeviceRecord) -> DeviceRecord {
        self.gateway.db.upsert_device(&device).await.unwrap();
        self.gateway.push.register_device(device.clone()).await;
        device
    }

    /// Whether `id` is still a device a moment after the last answer.
    async fn kept(&self, id: &str) -> bool {
        tokio::time::sleep(MOVE).await;
        self.gateway
            .db
            .get_device(id)
            .await
            .unwrap()
            .unwrap()
            .active
    }

    async fn call(&self, id: &str) {
        let _ = self
            .gateway
            .push
            .send_incoming_call(id, "t", "a@b", None, &IncomingCallExtras::default())
            .await;
    }

    async fn gone(&self, id: &str) {
        until("the device is removed", async || {
            !self
                .gateway
                .db
                .get_device(id)
                .await
                .unwrap()
                .unwrap()
                .active
        })
        .await;
    }
}

fn alert() -> Alert {
    Alert {
        title: "t".into(),
        body: None,
        thread_id: None,
        category: None,
        data: Default::default(),
    }
}

#[tokio::test]
async fn an_unregistered_fcm_token_removes_the_device() {
    let p = pushing().await;
    p.add(test_device("d", "android")).await;
    p.fcm.answer(404, FCM_UNREGISTERED);
    p.call("d").await;
    p.gone("d").await;
    let after = p
        .gateway
        .push
        .send_incoming_call("d", "t", "a@b", None, &IncomingCallExtras::default())
        .await;
    assert!(matches!(after, Err(crate::push::PushError::NoDevice)));
}

#[tokio::test]
async fn an_unregistered_apns_token_removes_the_device() {
    let p = pushing().await;
    p.add(test_device("d", "ios")).await;
    p.apns.answer(410, APNS_UNREGISTERED);
    p.call("d").await;
    p.gone("d").await;
}

#[tokio::test]
async fn any_other_refusal_keeps_the_device() {
    let p = pushing().await;
    p.add(test_device("d", "android")).await;
    p.add(test_device("i", "ios")).await;
    for (status, body) in [
        (404, r#"{"error":{"code":404,"status":"NOT_FOUND"}}"#),
        (404, "not found"),
        (400, FCM_UNREGISTERED),
        (400, r#"{"error":{"status":"INVALID_ARGUMENT"}}"#),
        (401, r#"{"error":{"status":"UNAUTHENTICATED"}}"#),
        (403, r#"{"error":{"status":"PERMISSION_DENIED"}}"#),
        (500, "UNREGISTERED"),
        (503, FCM_UNREGISTERED),
    ] {
        p.fcm.answer(status, body);
        p.call("d").await;
        assert!(p.kept("d").await, "{status} {body}");
    }
    p.fcm
        .set_latency(crate::push::PUSH_TIMEOUT + Duration::from_millis(200));
    p.fcm.answer(404, FCM_UNREGISTERED);
    p.call("d").await;
    assert!(p.kept("d").await, "a timeout");
    for (status, body) in [
        (400, r#"{"reason":"BadDeviceToken"}"#),
        (400, APNS_UNREGISTERED),
        (403, r#"{"reason":"InvalidProviderToken"}"#),
        (410, r#"{"reason":"ExpiredToken"}"#),
        (410, "gone"),
        (500, APNS_UNREGISTERED),
    ] {
        p.apns.answer(status, body);
        p.call("i").await;
        assert!(p.kept("i").await, "{status} {body}");
    }
}

#[tokio::test]
async fn a_refused_alert_token_does_not_remove_a_device_whose_call_token_may_work() {
    let p = pushing().await;
    let mut device = test_device("i", "ios");
    device.alert_token = Some("alert-token".into());
    let device = p.add(device).await;
    p.apns.answer(410, APNS_UNREGISTERED);
    assert!(p.gateway.push.send_alert(&device, &alert()).await.is_err());
    assert!(p.kept("i").await);

    // Android's alert goes to the call token: that one is gone.
    let device = p.add(test_device("a", "android")).await;
    p.fcm.answer(404, FCM_UNREGISTERED);
    assert!(p.gateway.push.send_alert(&device, &alert()).await.is_err());
    p.gone("a").await;
}

#[tokio::test]
async fn a_refusal_of_a_token_the_device_no_longer_has_is_ignored() {
    let p = pushing().await;
    let old = test_device("d", "android");
    let mut new = old.clone();
    new.push_token = "a-new-token".into();
    p.gateway.db.upsert_device(&new).await.unwrap();
    p.gateway.push.register_device(new).await;
    p.fcm.answer(404, FCM_UNREGISTERED);
    assert!(p.gateway.push.send_alert(&old, &alert()).await.is_err());
    assert!(p.kept("d").await);
}

#[tokio::test]
async fn a_refused_token_never_cuts_a_call() {
    let p = pushing().await;
    let device = p.add(test_device("d", "android")).await;
    let (_pbx, call) = p.gateway.ring("d").await;
    p.fcm.answer(404, FCM_UNREGISTERED);
    assert!(p.gateway.push.send_alert(&device, &alert()).await.is_err());
    assert!(p.kept("d").await);
    p.gateway.handoff.reject_call(&call).await.unwrap();
    p.gone("d").await;
}

#[tokio::test]
async fn the_daily_check_validates_android_tokens_only_and_removes_dead_ones() {
    let p = pushing().await;
    p.add(test_device("a", "android")).await;
    p.add(test_device("i", "ios")).await;
    p.fcm.answer(404, FCM_UNREGISTERED);
    p.apns.answer(410, APNS_UNREGISTERED);

    // A device seen for the first time is scheduled, not checked at once.
    p.gateway.lifecycle.check_tokens().await;
    let due = p.gateway.db.token_check_due("a").await.unwrap().unwrap();
    let now = chrono::Utc::now().timestamp_millis();
    assert!(due > now - 1000 && due <= now + 24 * 3600 * 1000);
    assert!(p.fcm.requests().is_empty());

    p.gateway.db.set_token_check_due("a", 0).await.unwrap();
    p.gateway.lifecycle.check_tokens().await;
    let requests = p.fcm.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["validate_only"], true);
    assert_eq!(requests[0]["message"]["token"], "push-a");
    p.gone("a").await;
    assert_eq!(p.apns.requests(), 0);
    assert!(p.kept("i").await);
}

#[tokio::test]
async fn a_good_token_is_checked_again_a_day_later() {
    let p = pushing().await;
    p.add(test_device("a", "android")).await;
    p.gateway.lifecycle.check_tokens().await;
    p.gateway.db.set_token_check_due("a", 0).await.unwrap();
    p.gateway.lifecycle.check_tokens().await;
    let due = p.gateway.db.token_check_due("a").await.unwrap().unwrap();
    let in_a_day = chrono::Utc::now().timestamp_millis() + 24 * 3600 * 1000;
    assert!((due - in_a_day).abs() < 5000);
    assert!(p.kept("a").await);
}
