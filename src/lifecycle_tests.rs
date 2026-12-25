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
use crate::sip::message;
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

/// A PBX that answers every REGISTER with 200.
async fn pbx() -> u16 {
    gated_pbx(Arc::new(AtomicBool::new(true))).await
}

/// A PBX that answers REGISTER once `open` is set; until then it holds them.
async fn gated_pbx(open: Arc<AtomicBool>) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut held = Vec::new();
        loop {
            let wait = Duration::from_millis(20);
            if let Ok(Ok((len, from))) =
                tokio::time::timeout(wait, socket.recv_from(&mut buf)).await
            {
                let text = String::from_utf8_lossy(&buf[..len]).to_string();
                if text.starts_with("REGISTER ") {
                    held.push((text, from));
                }
            }
            if open.load(Ordering::SeqCst) {
                for (text, from) in held.drain(..) {
                    let ok = message::build_simple_response(&text, 200, "OK").unwrap();
                    socket.send_to(ok.as_bytes(), from).await.unwrap();
                }
            }
        }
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
    gateway_timed(listener, peers, db, push, timing()).await
}

async fn gateway_timed(
    listener: TcpListener,
    peers: &[&str],
    db: Database,
    push: PushManager,
    timing: Timing,
) -> Gateway {
    // As `main` does; the tests' own HTTP clients need it too.
    crate::sip::transport::install_default_crypto_provider();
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
        timing,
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
                "kind": "moved",
                "platform": phone.platform,
                "push_token": phone.token,
                "app": "",
                "bundle_id": phone.bundle.unwrap_or_default(),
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

/// Wait until every queued notice was tried and refused, so that none is on
/// its way.
async fn refused(gateway: &Gateway) {
    until("the notices are refused", async || {
        let notices = gateway.db.list_peer_notices().await.unwrap();
        notices.iter().all(|n| n.attempts > 0)
    })
    .await;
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
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, std::slice::from_ref(&id));
    let id = a.register(&PHONE).await;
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
async fn signing_out_by_platform_and_token_reaches_the_peer() {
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
    // With nothing to remove here.
    b.delete_by_token("user", "android", "phone-token").await;
    until("it reaches A", async || a.active().await == ["stale-2"]).await;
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
            kind: crate::peers::Kind::Moved,
            platform: PHONE.platform.into(),
            push_token: PHONE.token.into(),
            app: String::new(),
            bundle_id: String::new(),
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
    // As `main` does with the saved devices.
    for device in second.db.list_active_devices().await.unwrap() {
        let (push, handoff) = (second.push.clone(), second.handoff.clone());
        second
            .lifecycle
            .sip_proxy
            .register_device(device.id.clone(), device.sip_config(), push, handoff)
            .await
            .unwrap();
    }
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

// ── Ways a phone once ended up registered nowhere ───────────────────────────

/// Takes TCP connections and never completes TLS: a PBX node that hangs.
async fn dead_tls() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            held.push(listener.accept().await);
        }
    });
    port
}

impl Gateway {
    /// A registration whose SIP side is a PBX that hangs.
    fn register_hanging(&self, phone: &Phone, port: u16) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .post(self.url("/v1/devices"))
            .bearer_auth(jwt(phone.user))
            .json(&serde_json::json!({
                "platform": phone.platform,
                "push_token": phone.token,
                "bundle_id": phone.bundle,
                "sip_username": phone.sip_user,
                "sip_password": "secret",
                "sip_domain": "127.0.0.1",
                "sip_transport": "tls",
                "sip_port": port,
            }))
    }

    async fn register_tls(&self, phone: &Phone, port: u16) -> String {
        let response = self.register_hanging(phone, port).send().await.unwrap();
        assert!(response.status().is_success(), "{}", response.status());
        let body: serde_json::Value = response.json().await.unwrap();
        body["device_id"].as_str().unwrap().to_string()
    }

    async fn delete_by_token(&self, user: &str, platform: &str, token: &str) {
        let status = reqwest::Client::new()
            .delete(self.url("/v1/devices"))
            .bearer_auth(jwt(user))
            .json(&serde_json::json!({"platform": platform, "push_token": token}))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status.as_u16(), 200);
    }
}

async fn lone(push: PushManager) -> Gateway {
    let (l, _) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    gateway(l, &[], db, push).await
}

// 1
#[tokio::test]
async fn failing_back_while_the_old_instance_is_still_heartbeated_keeps_the_new_registration() {
    // The production margin.
    let (al, au) = listener().await;
    let (bl, bu) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let a = gateway_timed(al, &[&bu], db, PushManager::new_noop(), Timing::default()).await;
    let db = Database::connect_in_memory().await.unwrap();
    let b = gateway_timed(bl, &[&au], db, PushManager::new_noop(), Timing::default()).await;
    let on_b = b.register(&PHONE).await;
    let dead = dead_tls().await;
    let (on_a, status) = tokio::join!(a.register_tls(&PHONE, dead), async {
        tokio::time::sleep(Duration::from_millis(3600)).await;
        b.heartbeat("user", &on_b).await
    });
    assert_eq!(status, 204);
    b.sign_out("user", &on_b).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(a.active().await, [on_a]);
    assert!(b.active().await.is_empty());
}

// 1
#[tokio::test]
async fn removing_a_device_by_id_or_token_leaves_another_phone_of_the_user_alone() {
    let (a, b) = pair().await;
    let one = Phone {
        token: "phone-one",
        ..PHONE
    };
    let two = Phone {
        token: "phone-two",
        ..PHONE
    };
    // Each instance holds its phone from before there were notices.
    a.down.store(true, Ordering::SeqCst);
    b.down.store(true, Ordering::SeqCst);
    let on_a = a.register(&one).await;
    let on_b = b.register(&two).await;
    refused(&a).await;
    refused(&b).await;
    a.db.raw("DELETE FROM peer_notices").await;
    b.db.raw("DELETE FROM peer_notices").await;
    a.down.store(false, Ordering::SeqCst);
    b.down.store(false, Ordering::SeqCst);
    tokio::time::sleep(MOVE).await;
    b.sign_out("user", &on_b).await;
    assert_eq!(b.pending_notices().await, 0, "by id tells nobody");

    a.down.store(true, Ordering::SeqCst);
    b.down.store(true, Ordering::SeqCst);
    b.register(&two).await;
    refused(&b).await;
    a.db.raw("DELETE FROM peer_notices").await;
    b.db.raw("DELETE FROM peer_notices").await;
    a.down.store(false, Ordering::SeqCst);
    tokio::time::sleep(MOVE).await;
    b.delete_by_token("user", "android", "phone-two").await;
    settled(&b).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, [on_a]);
}

// 2
#[tokio::test]
async fn a_moved_notice_is_dropped_once_the_sender_no_longer_holds_the_device() {
    let (a, b) = pair().await;
    let on_b = b.register(&PHONE).await;
    settled(&b).await;
    tokio::time::sleep(MOVE).await;
    b.down.store(true, Ordering::SeqCst);
    let on_a = a.register(&PHONE).await;
    a.sign_out("user", &on_a).await;
    b.down.store(false, Ordering::SeqCst);
    settled(&a).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(b.active().await, [on_b]);
}

// 3
#[tokio::test]
async fn the_contact_time_is_when_the_phone_asked_not_when_the_registration_completed() {
    let a = lone(PushManager::new_noop()).await;
    let dead = dead_tls().await;
    let started = chrono::Utc::now().timestamp_millis();
    let id = a.register_tls(&PHONE, dead).await;
    let finished = chrono::Utc::now().timestamp_millis();
    assert!(finished - started > 1000, "the PBX did not hang");
    let contact = a.db.last_contact_ms(&id).await.unwrap().unwrap();
    // Peers are told that time too, so all instances agree on the order.
    assert!(contact - started < 500, "{}", contact - started);
}

// 4
#[tokio::test]
async fn a_rollback_and_upgrade_again_keeps_what_the_old_build_registered() {
    let dir = std::env::temp_dir().join(format!("gw-rollback-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let url = format!("sqlite:{}?mode=rwc", dir.join("g.db").display());
    let (l, _) = listener().await;
    let db = Database::connect(&url).await.unwrap();
    let a = gateway(l, &[], db, PushManager::new_noop()).await;
    let id = a.register(&PHONE).await;
    a.lifecycle.stop();
    // Contacted an hour ago by this build; the old build, which writes
    // `updated_at` only, took a registration since.
    a.db.raw("UPDATE devices SET last_contact_ms = last_contact_ms - 3600000")
        .await;
    a.db.raw("UPDATE devices SET updated_at = CURRENT_TIMESTAMP")
        .await;
    a.db.defer_retirement(&crate::db::PendingRetirement {
        device_id: id.clone(),
        effective_ms: Some(chrono::Utc::now().timestamp_millis() - 1_800_000),
        dead_token: None,
    })
    .await
    .unwrap();
    let (l, _) = listener().await;
    let db = Database::connect(&url).await.unwrap();
    let again = gateway(l, &[], db, PushManager::new_noop()).await;
    again.notice("user", 1_800_000, &PHONE).await;
    until("the waiting removal is judged", async || {
        again.db.pending_retirements().await.unwrap().is_empty()
    })
    .await;
    assert_eq!(again.active().await, [id]);
    let _ = std::fs::remove_dir_all(&dir);
}

// 5
#[tokio::test]
async fn a_receiver_whose_clock_stepped_forward_still_keeps_a_recent_contact() {
    let a = lone(PushManager::new_noop()).await;
    let id = a.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    // As the database would read after a step of ten minutes.
    a.db.raw("UPDATE devices SET last_contact_ms = last_contact_ms - 600000")
        .await;
    a.notice("user", 2000, &PHONE).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, [id]);
}

// 5
#[tokio::test]
async fn an_implausible_age_is_dropped_by_sender_and_receiver() {
    let (a, b) = pair().await;
    let id = a.register(&PHONE).await;
    settled(&a).await;
    a.db.raw("UPDATE devices SET last_contact_ms = 0").await;
    a.lifecycle.forget_contacts();
    a.notice("user", 26 * 3600 * 1000, &PHONE).await;
    assert_eq!(a.active().await, [id]);

    // The sender's clock went back: its notice is now in the future.
    a.down.store(true, Ordering::SeqCst);
    b.register(&PHONE).await;
    b.db.raw("UPDATE peer_notices SET effective_ms = effective_ms + 600000, next_attempt_ms = 0")
        .await;
    until("dropped unsent", async || b.pending_notices().await == 0).await;
}

// 6
#[tokio::test]
async fn an_app_the_receiver_does_not_know_removes_nothing_by_sip_user() {
    let (al, au) = listener().await;
    let (bl, _) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let a = gateway(al, &[], db, PushManager::new_noop()).await;
    let db = Database::connect_in_memory().await.unwrap();
    let push = PushManager::new_noop().with_listed_app("com.example.other");
    let b = gateway(bl, &[&au], db, push).await;
    let phone = a.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    b.register(&Phone {
        token: "other-app",
        bundle: Some("com.example.other"),
        ..PHONE
    })
    .await;
    settled(&b).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, [phone]);
}

// 6
#[tokio::test]
async fn an_app_the_sender_does_not_know_removes_nothing_by_sip_user() {
    let (al, au) = listener().await;
    let (bl, _) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let push = PushManager::new_noop().with_listed_app("com.example.other");
    let a = gateway(al, &[], db, push).await;
    let db = Database::connect_in_memory().await.unwrap();
    let b = gateway(bl, &[&au], db, PushManager::new_noop()).await;
    let phone = a.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    b.register(&Phone {
        token: "other-app",
        bundle: Some("com.example.other"),
        ..PHONE
    })
    .await;
    settled(&b).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, [phone]);
}

// 7
#[tokio::test]
async fn heartbeats_of_one_user_do_not_wait_for_each_other() {
    let a = lone(PushManager::new_noop().with_listed_app("com.example.other")).await;
    let dead = dead_tls().await;
    let mut ids = Vec::new();
    for phone in [
        PHONE,
        Phone {
            platform: "wearos",
            token: "watch",
            ..PHONE
        },
        Phone {
            token: "other",
            bundle: Some("com.example.other"),
            ..PHONE
        },
    ] {
        ids.push(a.register_tls(&phone, dead).await);
    }
    let started = Instant::now();
    a.heartbeat("user", &ids[0]).await;
    let one = started.elapsed();
    let started = Instant::now();
    tokio::join!(
        a.heartbeat("user", &ids[0]),
        a.heartbeat("user", &ids[1]),
        a.heartbeat("user", &ids[2])
    );
    let three = started.elapsed();
    assert!(three < one + one / 2, "one {one:?}, three {three:?}");
}

// 7
#[tokio::test]
async fn a_hanging_registration_does_not_stall_removals() {
    let a = lone(PushManager::new_noop()).await;
    let dead = dead_tls().await;
    let slow = a.register_tls(&PHONE, dead).await;
    let other = a
        .register(&Phone {
            user: "other",
            ..PHONE
        })
        .await;
    tokio::time::sleep(MOVE).await;
    let heartbeat = tokio::spawn(
        reqwest::Client::new()
            .post(a.url(&format!("/v1/devices/{slow}/heartbeat")))
            .bearer_auth(jwt("user"))
            .send(),
    );
    tokio::time::sleep(MOVE).await;
    let started = Instant::now();
    // Newer than the heartbeat.
    a.notice("user", 0, &PHONE).await;
    a.notice("other", 0, &PHONE).await;
    until("both removed", async || {
        let active = a.active().await;
        !active.contains(&slow) && !active.contains(&other)
    })
    .await;
    assert!(started.elapsed() < Duration::from_secs(1));
    heartbeat.abort();
}

// 8
#[tokio::test]
async fn a_phone_that_hangs_up_does_not_lose_the_notice() {
    let (al, au) = listener().await;
    let (bl, _) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let a = gateway(al, &[], db, PushManager::new_noop()).await;
    let db = Database::connect_in_memory().await.unwrap();
    let b = gateway(bl, &[&au], db, PushManager::new_noop()).await;
    a.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    let gave_up = b
        .register_hanging(&PHONE, dead_tls().await)
        .timeout(Duration::from_millis(300))
        .send()
        .await;
    assert!(gave_up.is_err());
    until("the notice is queued", async || {
        b.pending_notices().await == 1
    })
    .await;
    tokio::time::sleep(MOVE).await;
    // It waits: B has no registration yet.
    assert_eq!(b.pending_notices().await, 1);
    assert_eq!(a.active().await.len(), 1);
    assert_eq!(b.active().await.len(), 1);
}

// 7: the SIP side of a registration runs without the user's lock.
#[tokio::test]
async fn a_device_removed_while_it_registers_keeps_no_sip_registration() {
    let a = lone(PushManager::new_noop()).await;
    let request = a.register_hanging(&PHONE, dead_tls().await);
    let registering = tokio::spawn(request.send());
    until("the row is saved", async || a.active().await.len() == 1).await;
    let id = a.active().await.remove(0);
    a.sign_out("user", &id).await;
    assert!(registering.await.unwrap().unwrap().status().is_success());
    let status: serde_json::Value = reqwest::Client::new()
        .get(a.url(&format!("/v1/devices/{id}")))
        .bearer_auth(jwt("user"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["sip_status"], "unknown");
    assert_eq!(status["active"], false);
}

// 1 and 5
#[tokio::test]
async fn an_instance_whose_clock_stepped_back_does_not_take_the_phone_from_its_peer() {
    let (a, b) = pair().await;
    let on_b = b.register(&PHONE).await;
    settled(&b).await;
    // B's clock steps back 10 minutes: what it stored is now in its future.
    b.db.raw("UPDATE devices SET last_contact_ms = last_contact_ms + 600000")
        .await;
    tokio::time::sleep(MOVE).await;
    // B cannot reach A for a moment.
    a.down.store(true, Ordering::SeqCst);
    let on_a = a.register(&PHONE).await;
    b.sign_out("user", &on_b).await;
    tokio::time::sleep(MOVE).await;
    a.down.store(false, Ordering::SeqCst);
    settled(&b).await;
    tokio::time::sleep(MOVE).await;
    assert_eq!(a.active().await, [on_a]);
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn the_old_copy_goes_only_once_the_new_one_has_registered() {
    let (al, au) = listener().await;
    let (bl, _) = listener().await;
    let db = Database::connect_in_memory().await.unwrap();
    let a = gateway(al, &[], db, PushManager::new_noop()).await;
    let db = Database::connect_in_memory().await.unwrap();
    let mut b = gateway(bl, &[&au], db, PushManager::new_noop()).await;
    let open = Arc::new(AtomicBool::new(false));
    b.pbx = gated_pbx(open.clone()).await;
    let old = a.register(&PHONE).await;
    tokio::time::sleep(MOVE).await;
    b.register(&PHONE).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(a.active().await, [old], "B cannot ring the phone yet");
    assert_eq!(b.pending_notices().await, 1);

    open.store(true, Ordering::SeqCst);
    let registered = Instant::now();
    until("A lets go", async || a.active().await.is_empty()).await;
    assert!(registered.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn a_registration_that_finishes_after_the_phone_moved_is_removed() {
    let (a, mut b) = pair().await;
    let open = Arc::new(AtomicBool::new(false));
    b.pbx = gated_pbx(open.clone()).await;
    let dead = dead_tls().await;
    let on_a = tokio::spawn(a.register_hanging(&PHONE, dead).send());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let on_b = b.register(&PHONE).await;
    on_a.await.unwrap().unwrap();
    open.store(true, Ordering::SeqCst);
    settled(&b).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(b.active().await, [on_b]);
    assert!(
        a.active().await.is_empty(),
        "A still holds a copy, nothing pending"
    );
}
