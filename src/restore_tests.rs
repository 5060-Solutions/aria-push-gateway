//! Calls over a restart of the gateway, against a fake PBX on loopback.
//!
//! Each gateway "process" runs on a runtime of its own, over one database
//! file. Dropping the runtime ends every task and closes every socket with no
//! chance to tidy up, as a killed process would.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};

use crate::call_store::{CallStore, SavedCall};
use crate::db::{Database, DeviceRecord};
use crate::handoff::{ByeTiming, CallOwner, HandoffManager, RESTORE_CSEQ_JUMP};
use crate::push::mock::MockFcm;
use crate::push::PushManager;
use crate::sip::message;
use crate::sip::pbx_sim::TestCa;
use crate::sip::proxy::{OriginateOptions, SipProxyManager};
use crate::sip::resolver::{SrvRecord, SrvResolver, StaticDns};
use crate::sip::transport::{frame, Frame, TlsClient};

const DEVICE: &str = "dev-1";
const USER: &str = "user-1";
const APP_SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";
const PBX_SDP: &str = "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0\r\n";

/// A database file, removed when the test ends.
struct DbFile(PathBuf);

impl DbFile {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("gw-restore-{}.db", uuid::Uuid::new_v4())))
    }

    fn url(&self) -> String {
        format!("sqlite:{}?mode=rwc", self.0.display())
    }

    async fn open(&self) -> Database {
        Database::connect(&self.url()).await.unwrap()
    }
}

impl Drop for DbFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A UDP PBX: answers REGISTER and hands everything else to the test.
struct Pbx {
    socket: Arc<UdpSocket>,
    addr: SocketAddr,
    seen: mpsc::UnboundedReceiver<(String, SocketAddr)>,
    registered: mpsc::UnboundedReceiver<SocketAddr>,
}

impl Pbx {
    async fn start() -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let (seen_tx, seen) = mpsc::unbounded_channel();
        let (registered_tx, registered) = mpsc::unbounded_channel();
        let receiving = socket.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((len, from)) = receiving.recv_from(&mut buf).await {
                let text = String::from_utf8_lossy(&buf[..len]).to_string();
                if message::is_request(&text) && text.starts_with("REGISTER ") {
                    let ok = register_ok(&text);
                    let _ = receiving.send_to(ok.as_bytes(), from).await;
                    let _ = registered_tx.send(from);
                } else {
                    let _ = seen_tx.send((text, from));
                }
            }
        });
        Self {
            socket,
            addr,
            seen,
            registered,
        }
    }

    async fn send(&self, to: SocketAddr, msg: &str) {
        self.socket.send_to(msg.as_bytes(), to).await.unwrap();
    }

    /// The next message starting with `what`, skipping others.
    async fn next(&mut self, what: &str) -> (String, SocketAddr) {
        loop {
            let (msg, from) = tokio::time::timeout(Duration::from_secs(5), self.seen.recv())
                .await
                .unwrap_or_else(|_| panic!("nothing like {what:?} arrived"))
                .unwrap();
            if msg.starts_with(what) {
                return (msg, from);
            }
        }
    }

    async fn register_from(&mut self) -> SocketAddr {
        tokio::time::timeout(Duration::from_secs(5), self.registered.recv())
            .await
            .expect("no REGISTER")
            .unwrap()
    }

    /// Answer `request` with `status`.
    async fn answer(&self, request: &str, from: SocketAddr, status: u16) {
        let contact = format!("Contact: <sip:pbx@{}>\r\n", self.addr);
        let body = (status == 200 && request.starts_with("INVITE "))
            .then_some(("application/sdp", PBX_SDP));
        let response = message::build_response(
            request,
            status,
            "Answer",
            Some("pbxtag"),
            false,
            &contact,
            body,
        )
        .unwrap();
        self.send(from, &response).await;
    }
}

fn register_ok(register: &str) -> String {
    let contact = message::extract_header(register, "Contact").unwrap_or_default();
    message::build_response(
        register,
        200,
        "OK",
        Some("reg"),
        false,
        &format!("Contact: {contact}\r\nExpires: 3600\r\n"),
        None,
    )
    .unwrap()
}

fn device(pbx: SocketAddr, transport: &str) -> DeviceRecord {
    let now = chrono::Utc::now();
    DeviceRecord {
        id: DEVICE.into(),
        user_id: USER.into(),
        platform: "android".into(),
        push_token: "push".into(),
        bundle_id: None,
        alert_token: None,
        originate: false,
        device_model: None,
        app_version: None,
        sip_username: "1001".into(),
        sip_password: "secret".into(),
        sip_domain: "127.0.0.1".into(),
        sip_registrar: None,
        sip_transport: transport.into(),
        sip_port: i64::from(pbx.port()),
        sip_auth_username: None,
        sip_display_name: String::new(),
        active: true,
        created_at: now,
        updated_at: now,
        last_register_at: None,
        quiet_until_ms: None,
    }
}

struct Options {
    /// How long a check waits for its answer.
    timeout: Duration,
    /// The slow repeat of the check.
    recheck: Duration,
    /// The CA the gateway trusts for TLS.
    ca: Option<String>,
    /// How long a transfer waits for its first NOTIFY.
    notify: Duration,
    /// How long before an `unknown` is asked about again; `None` keeps the
    /// production value.
    confirm: Option<Duration>,
    /// The DNS the gateway sees, and its fallback registrar.
    dns: Option<(StaticDns, Option<String>)>,
    /// Shorter timers for an owed BYE.
    bye: Option<ByeTiming>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
            recheck: Duration::from_millis(200),
            ca: None,
            notify: Duration::from_secs(30),
            confirm: Some(Duration::from_millis(300)),
            dns: None,
            bye: None,
        }
    }
}

/// One running gateway.
struct Gateway {
    runtime: tokio::runtime::Handle,
    handoff: Arc<HandoffManager>,
    proxy: Arc<SipProxyManager>,
    db: Database,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Gateway {
    /// Start as `main` does: restore from the database at `url`.
    async fn start(url: String, fcm: &MockFcm) -> Self {
        Self::start_with(url, fcm.manager(DEVICE).await, Options::default()).await
    }

    async fn start_opts(url: String, fcm: &MockFcm, options: Options) -> Self {
        Self::start_with(url, fcm.manager(DEVICE).await, options).await
    }

    async fn start_with(url: String, push: Arc<PushManager>, options: Options) -> Self {
        let (up_tx, up_rx) = oneshot::channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let db = Database::connect(&url).await.unwrap();
                let mut handoff = HandoffManager::new()
                    .with_store(CallStore::new(db.clone()))
                    .with_probe_timing(options.timeout, options.recheck)
                    .with_refer_notify_timeout(options.notify);
                if let Some(delay) = options.confirm {
                    handoff = handoff.with_confirm_delay(delay);
                }
                if let Some(timing) = options.bye {
                    handoff = handoff.with_bye_timing(timing);
                }
                let handoff = Arc::new(handoff);
                let mut proxy = SipProxyManager::new();
                if let Some((table, fallback)) = options.dns {
                    proxy = proxy.with_resolver(
                        SrvResolver::with_static(table).with_fallback_registrar(fallback),
                    );
                }
                if let Some(ca) = options.ca {
                    proxy = proxy.with_tls(TlsClient::trusting_only(ca.as_bytes()).unwrap());
                }
                let proxy = Arc::new(proxy);
                let devices = db.list_active_devices().await.unwrap();
                proxy.restore(&db, devices, push, handoff.clone()).await;
                let _ = up_tx.send((tokio::runtime::Handle::current(), handoff, proxy, db));
                let _ = stopped.await;
            });
        });
        let (runtime, handoff, proxy, db) = up_rx.await.expect("the gateway started");
        Self {
            runtime,
            handoff,
            proxy,
            db,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// Run `f` inside the gateway.
    async fn run<T: Send + 'static>(&self, f: impl Future<Output = T> + Send + 'static) -> T {
        self.runtime.spawn(f).await.unwrap()
    }

    /// Write out queued call state, then stop dead.
    async fn kill(self) {
        let handoff = self.handoff.clone();
        self.run(async move { handoff.flush().await }).await;
        self.crash().await;
    }

    /// Stop dead, keeping only what is already written.
    async fn crash(mut self) {
        let handoff = self.handoff.clone();
        self.run(async move { handoff.abandon_for_test().await })
            .await;
        self.stop.take();
        let thread = self.thread.take().unwrap();
        tokio::task::spawn_blocking(move || thread.join().unwrap())
            .await
            .unwrap();
        drop(self);
    }

    async fn status(&self, token: &str) -> serde_json::Value {
        let (handoff, token) = (self.handoff.clone(), token.to_string());
        self.run(
            async move { serde_json::to_value(handoff.get_call_status(&token).await).unwrap() },
        )
        .await
    }

    async fn owner(&self, token: &str) -> Option<CallOwner> {
        let (handoff, token) = (self.handoff.clone(), token.to_string());
        self.run(async move { handoff.call_owner(&token).await })
            .await
    }

    async fn hangup(&self, token: &str) {
        let (handoff, token) = (self.handoff.clone(), token.to_string());
        self.run(async move { handoff.hangup_call(&token).await.unwrap() })
            .await;
    }

    /// Wait until `/status` reports `status` for `token`.
    async fn wait_status(&self, token: &str, status: &str) -> serde_json::Value {
        for _ in 0..250 {
            let now = self.status(token).await;
            if now["status"] == status {
                return now;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "the call never became {status}: {}",
            self.status(token).await
        );
    }
}

/// A connected call as the test sees it.
struct Call {
    token: String,
    call_id: String,
    /// The PBX's end of the dialog, as `From` of its requests.
    pbx_end: String,
    gateway_end: String,
    /// Where the PBX sends this dialog's requests.
    gateway: SocketAddr,
    /// The CSeq of the gateway's latest request on this dialog.
    cseq: u32,
}

impl Call {
    fn request(&self, pbx: &Pbx, method: &str, cseq: u32, extra: &str, body: &str) -> String {
        format!(
            "{method} sip:aria-gateway@{gateway} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {pbx};branch={branch}\r\n\
             From: {from}\r\n\
             To: {to}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq} {method}\r\n\
             Contact: <sip:pbx@{pbx}>\r\n\
             {extra}Content-Length: {len}\r\n\r\n{body}",
            gateway = self.gateway,
            pbx = pbx.addr,
            branch = message::generate_branch(),
            from = self.pbx_end,
            to = self.gateway_end,
            call_id = self.call_id,
            len = body.len(),
        )
    }
}

fn header(msg: &str, name: &str) -> String {
    message::extract_header(msg, name).unwrap_or_else(|| panic!("no {name} in {msg}"))
}

fn cseq(msg: &str) -> u32 {
    header(msg, "CSeq")
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// A database with the test device, a PBX, a push mock and a gateway.
async fn setup() -> (DbFile, Pbx, MockFcm, Gateway) {
    crate::sip::transport::install_default_crypto_provider();
    let db = DbFile::new();
    let pbx = Pbx::start().await;
    db.open()
        .await
        .upsert_device(&device(pbx.addr, "udp"))
        .await
        .unwrap();
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start(db.url(), &fcm).await;
    (db, pbx, fcm, gateway)
}

async fn incoming(pbx: &mut Pbx, fcm: &mut MockFcm, gateway: &Gateway) -> Call {
    let to = pbx.register_from().await;
    let call_id = format!("in-{}", uuid::Uuid::new_v4());
    let pbx_end = "<sip:2000@127.0.0.1>;tag=pbxtag".to_string();
    let invite = format!(
        "INVITE sip:1001@{to} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {addr};branch={branch}\r\n\
         From: {pbx_end}\r\n\
         To: <sip:1001@127.0.0.1>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:2000@{addr}>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {len}\r\n\r\n{PBX_SDP}",
        addr = pbx.addr,
        branch = message::generate_branch(),
        len = PBX_SDP.len(),
    );
    pbx.send(to, &invite).await;
    let (token, _) = tokio::time::timeout(Duration::from_secs(5), fcm.delivered.recv())
        .await
        .expect("no push")
        .unwrap();
    let handoff = gateway.handoff.clone();
    let accept = token.clone();
    gateway
        .run(async move {
            handoff
                .accept_call(&accept, APP_SDP.to_string())
                .await
                .unwrap()
        })
        .await;
    let (ok, from) = pbx.next("SIP/2.0 200").await;
    let call = Call {
        token,
        call_id,
        pbx_end,
        gateway_end: header(&ok, "To"),
        gateway: from,
        cseq: 0,
    };
    let ack = call.request(pbx, "ACK", 1, "", "");
    pbx.send(from, &ack).await;
    call
}

async fn outgoing(pbx: &mut Pbx, gateway: &Gateway) -> Call {
    let account = device(pbx.addr, "udp").sip_config();
    let (proxy, handoff) = (gateway.proxy.clone(), gateway.handoff.clone());
    let target = format!("sip:2000@{}", pbx.addr);
    let placing = gateway.runtime.spawn(async move {
        proxy
            .originate_call(
                &target,
                APP_SDP,
                &account,
                USER,
                OriginateOptions::default(),
                handoff,
            )
            .await
            .unwrap()
    });
    let (invite, from) = pbx.next("INVITE ").await;
    pbx.answer(&invite, from, 200).await;
    pbx.next("ACK ").await;
    let (token, _) = placing.await.unwrap();
    Call {
        token,
        call_id: header(&invite, "Call-ID"),
        pbx_end: format!("{};tag=pbxtag", header(&invite, "To")),
        gateway_end: header(&invite, "From"),
        gateway: from,
        cseq: cseq(&invite),
    }
}

/// The answer to an OPTIONS in a dialog: `status`, with `X-Aria-Dialog` when
/// `dialog` names one.
fn verdict(check: &str, status: u16, dialog: Option<&str>) -> String {
    let extra = dialog.map_or(String::new(), |d| format!("X-Aria-Dialog: {d}\r\n"));
    message::build_response(check, status, "Answer", Some("pbxtag"), false, &extra, None).unwrap()
}

/// The check the restarted gateway makes, answered with `status` and
/// `dialog`.
async fn answer_check(pbx: &mut Pbx, call: &mut Call, status: u16, dialog: Option<&str>) -> String {
    let (check, from) = pbx.next("OPTIONS ").await;
    assert_eq!(header(&check, "Call-ID"), call.call_id);
    assert_eq!(from, call.gateway, "the same local address and port");
    assert!(cseq(&check) > call.cseq + RESTORE_CSEQ_JUMP);
    assert!(header(&check, "Contact").contains(&call.gateway.to_string()));
    call.cseq = cseq(&check);
    pbx.send(from, &verdict(&check, status, dialog)).await;
    check
}

/// Restart and have the PBX confirm the call.
async fn restart(
    db: &DbFile,
    fcm: &MockFcm,
    gateway: Gateway,
    pbx: &mut Pbx,
    call: &mut Call,
) -> Gateway {
    gateway.kill().await;
    let gateway = Gateway::start(db.url(), fcm).await;
    answer_check(pbx, call, 200, Some("known")).await;
    gateway
}

async fn pbx_bye(pbx: &mut Pbx, gateway: &Gateway, call: &Call, extra: &str) {
    let bye = call.request(pbx, "BYE", 900, extra, "");
    pbx.send(call.gateway, &bye).await;
    pbx.next("SIP/2.0 200").await;
    gateway.wait_status(&call.token, "ended").await;
}

async fn app_hangup(pbx: &mut Pbx, gateway: &Gateway, call: &Call) {
    gateway.hangup(&call.token).await;
    let (bye, from) = pbx.next("BYE ").await;
    assert_eq!(header(&bye, "Call-ID"), call.call_id);
    assert!(cseq(&bye) > call.cseq);
    pbx.answer(&bye, from, 200).await;
}

async fn pbx_refresh(pbx: &mut Pbx, call: &Call) {
    let refresh = call.request(
        pbx,
        "INVITE",
        901,
        "Content-Type: application/sdp\r\n",
        PBX_SDP,
    );
    pbx.send(call.gateway, &refresh).await;
    let (ok, from) = pbx.next("SIP/2.0 200").await;
    assert!(ok.ends_with(APP_SDP), "our session: {ok}");
    let ack = call.request(pbx, "ACK", 901, "", "");
    pbx.send(from, &ack).await;
}

async fn app_media_update(pbx: &mut Pbx, gateway: &Gateway, call: &mut Call) {
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let sdp = APP_SDP.replace("m=audio 4000", "m=audio 4002");
    let updating = gateway
        .runtime
        .spawn(async move { handoff.update_media(&token, &sdp).await });
    let (invite, from) = pbx.next("INVITE ").await;
    assert!(cseq(&invite) > call.cseq);
    call.cseq = cseq(&invite);
    pbx.answer(&invite, from, 200).await;
    pbx.next("ACK ").await;
    assert_eq!(updating.await.unwrap().unwrap(), PBX_SDP);
}

/// Who `/status`, hangup and the rest are limited to.
async fn assert_owner(gateway: &Gateway, call: &Call, owner: CallOwner) {
    assert_eq!(gateway.owner(&call.token).await, Some(owner));
}

#[tokio::test]
async fn an_incoming_call_survives_a_restart() {
    let (db, mut pbx, mut fcm, gateway) = setup().await;
    let mut call = incoming(&mut pbx, &mut fcm, &gateway).await;
    let gateway = restart(&db, &fcm, gateway, &mut pbx, &mut call).await;

    assert_eq!(gateway.status(&call.token).await["status"], "active");
    assert_owner(&gateway, &call, CallOwner::Device(DEVICE.into())).await;
    // The registration took its port back, so its Contact is unchanged.
    assert_eq!(pbx.register_from().await, call.gateway);
    pbx_refresh(&mut pbx, &call).await;
    app_media_update(&mut pbx, &gateway, &mut call).await;
    app_hangup(&mut pbx, &gateway, &call).await;
    assert_eq!(gateway.status(&call.token).await["status"], "unknown");
    wait_no_rows(&db).await;
    gateway.kill().await;
}

#[tokio::test]
async fn the_pbx_can_hang_up_an_incoming_call_after_a_restart() {
    let (db, mut pbx, mut fcm, gateway) = setup().await;
    let mut call = incoming(&mut pbx, &mut fcm, &gateway).await;
    let gateway = restart(&db, &fcm, gateway, &mut pbx, &mut call).await;
    pbx_bye(&mut pbx, &gateway, &call, "").await;
    assert_eq!(
        gateway.status(&call.token).await["reason"],
        "bye_from_remote"
    );
    gateway.kill().await;
}

#[tokio::test]
async fn an_outgoing_call_survives_two_restarts() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let mut call = outgoing(&mut pbx, &gateway).await;
    let gateway = restart(&db, &fcm, gateway, &mut pbx, &mut call).await;
    let gateway = restart(&db, &fcm, gateway, &mut pbx, &mut call).await;

    assert_eq!(gateway.status(&call.token).await["status"], "active");
    assert_owner(&gateway, &call, CallOwner::User(USER.into())).await;
    pbx_refresh(&mut pbx, &call).await;
    app_media_update(&mut pbx, &gateway, &mut call).await;
    app_hangup(&mut pbx, &gateway, &call).await;
    gateway.kill().await;
}

#[tokio::test]
async fn the_pbx_can_hang_up_an_outgoing_call_after_a_restart() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let mut call = outgoing(&mut pbx, &gateway).await;
    let gateway = restart(&db, &fcm, gateway, &mut pbx, &mut call).await;
    pbx_bye(&mut pbx, &gateway, &call, "").await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_restored_call_can_be_transferred() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let mut call = outgoing(&mut pbx, &gateway).await;
    let gateway = restart(&db, &fcm, gateway, &mut pbx, &mut call).await;

    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let transferring = gateway
        .runtime
        .spawn(async move { handoff.transfer_call(&token, "1002").await });
    let (refer, from) = pbx.next("REFER ").await;
    assert!(cseq(&refer) > call.cseq);
    pbx.answer(&refer, from, 202).await;
    transferring.await.unwrap().unwrap();
    let notify = call.request(
        &pbx,
        "NOTIFY",
        902,
        "Event: refer\r\nSubscription-State: terminated\r\nContent-Type: message/sipfrag\r\n",
        "SIP/2.0 200 OK\r\n",
    );
    pbx.send(from, &notify).await;
    let (bye, from) = pbx.next("BYE ").await;
    pbx.answer(&bye, from, 200).await;
    assert_eq!(
        gateway.wait_status(&call.token, "ended").await["reason"],
        "transferred"
    );
    gateway.kill().await;
}

/// Panic if anything but another check arrives within `window`.
async fn only_checks(pbx: &mut Pbx, window: Duration) {
    let until = tokio::time::Instant::now() + window;
    while let Ok(Some((msg, _))) = tokio::time::timeout_at(until, pbx.seen.recv()).await {
        assert!(msg.starts_with("OPTIONS "), "sent {msg}");
    }
}

#[tokio::test]
async fn a_call_the_pbx_no_longer_has_is_reported_ended() {
    for (status, dialog) in [(200, Some("unknown")), (481, None)] {
        let (db, mut pbx, mut fcm, gateway) = setup().await;
        let mut call = incoming(&mut pbx, &mut fcm, &gateway).await;
        gateway.kill().await;
        let gateway = Gateway::start(db.url(), &fcm).await;
        answer_check(&mut pbx, &mut call, status, dialog).await;
        let (again, from) = next_check(&mut pbx, call.cseq).await;
        pbx.send(from, &verdict(&again, status, dialog)).await;

        let ended = gateway.wait_status(&call.token, "ended").await;
        assert_eq!(ended["reason"], "bye_from_remote", "{status}");
        assert_owner(&gateway, &call, CallOwner::Device(DEVICE.into())).await;
        // No BYE: the PBX has nothing to end.
        let until = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Some((msg, _))) = tokio::time::timeout_at(until, pbx.seen.recv()).await {
            assert!(!msg.starts_with("BYE "), "{msg}");
        }
        gateway.kill().await;
        assert!(db.open().await.list_calls().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn an_answer_that_does_not_say_unknown_keeps_the_call() {
    for (status, dialog) in [
        (100, None),
        (200, None),
        (200, Some("known")),
        (401, None),
        (403, None),
        (404, None),
        (408, None),
        (500, None),
    ] {
        let (db, mut pbx, fcm, gateway) = setup().await;
        let mut call = outgoing(&mut pbx, &gateway).await;
        gateway.kill().await;
        let gateway = Gateway::start(db.url(), &fcm).await;
        answer_check(&mut pbx, &mut call, status, dialog).await;
        only_checks(&mut pbx, Duration::from_millis(700)).await;
        assert_eq!(
            gateway.status(&call.token).await["status"],
            "active",
            "{status}"
        );
        gateway.kill().await;
    }
}

#[tokio::test]
async fn a_check_nobody_answers_keeps_the_call_and_is_repeated() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let call = outgoing(&mut pbx, &gateway).await;
    gateway.kill().await;
    let gateway = Gateway::start(db.url(), &fcm).await;
    let (first, _) = pbx.next("OPTIONS ").await;
    // Past the 2 s the check waits: no BYE, and it is asked again.
    loop {
        let (msg, _) = tokio::time::timeout(Duration::from_secs(5), pbx.seen.recv())
            .await
            .expect("not asked again")
            .unwrap();
        assert!(msg.starts_with("OPTIONS "), "sent {msg}");
        if cseq(&msg) != cseq(&first) {
            break;
        }
    }
    assert_eq!(gateway.status(&call.token).await["status"], "active");
    gateway.kill().await;
}

#[tokio::test]
async fn an_unanswered_check_does_not_delay_the_app() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let mut call = outgoing(&mut pbx, &gateway).await;
    gateway.kill().await;
    let slow = Options {
        timeout: Duration::from_secs(30),
        ..Options::default()
    };
    let gateway = Gateway::start_opts(db.url(), &fcm, slow).await;
    let (check, _) = pbx.next("OPTIONS ").await;
    call.cseq = cseq(&check);
    let began = std::time::Instant::now();
    app_media_update(&mut pbx, &gateway, &mut call).await;
    assert!(began.elapsed() < Duration::from_secs(2));
    gateway.kill().await;
}

/// The description to restore is the one last offered: the PBX may have
/// accepted it, and the phone has moved to it.
#[tokio::test]
async fn a_crash_during_a_media_update_restores_the_offered_session() {
    let (db, mut pbx, mut fcm, gateway) = setup().await;
    let mut call = incoming(&mut pbx, &mut fcm, &gateway).await;
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let sdp = APP_SDP.replace("m=audio 4000", "m=audio 4002");
    gateway
        .runtime
        .spawn(async move { handoff.update_media(&token, &sdp).await });
    let (invite, _) = pbx.next("INVITE ").await;
    call.cseq = cseq(&invite);
    gateway.crash().await;

    let gateway = Gateway::start(db.url(), &fcm).await;
    answer_check(&mut pbx, &mut call, 200, Some("known")).await;
    let refresh = call.request(
        &pbx,
        "INVITE",
        901,
        "Content-Type: application/sdp\r\n",
        PBX_SDP,
    );
    pbx.send(call.gateway, &refresh).await;
    // The answer to the first INVITE may come again before it.
    let ok = loop {
        let (ok, _) = pbx.next("SIP/2.0 200").await;
        if ok.contains("CSeq: 901 INVITE") {
            break ok;
        }
    };
    assert!(ok.contains("m=audio 4002"), "{ok}");
    gateway.kill().await;
}

#[tokio::test]
async fn an_ended_call_keeps_its_reason_over_a_restart() {
    let (db, mut pbx, mut fcm, gateway) = setup().await;
    let call = incoming(&mut pbx, &mut fcm, &gateway).await;
    let up = outgoing(&mut pbx, &gateway).await;
    pbx_bye(&mut pbx, &gateway, &call, "X-Aria-Ended: moved\r\n").await;
    gateway.kill().await;

    let gateway = Gateway::start(db.url(), &fcm).await;
    let ended = gateway.status(&call.token).await;
    assert_eq!(ended["status"], "ended");
    assert_eq!(ended["reason"], "moved");
    assert_owner(&gateway, &call, CallOwner::Device(DEVICE.into())).await;
    assert_eq!(gateway.status(&up.token).await["status"], "active");
    gateway.kill().await;
}

#[tokio::test]
async fn the_cseq_stays_ahead_when_the_last_writes_were_lost() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let mut call = outgoing(&mut pbx, &gateway).await;
    let handoff = gateway.handoff.clone();
    gateway.run(async move { handoff.flush().await }).await;
    let stale = gateway.db.list_calls().await.unwrap();
    app_media_update(&mut pbx, &gateway, &mut call).await;
    app_media_update(&mut pbx, &gateway, &mut call).await;
    gateway.kill().await;
    let database = db.open().await;
    for (call_id, data) in stale {
        database.save_call(&call_id, &data).await.unwrap();
    }

    let gateway = Gateway::start(db.url(), &fcm).await;
    let (check, _) = pbx.next("OPTIONS ").await;
    assert!(cseq(&check) > call.cseq);
    gateway.kill().await;
}

#[tokio::test]
async fn a_call_whose_port_is_taken_is_given_a_new_contact() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let call = outgoing(&mut pbx, &gateway).await;
    gateway.kill().await;
    let _squatter = UdpSocket::bind(("0.0.0.0", call.gateway.port()))
        .await
        .unwrap();

    let gateway = Gateway::start(db.url(), &fcm).await;
    let (check, from) = pbx.next("OPTIONS ").await;
    assert_ne!(from.port(), call.gateway.port());
    assert!(header(&check, "Contact").contains(&from.to_string()));
    pbx.send(from, &verdict(&check, 200, Some("known"))).await;
    // It is asked again, from the new address.
    let (again, from) = loop {
        let (next, from) = pbx.next("OPTIONS ").await;
        if cseq(&next) != cseq(&check) {
            break (next, from);
        }
    };
    pbx.answer(&again, from, 481).await;
    let (confirming, from) = next_check(&mut pbx, cseq(&again)).await;
    pbx.answer(&confirming, from, 481).await;
    gateway.wait_status(&call.token, "ended").await;
    gateway.kill().await;
}

/// Rewrite a saved call with `change`.
async fn edit_saved(db: &DbFile, call_id: &str, change: impl FnOnce(&mut SavedCall)) {
    let database = db.open().await;
    let calls = database.list_calls().await.unwrap();
    let (call_id, data) = calls.into_iter().find(|(id, _)| id == call_id).unwrap();
    let mut saved: SavedCall = serde_json::from_str(&data).unwrap();
    change(&mut saved);
    database
        .save_call(&call_id, &serde_json::to_string(&saved).unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_relayed_call_is_ended_not_restored() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let call = outgoing(&mut pbx, &gateway).await;
    gateway.kill().await;
    edit_saved(&db, &call.call_id, |saved| saved.relayed = true).await;

    let gateway = Gateway::start(db.url(), &fcm).await;
    let (bye, from) = pbx.next("BYE ").await;
    assert!(cseq(&bye) > call.cseq);
    pbx.answer(&bye, from, 200).await;
    assert_eq!(
        gateway.wait_status(&call.token, "ended").await["reason"],
        "no_media"
    );
    gateway.kill().await;
}

#[tokio::test]
async fn stale_calls_are_dropped() {
    let old = |saved: &mut SavedCall| saved.created_at -= chrono::TimeDelta::hours(25);
    let orphan = |saved: &mut SavedCall| saved.owner = CallOwner::Device("gone".into());
    let changes: [fn(&mut SavedCall); 2] = [old, orphan];
    for change in changes {
        let (db, mut pbx, fcm, gateway) = setup().await;
        let call = outgoing(&mut pbx, &gateway).await;
        let fresh = outgoing(&mut pbx, &gateway).await;
        gateway.kill().await;
        edit_saved(&db, &call.call_id, change).await;

        let gateway = Gateway::start(db.url(), &fcm).await;
        assert_eq!(gateway.status(&call.token).await["status"], "unknown");
        assert_eq!(gateway.status(&fresh.token).await["status"], "active");
        assert_eq!(gateway.db.list_calls().await.unwrap().len(), 1);
        gateway.kill().await;
    }
}

#[tokio::test]
async fn a_database_that_fails_does_not_fail_a_restored_call() {
    let (db, mut pbx, mut fcm, gateway) = setup().await;
    let mut call = incoming(&mut pbx, &mut fcm, &gateway).await;
    let gateway = restart(&db, &fcm, gateway, &mut pbx, &mut call).await;
    let database = gateway.db.clone();
    gateway
        .run(async move { database.break_for_test().await })
        .await;

    app_media_update(&mut pbx, &gateway, &mut call).await;
    app_hangup(&mut pbx, &gateway, &call).await;
    let handoff = gateway.handoff.clone();
    gateway.run(async move { handoff.flush().await }).await;
    gateway.kill().await;
}

#[tokio::test]
async fn the_database_file_stays_private_over_a_restart() {
    use std::os::unix::fs::PermissionsExt;
    let (db, mut pbx, fcm, gateway) = setup().await;
    let mut call = outgoing(&mut pbx, &gateway).await;
    std::fs::set_permissions(&db.0, std::fs::Permissions::from_mode(0o644)).unwrap();
    let gateway = restart(&db, &fcm, gateway, &mut pbx, &mut call).await;
    let mode = std::fs::metadata(&db.0).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(gateway.status(&call.token).await["status"], "active");
    gateway.kill().await;
}

/// What one connection of a [`Node`] does.
enum Event {
    Open(usize, mpsc::UnboundedSender<String>, SocketAddr),
    Message(usize, String),
    Closed(usize),
}

/// A request or response the gateway sent a [`Node`].
struct Sent {
    text: String,
    conn: usize,
    from: SocketAddr,
}

/// One PBX node on a stream transport. It keeps a connection per dialog leg
/// and answers on it, moving a leg to another connection only once that one
/// has closed.
struct Node {
    addr: SocketAddr,
    events: mpsc::UnboundedReceiver<Event>,
    conns: HashMap<usize, (mpsc::UnboundedSender<String>, SocketAddr)>,
    closed: HashSet<usize>,
    legs: HashMap<String, usize>,
    registration: Option<usize>,
    transport: &'static str,
    /// Leave REGISTERs for the test to answer.
    hold_registers: bool,
    registers: usize,
    /// While false, connections are closed as soon as they are taken.
    open: Arc<AtomicBool>,
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Io for T {}

impl Node {
    async fn start(tls: Option<tokio_rustls::TlsAcceptor>) -> Self {
        Self::start_slow(tls, Duration::ZERO).await
    }

    /// A node that takes `delay` over each new connection's handshake.
    async fn start_slow(tls: Option<tokio_rustls::TlsAcceptor>, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::listen(listener, tls, delay)
    }

    fn listen(
        listener: TcpListener,
        tls: Option<tokio_rustls::TlsAcceptor>,
        delay: Duration,
    ) -> Self {
        let addr = listener.local_addr().unwrap();
        let (events_tx, events) = mpsc::unbounded_channel();
        let transport = if tls.is_some() { "tls" } else { "tcp" };
        let open = Arc::new(AtomicBool::new(true));
        let taking = open.clone();
        tokio::spawn(async move {
            let mut id = 0;
            while let Ok((stream, from)) = listener.accept().await {
                id += 1;
                let (events, tls) = (events_tx.clone(), tls.clone());
                if !taking.load(Ordering::SeqCst) {
                    continue;
                }
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    Self::serve(id, stream, from, tls, events).await;
                });
            }
        });
        Self {
            addr,
            events,
            conns: HashMap::new(),
            closed: HashSet::new(),
            legs: HashMap::new(),
            registration: None,
            transport,
            hold_registers: false,
            registers: 0,
            open,
        }
    }

    async fn serve(
        id: usize,
        stream: tokio::net::TcpStream,
        from: SocketAddr,
        tls: Option<tokio_rustls::TlsAcceptor>,
        events: mpsc::UnboundedSender<Event>,
    ) {
        let io: Box<dyn Io> = match tls {
            Some(acceptor) => match acceptor.accept(stream).await {
                Ok(stream) => Box::new(stream),
                Err(_) => return,
            },
            None => Box::new(stream),
        };
        let (mut read, mut write) = tokio::io::split(io);
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let _ = events.send(Event::Open(id, tx, from));
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 8192];
        loop {
            tokio::select! {
                out = rx.recv() => match out {
                    // An empty message closes the connection.
                    Some(msg) if !msg.is_empty() => {
                        if write.write_all(msg.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = write.flush().await;
                    }
                    _ => break,
                },
                n = read.read(&mut chunk) => {
                    let Ok(n @ 1..) = n else { break };
                    buf.extend_from_slice(&chunk[..n]);
                    while buf.starts_with(b"\r\n") {
                        buf.drain(..2);
                    }
                    for f in frame(&mut buf).unwrap() {
                        let Frame::Message(m) = f else { continue };
                        let text = String::from_utf8_lossy(&m).to_string();
                        let _ = events.send(Event::Message(id, text));
                    }
                }
            }
        }
        let _ = events.send(Event::Closed(id));
    }

    /// The next message starting with `what`, skipping others.
    async fn next(&mut self, what: &str) -> Sent {
        tokio::time::timeout(Duration::from_secs(5), self.receive(what))
            .await
            .unwrap_or_else(|_| panic!("nothing like {what:?} arrived"))
    }

    async fn receive(&mut self, what: &str) -> Sent {
        loop {
            match self.events.recv().await.unwrap() {
                Event::Open(id, tx, from) => {
                    self.conns.insert(id, (tx, from));
                }
                Event::Closed(id) => {
                    self.closed.insert(id);
                }
                Event::Message(conn, text) => {
                    assert!(!text.contains("0.0.0.0"), "no address in {text}");
                    if text.starts_with("REGISTER ") {
                        self.registration = Some(conn);
                        self.registers += 1;
                        if !self.hold_registers {
                            let _ = self.conns[&conn].0.send(register_ok(&text));
                        }
                    } else {
                        let leg = self.legs.entry(header(&text, "Call-ID")).or_insert(conn);
                        if self.closed.contains(leg) {
                            *leg = conn;
                        }
                    }
                    if text.starts_with(what) {
                        let from = self.conns[&conn].1;
                        return Sent { text, conn, from };
                    }
                }
            }
        }
    }

    fn write(&self, conn: usize, msg: String) {
        assert!(!self.closed.contains(&conn), "the connection has closed");
        self.conns[&conn].0.send(msg).unwrap();
    }

    /// Send on the connection the node knows for the dialog.
    fn send_leg(&self, call_id: &str, msg: String) {
        self.write(self.legs[call_id], msg);
    }

    /// Answer `request` as the PBX routes it.
    fn reply(&self, request: &Sent, response: String) {
        self.send_leg(&header(&request.text, "Call-ID"), response);
    }

    fn close(&self, conn: usize) {
        let _ = self.conns[&conn].0.send(String::new());
    }

    fn contact(&self) -> String {
        format!("<sip:2000@{};transport={}>", self.addr, self.transport)
    }

    fn ok(&self, request: &str) -> String {
        message::build_response(
            request,
            200,
            "OK",
            Some("pbxtag"),
            false,
            &format!("Contact: {}\r\n", self.contact()),
            Some(("application/sdp", PBX_SDP)),
        )
        .unwrap()
    }

    fn invite(&self, call_id: &str) -> String {
        format!(
            "INVITE sip:1001@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/{via} {addr};branch={branch}\r\n\
             From: <sip:2000@127.0.0.1>;tag=pbxtag\r\n\
             To: <sip:1001@127.0.0.1>\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: 1 INVITE\r\n\
             Contact: {contact}\r\n\
             Content-Type: application/sdp\r\n\
             Content-Length: {len}\r\n\r\n{PBX_SDP}",
            via = self.transport.to_uppercase(),
            addr = self.addr,
            branch = message::generate_branch(),
            contact = self.contact(),
            len = PBX_SDP.len(),
        )
    }

    /// A BYE from the PBX in `call`.
    fn bye(&self, call: &Leg) -> String {
        format!(
            "BYE sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/{via} {addr};branch={branch}\r\n\
             From: {from}\r\n\
             To: {to}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: 900 BYE\r\n\
             Content-Length: 0\r\n\r\n",
            via = self.transport.to_uppercase(),
            addr = self.addr,
            branch = message::generate_branch(),
            from = call.pbx_end,
            to = call.gateway_end,
            call_id = call.call_id,
        )
    }

    /// Answer the check of `call`, which must name the connection it came on.
    async fn answer_check(&mut self, call: &Leg, dialog: &str) -> Sent {
        let check = loop {
            let sent = self.next("OPTIONS ").await;
            if header(&sent.text, "Call-ID") == call.call_id {
                break sent;
            }
        };
        assert!(
            header(&check.text, "Contact").contains(&check.from.to_string()),
            "{}",
            check.text
        );
        self.reply(&check, verdict(&check.text, 200, Some(dialog)));
        check
    }
}

/// A call on a [`Node`], with the two ends of its dialog as `From` and `To`
/// of the PBX's requests.
struct Leg {
    token: String,
    call_id: String,
    pbx_end: String,
    gateway_end: String,
}

/// TLS nodes under one CA.
async fn tls_nodes<const N: usize>() -> ([Node; N], String) {
    crate::sip::transport::install_default_crypto_provider();
    let ca = TestCa::new("restore");
    let acceptor = ca.acceptor(&["127.0.0.1"]);
    let mut nodes = Vec::new();
    for _ in 0..N {
        nodes.push(Node::start(Some(acceptor.clone())).await);
    }
    let Ok(nodes) = <[Node; N]>::try_from(nodes) else {
        unreachable!()
    };
    (nodes, ca.pem())
}

fn trusting(ca: &str) -> Options {
    Options {
        ca: Some(ca.to_string()),
        // Long, so what is asked again is not the timer's doing.
        recheck: Duration::from_secs(60),
        ..Options::default()
    }
}

/// An incoming call over the device's registration with `node`.
async fn stream_incoming(
    node: &mut Node,
    fcm: &mut MockFcm,
    gateway: &Gateway,
    call_id: &str,
) -> Leg {
    if node.registration.is_none() {
        node.next("REGISTER ").await;
    }
    let registration = node.registration.unwrap();
    node.legs.insert(call_id.into(), registration);
    node.write(registration, node.invite(call_id));
    let (token, _) = tokio::time::timeout(Duration::from_secs(5), fcm.delivered.recv())
        .await
        .expect("no push")
        .unwrap();
    let (handoff, accept) = (gateway.handoff.clone(), token.clone());
    gateway
        .run(async move {
            handoff
                .accept_call(&accept, APP_SDP.to_string())
                .await
                .unwrap()
        })
        .await;
    let ok = node.next("SIP/2.0 200").await;
    Leg {
        token,
        call_id: call_id.into(),
        pbx_end: "<sip:2000@127.0.0.1>;tag=pbxtag".into(),
        gateway_end: header(&ok.text, "To"),
    }
}

/// A call the app places through `node`.
async fn stream_outgoing(node: &mut Node, gateway: &Gateway) -> Leg {
    let account = device(node.addr, node.transport).sip_config();
    let (proxy, handoff) = (gateway.proxy.clone(), gateway.handoff.clone());
    let target = format!("sip:2000@{}", node.addr);
    let placing = gateway.runtime.spawn(async move {
        proxy
            .originate_call(
                &target,
                APP_SDP,
                &account,
                USER,
                OriginateOptions::default(),
                handoff,
            )
            .await
            .unwrap()
    });
    let invite = node.next("INVITE ").await;
    node.reply(&invite, node.ok(&invite.text));
    node.next("ACK ").await;
    let (token, _) = placing.await.unwrap();
    Leg {
        token,
        call_id: header(&invite.text, "Call-ID"),
        pbx_end: format!("{};tag=pbxtag", header(&invite.text, "To")),
        gateway_end: header(&invite.text, "From"),
    }
}

/// Hold the call (a media update) and see the PBX's answer come back.
async fn stream_update(node: &mut Node, gateway: &Gateway, call: &Leg) {
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let sdp = APP_SDP.replace("t=0 0", "t=0 0\r\na=sendonly");
    let updating = gateway
        .runtime
        .spawn(async move { handoff.update_media(&token, &sdp).await });
    let invite = node.next("INVITE ").await;
    assert_eq!(header(&invite.text, "Call-ID"), call.call_id);
    node.reply(&invite, node.ok(&invite.text));
    node.next("ACK ").await;
    assert_eq!(updating.await.unwrap().unwrap(), PBX_SDP);
}

async fn stream_hangup(node: &mut Node, gateway: &Gateway, call: &Leg) {
    gateway.hangup(&call.token).await;
    let bye = node.next("BYE ").await;
    assert_eq!(header(&bye.text, "Call-ID"), call.call_id);
    node.reply(&bye, verdict(&bye.text, 200, None));
}

/// The PBX's BYE, on `conn`, ends the call.
async fn stream_bye(node: &mut Node, gateway: &Gateway, call: &Leg, conn: usize) {
    node.write(conn, node.bye(call));
    node.next("SIP/2.0 200").await;
    gateway.wait_status(&call.token, "ended").await;
}

async fn stream_db(node: &Node) -> DbFile {
    let db = DbFile::new();
    db.open()
        .await
        .upsert_device(&device(node.addr, node.transport))
        .await
        .unwrap();
    db
}

#[tokio::test]
async fn a_placed_tls_call_takes_a_hold_and_the_pbx_bye_after_a_restart() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;

    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    node.answer_check(&call, "known").await;
    stream_update(&mut node, &gateway, &call).await;
    let leg = node.legs[&call.call_id];
    stream_bye(&mut node, &gateway, &call, leg).await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_placed_tls_call_can_be_hung_up_after_two_restarts() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    node.answer_check(&call, "known").await;
    gateway.kill().await;

    let soon = Options {
        recheck: Duration::from_millis(200),
        ..trusting(&ca)
    };
    let gateway = Gateway::start_opts(db.url(), &fcm, soon).await;
    node.answer_check(&call, "known").await;
    // And still on the slow repeat.
    node.answer_check(&call, "known").await;
    stream_hangup(&mut node, &gateway, &call).await;
    gateway.kill().await;
}

#[tokio::test]
async fn an_incoming_tls_call_takes_a_bye_on_the_registration_connection() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let mut fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_incoming(&mut node, &mut fcm, &gateway, "tls-in").await;
    gateway.kill().await;

    node.registration = None;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    node.answer_check(&call, "known").await;
    if node.registration.is_none() {
        node.next("REGISTER ").await;
    }
    let registration = node.registration.unwrap();
    stream_bye(&mut node, &gateway, &call, registration).await;
    gateway.kill().await;
}

#[tokio::test]
async fn calls_on_both_nodes_survive_and_the_registration_keeps_working() {
    let ([mut a, mut b], ca) = tls_nodes().await;
    let db = stream_db(&a).await;
    let mut fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let there = stream_incoming(&mut a, &mut fcm, &gateway, "on-b").await;
    let here = stream_incoming(&mut a, &mut fcm, &gateway, "on-a").await;
    let placed = stream_outgoing(&mut b, &gateway).await;
    gateway.kill().await;
    let node_b = b.addr;
    edit_saved(&db, "on-b", |saved| saved.pbx_addr = node_b).await;

    a.registration = None;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    a.answer_check(&here, "known").await;
    b.answer_check(&there, "known").await;
    b.answer_check(&placed, "known").await;
    if a.registration.is_none() {
        a.next("REGISTER ").await;
    }
    let registration = a.registration.unwrap();

    stream_update(&mut b, &gateway, &there).await;
    stream_update(&mut a, &gateway, &here).await;
    stream_hangup(&mut b, &gateway, &there).await;
    stream_hangup(&mut b, &gateway, &placed).await;
    stream_hangup(&mut a, &gateway, &here).await;
    stream_incoming(&mut a, &mut fcm, &gateway, "new").await;
    assert_eq!(a.registration, Some(registration));
    assert!(!a.closed.contains(&registration));
    gateway.kill().await;
}

#[tokio::test]
async fn a_tls_call_answered_only_100_is_kept() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;

    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let check = node.next("OPTIONS ").await;
    node.reply(&check, message::build_100_trying(&check.text).unwrap());
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(gateway.status(&call.token).await["status"], "active");
    stream_hangup(&mut node, &gateway, &call).await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_connection_lost_during_the_check_keeps_the_call_and_asks_again() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;

    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let first = node.next("OPTIONS ").await;
    node.close(first.conn);
    let again = loop {
        let check = node.next("OPTIONS ").await;
        if check.conn != first.conn {
            break check;
        }
    };
    assert!(header(&again.text, "Contact").contains(&again.from.to_string()));
    node.reply(&again, verdict(&again.text, 200, Some("known")));
    assert_eq!(gateway.status(&call.token).await["status"], "active");
    stream_hangup(&mut node, &gateway, &call).await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_tcp_call_the_pbx_does_not_know_is_ended() {
    crate::sip::transport::install_default_crypto_provider();
    let mut node = Node::start(None).await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start(db.url(), &fcm).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;
    let gateway = Gateway::start(db.url(), &fcm).await;
    node.answer_check(&call, "unknown").await;
    node.answer_check(&call, "unknown").await;
    gateway.wait_status(&call.token, "ended").await;
    gateway.kill().await;
}

/// A PBX that takes connections and never speaks must not hold up startup.
#[tokio::test]
async fn startup_does_not_wait_for_the_pbx() {
    crate::sip::transport::install_default_crypto_provider();
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pbx = silent.local_addr().unwrap();
    let db = DbFile::new();
    let database = db.open().await;
    for n in 0..3 {
        let mut device = device(pbx, "tls");
        device.id = format!("dev-{n}");
        device.sip_username = format!("100{n}");
        database.upsert_device(&device).await.unwrap();
    }
    let fcm = MockFcm::start().await;
    let began = std::time::Instant::now();
    let gateway = Gateway::start(db.url(), &fcm).await;
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    gateway.kill().await;
}

/// An app-placed TLS call, restored and confirmed by the PBX.
async fn restored_placed(
    options: impl Fn(&str) -> Options,
) -> (DbFile, Node, MockFcm, Gateway, Leg, String) {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, options(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, options(&ca)).await;
    node.answer_check(&call, "known").await;
    (db, node, fcm, gateway, call, ca)
}

async fn rows(db: &DbFile) -> Vec<(String, String)> {
    db.open().await.list_calls().await.unwrap()
}

async fn wait_no_rows(db: &DbFile) {
    for _ in 0..100 {
        if rows(db).await.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the call's row stayed: {}", rows(db).await.len());
}

/// The app going away must not leave a hang-up half done.
#[tokio::test]
async fn a_hangup_the_app_abandons_still_happens() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;
    // A PBX that takes connections and never finishes TLS.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    edit_saved(&db, &call.call_id, |s| s.pbx_addr = addr).await;

    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let hanging_up = gateway
        .runtime
        .spawn(async move { handoff.hangup_call(&token).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let answered = hanging_up.is_finished();
    hanging_up.abort();
    let _ = hanging_up.await;
    assert!(answered, "the app was made to wait for the PBX");
    assert_eq!(gateway.status(&call.token).await["status"], "unknown");
    gateway.kill().await;

    // The BYE is still owed, and the call does not come back.
    edit_saved(&db, &call.call_id, |s| s.pbx_addr = node.addr).await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    assert_eq!(gateway.status(&call.token).await["status"], "unknown");
    let bye = node.next("BYE ").await;
    assert_eq!(header(&bye.text, "Call-ID"), call.call_id);
    node.reply(&bye, verdict(&bye.text, 200, None));
    wait_no_rows(&db).await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_bye_unanswered_when_the_gateway_stops_is_sent_after_the_restart() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let call = outgoing(&mut pbx, &gateway).await;
    gateway.hangup(&call.token).await;
    let (first, _) = pbx.next("BYE ").await;
    gateway.crash().await;

    let gateway = Gateway::start(db.url(), &fcm).await;
    assert_eq!(gateway.status(&call.token).await["status"], "unknown");
    let (bye, from) = loop {
        let (bye, from) = pbx.next("BYE ").await;
        if header(&bye, "Via") != header(&first, "Via") {
            break (bye, from);
        }
    };
    assert_eq!(header(&bye, "Call-ID"), call.call_id);
    assert!(cseq(&bye) >= cseq(&first));
    let kept = rows(&db).await;
    assert!(
        !kept[0].1.contains("m=audio"),
        "no session kept: {}",
        kept[0].1
    );
    pbx.answer(&bye, from, 200).await;
    wait_no_rows(&db).await;
    gateway.kill().await;
}

/// The reason of a call the gateway ended itself survives, with its BYE.
#[tokio::test]
async fn a_bye_is_sent_again_on_a_new_connection_until_answered() {
    let (db, mut node, _fcm, gateway, call, _) = restored_placed(trusting).await;
    gateway.hangup(&call.token).await;
    let first = node.next("BYE ").await;
    node.close(first.conn);
    let again = loop {
        let bye = node.next("BYE ").await;
        if bye.conn != first.conn {
            break bye;
        }
    };
    node.reply(&again, verdict(&again.text, 200, None));
    wait_no_rows(&db).await;
    gateway.kill().await;
}

/// A call that was never restored has no connection that reconnects itself.
#[tokio::test]
async fn a_hangup_after_the_calls_connection_closed_reaches_the_pbx() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    let conn = node.legs[&call.call_id];
    node.close(conn);
    tokio::time::sleep(Duration::from_millis(300)).await;
    gateway.hangup(&call.token).await;
    let bye = node.next("BYE ").await;
    assert_ne!(bye.conn, conn);
    node.reply(&bye, verdict(&bye.text, 200, None));
    wait_no_rows(&db).await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_pbx_that_closes_every_check_is_asked_ever_more_slowly() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let _call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut asked = 0;
    while let Ok(check) = tokio::time::timeout_at(until, node.receive("OPTIONS ")).await {
        asked += 1;
        node.close(check.conn);
    }
    assert!((2..=4).contains(&asked), "asked {asked} times in 5 s");
    gateway.kill().await;
}

#[tokio::test]
async fn a_connection_lost_after_an_answered_check_is_checked_again() {
    let (_db, mut node, _fcm, gateway, call, _) = restored_placed(trusting).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let conn = node.legs[&call.call_id];
    node.close(conn);
    let again = node.answer_check(&call, "known").await;
    assert_ne!(again.conn, conn);
    gateway.kill().await;
}

#[tokio::test]
async fn an_offer_sent_before_the_connection_dropped_is_kept() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let sdp = APP_SDP.replace("m=audio 4000", "m=audio 4002");
    let updating = gateway
        .runtime
        .spawn(async move { handoff.update_media(&token, &sdp).await });
    let invite = node.next("INVITE ").await;
    node.close(invite.conn);
    assert!(updating.await.unwrap().is_err());
    gateway.kill().await;
    let saved: SavedCall = serde_json::from_str(&rows(&db).await[0].1).unwrap();
    assert!(saved
        .offered_sdp
        .is_some_and(|sdp| sdp.contains("m=audio 4002")));
}

#[tokio::test]
async fn a_refused_offer_is_not_restored() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let sdp = APP_SDP.replace("m=audio 4000", "m=audio 4002");
    let updating = gateway
        .runtime
        .spawn(async move { handoff.update_media(&token, &sdp).await });
    let invite = node.next("INVITE ").await;
    node.reply(&invite, verdict(&invite.text, 488, None));
    assert!(updating.await.unwrap().is_err());
    gateway.kill().await;
    let saved: SavedCall = serde_json::from_str(&rows(&db).await[0].1).unwrap();
    assert_eq!(saved.offered_sdp, None);
    assert!(saved.local_sdp.contains("m=audio 4000"));
}

/// An update that arrives before the call has reconnected connects first.
#[tokio::test]
async fn an_early_media_update_names_the_new_connection() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let mut fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_incoming(&mut node, &mut fcm, &gateway, "early").await;
    gateway.kill().await;
    // The device registers somewhere silent, so the first check waits.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let elsewhere = device(silent.local_addr().unwrap(), "tls");
    db.open().await.upsert_device(&elsewhere).await.unwrap();

    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let sdp = APP_SDP.replace("t=0 0", "t=0 0\r\na=sendonly");
    let updating = gateway
        .runtime
        .spawn(async move { handoff.update_media(&token, &sdp).await });
    let invite = node.next("INVITE ").await;
    let from = invite.from.to_string();
    assert!(
        header(&invite.text, "Contact").contains(&from),
        "{}",
        invite.text
    );
    assert!(
        header(&invite.text, "Via").contains(&from),
        "{}",
        invite.text
    );
    node.reply(&invite, node.ok(&invite.text));
    assert!(updating.await.unwrap().is_ok());
    gateway.kill().await;
}

/// Transfer a placed call, and restart once the PBX has taken the REFER
/// (and, with `notify`, reported it ringing).
async fn restart_mid_transfer(notify: bool) -> (Node, Gateway, Leg, DbFile) {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let transferring = gateway
        .runtime
        .spawn(async move { handoff.transfer_call(&token, "1002").await });
    let refer = node.next("REFER ").await;
    node.reply(&refer, verdict(&refer.text, 202, None));
    transferring.await.unwrap().unwrap();
    if notify {
        let ringing = node
            .bye(&call)
            .replace("BYE sip", "NOTIFY sip")
            .replace("900 BYE", "901 NOTIFY")
            .replace(
                "Content-Length: 0\r\n\r\n",
                "Event: refer\r\nSubscription-State: active\r\n\
                 Content-Type: message/sipfrag\r\nContent-Length: 20\r\n\r\n\
                 SIP/2.0 180 Ringing\n",
            );
        node.send_leg(&call.call_id, ringing);
        node.next("SIP/2.0 200").await;
    }
    gateway.kill().await;
    let short = Options {
        notify: Duration::from_millis(500),
        ..trusting(&ca)
    };
    let gateway = Gateway::start_opts(db.url(), &fcm, short).await;
    node.answer_check(&call, "known").await;
    (node, gateway, call, db)
}

#[tokio::test]
async fn a_transfer_still_ringing_is_not_failed_by_a_restart() {
    let (_node, gateway, call, _db) = restart_mid_transfer(true).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(gateway.status(&call.token).await["transfer"], "pending");
    gateway.kill().await;
}

#[tokio::test]
async fn a_transfer_nothing_was_heard_of_is_waited_for_again() {
    let (_node, gateway, call, _db) = restart_mid_transfer(false).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(gateway.status(&call.token).await["transfer_code"], 408);
    gateway.kill().await;
}

#[tokio::test]
async fn the_first_check_waits_for_the_device_to_register() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let mut fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let _call = stream_incoming(&mut node, &mut fcm, &gateway, "waits").await;
    gateway.kill().await;
    node.hold_registers = true;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let register = node.next("REGISTER ").await;
    let early = tokio::time::timeout(Duration::from_secs(1), node.receive("OPTIONS ")).await;
    assert!(early.is_err(), "asked before registering");
    node.write(register.conn, register_ok(&register.text));
    node.next("OPTIONS ").await;
    gateway.kill().await;
}

/// A request sent while the connection is down connects, rather than fails.
#[tokio::test]
async fn a_transfer_right_after_a_lost_connection_reconnects() {
    let (_db, mut node, _fcm, gateway, call, _) = restored_placed(trusting).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let conn = node.legs[&call.call_id];
    node.close(conn);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    let transferring = gateway
        .runtime
        .spawn(async move { handoff.transfer_call(&token, "1002").await });
    let refer = node.next("REFER ").await;
    node.reply(&refer, verdict(&refer.text, 202, None));
    transferring.await.unwrap().unwrap();
    gateway.kill().await;
}

#[tokio::test]
async fn no_register_is_sent_for_a_device_removed_while_connecting() {
    crate::sip::transport::install_default_crypto_provider();
    let ca = TestCa::new("slow");
    let mut slow =
        Node::start_slow(Some(ca.acceptor(&["127.0.0.1"])), Duration::from_secs(1)).await;
    let db = stream_db(&slow).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca.pem())).await;
    let proxy = gateway.proxy.clone();
    gateway
        .run(async move { proxy.unregister_device(DEVICE).await })
        .await;
    let sent = tokio::time::timeout(Duration::from_secs(2), slow.receive("REGISTER ")).await;
    assert!(sent.is_err(), "registered a removed device");
    assert_eq!(slow.registers, 0);
    gateway.kill().await;
}

#[tokio::test]
async fn the_pbx_can_refresh_a_restored_call_on_the_registration_connection() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let mut fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_incoming(&mut node, &mut fcm, &gateway, "refresh").await;
    let ack = node
        .bye(&call)
        .replace("BYE sip", "ACK sip")
        .replace("900 BYE", "1 ACK");
    node.write(node.registration.unwrap(), ack);
    tokio::time::sleep(Duration::from_millis(300)).await;
    gateway.kill().await;
    node.registration = None;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    node.answer_check(&call, "known").await;
    if node.registration.is_none() {
        node.next("REGISTER ").await;
    }
    let registration = node.registration.unwrap();
    let refresh = node
        .bye(&call)
        .replace("BYE sip", "INVITE sip")
        .replace("900 BYE", "700 INVITE")
        .replace(
            "Content-Length: 0\r\n\r\n",
            &format!(
                "Contact: {}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{PBX_SDP}",
                node.contact(),
                PBX_SDP.len()
            ),
        );
    node.write(registration, refresh);
    let ok = node.next("SIP/2.0 200").await;
    assert_eq!(ok.conn, registration);
    assert!(ok.text.ends_with(APP_SDP), "{}", ok.text);
    gateway.kill().await;
}

/// The BYE for an answer that crossed our cancel is kept up like any other.
#[tokio::test]
async fn the_bye_of_a_crossed_cancel_is_sent_again_on_a_new_connection() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let account = device(node.addr, node.transport).sip_config();
    let (proxy, handoff) = (gateway.proxy.clone(), gateway.handoff.clone());
    let target = format!("sip:2000@{}", node.addr);
    let placing = gateway.runtime.spawn(async move {
        let options = OriginateOptions {
            client_ref: Some("r1"),
            ..OriginateOptions::default()
        };
        proxy
            .originate_call(&target, APP_SDP, &account, USER, options, handoff)
            .await
            .is_err()
    });
    let invite = node.next("INVITE ").await;
    node.reply(&invite, verdict(&invite.text, 180, None));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(gateway.proxy.cancel_outgoing_call(USER, "r1"));
    node.next("CANCEL ").await;
    node.reply(&invite, node.ok(&invite.text));
    let first = node.next("BYE ").await;
    node.close(first.conn);
    let again = loop {
        let bye = node.next("BYE ").await;
        if bye.conn != first.conn {
            break bye;
        }
    };
    node.reply(&again, verdict(&again.text, 200, None));
    assert!(placing.await.unwrap());
    wait_no_rows(&db).await;
    gateway.kill().await;
}

/// The next check with a CSeq past `after`, skipping retransmissions.
async fn next_check(pbx: &mut Pbx, after: u32) -> (String, SocketAddr) {
    loop {
        let (msg, from) = tokio::time::timeout(Duration::from_secs(9), pbx.seen.recv())
            .await
            .expect("no further check")
            .unwrap();
        if msg.starts_with("OPTIONS ") && cseq(&msg) > after {
            return (msg, from);
        }
    }
}

/// A restarted gateway with one restored UDP call, and its first check.
async fn first_check(
    confirm: Option<Duration>,
) -> (DbFile, Pbx, MockFcm, Gateway, Call, String, SocketAddr) {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let call = outgoing(&mut pbx, &gateway).await;
    gateway.kill().await;
    let options = Options {
        confirm,
        ..Options::default()
    };
    let gateway = Gateway::start_opts(db.url(), &fcm, options).await;
    let (check, from) = next_check(&mut pbx, 0).await;
    (db, pbx, fcm, gateway, call, check, from)
}

/// A dialog changing form at the PBX can be in no table for a moment.
#[tokio::test]
async fn a_call_is_over_only_when_said_unknown_twice_five_seconds_apart() {
    let (_db, mut pbx, _fcm, gateway, call, check, from) = first_check(None).await;
    let asked = std::time::Instant::now();
    pbx.send(from, &verdict(&check, 200, Some("unknown"))).await;
    let (again, from) = next_check(&mut pbx, cseq(&check)).await;
    assert!(
        asked.elapsed() >= Duration::from_secs(5),
        "{:?}",
        asked.elapsed()
    );
    assert_eq!(gateway.status(&call.token).await["status"], "active");
    pbx.send(from, &verdict(&again, 200, Some("unknown"))).await;
    gateway.wait_status(&call.token, "ended").await;
    gateway.kill().await;
}

#[tokio::test]
async fn an_answer_between_two_unknowns_starts_over() {
    for between in [(200, Some("known")), (200, None), (500, None)] {
        for said in [(200, Some("unknown")), (481, None)] {
            let (_db, mut pbx, _fcm, gateway, call, check, from) =
                first_check(Some(Duration::from_millis(300))).await;
            pbx.send(from, &verdict(&check, said.0, said.1)).await;
            let (second, from) = next_check(&mut pbx, cseq(&check)).await;
            pbx.send(from, &verdict(&second, between.0, between.1))
                .await;
            let (third, from) = next_check(&mut pbx, cseq(&second)).await;
            pbx.send(from, &verdict(&third, said.0, said.1)).await;
            let (fourth, from) = next_check(&mut pbx, cseq(&third)).await;
            assert_eq!(
                gateway.status(&call.token).await["status"],
                "active",
                "{between:?} {said:?}"
            );
            pbx.send(from, &verdict(&fourth, said.0, said.1)).await;
            gateway.wait_status(&call.token, "ended").await;
            gateway.kill().await;
        }
    }
}

#[tokio::test]
async fn silence_between_two_unknowns_does_not_count() {
    let (_db, mut pbx, _fcm, gateway, call, check, from) =
        first_check(Some(Duration::from_millis(300))).await;
    pbx.send(from, &verdict(&check, 200, Some("unknown"))).await;
    let (second, _) = next_check(&mut pbx, cseq(&check)).await;
    let (third, from) = next_check(&mut pbx, cseq(&second)).await;
    pbx.send(from, &verdict(&third, 200, Some("unknown"))).await;
    gateway.wait_status(&call.token, "ended").await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_lost_connection_keeps_the_count_of_unknown_answers() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    node.answer_check(&call, "unknown").await;
    let second = node.next("OPTIONS ").await;
    node.close(second.conn);
    node.answer_check(&call, "unknown").await;
    gateway.wait_status(&call.token, "ended").await;
    gateway.kill().await;
}

/// A call held by the other node is reached by the dialog's route set.
#[tokio::test]
async fn the_check_carries_the_saved_route_set() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let account = device(node.addr, node.transport).sip_config();
    let (proxy, handoff) = (gateway.proxy.clone(), gateway.handoff.clone());
    let target = format!("sip:2000@{}", node.addr);
    let placing = gateway.runtime.spawn(async move {
        proxy
            .originate_call(
                &target,
                APP_SDP,
                &account,
                USER,
                OriginateOptions::default(),
                handoff,
            )
            .await
            .is_ok()
    });
    let invite = node.next("INVITE ").await;
    let ok = node.ok(&invite.text).replacen(
        "Contact:",
        "Record-Route: <sip:edge.test;lr>, <sip:core.test;lr>\r\nContact:",
        1,
    );
    node.reply(&invite, ok);
    node.next("ACK ").await;
    assert!(placing.await.unwrap());
    gateway.kill().await;

    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let check = node.next("OPTIONS ").await;
    let routes: Vec<&str> = check
        .text
        .lines()
        .filter_map(|l| l.strip_prefix("Route: "))
        .collect();
    assert_eq!(routes, ["<sip:core.test;lr>", "<sip:edge.test;lr>"]);
    gateway.kill().await;
}

/// The hang-up's own task, not its caller, carries it through.
#[tokio::test]
async fn a_hangup_dropped_after_its_first_step_still_sends_the_bye() {
    let (db, mut pbx, _fcm, gateway) = setup().await;
    let call = outgoing(&mut pbx, &gateway).await;
    let (handoff, token) = (gateway.handoff.clone(), call.token.clone());
    gateway
        .run(async move {
            let _ = tokio::time::timeout(Duration::ZERO, handoff.hangup_call(&token)).await;
        })
        .await;
    let (bye, from) = pbx.next("BYE ").await;
    pbx.answer(&bye, from, 200).await;
    wait_no_rows(&db).await;
    gateway.kill().await;
}

/// A TLS node reached as `sip.test` through SRV, whose certificate names only
/// the node: nothing but the host connected to verifies.
async fn named_node() -> (Node, String, StaticDns) {
    crate::sip::transport::install_default_crypto_provider();
    let ca = TestCa::new("named");
    let node = Node::start(Some(ca.acceptor(&["node1.sip.test"]))).await;
    let mut dns = StaticDns::default();
    dns.srv.insert(
        "_sips._tcp.sip.test".into(),
        vec![SrvRecord {
            priority: 10,
            weight: 50,
            port: node.addr.port(),
            target: "node1.sip.test".into(),
        }],
    );
    dns.hosts
        .insert("node1.sip.test".into(), vec![node.addr.ip()]);
    (node, ca.pem(), dns)
}

/// A device of the company `company.test`, registering at `sip.test`: named
/// as its registrar, or (`fallback`) because its own domain has no records.
fn company_device(fallback: bool) -> DeviceRecord {
    let mut device = device(([127, 0, 0, 1], 5061).into(), "tls");
    device.sip_domain = "company.test".into();
    device.sip_registrar = (!fallback).then(|| "sip.test".into());
    device
}

fn resolving(ca: &str, dns: &StaticDns, fallback: bool) -> Options {
    Options {
        dns: Some((dns.clone(), fallback.then(|| "sip.test".into()))),
        ..trusting(ca)
    }
}

/// DNS with nothing in it: only what a call saved can reach its node.
fn no_dns(ca: &str) -> Options {
    Options {
        dns: Some((StaticDns::default(), None)),
        ..trusting(ca)
    }
}

async fn company_db(fallback: bool) -> DbFile {
    let db = DbFile::new();
    db.open()
        .await
        .upsert_device(&company_device(fallback))
        .await
        .unwrap();
    db
}

async fn company_outgoing(node: &mut Node, gateway: &Gateway, fallback: bool) -> Leg {
    let account = company_device(fallback).sip_config();
    let (proxy, handoff) = (gateway.proxy.clone(), gateway.handoff.clone());
    let placing = gateway.runtime.spawn(async move {
        proxy
            .originate_call(
                "sip:2000@company.test",
                APP_SDP,
                &account,
                USER,
                OriginateOptions::default(),
                handoff,
            )
            .await
            .unwrap()
    });
    let invite = node.next("INVITE ").await;
    node.reply(&invite, node.ok(&invite.text));
    node.next("ACK ").await;
    let (token, _) = placing.await.unwrap();
    Leg {
        token,
        call_id: header(&invite.text, "Call-ID"),
        pbx_end: format!("{};tag=pbxtag", header(&invite.text, "To")),
        gateway_end: header(&invite.text, "From"),
    }
}

async fn answer_bye(node: &mut Node) -> Sent {
    let bye = node.next("BYE ").await;
    node.reply(&bye, verdict(&bye.text, 200, None));
    bye
}

#[tokio::test]
async fn a_bye_on_a_new_connection_checks_the_host_that_was_connected_to() {
    for fallback in [false, true] {
        let (mut node, ca, dns) = named_node().await;
        let db = company_db(fallback).await;
        let fcm = MockFcm::start().await;
        let gateway = Gateway::start_opts(db.url(), &fcm, resolving(&ca, &dns, fallback)).await;
        let call = company_outgoing(&mut node, &gateway, fallback).await;
        let conn = node.legs[&call.call_id];
        node.close(conn);
        tokio::time::sleep(Duration::from_millis(300)).await;
        gateway.hangup(&call.token).await;
        assert_ne!(answer_bye(&mut node).await.conn, conn);
        wait_no_rows(&db).await;
        gateway.kill().await;
    }
}

#[tokio::test]
async fn restored_calls_check_the_host_that_was_connected_to() {
    for fallback in [false, true] {
        for incoming in [false, true] {
            let (mut node, ca, dns) = named_node().await;
            let db = company_db(fallback).await;
            let mut fcm = MockFcm::start().await;
            let gateway = Gateway::start_opts(db.url(), &fcm, resolving(&ca, &dns, fallback)).await;
            let call = if incoming {
                stream_incoming(&mut node, &mut fcm, &gateway, "named").await
            } else {
                company_outgoing(&mut node, &gateway, fallback).await
            };
            gateway.kill().await;

            let gateway = Gateway::start_opts(db.url(), &fcm, no_dns(&ca)).await;
            node.answer_check(&call, "known").await;
            gateway.hangup(&call.token).await;
            answer_bye(&mut node).await;
            wait_no_rows(&db).await;
            gateway.kill().await;
        }
    }
}

/// The BYE of a crossed cancel has its own path to a new connection.
#[tokio::test]
async fn a_crossed_cancels_bye_checks_the_host_that_was_connected_to() {
    let (mut node, ca, dns) = named_node().await;
    let db = company_db(true).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, resolving(&ca, &dns, true)).await;
    let account = company_device(true).sip_config();
    let (proxy, handoff) = (gateway.proxy.clone(), gateway.handoff.clone());
    let placing = gateway.runtime.spawn(async move {
        let options = OriginateOptions {
            client_ref: Some("r1"),
            ..OriginateOptions::default()
        };
        proxy
            .originate_call(
                "sip:2000@company.test",
                APP_SDP,
                &account,
                USER,
                options,
                handoff,
            )
            .await
            .is_err()
    });
    let invite = node.next("INVITE ").await;
    node.reply(&invite, verdict(&invite.text, 180, None));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(gateway.proxy.cancel_outgoing_call(USER, "r1"));
    node.next("CANCEL ").await;
    node.reply(&invite, node.ok(&invite.text));
    let first = node.next("BYE ").await;
    node.close(first.conn);
    assert_ne!(answer_bye(&mut node).await.conn, first.conn);
    assert!(placing.await.unwrap());
    wait_no_rows(&db).await;
    gateway.kill().await;
}

fn bye_timing(ca: &str, window: u64, give_up: u64) -> Options {
    Options {
        bye: Some(ByeTiming {
            window: Duration::from_millis(window),
            retry: Duration::from_millis(300),
            give_up: Duration::from_millis(give_up),
        }),
        ..trusting(ca)
    }
}

/// A restored call whose PBX now closes every connection, until
/// `node.open` is set.
struct Refusing {
    db: DbFile,
    fcm: MockFcm,
    ca: String,
    node: Node,
    call: Leg,
}

async fn refusing() -> Refusing {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, trusting(&ca)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.kill().await;
    node.open.store(false, Ordering::SeqCst);
    Refusing {
        db,
        fcm,
        ca,
        node,
        call,
    }
}

impl Refusing {
    async fn start(&self, window: u64, give_up: u64) -> Gateway {
        let options = bye_timing(&self.ca, window, give_up);
        Gateway::start_opts(self.db.url(), &self.fcm, options).await
    }

    async fn takes_the_bye_now(&mut self) {
        self.node.open.store(true, Ordering::SeqCst);
        answer_bye(&mut self.node).await;
        wait_no_rows(&self.db).await;
    }
}

#[tokio::test]
async fn a_bye_no_connection_took_is_retried_slowly() {
    let mut r = refusing().await;
    let gateway = r.start(500, 60_000).await;
    gateway.hangup(&r.call.token).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(rows(&r.db).await.len(), 1, "the BYE is still owed");
    r.takes_the_bye_now().await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_bye_no_connection_took_outlives_a_restart() {
    let mut r = refusing().await;
    let gateway = r.start(500, 60_000).await;
    gateway.hangup(&r.call.token).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    gateway.kill().await;
    let gateway = r.start(500, 60_000).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(rows(&r.db).await.len(), 1);
    r.takes_the_bye_now().await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_bye_no_connection_takes_is_given_up_in_the_end() {
    let r = refusing().await;
    let gateway = r.start(300, 2_000).await;
    let began = std::time::Instant::now();
    gateway.hangup(&r.call.token).await;
    wait_no_rows(&r.db).await;
    assert!(
        began.elapsed() >= Duration::from_millis(2000),
        "{:?}",
        began.elapsed()
    );
    gateway.kill().await;
}

/// The limit counts from the hang-up, not from the last start.
#[tokio::test]
async fn the_limit_for_an_owed_bye_counts_across_restarts() {
    let r = refusing().await;
    let gateway = r.start(300, 4_000).await;
    gateway.hangup(&r.call.token).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    gateway.kill().await;
    tokio::time::sleep(Duration::from_millis(4000)).await;
    assert_eq!(rows(&r.db).await.len(), 1);
    let gateway = r.start(300, 4_000).await;
    let began = std::time::Instant::now();
    wait_no_rows(&r.db).await;
    assert!(
        began.elapsed() < Duration::from_secs(3),
        "{:?}",
        began.elapsed()
    );
    gateway.kill().await;
}

#[tokio::test]
async fn a_bye_sent_and_not_answered_is_given_up_after_the_window() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, bye_timing(&ca, 700, 60_000)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.hangup(&call.token).await;
    node.next("BYE ").await;
    wait_no_rows(&db).await;
    gateway.kill().await;
}

/// Once a connection has taken it, no slow retries follow.
#[tokio::test]
async fn a_bye_sent_before_the_connection_was_lost_is_given_up_after_the_window() {
    let ([mut node], ca) = tls_nodes().await;
    let db = stream_db(&node).await;
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start_opts(db.url(), &fcm, bye_timing(&ca, 1_500, 60_000)).await;
    let call = stream_outgoing(&mut node, &gateway).await;
    gateway.hangup(&call.token).await;
    let bye = node.next("BYE ").await;
    node.open.store(false, Ordering::SeqCst);
    node.close(bye.conn);
    wait_no_rows(&db).await;
    gateway.kill().await;
}
