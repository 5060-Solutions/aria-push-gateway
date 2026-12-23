//! Calls over a restart of the gateway, against a fake PBX on loopback.
//!
//! Each gateway "process" runs on a runtime of its own, over one database
//! file. Dropping the runtime ends every task and closes every socket with no
//! chance to tidy up, as a killed process would.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};

use crate::call_store::{CallStore, SavedCall};
use crate::db::{Database, DeviceRecord};
use crate::handoff::{CallOwner, HandoffManager, RESTORE_CSEQ_JUMP};
use crate::push::mock::MockFcm;
use crate::push::PushManager;
use crate::sip::message;
use crate::sip::proxy::{OriginateOptions, SipProxyManager};
use crate::sip::transport::{frame, Frame};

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
        Self::start_with(url, fcm.manager(DEVICE).await).await
    }

    async fn start_with(url: String, push: Arc<PushManager>) -> Self {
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
                let handoff = Arc::new(
                    HandoffManager::new()
                        .with_store(CallStore::new(db.clone()))
                        .with_probe_timing(Duration::from_secs(2), Duration::from_millis(200)),
                );
                let proxy = Arc::new(SipProxyManager::new());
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
    async fn kill(mut self) {
        let handoff = self.handoff.clone();
        self.run(async move {
            handoff.flush().await;
            handoff.abandon_for_test().await;
        })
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

/// The check the restarted gateway makes, answered with `status`.
async fn answer_check(pbx: &mut Pbx, call: &mut Call, status: u16) {
    let (check, from) = pbx.next("INVITE ").await;
    assert_eq!(header(&check, "Call-ID"), call.call_id);
    assert_eq!(from, call.gateway, "the same local address and port");
    assert!(cseq(&check) > call.cseq + RESTORE_CSEQ_JUMP);
    assert!(header(&check, "Contact").contains(&call.gateway.to_string()));
    assert!(check.ends_with(APP_SDP), "the session is unchanged");
    call.cseq = cseq(&check);
    pbx.answer(&check, from, status).await;
    pbx.next("ACK ").await;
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
    answer_check(pbx, call, 200).await;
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
    gateway.kill().await;
    assert!(db.open().await.list_calls().await.unwrap().is_empty());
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

#[tokio::test]
async fn a_call_the_pbx_no_longer_has_is_reported_ended() {
    // 481, and the challenge a PBX gives an INVITE for a dialog it does not
    // know.
    for status in [481, 408, 401] {
        let (db, mut pbx, mut fcm, gateway) = setup().await;
        let mut call = incoming(&mut pbx, &mut fcm, &gateway).await;
        gateway.kill().await;
        let gateway = Gateway::start(db.url(), &fcm).await;
        answer_check(&mut pbx, &mut call, status).await;

        let ended = gateway.wait_status(&call.token, "ended").await;
        assert_eq!(ended["reason"], "bye_from_remote", "{status}");
        assert_owner(&gateway, &call, CallOwner::Device(DEVICE.into())).await;
        gateway.kill().await;
        assert!(db.open().await.list_calls().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_check_nobody_answers_ends_the_call() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let call = outgoing(&mut pbx, &gateway).await;
    gateway.kill().await;
    let gateway = Gateway::start(db.url(), &fcm).await;
    pbx.next("INVITE ").await;
    // Until the check is over the call is as it was.
    assert_eq!(gateway.status(&call.token).await["status"], "active");
    pbx.next("BYE ").await;
    gateway.wait_status(&call.token, "ended").await;
    gateway.kill().await;
}

#[tokio::test]
async fn a_check_the_far_end_is_slow_to_answer_keeps_the_call() {
    let (db, mut pbx, fcm, gateway) = setup().await;
    let call = outgoing(&mut pbx, &gateway).await;
    gateway.kill().await;
    let gateway = Gateway::start(db.url(), &fcm).await;
    let (check, from) = pbx.next("INVITE ").await;
    pbx.answer(&check, from, 100).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(gateway.status(&call.token).await["status"], "active");
    gateway.kill().await;
}

#[tokio::test]
async fn an_ended_call_keeps_its_reason_over_a_restart() {
    let (db, mut pbx, mut fcm, gateway) = setup().await;
    let call = incoming(&mut pbx, &mut fcm, &gateway).await;
    pbx_bye(&mut pbx, &gateway, &call, "X-Aria-Ended: moved\r\n").await;
    gateway.kill().await;

    let gateway = Gateway::start(db.url(), &fcm).await;
    let ended = gateway.status(&call.token).await;
    assert_eq!(ended["status"], "ended");
    assert_eq!(ended["reason"], "moved");
    assert_owner(&gateway, &call, CallOwner::Device(DEVICE.into())).await;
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
    let (check, _) = pbx.next("INVITE ").await;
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
    let (check, from) = pbx.next("INVITE ").await;
    assert_ne!(from.port(), call.gateway.port());
    assert!(header(&check, "Contact").contains(&from.to_string()));
    pbx.answer(&check, from, 200).await;
    // The PBX's requests may still go to the old port, so it is asked again.
    let (again, from) = loop {
        let (next, from) = pbx.next("INVITE ").await;
        if cseq(&next) != cseq(&check) {
            break (next, from);
        }
    };
    pbx.answer(&again, from, 481).await;
    gateway.wait_status(&call.token, "ended").await;
    gateway.kill().await;
}

/// Rewrite the one saved call with `change`.
async fn edit_saved(db: &DbFile, change: impl FnOnce(&mut SavedCall)) {
    let database = db.open().await;
    let (call_id, data) = database.list_calls().await.unwrap().remove(0);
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
    edit_saved(&db, |saved| saved.relayed = true).await;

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
        gateway.kill().await;
        edit_saved(&db, change).await;

        let gateway = Gateway::start(db.url(), &fcm).await;
        assert_eq!(gateway.status(&call.token).await["status"], "unknown");
        assert!(gateway.db.list_calls().await.unwrap().is_empty());
        gateway.kill().await;
    }
}

#[tokio::test]
async fn a_database_that_fails_does_not_fail_the_call() {
    let (_db, mut pbx, mut fcm, gateway) = setup().await;
    let database = gateway.db.clone();
    gateway
        .run(async move { database.break_for_test().await })
        .await;

    let call = incoming(&mut pbx, &mut fcm, &gateway).await;
    assert_eq!(gateway.status(&call.token).await["status"], "active");
    gateway.hangup(&call.token).await;
    let (bye, from) = pbx.next("BYE ").await;
    pbx.answer(&bye, from, 200).await;
    let handoff = gateway.handoff.clone();
    gateway.run(async move { handoff.flush().await }).await;
    gateway.kill().await;
}

#[tokio::test]
async fn the_database_file_is_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let db = DbFile::new();
    db.open().await;
    let mode = std::fs::metadata(&db.0).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// A TCP PBX: answers REGISTER and hands other requests to the test, with
/// the way back on their connection.
async fn tcp_pbx() -> (
    SocketAddr,
    mpsc::UnboundedReceiver<(String, mpsc::UnboundedSender<String>)>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (seen_tx, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen_tx = seen_tx.clone();
            tokio::spawn(async move {
                let (mut read, mut write) = stream.into_split();
                let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        if write.write_all(msg.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
                let mut buf = Vec::new();
                let mut chunk = vec![0u8; 8192];
                while let Ok(n @ 1..) = read.read(&mut chunk).await {
                    buf.extend_from_slice(&chunk[..n]);
                    while buf.starts_with(b"\r\n") {
                        buf.drain(..2);
                    }
                    for f in frame(&mut buf).unwrap() {
                        let Frame::Message(m) = f else { continue };
                        let text = String::from_utf8_lossy(&m).to_string();
                        if text.starts_with("REGISTER ") {
                            let _ = tx.send(register_ok(&text));
                        }
                        let _ = seen_tx.send((text, tx.clone()));
                    }
                }
            });
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn a_tcp_call_is_restored_on_a_new_connection() {
    crate::sip::transport::install_default_crypto_provider();
    let db = DbFile::new();
    let (pbx, mut seen) = tcp_pbx().await;
    let database = db.open().await;
    database.upsert_device(&device(pbx, "tcp")).await.unwrap();
    let fcm = MockFcm::start().await;
    let gateway = Gateway::start(db.url(), &fcm).await;

    let account = device(pbx, "tcp").sip_config();
    let (proxy, handoff) = (gateway.proxy.clone(), gateway.handoff.clone());
    let placing = gateway.runtime.spawn(async move {
        proxy
            .originate_call(
                &format!("sip:2000@{pbx}"),
                APP_SDP,
                &account,
                USER,
                OriginateOptions::default(),
                handoff,
            )
            .await
            .unwrap()
    });
    let answer = |request: &str| {
        message::build_response(
            request,
            200,
            "OK",
            Some("pbxtag"),
            false,
            &format!("Contact: <sip:pbx@{pbx};transport=tcp>\r\n"),
            Some(("application/sdp", PBX_SDP)),
        )
        .unwrap()
    };
    let (invite, back) = next_tcp(&mut seen, "INVITE ").await;
    back.send(answer(&invite)).unwrap();
    let (token, _) = placing.await.unwrap();
    gateway.kill().await;

    let gateway = Gateway::start(db.url(), &fcm).await;
    let (check, back) = next_tcp(&mut seen, "INVITE ").await;
    assert_eq!(header(&check, "Call-ID"), header(&invite, "Call-ID"));
    back.send(answer(&check)).unwrap();
    assert_eq!(gateway.status(&token).await["status"], "active");

    gateway.hangup(&token).await;
    next_tcp(&mut seen, "BYE ").await;
    gateway.kill().await;
}

type TcpSeen = mpsc::UnboundedReceiver<(String, mpsc::UnboundedSender<String>)>;

/// The next message starting with `what`, skipping others.
async fn next_tcp(seen: &mut TcpSeen, what: &str) -> (String, mpsc::UnboundedSender<String>) {
    loop {
        let (msg, back) = tokio::time::timeout(Duration::from_secs(5), seen.recv())
            .await
            .unwrap_or_else(|_| panic!("nothing like {what:?} arrived"))
            .unwrap();
        if msg.starts_with(what) {
            return (msg, back);
        }
    }
}

/// The PBX sends a stream call's requests to the connection the device is
/// registered on now, once the call's own has closed.
#[tokio::test]
async fn a_restored_tcp_call_takes_a_bye_on_the_registration_connection() {
    crate::sip::transport::install_default_crypto_provider();
    let db = DbFile::new();
    let (pbx, mut seen) = tcp_pbx().await;
    let database = db.open().await;
    database.upsert_device(&device(pbx, "tcp")).await.unwrap();
    let mut fcm = MockFcm::start().await;
    let gateway = Gateway::start(db.url(), &fcm).await;

    let (register, back) = next_tcp(&mut seen, "REGISTER ").await;
    let contact = header(&register, "Contact");
    let call_id = "tcp-incoming";
    let pbx_end = "<sip:2000@127.0.0.1>;tag=pbxtag";
    back.send(format!(
        "INVITE sip:1001@127.0.0.1 SIP/2.0\r\n\
         Via: SIP/2.0/TCP {pbx};branch={branch}\r\n\
         From: {pbx_end}\r\n\
         To: <sip:1001@127.0.0.1>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:2000@{pbx};transport=tcp>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {len}\r\n\r\n{PBX_SDP}",
        branch = message::generate_branch(),
        len = PBX_SDP.len(),
    ))
    .unwrap();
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
    let (ok, _) = next_tcp(&mut seen, "SIP/2.0 200").await;
    gateway.kill().await;
    while seen.try_recv().is_ok() {}

    let gateway = Gateway::start(db.url(), &fcm).await;
    let (register, registration) = next_tcp(&mut seen, "REGISTER ").await;
    assert_ne!(header(&register, "Contact"), contact, "a new connection");
    let (check, back) = next_tcp(&mut seen, "INVITE ").await;
    back.send(
        message::build_response(
            &check,
            200,
            "OK",
            Some("pbxtag"),
            false,
            &format!("Contact: <sip:2000@{pbx};transport=tcp>\r\n"),
            Some(("application/sdp", PBX_SDP)),
        )
        .unwrap(),
    )
    .unwrap();
    next_tcp(&mut seen, "ACK ").await;
    registration
        .send(format!(
            "BYE sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/TCP {pbx};branch={branch}\r\n\
             From: {pbx_end}\r\n\
             To: {to}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: 900 BYE\r\n\
             Content-Length: 0\r\n\r\n",
            branch = message::generate_branch(),
            to = header(&ok, "To"),
        ))
        .unwrap();
    next_tcp(&mut seen, "SIP/2.0 200").await;
    gateway.wait_status(&token, "ended").await;
    gateway.kill().await;
}
