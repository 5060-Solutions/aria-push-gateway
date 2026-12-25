//! Registration failover against fake PBX nodes on loopback: TCP and TLS
//! (with a private test CA), nodes that die and come back, keep-alives that
//! go unanswered, and an incoming INVITE delivered by the second node.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

use super::message;
use super::proxy::{OriginateOptions, SipAccountConfig, SipProxyManager, TestTiming};
use super::resolver::{SrvRecord, SrvResolver, StaticDns};
use super::transport::{frame, Frame, TlsClient};
use crate::handoff::HandoffManager;
use crate::push::mock::MockFcm;
use crate::push::PushManager;

/// A private CA and certificates it issues.
pub(crate) struct TestCa {
    issuer: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
}

impl TestCa {
    pub(crate) fn new(name: &str) -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate().unwrap();
        Self {
            issuer: rcgen::CertifiedIssuer::self_signed(params, key).unwrap(),
        }
    }

    pub(crate) fn pem(&self) -> String {
        self.issuer.pem()
    }

    /// A TLS acceptor presenting a certificate for `names`.
    pub(crate) fn acceptor(&self, names: &[&str]) -> tokio_rustls::TlsAcceptor {
        let params =
            rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
                .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone(), self.issuer.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }
}

#[derive(Default)]
struct NodeState {
    connections: AtomicUsize,
    registers: AtomicUsize,
    pings: AtomicUsize,
    /// Connections numbered up to this stop reading and answering (new
    /// ones are fine); 0 for none.
    stalled_upto: AtomicUsize,
    /// Writers of open connections, newest last.
    writers: Mutex<Vec<mpsc::UnboundedSender<Vec<u8>>>>,
    /// Where the last binding came from.
    bound: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
}

/// A PBX node: answers REGISTER and OPTIONS with 200, CRLF pings with a
/// pong, and hands everything else to the test.
struct Node {
    port: u16,
    tls: Option<tokio_rustls::TlsAcceptor>,
    state: Arc<NodeState>,
    seen_tx: mpsc::UnboundedSender<String>,
    seen: tokio::sync::Mutex<mpsc::UnboundedReceiver<String>>,
}

impl Node {
    async fn start(tls: Option<tokio_rustls::TlsAcceptor>) -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen_tx, seen) = mpsc::unbounded_channel();
        let node = Arc::new(Self {
            port,
            tls,
            state: Arc::default(),
            seen_tx,
            seen: tokio::sync::Mutex::new(seen),
        });
        node.serve(listener);
        node
    }

    fn serve(self: &Arc<Self>, listener: TcpListener) {
        let node = self.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let node2 = node.clone();
                let conn = tokio::spawn(async move {
                    match &node2.tls {
                        Some(acceptor) => {
                            if let Ok(tls) = acceptor.accept(tcp).await {
                                node2.connection(tls).await;
                            }
                        }
                        None => node2.connection(tcp).await,
                    }
                });
                node.state.tasks.lock().unwrap().push(conn.abort_handle());
            }
        });
        self.state.tasks.lock().unwrap().push(task.abort_handle());
    }

    async fn connection<
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    >(
        self: &Arc<Self>,
        io: S,
    ) {
        self.state.connections.fetch_add(1, Ordering::SeqCst);
        let generation = self.state.connections.load(Ordering::SeqCst);
        let (mut read, mut write) = tokio::io::split(io);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        self.state.writers.lock().unwrap().push(tx.clone());
        let writer = tokio::spawn(async move {
            while let Some(b) = rx.recv().await {
                if write.write_all(&b).await.is_err() {
                    return;
                }
            }
        });
        self.state.tasks.lock().unwrap().push(writer.abort_handle());
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 8192];
        loop {
            let Ok(n) = read.read(&mut chunk).await else {
                return;
            };
            if n == 0 {
                return;
            }
            // A stalled connection is one this node opened before the
            // stall: it neither reads nor answers any more.
            if generation <= self.state.stalled_upto.load(Ordering::SeqCst) {
                continue;
            }
            buf.extend_from_slice(&chunk[..n]);
            while buf.starts_with(b"\r\n\r\n") {
                buf.drain(..4);
                self.state.pings.fetch_add(1, Ordering::SeqCst);
                let _ = tx.send(b"\r\n".to_vec());
            }
            let Ok(frames) = frame(&mut buf) else { return };
            for f in frames {
                let Frame::Message(m) = f else { continue };
                let text = String::from_utf8_lossy(&m).to_string();
                self.on_message(&text, &tx);
            }
        }
    }

    fn on_message(&self, text: &str, tx: &mpsc::UnboundedSender<Vec<u8>>) {
        match message::extract_method(text).as_deref() {
            Some("REGISTER") if message::is_request(text) => {
                let contact = message::extract_header(text, "Contact").unwrap_or_default();
                let expires = message::extract_header(text, "Expires").unwrap_or_default();
                if expires.trim() != "0" {
                    self.state.registers.fetch_add(1, Ordering::SeqCst);
                    *self.state.bound.lock().unwrap() = Some(tx.clone());
                }
                let ok = message::build_response(
                    text,
                    200,
                    "OK",
                    Some("reg"),
                    false,
                    &format!("Contact: {contact}\r\nExpires: {expires}\r\n"),
                    None,
                )
                .unwrap();
                let _ = tx.send(ok.into_bytes());
                let _ = self.seen_tx.send(text.to_string());
            }
            Some("OPTIONS") if message::is_request(text) => {
                let ok = message::build_simple_response(text, 200, "OK").unwrap();
                let _ = tx.send(ok.into_bytes());
            }
            _ => {
                let _ = self.seen_tx.send(text.to_string());
            }
        }
    }

    /// Stop listening and drop every connection.
    fn kill(&self) {
        for t in self.state.tasks.lock().unwrap().drain(..) {
            t.abort();
        }
        self.state.writers.lock().unwrap().clear();
        self.state.bound.lock().unwrap().take();
    }

    /// Listen again on the same port.
    async fn revive(self: &Arc<Self>) {
        let listener = TcpListener::bind(("127.0.0.1", self.port)).await.unwrap();
        self.serve(listener);
    }

    /// Send `msg` on the connection the binding came in on.
    fn send_to_binding(&self, msg: &str) {
        let tx = self.state.bound.lock().unwrap().clone().expect("a binding");
        tx.send(msg.as_bytes().to_vec()).unwrap();
    }

    fn registers(&self) -> usize {
        self.state.registers.load(Ordering::SeqCst)
    }

    async fn next_seen(&self, what: &str) -> String {
        let mut seen = self.seen.lock().await;
        loop {
            let m = tokio::time::timeout(Duration::from_secs(5), seen.recv())
                .await
                .unwrap_or_else(|_| panic!("nothing like {what:?} arrived"))
                .unwrap();
            if m.starts_with(what) {
                return m;
            }
        }
    }
}

async fn wait_for(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < limit, "{what}: not within {limit:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    start.elapsed()
}

fn account(transport: &str) -> SipAccountConfig {
    SipAccountConfig {
        username: "1001".into(),
        password: "secret".into(),
        domain: "sip.test".into(),
        registrar: None,
        transport: transport.into(),
        port: 5061,
        auth_username: None,
        display_name: String::new(),
        platform: "ios".into(),
        device_model: None,
        app_version: None,
        originate: false,
    }
}

/// `sip.test` publishing `nodes` under `srv` (priority 10, 20, ...).
fn dns(srv: &str, nodes: &[(&str, u16)]) -> StaticDns {
    let mut t = StaticDns::default();
    t.srv.insert(
        format!("{srv}.sip.test"),
        nodes
            .iter()
            .enumerate()
            .map(|(i, (host, port))| SrvRecord {
                priority: 10 * (i as u16 + 1),
                weight: 50,
                port: *port,
                target: host.to_string(),
            })
            .collect(),
    );
    for (host, _) in nodes {
        t.hosts
            .insert(host.to_string(), vec!["127.0.0.1".parse().unwrap()]);
    }
    t
}

fn timing() -> TestTiming {
    TestTiming {
        speedup: 20,
        keepalive: None,
        pong_timeout: None,
    }
}

/// Two TLS nodes signed by one CA, and a manager that trusts only that CA.
async fn tls_pair() -> (Arc<Node>, Arc<Node>, SipProxyManager) {
    let ca = TestCa::new("Aria test CA");
    let n1 = Node::start(Some(ca.acceptor(&["sip.test", "node1.sip.test"]))).await;
    let n2 = Node::start(Some(ca.acceptor(&["sip.test", "node2.sip.test"]))).await;
    let mgr = SipProxyManager::new()
        .with_resolver(SrvResolver::with_static(dns(
            "_sips._tcp",
            &[("node1.sip.test", n1.port), ("node2.sip.test", n2.port)],
        )))
        .with_tls(TlsClient::trusting_only(ca.pem().as_bytes()).unwrap())
        .with_refresh_after(Duration::from_secs(2))
        .with_test_timing(timing());
    (n1, n2, mgr)
}

/// Wait for every device's 200: a node having seen a REGISTER does not mean
/// the gateway has its answer yet.
async fn all_registered(mgr: &SipProxyManager) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    for dev in ["dev1", "dev2", "dev3"] {
        while mgr.get_status(dev).await.as_deref() != Some("registered") {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{dev} not registered"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

#[tokio::test]
async fn tls_registration_fails_over_to_node2_and_back_to_node1() {
    let (n1, n2, mgr) = tls_pair().await;
    let push = Arc::new(PushManager::new_noop());
    let handoff = Arc::new(HandoffManager::new());
    // Three devices (three users) on the gateway.
    for (i, dev) in ["dev1", "dev2", "dev3"].iter().enumerate() {
        let mut acct = account("auto");
        acct.username = format!("100{}", i + 1);
        mgr.register_device(dev.to_string(), acct, push.clone(), handoff.clone())
            .await
            .unwrap();
    }
    wait_for("registered on node1", Duration::from_secs(3), || {
        n1.registers() >= 3
    })
    .await;
    let register = n1.next_seen("REGISTER").await;
    assert!(register.contains("Via: SIP/2.0/TLS "), "{register}");
    assert!(register.contains(";transport=tls>"), "{register}");
    assert!(register.contains("+sip.instance=") && register.contains("reg-id=1"));
    assert_eq!(n2.registers(), 0, "node2 is only the backup");
    all_registered(&mgr).await;

    // node1 goes away: the flow breaks, node1 refuses the reconnect, and
    // the registration moves to node2 at once.
    n1.kill();
    let took = wait_for("all re-registered on node2", Duration::from_secs(3), || {
        n2.registers() >= 3
    })
    .await;
    assert!(took < Duration::from_secs(2), "failover took {took:?}");
    all_registered(&mgr).await;

    // node1 comes back: a failback probe finds it and the registration
    // moves home (cooldown + probe interval, sped up 20x: a few seconds).
    let before = n1.registers();
    n1.revive().await;
    wait_for("all failed back to node1", Duration::from_secs(10), || {
        n1.registers() >= before + 3
    })
    .await;
    all_registered(&mgr).await;
}

#[tokio::test]
async fn a_tls_failure_never_falls_back_to_udp() {
    // node1's certificate is from a CA the gateway does not trust; the
    // domain also publishes UDP on the same port.
    let rogue = TestCa::new("Rogue CA");
    let trusted = TestCa::new("Aria test CA");
    // The node's TCP port is random; its UDP twin may be taken.
    let (n1, udp) = loop {
        let n1 = Node::start(Some(rogue.acceptor(&["sip.test", "node1.sip.test"]))).await;
        if let Ok(udp) = UdpSocket::bind(("127.0.0.1", n1.port)).await {
            break (n1, udp);
        }
    };
    let mut table = dns("_sips._tcp", &[("node1.sip.test", n1.port)]);
    table.srv.insert(
        "_sip._udp.sip.test".into(),
        vec![SrvRecord {
            priority: 10,
            weight: 50,
            port: n1.port,
            target: "node1.sip.test".into(),
        }],
    );
    let mgr = SipProxyManager::new()
        .with_resolver(SrvResolver::with_static(table))
        .with_tls(TlsClient::trusting_only(trusted.pem().as_bytes()).unwrap())
        .with_refresh_after(Duration::from_secs(2))
        .with_test_timing(timing());
    mgr.register_device(
        "dev1".into(),
        account("auto"),
        Arc::new(PushManager::new_noop()),
        Arc::new(HandoffManager::new()),
    )
    .await
    .unwrap();
    let mut buf = [0u8; 2048];
    let got = tokio::time::timeout(Duration::from_millis(1500), udp.recv_from(&mut buf)).await;
    assert!(got.is_err(), "nothing may be sent over UDP");
    assert_eq!(
        n1.registers(),
        0,
        "no REGISTER over an unverified TLS session"
    );
    assert_ne!(mgr.get_status("dev1").await.as_deref(), Some("registered"));
}

#[tokio::test]
async fn a_missed_keepalive_pong_recovers_the_flow_with_a_new_register() {
    // Plain TCP this time, with fast keep-alives.
    let n1 = Node::start(None).await;
    let mgr = SipProxyManager::new()
        .with_resolver(SrvResolver::with_static(dns(
            "_sip._tcp",
            &[("node1.sip.test", n1.port)],
        )))
        .with_refresh_after(Duration::from_secs(60))
        .with_test_timing(TestTiming {
            speedup: 20,
            keepalive: Some(Duration::from_millis(150)),
            pong_timeout: Some(Duration::from_millis(200)),
        });
    mgr.register_device(
        "dev1".into(),
        account("tcp"),
        Arc::new(PushManager::new_noop()),
        Arc::new(HandoffManager::new()),
    )
    .await
    .unwrap();
    wait_for("registered", Duration::from_secs(3), || n1.registers() >= 1).await;
    let register = n1.next_seen("REGISTER").await;
    assert!(register.contains("Via: SIP/2.0/TCP "), "{register}");
    wait_for("pings answered", Duration::from_secs(2), || {
        n1.state.pings.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert_eq!(
        n1.state.connections.load(Ordering::SeqCst),
        1,
        "pongs keep the flow"
    );

    // The connection goes silent (a NAT dropped it, say): no pong. The
    // gateway gives the flow up and re-registers on a new connection.
    let open = n1.state.connections.load(Ordering::SeqCst);
    n1.state.stalled_upto.store(open, Ordering::SeqCst);
    let took = wait_for(
        "re-registered on a new flow",
        Duration::from_secs(3),
        || n1.state.connections.load(Ordering::SeqCst) >= 2 && n1.registers() >= 2,
    )
    .await;
    assert!(took < Duration::from_secs(1), "flow recovery took {took:?}");
}

#[tokio::test]
async fn an_invite_arriving_via_node2_rings_the_device() {
    let (n1, n2, mgr) = tls_pair().await;
    let mut fcm = MockFcm::start().await;
    let handoff = Arc::new(HandoffManager::new());
    mgr.register_device(
        "dev1".into(),
        account("tls"),
        fcm.manager("dev1").await,
        handoff.clone(),
    )
    .await
    .unwrap();
    wait_for("registered on node1", Duration::from_secs(3), || {
        n1.registers() >= 1
    })
    .await;
    n1.kill();
    wait_for("re-registered on node2", Duration::from_secs(3), || {
        n2.registers() >= 1
    })
    .await;

    let sdp = "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 4000 RTP/AVP 0\r\n";
    let invite = format!(
        "INVITE sip:1001@127.0.0.1 SIP/2.0\r\n\
         Via: SIP/2.0/TLS 127.0.0.1:{port};branch=z9hG4bK-n2inv\r\n\
         From: \"Bob\" <sip:2000@sip.test>;tag=pbxtag\r\n\
         To: <sip:1001@sip.test>\r\n\
         Call-ID: via-node2\r\nCSeq: 10 INVITE\r\n\
         Contact: <sip:pbx@node2.sip.test:{port};transport=tls>\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
        sdp.len(),
        port = n2.port,
    );
    n2.send_to_binding(&invite);
    assert!(n2
        .next_seen("SIP/2.0 100 Trying")
        .await
        .contains("Call-ID: via-node2"));
    let ringing = n2.next_seen("SIP/2.0 180 Ringing").await;
    assert!(ringing.contains("Call-ID: via-node2"));
    let token = handoff.pending_token("via-node2").await.unwrap();
    let (pushed, _) = tokio::time::timeout(Duration::from_secs(2), fcm.delivered.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        pushed, token,
        "the device was woken for the call node2 delivered"
    );
}

#[tokio::test]
async fn requests_on_a_stream_are_not_retransmitted() {
    use super::transaction::{retransmit_until, T2};
    use super::transport::{Flow, SipSocket, Transport};
    let n1 = Node::start(None).await;
    let flow = Flow::new(Transport::Tcp, None);
    let peer: std::net::SocketAddr = ([127, 0, 0, 1], n1.port).into();
    flow.ensure(peer, "node1.sip.test").await.unwrap();
    let socket = SipSocket::stream(flow);
    let bye = "BYE sip:2000@pbx SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:1;branch=z9hG4bK-b\r\nCall-ID: c\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n";
    let never = std::future::pending::<()>();
    // Over UDP this would be sent at 0, 0.5, 1.5 s...: here just once.
    let _ = tokio::time::timeout(
        Duration::from_millis(1700),
        retransmit_until(&socket, peer, bye, T2, never),
    )
    .await;
    let first = n1.next_seen("BYE").await;
    assert!(first.contains("Via: SIP/2.0/TCP "), "{first}");
    let again = tokio::time::timeout(Duration::from_millis(100), async {
        n1.seen.lock().await.recv().await
    })
    .await;
    assert!(
        again.is_err(),
        "retransmitted on a reliable transport: {again:?}"
    );
}

/// TLS nodes behind `sip.test` whose certificates name only the nodes, and
/// a manager whose fallback registrar is `sip.test` (or none).
async fn fallback_cluster(fallback: Option<&str>) -> (Arc<Node>, Arc<Node>, Arc<SipProxyManager>) {
    let ca = TestCa::new("Aria test CA");
    let n1 = Node::start(Some(ca.acceptor(&["node1.sip.test"]))).await;
    let n2 = Node::start(Some(ca.acceptor(&["node2.sip.test"]))).await;
    let resolver = SrvResolver::with_static(dns(
        "_sips._tcp",
        &[("node1.sip.test", n1.port), ("node2.sip.test", n2.port)],
    ))
    .with_fallback_registrar(fallback.map(str::to_string));
    let mgr = SipProxyManager::new()
        .with_resolver(resolver)
        .with_tls(TlsClient::trusting_only(ca.pem().as_bytes()).unwrap())
        .with_refresh_after(Duration::from_secs(60))
        .with_test_timing(timing());
    (n1, n2, Arc::new(mgr))
}

/// An iPhone set up by hand: its registrar is the tenant domain, which has
/// no DNS records at all.
fn tenant_account() -> SipAccountConfig {
    let mut a = account("tls");
    a.domain = "tenant.invalid".into();
    a.registrar = Some("tenant.invalid".into());
    a
}

#[tokio::test]
async fn an_unknown_registrar_registers_through_the_fallback_registrar() {
    let (n1, n2, mgr) = fallback_cluster(Some("sip.test")).await;
    mgr.register_device(
        "dev1".into(),
        tenant_account(),
        Arc::new(PushManager::new_noop()),
        Arc::new(HandoffManager::new()),
    )
    .await
    .unwrap();
    wait_for("registered on node1", Duration::from_secs(3), || {
        n1.registers() >= 1
    })
    .await;
    // TLS to node1, checked against node1's own name (its certificate names
    // nothing else); the SIP itself is still for the tenant.
    let register = n1.next_seen("REGISTER").await;
    assert!(
        register.starts_with("REGISTER sip:tenant.invalid SIP/2.0\r\n"),
        "{register}"
    );
    assert!(register.contains("Via: SIP/2.0/TLS "), "{register}");
    let to = message::extract_header(&register, "To").unwrap();
    let from = message::extract_header(&register, "From").unwrap();
    assert!(to.contains("sip:1001@tenant.invalid"), "{to}");
    assert!(from.contains("sip:1001@tenant.invalid"), "{from}");
    assert!(!register.contains("sip.test"), "{register}");
    assert_eq!(mgr.get_status("dev1").await.as_deref(), Some("registered"));

    // Failover moves to node2, verified as node2.
    n1.kill();
    wait_for("re-registered on node2", Duration::from_secs(3), || {
        n2.registers() >= 1
    })
    .await;
    let register = n2.next_seen("REGISTER").await;
    assert!(register.starts_with("REGISTER sip:tenant.invalid SIP/2.0\r\n"));
}

#[tokio::test]
async fn without_a_fallback_an_unknown_registrar_still_fails() {
    let (n1, _n2, mgr) = fallback_cluster(None).await;
    let err = mgr
        .register_device(
            "dev1".into(),
            tenant_account(),
            Arc::new(PushManager::new_noop()),
            Arc::new(HandoffManager::new()),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("tenant.invalid"), "{err:#}");
    assert_eq!(n1.registers(), 0);
}

#[tokio::test]
async fn an_outgoing_call_from_an_unknown_registrar_goes_to_the_fallback() {
    let (n1, _n2, mgr) = fallback_cluster(Some("sip.test")).await;
    let sdp = "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 4000 RTP/AVP 0\r\n";
    let call = tokio::spawn({
        let mgr = mgr.clone();
        async move {
            mgr.originate_call(
                "2000@tenant.invalid",
                sdp,
                &tenant_account(),
                "user1",
                OriginateOptions::default(),
                Arc::new(HandoffManager::new()),
            )
            .await
        }
    });
    // node1's certificate names only node1: the INVITE arriving at all
    // shows TLS was checked against the SRV target.
    let invite = n1.next_seen("INVITE").await;
    call.abort();
    assert!(
        invite.starts_with("INVITE sip:2000@tenant.invalid SIP/2.0\r\n"),
        "{invite}"
    );
    assert!(invite.contains("Via: SIP/2.0/TLS "), "{invite}");
    let from = message::extract_header(&invite, "From").unwrap();
    assert!(from.contains("sip:1001@tenant.invalid"), "{from}");
}

// ── Replacing a registration ────────────────────────────────────────────────

type Bound = Arc<Mutex<std::collections::HashMap<String, usize>>>;

/// A registrar over TLS as Aria's is: every REGISTER is challenged, and a
/// binding is kept and removed by `+sip.instance` alone. Each request is
/// handled after a random delay up to `jitter`, so two connections' requests
/// overtake each other.
async fn challenging_registrar(
    acceptor: tokio_rustls::TlsAcceptor,
    jitter: Duration,
) -> (u16, Bound) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let bound = Bound::default();
    let bindings = bound.clone();
    tokio::spawn(async move {
        for flow in 0..=usize::MAX {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, bound) = (acceptor.clone(), bindings.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let (mut read, mut write) = tokio::io::split(tls);
                let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                tokio::spawn(async move {
                    while let Some(m) = rx.recv().await {
                        if write.write_all(&m).await.is_err() {
                            return;
                        }
                    }
                });
                let (mut buf, mut chunk) = (Vec::new(), vec![0u8; 8192]);
                while let Ok(n @ 1..) = read.read(&mut chunk).await {
                    buf.extend_from_slice(&chunk[..n]);
                    let Ok(frames) = frame(&mut buf) else { return };
                    for f in frames {
                        let Frame::Message(m) = f else { continue };
                        let text = String::from_utf8_lossy(&m).to_string();
                        let (tx, bound) = (tx.clone(), bound.clone());
                        tokio::spawn(async move {
                            let delay = jitter.mul_f64(rand::random::<f64>());
                            tokio::time::sleep(delay).await;
                            let _ = tx.send(registrar_answer(&text, flow, &bound));
                        });
                    }
                }
            });
        }
    });
    (port, bound)
}

fn registrar_answer(request: &str, flow: usize, bound: &Bound) -> Vec<u8> {
    let header = |name| message::extract_header(request, name).unwrap_or_default();
    if header("Authorization").is_empty() {
        let challenge =
            "WWW-Authenticate: Digest realm=\"x\", nonce=\"n\", algorithm=MD5, qop=\"auth\"\r\n";
        return message::build_response(
            request,
            401,
            "Unauthorized",
            Some("reg"),
            false,
            challenge,
            None,
        )
        .unwrap()
        .into_bytes();
    }
    let contact = header("Contact");
    let instance = contact
        .split("urn:uuid:")
        .nth(1)
        .and_then(|rest| rest.split('>').next())
        .unwrap_or_default()
        .to_string();
    if header("Expires").trim() == "0" {
        bound.lock().unwrap().remove(&instance);
    } else {
        bound.lock().unwrap().insert(instance, flow);
    }
    message::build_response(request, 200, "OK", Some("reg"), false, "", None)
        .unwrap()
        .into_bytes()
}

#[derive(Clone, Copy)]
enum Churn {
    Heartbeat,
    TwoAtOnce,
    UnregisterThenRegister,
}

/// Replace a registration 60 times: the binding must be there after each.
async fn churn(kind: Churn) {
    let ca = TestCa::new("ca");
    let jitter = Duration::from_millis(10);
    let (port, bound) =
        challenging_registrar(ca.acceptor(&["sip.test", "node1.sip.test"]), jitter).await;
    let mgr = SipProxyManager::new()
        .with_resolver(SrvResolver::with_static(dns(
            "_sips._tcp",
            &[("node1.sip.test", port)],
        )))
        .with_tls(TlsClient::trusting_only(ca.pem().as_bytes()).unwrap());
    let push = Arc::new(PushManager::new_noop());
    let handoff = Arc::new(HandoffManager::new());
    let register =
        || mgr.register_device("dev1".into(), account("tls"), push.clone(), handoff.clone());
    register().await.unwrap();
    let mut lost = 0;
    for round in 1..=60 {
        match kind {
            Churn::Heartbeat => register().await.unwrap(),
            Churn::TwoAtOnce => {
                let (a, b) = tokio::join!(register(), register());
                a.unwrap();
                b.unwrap();
            }
            Churn::UnregisterThenRegister => {
                mgr.unregister_device("dev1").await;
                register().await.unwrap();
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while mgr.get_status("dev1").await.as_deref() != Some("registered") {
            assert!(tokio::time::Instant::now() < deadline, "not registered");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Whatever the old flow still had on the way has arrived by now.
        tokio::time::sleep(jitter * 6).await;
        let flow = bound.lock().unwrap().values().next().copied();
        // The binding is on the newest flow: a heartbeat makes one each.
        let newest = !matches!(kind, Churn::Heartbeat) || flow == Some(round);
        lost += usize::from(flow.is_none() || !newest);
    }
    assert_eq!(lost, 0, "bindings lost out of 60");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_heartbeat_never_loses_the_binding() {
    churn(Churn::Heartbeat).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_registrations_at_once_never_lose_the_binding() {
    churn(Churn::TwoAtOnce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unregistering_then_registering_never_loses_the_binding() {
    churn(Churn::UnregisterThenRegister).await;
}

#[tokio::test]
async fn a_replaced_registration_of_another_account_is_still_removed() {
    let (node, _, mgr) = tls_pair().await;
    let push = Arc::new(PushManager::new_noop());
    let handoff = Arc::new(HandoffManager::new());
    let account_of = |username: &str| {
        let mut config = account("tls");
        config.username = username.into();
        config
    };
    for username in ["1001", "1002"] {
        mgr.register_device(
            "dev1".into(),
            account_of(username),
            push.clone(),
            handoff.clone(),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    loop {
        let request = node.next_seen("REGISTER").await;
        if message::extract_header(&request, "Expires").as_deref() == Some("0") {
            assert!(request.contains("sip:1001@sip.test"), "{request}");
            break;
        }
    }
}

/// Wait a while for a message starting `what`, showing what came instead.
async fn answered(node: &Node, what: &str) {
    let mut seen = node.seen.lock().await;
    let mut other = Vec::new();
    let found = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let m = seen.recv().await.unwrap();
            if m.starts_with(what) {
                return;
            }
            other.push(m.lines().next().unwrap_or_default().to_string());
        }
    })
    .await;
    assert!(found.is_ok(), "no {what:?}, only {other:?}");
}

#[tokio::test]
async fn a_call_on_the_replaced_flow_carries_on() {
    let (node, _, mgr) = tls_pair().await;
    let fcm = MockFcm::start().await;
    let push = fcm.manager("dev1").await;
    let handoff = Arc::new(HandoffManager::new());
    let register =
        || mgr.register_device("dev1".into(), account("tls"), push.clone(), handoff.clone());
    register().await.unwrap();
    wait_for("the binding", Duration::from_secs(3), || {
        node.registers() == 1
    })
    .await;
    let old = node.state.bound.lock().unwrap().clone().unwrap();
    let invite = "INVITE sip:1001@127.0.0.1 SIP/2.0\r\n\
        Via: SIP/2.0/TLS 127.0.0.1;branch=z9hG4bK-old\r\nFrom: <sip:x@y>;tag=1\r\n\
        To: <sip:1001@sip.test>\r\nCall-ID: kept\r\nCSeq: 1 INVITE\r\n\
        Content-Length: 0\r\n\r\n";
    old.send(invite.as_bytes().to_vec()).unwrap();
    answered(&node, "SIP/2.0 180").await;

    register().await.unwrap();
    wait_for("the new binding", Duration::from_secs(3), || {
        node.registers() == 2
    })
    .await;
    let cancel = invite
        .replacen("INVITE sip", "CANCEL sip", 1)
        .replace("1 INVITE", "1 CANCEL");
    old.send(cancel.into_bytes()).unwrap();
    answered(&node, "SIP/2.0 487").await;
    // And the replacement removed nothing.
    let mut seen = node.seen.lock().await;
    while let Ok(m) = seen.try_recv() {
        assert_ne!(
            message::extract_header(&m, "Expires").as_deref(),
            Some("0"),
            "{m}"
        );
    }
}

/// Forwards the first connection to `to`; later ones hang.
async fn first_only(to: u16) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut c, _) = l.accept().await.unwrap();
        tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", to))
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
        });
        let mut held = Vec::new();
        loop {
            held.push(l.accept().await);
        }
    });
    port
}

async fn churn_manager(jitter: Duration, first: bool) -> (Bound, SipProxyManager) {
    let ca = TestCa::new("ca");
    let (port, bound) =
        challenging_registrar(ca.acceptor(&["sip.test", "node1.sip.test"]), jitter).await;
    let port = if first { first_only(port).await } else { port };
    let mgr = SipProxyManager::new()
        .with_resolver(SrvResolver::with_static(dns(
            "_sips._tcp",
            &[("node1.sip.test", port)],
        )))
        .with_tls(TlsClient::trusting_only(ca.pem().as_bytes()).unwrap());
    (bound, mgr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_out_while_the_replacement_connects_removes_the_binding() {
    let (bound, mgr) = churn_manager(Duration::from_millis(5), true).await;
    let mgr = Arc::new(mgr);
    let push = Arc::new(PushManager::new_noop());
    let handoff = Arc::new(HandoffManager::new());
    mgr.register_device("dev1".into(), account("tls"), push.clone(), handoff.clone())
        .await
        .unwrap();
    wait_for("bound", Duration::from_secs(5), || {
        !bound.lock().unwrap().is_empty()
    })
    .await;
    let m = mgr.clone();
    let hb = tokio::spawn(async move {
        m.register_device("dev1".into(), account("tls"), push, handoff)
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    mgr.unregister_device("dev1").await;
    hb.await.unwrap();
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(
        bound.lock().unwrap().is_empty(),
        "binding left at the PBX after sign-out"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_account_spelled_differently_keeps_its_binding() {
    let (bound, mgr) = churn_manager(Duration::from_millis(10), false).await;
    let push = Arc::new(PushManager::new_noop());
    let handoff = Arc::new(HandoffManager::new());
    let mut lost = 0;
    for i in 0..60 {
        let mut c = account("tls");
        if i % 2 == 1 {
            c.domain = "SIP.test".into();
            c.registrar = Some("sip.test".into());
        }
        mgr.register_device("dev1".into(), c, push.clone(), handoff.clone())
            .await
            .unwrap();
        while mgr.get_status("dev1").await.as_deref() != Some("registered") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        lost += usize::from(bound.lock().unwrap().is_empty());
    }
    assert_eq!(lost, 0, "lost of 60");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_pbx_does_not_lose_the_binding() {
    let mut runs = tokio::task::JoinSet::new();
    for _ in 0..30 {
        runs.spawn(async {
            let jitter = Duration::from_millis(1000);
            let (bound, mgr) = churn_manager(jitter, false).await;
            let push = Arc::new(PushManager::new_noop());
            let handoff = Arc::new(HandoffManager::new());
            let mut lost = 0;
            for _ in 0..4 {
                mgr.register_device("dev1".into(), account("tls"), push.clone(), handoff.clone())
                    .await
                    .unwrap();
                tokio::time::sleep(jitter * 4).await;
                mgr.unregister_device("dev1").await;
                mgr.register_device("dev1".into(), account("tls"), push.clone(), handoff.clone())
                    .await
                    .unwrap();
                tokio::time::sleep(jitter * 4).await;
                lost += usize::from(bound.lock().unwrap().is_empty());
            }
            lost
        });
    }
    let mut lost = 0;
    while let Some(n) = runs.join_next().await {
        lost += n.unwrap();
    }
    assert_eq!(lost, 0, "lost of 120");
}

#[tokio::test]
async fn removed_registrations_are_forgotten() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mgr = SipProxyManager::new();
    let push = Arc::new(PushManager::new_noop());
    let handoff = Arc::new(HandoffManager::new());
    for i in 0..20 {
        let mut c = account("udp");
        c.domain = "127.0.0.1".into();
        c.port = silent.local_addr().unwrap().port();
        mgr.register_device(format!("d{i}"), c, push.clone(), handoff.clone())
            .await
            .unwrap();
        mgr.unregister_device(&format!("d{i}")).await;
    }
    tokio::time::sleep(Duration::from_secs(9)).await;
    let mut c = account("udp");
    c.domain = "127.0.0.1".into();
    c.port = silent.local_addr().unwrap().port();
    mgr.register_device("last".into(), c, push, handoff)
        .await
        .unwrap();
    mgr.unregister_device("last").await;
    assert!(mgr.ending_len() <= 1, "kept {}", mgr.ending_len());
}
