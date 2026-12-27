//! SIP Proxy Registration Manager.
//!
//! Maintains SIP registrations on behalf of mobile devices. When an INVITE
//! arrives for a registered device, triggers a push notification and manages
//! the call handoff. Also handles mid-dialog requests (ACK, BYE) for active calls.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

use super::digest::{challenge_is_stale, DigestAuth, MAX_STALE_RETRIES};
use super::failover::{Action, Event, Machine};
use super::message;
use super::resolver::SrvResolver;
use super::transport::{Flow, SipSocket, TlsClient, Transport};
use super::trust::{SourcePolicy, TrustedSources};
use crate::handoff::{CallOwner, HandoffManager, InviteDisposition};
use crate::push::{IncomingCallExtras, PushManager};

mod restore;

/// SIP account configuration received from mobile devices.
#[derive(Debug, Clone)]
pub struct SipAccountConfig {
    pub username: String,
    pub password: String,
    pub domain: String,
    pub registrar: Option<String>,
    pub transport: String,
    pub port: u16,
    pub auth_username: Option<String>,
    pub display_name: String,
    /// `ios`, `android`, `watchos` or `wearos`: named in the REGISTER's
    /// User-Agent, which is how the PBX labels the device ("Aria for Android").
    pub platform: String,
    /// The device's model ("Pixel 8 Pro"), as the app reported it, or `None`.
    pub device_model: Option<String>,
    /// The app's version ("1.4.2"), as the app reported it, or `None`.
    pub app_version: Option<String>,
    /// The app can place a call itself when the PBX asks (`originate` at
    /// device registration): its REGISTER Contact carries `+aria-refer`.
    pub originate: bool,
}

impl SipAccountConfig {
    /// The User-Agent of every request sent for this device.
    pub fn user_agent(&self) -> String {
        message::register_user_agent(
            &self.platform,
            self.device_model.as_deref(),
            self.app_version.as_deref(),
        )
    }

    pub fn effective_auth_username(&self) -> &str {
        self.auth_username
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.username)
    }

    pub fn effective_registrar(&self) -> &str {
        self.registrar.as_deref().unwrap_or(&self.domain)
    }
}

async fn handoff_of(reg: &Arc<RwLock<ProxyRegistration>>) -> Arc<HandoffManager> {
    reg.read().await.handoff.clone()
}

/// What [`ProxyRegistration::for_call`] is made of.
struct CallRegistration {
    device_id: String,
    config: SipAccountConfig,
    /// The name a stream's certificate is checked against.
    registrar_host: String,
    socket: Arc<crate::sip::transport::SipSocket>,
    server_addr: SocketAddr,
    local_addr: SocketAddr,
    peers: SourcePolicy,
    call_id: String,
    from_tag: String,
    handoff: Arc<HandoffManager>,
}

/// State for a single device's proxy registration.
pub struct ProxyRegistration {
    pub(crate) device_id: String,
    config: SipAccountConfig,
    /// The name the registrar was resolved from: the device's registrar, or
    /// the configured fallback registrar when that has no records in DNS.
    /// Re-resolution and TLS certificate names use it; the SIP messages keep
    /// the device's registrar and domain.
    registrar_host: String,
    pub(crate) socket: Arc<crate::sip::transport::SipSocket>,
    server_addr: SocketAddr,
    /// Sources accepted on this registration: the IPs the registrar
    /// resolved to plus the operator allowlist (any port).
    peers: SourcePolicy,
    pub(crate) local_addr: SocketAddr,
    call_id: String,
    from_tag: String,
    cseq: u32,
    state: ProxyState,
    auth_attempts: u32,
    /// `stale=true` challenges answered since the last success.
    stale_retries: u32,
    push_manager: Arc<PushManager>,
    handoff: Arc<HandoffManager>,
    /// Set to `true` to retire the registration: refreshes stop, and the
    /// receive loop exits once no call or transaction uses the socket.
    stop: tokio::sync::watch::Sender<bool>,
    /// An Expires: 0 REGISTER is in progress; no new calls are offered.
    unregistering: bool,
    /// A newer registration of the same device and account took over: this
    /// one sends no REGISTER any more, not even an Expires: 0, which would
    /// remove the binding they share at the PBX. Its calls carry on.
    replaced: bool,
    /// Whether a REGISTER is waiting for its final answer.
    asked: tokio::sync::watch::Sender<bool>,
    /// The `asked` of the device's earlier registrations. The PBX may handle
    /// two connections' requests in either order, so theirs are answered
    /// before the first of this one is sent.
    earlier: Vec<tokio::sync::watch::Receiver<bool>>,
    /// The registration this one replaced, until the PBX accepts this one:
    /// its connection is the one that can remove the binding till then.
    predecessor: Option<Arc<RwLock<ProxyRegistration>>>,
    /// When to refresh after a successful REGISTER.
    refresh_after: Duration,
    /// Which SRV target the registration is on and when to move it; `None`
    /// for an outgoing call's stand-in registration.
    failover: Option<Machine>,
    /// Looks the registrar up again when its SRV TTL runs out.
    resolver: Option<Arc<SrvResolver>>,
    /// Where lookups report back to the supervisor.
    lookups: Option<tokio::sync::mpsc::UnboundedSender<Event>>,
    /// See [`SipProxyManager::with_local_targets`].
    allow_local_targets: bool,
    /// RFC 5626 `+sip.instance` URN, stable for this user.
    instance: String,
    /// CSeq for health-check OPTIONS pings.
    options_cseq: u32,
    /// The transport the registration resolved to; fixed for its lifetime
    /// (re-resolution asks for the same one, so TLS is never traded away).
    transport: Transport,
    /// TLS settings, for failback probes on a fresh connection.
    tls: Option<TlsClient>,
}

/// Re-register at 80% of the 3600 s binding.
const REFRESH_AFTER: Duration = Duration::from_secs(2880);
/// How long a retiring registration waits for the 200 to its Expires: 0.
const UNREGISTER_GRACE: Duration = Duration::from_secs(5);
/// How long a registration waits for the answers to its predecessors' last
/// REGISTERs.
const EARLIER_ANSWERS: Duration = Duration::from_secs(3);
/// How long an Expires: 0 waits for those answers, and then for a connection.
/// Both together are less than [`EARLIER_ANSWERS`], so that it is not sent
/// after the REGISTER of a registration made since.
const ENDING_STEP: Duration = Duration::from_secs(1);

impl ProxyRegistration {
    /// Expires value for this registration's next REGISTER.
    fn expires(&self) -> u32 {
        if self.unregistering {
            0
        } else {
            3600
        }
    }

    /// The name the certificate of `target` is checked against.
    pub(crate) fn tls_name_for(&self, target: SocketAddr) -> String {
        let domain = self.registrar_host.as_str();
        let host = self
            .failover
            .as_ref()
            .and_then(|m| m.servers().iter().find(|s| s.addr == target))
            .map_or(domain, |s| s.host.as_str());
        super::transport::tls_server_name(domain, host)
    }

    /// Whether a packet from `from` may be processed on this registration.
    fn is_trusted_peer(&self, from: SocketAddr) -> bool {
        self.peers.admits(from)
    }

    /// Accept SIP traffic from `peer`'s IP too (tests only).
    #[cfg(test)]
    pub(crate) fn trust_peer(&mut self, peer: SocketAddr) {
        self.peers.add_ip(peer.ip());
    }

    /// Replace the accepted sources (tests only).
    #[cfg(test)]
    pub(crate) fn set_sources(&mut self, sources: SourcePolicy) {
        self.peers = sources;
    }

    /// The user name of the account this registration belongs to.
    pub(crate) fn sip_username(&self) -> &str {
        &self.config.username
    }

    /// The SIP domain of the account this registration belongs to.
    pub(crate) fn sip_domain(&self) -> &str {
        &self.config.domain
    }

    /// Digest credentials `(auth username, password)` for this account, used
    /// to answer challenges to in-dialog requests such as REFER.
    pub(crate) fn digest_credentials(&self) -> (String, String) {
        (
            self.config.effective_auth_username().to_string(),
            self.config.password.clone(),
        )
    }

    /// Whether the app declared it can originate (`+aria-refer`).
    pub(crate) fn can_originate(&self) -> bool {
        self.config.originate
    }

    #[cfg(test)]
    pub(crate) fn set_originate(&mut self, originate: bool) {
        self.config.originate = originate;
    }

    /// Whether no REGISTER may start any more.
    fn is_ending(&self) -> bool {
        self.unregistering || self.replaced || *self.stop.borrow()
    }

    /// Whether `other` has the same account at the PBX, and so, for the same
    /// device, the same binding.
    fn shares_binding(&self, other: &SipAccountConfig) -> bool {
        self.config.username == other.username
            && self.config.domain == other.domain
            && self.config.effective_registrar() == other.effective_registrar()
    }

    /// The answers still awaited here and by the registrations before.
    fn unanswered(&self) -> Vec<tokio::sync::watch::Receiver<bool>> {
        let mut all = self.earlier.clone();
        all.push(self.asked.subscribe());
        all.retain(|asked| *asked.borrow());
        all
    }

    /// Mark this registration, and the one it had not yet taken over from,
    /// as ending with an Expires: 0 on its way: no refresh starts any more.
    /// The answers a later registration of the device has to wait for.
    async fn begin_ending(&mut self) -> Vec<tokio::sync::watch::Receiver<bool>> {
        self.unregistering = true;
        self.asked.send_replace(true);
        let mut awaited = self.unanswered();
        if let Some(predecessor) = &self.predecessor {
            let mut old = predecessor.write().await;
            if !*old.stop.borrow() {
                old.replaced = false;
                old.unregistering = true;
                old.asked.send_replace(true);
                awaited.push(old.asked.subscribe());
            }
        }
        awaited
    }

    fn is_registered(&self) -> bool {
        matches!(self.state, ProxyState::Registered)
    }

    /// What carries one call's dialog on a socket of its own: it never
    /// registers, refreshes or fails over.
    fn for_call(call: CallRegistration) -> Self {
        let CallRegistration {
            device_id,
            config,
            registrar_host,
            socket,
            server_addr,
            local_addr,
            peers,
            call_id,
            from_tag,
            handoff,
        } = call;
        let transport = socket.transport();
        Self {
            device_id,
            config,
            registrar_host,
            socket,
            server_addr,
            peers,
            local_addr,
            call_id,
            from_tag,
            cseq: 0,
            state: ProxyState::Registered,
            auth_attempts: 0,
            stale_retries: 0,
            push_manager: Arc::new(PushManager::new_noop()),
            handoff,
            stop: tokio::sync::watch::channel(false).0,
            unregistering: false,
            replaced: false,
            asked: tokio::sync::watch::channel(false).0,
            earlier: Vec::new(),
            predecessor: None,
            refresh_after: REFRESH_AFTER,
            failover: None,
            resolver: None,
            lookups: None,
            allow_local_targets: false,
            instance: message::instance_urn("outgoing"),
            options_cseq: 0,
            transport,
            tls: None,
        }
    }

    /// A registration bound to `socket`, for exercising call handling in tests.
    #[cfg(test)]
    pub(crate) fn for_test(
        socket: Arc<crate::sip::transport::SipSocket>,
        domain: &str,
        handoff: Arc<HandoffManager>,
    ) -> Self {
        let local_addr = socket.local_addr().expect("bound socket");
        Self {
            device_id: "test-device".into(),
            registrar_host: domain.into(),
            config: SipAccountConfig {
                username: "1001".into(),
                password: "secret".into(),
                domain: domain.into(),
                registrar: None,
                transport: "udp".into(),
                port: 5060,
                auth_username: None,
                display_name: String::new(),
                platform: "android".into(),
                device_model: None,
                app_version: None,
                originate: false,
            },
            socket,
            server_addr: local_addr,
            peers: SourcePolicy::default(),
            local_addr,
            call_id: String::new(),
            from_tag: String::new(),
            cseq: 0,
            state: ProxyState::Registered,
            auth_attempts: 0,
            stale_retries: 0,
            push_manager: Arc::new(PushManager::new_noop()),
            handoff,
            stop: tokio::sync::watch::channel(false).0,
            unregistering: false,
            replaced: false,
            asked: tokio::sync::watch::channel(false).0,
            earlier: Vec::new(),
            predecessor: None,
            refresh_after: REFRESH_AFTER,
            failover: None,
            resolver: None,
            lookups: None,
            allow_local_targets: false,
            instance: message::instance_urn("test-device"),
            options_cseq: 0,
            transport: Transport::Udp,
            tls: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum ProxyState {
    Registering,
    Registered,
    Error(String),
}

/// Why an outgoing call ended without being connected, for outcomes the
/// API reports specifically (everything else is a plain failure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginateRefusal {
    /// The app cancelled the call while it was ringing.
    Cancelled,
    /// Another outgoing call of this user is pending under the same
    /// `client_ref`.
    ClientRefInUse,
    /// The far end answered the INVITE with this final non-2xx status
    /// (e.g. 488 when it will not take the offered media).
    Rejected(u16),
}

impl std::fmt::Display for OriginateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => write!(f, "outgoing call cancelled"),
            Self::ClientRefInUse => write!(f, "client_ref already in use by a pending call"),
            Self::Rejected(status) => write!(f, "Outgoing call rejected with status {status}"),
        }
    }
}

impl std::error::Error for OriginateRefusal {}

/// Pending outgoing INVITEs keyed by (owner user id, client_ref).
type PendingInvites = HashMap<(String, String), PendingInvite>;

struct PendingInvite {
    /// Distinguishes this INVITE from a later one reusing the same key.
    id: u64,
    /// Taken (and fired) by a cancel request; `None` once cancel was asked.
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

/// An outgoing INVITE's entry in [`SipProxyManager::pending_invites`];
/// removes the entry when dropped, whatever the outcome.
pub(crate) struct InviteSlot {
    invites: Arc<std::sync::Mutex<PendingInvites>>,
    key: (String, String),
    id: u64,
}

fn lock_invites(m: &std::sync::Mutex<PendingInvites>) -> std::sync::MutexGuard<'_, PendingInvites> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl InviteSlot {
    /// The INVITE was answered: drop the entry so it can no longer be
    /// cancelled, and report whether a cancel had already been requested
    /// (a 200 OK crossing our CANCEL).
    pub(crate) fn claim_answer(&self) -> bool {
        let mut invites = lock_invites(&self.invites);
        match invites.get(&self.key) {
            Some(entry) if entry.id == self.id => {
                let cancel_requested = entry.cancel.is_none();
                invites.remove(&self.key);
                cancel_requested
            }
            _ => false,
        }
    }
}

impl Drop for InviteSlot {
    fn drop(&mut self) {
        let mut invites = lock_invites(&self.invites);
        if invites.get(&self.key).is_some_and(|e| e.id == self.id) {
            invites.remove(&self.key);
        }
    }
}

/// Whether `client_ref` is 1-64 characters of `[A-Za-z0-9_-]`.
pub fn is_valid_client_ref(client_ref: &str) -> bool {
    (1..=64).contains(&client_ref.len())
        && client_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Whether `pull` (the call id of a call to pull to this device) is 1-128
/// characters of `[A-Za-z0-9_.:-]`.
pub fn is_valid_pull(pull: &str) -> bool {
    (1..=128).contains(&pull.len())
        && pull
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Header on an outgoing INVITE that asks the PBX to pull the named call to
/// the calling device.
pub const PULL_HEADER: &str = "X-Aria-Pull";

/// Optional parts of an outgoing call.
#[derive(Debug, Default, Clone, Copy)]
pub struct OriginateOptions<'a> {
    /// The app's handle for cancelling the ringing call
    /// ([`SipProxyManager::cancel_outgoing_call`]).
    pub client_ref: Option<&'a str>,
    /// The call to pull to this device: sent as [`PULL_HEADER`]. Must pass
    /// [`is_valid_pull`].
    pub pull: Option<&'a str>,
    /// Optional delivery of 180/183 progress for this transaction only.
    pub progress: Option<&'a tokio::sync::mpsc::Sender<super::outgoing::Provisional>>,
}

/// Manages all proxy registrations.
pub struct SipProxyManager {
    registrations: RwLock<HashMap<String, Arc<RwLock<ProxyRegistration>>>>,
    /// By device, the answers still awaited by registrations that were
    /// removed: the device's next registration waits for them.
    ending: std::sync::Mutex<HashMap<String, Vec<tokio::sync::watch::Receiver<bool>>>>,
    resolver: Arc<SrvResolver>,
    /// Outgoing INVITEs still waiting for a final response that the app
    /// can cancel by `client_ref`.
    pending_invites: Arc<std::sync::Mutex<PendingInvites>>,
    next_invite_id: std::sync::atomic::AtomicU64,
    /// How long an outgoing call may ring before the gateway cancels it.
    ring_timeout: Duration,
    /// When registrations refresh; shortened in tests.
    refresh_after: Duration,
    /// Operator allowlist of SIP sources (`TRUSTED_SIP_SOURCES`).
    trusted: Arc<TrustedSources>,
    /// Trust resolved registrar addresses that are loopback, private,
    /// link-local, ... (local development only; `SIP_ALLOW_LOCAL_TARGETS`).
    allow_local_targets: bool,
    /// Certificate checking for TLS to the PBX; `None` if the roots could
    /// not be loaded, and then TLS registrations fail rather than downgrade.
    tls: Option<TlsClient>,
    /// Devices already warned about registering through the fallback
    /// registrar (warned once each, not on every re-registration).
    fallback_warned: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Test knobs: failover timers divided by this, and flow keep-alive
    /// (interval, pong timeout) overrides.
    #[cfg(test)]
    test_timing: TestTiming,
}

/// See [`SipProxyManager::with_test_timing`].
#[cfg(test)]
#[derive(Clone, Copy, Default)]
pub struct TestTiming {
    pub speedup: u32,
    pub keepalive: Option<Duration>,
    pub pong_timeout: Option<Duration>,
}

/// The resolved targets that may be trusted as senders: as
/// [`super::trust::trustable_targets`], plus any address an operator override
/// sends to (it is the operator's own, so a private link address is fine).
fn trustable(
    resolver: &SrvResolver,
    ips: impl IntoIterator<Item = std::net::IpAddr>,
    allow_local: bool,
) -> Vec<std::net::IpAddr> {
    ips.into_iter()
        .filter(|ip| {
            allow_local || super::trust::is_public_target(*ip) || resolver.is_override_target(*ip)
        })
        .collect()
}

impl SipProxyManager {
    pub fn new() -> Self {
        let resolver = SrvResolver::new().expect("Failed to create DNS resolver");
        Self {
            registrations: RwLock::new(HashMap::new()),
            ending: std::sync::Mutex::default(),
            resolver: Arc::new(resolver),
            pending_invites: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_invite_id: std::sync::atomic::AtomicU64::new(0),
            ring_timeout: super::outgoing::RING_TIMEOUT,
            refresh_after: REFRESH_AFTER,
            trusted: Arc::default(),
            // Tests run against loopback PBX stand-ins.
            allow_local_targets: cfg!(test),
            tls: TlsClient::from_env()
                .inspect_err(|e| tracing::error!("SIP TLS client unavailable: {e}"))
                .ok(),
            fallback_warned: Default::default(),
            #[cfg(test)]
            test_timing: TestTiming::default(),
        }
    }

    /// Faster failover timers and keep-alives (tests with real sockets).
    #[cfg(test)]
    pub fn with_test_timing(mut self, timing: TestTiming) -> Self {
        self.test_timing = timing;
        self
    }

    /// Use these TLS settings (tests: a private CA).
    #[cfg(test)]
    pub fn with_tls(mut self, tls: TlsClient) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Resolve registrars with this resolver (tests: a static table).
    #[cfg(test)]
    pub fn with_resolver(mut self, resolver: SrvResolver) -> Self {
        self.resolver = Arc::new(resolver);
        self
    }

    /// A socket for `transport`: a UDP socket, or a (not yet connected) flow.
    async fn new_socket(&self, transport: Transport) -> anyhow::Result<Arc<SipSocket>> {
        Ok(Arc::new(match transport {
            Transport::Udp => SipSocket::from(UdpSocket::bind("0.0.0.0:0").await?),
            Transport::Tcp => SipSocket::stream(self.flow(Transport::Tcp, None)),
            Transport::Tls => {
                let tls = self.tls.clone().ok_or_else(|| {
                    anyhow::anyhow!("TLS to the PBX is unavailable (no trust roots); not falling back to cleartext")
                })?;
                SipSocket::stream(self.flow(Transport::Tls, Some(tls)))
            }
        }))
    }

    fn flow(&self, transport: Transport, tls: Option<TlsClient>) -> Arc<Flow> {
        let flow = Flow::new(transport, tls);
        #[cfg(test)]
        {
            if let Some(k) = self.test_timing.keepalive {
                flow.pin_keepalive(k);
            }
            if let Some(p) = self.test_timing.pong_timeout {
                flow.set_pong_timeout(p);
            }
        }
        flow
    }

    /// Trust non-public resolved registrar addresses (local development).
    pub fn with_local_targets(mut self, allow: bool) -> Self {
        self.allow_local_targets = allow;
        self
    }

    /// Send SIP to other addresses than DNS gives (see
    /// [`super::resolver::AddressOverrides`]). Call while building the
    /// manager, before any registration starts; it sets the overrides of the
    /// manager's current resolver.
    pub fn with_address_overrides(mut self, overrides: super::resolver::AddressOverrides) -> Self {
        let resolver = Arc::get_mut(&mut self.resolver)
            .expect("the resolver is not shared while the manager is being built");
        resolver.set_overrides(overrides);
        self
    }

    /// Reach devices whose registrar has no records in DNS through this
    /// registrar instead (see
    /// [`super::resolver::SrvResolver::resolve_registrar`]). Call while
    /// building the manager, like [`Self::with_address_overrides`].
    pub fn with_fallback_registrar(mut self, fallback: Option<String>) -> Self {
        let resolver = Arc::get_mut(&mut self.resolver)
            .expect("the resolver is not shared while the manager is being built");
        resolver.set_fallback_registrar(fallback);
        self
    }

    /// Also accept SIP from these IPs/CIDRs on every socket.
    pub fn with_trusted_sources(mut self, trusted: TrustedSources) -> Self {
        self.trusted = Arc::new(trusted);
        self
    }

    /// Shorten the registration refresh interval (tests only).
    #[cfg(test)]
    pub fn with_refresh_after(mut self, after: Duration) -> Self {
        self.refresh_after = after;
        self
    }

    /// Shorten the ring timeout (tests only).
    #[cfg(test)]
    pub fn with_ring_timeout(mut self, timeout: Duration) -> Self {
        self.ring_timeout = timeout;
        self
    }

    /// Ask the pending outgoing INVITE that `user_id` placed under
    /// `client_ref` to be cancelled. Returns `false` if there is no such
    /// INVITE (unknown ref, another user's ref, or already answered/ended).
    pub fn cancel_outgoing_call(&self, user_id: &str, client_ref: &str) -> bool {
        let mut invites = lock_invites(&self.pending_invites);
        let Some(entry) = invites.get_mut(&(user_id.to_string(), client_ref.to_string())) else {
            return false;
        };
        if let Some(tx) = entry.cancel.take() {
            let _ = tx.send(());
        }
        true
    }

    fn track_invite(
        &self,
        user_id: &str,
        client_ref: &str,
        cancel: tokio::sync::oneshot::Sender<()>,
    ) -> Result<InviteSlot, OriginateRefusal> {
        let key = (user_id.to_string(), client_ref.to_string());
        let id = self
            .next_invite_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut invites = lock_invites(&self.pending_invites);
        if invites.contains_key(&key) {
            return Err(OriginateRefusal::ClientRefInUse);
        }
        invites.insert(
            key.clone(),
            PendingInvite {
                id,
                cancel: Some(cancel),
            },
        );
        Ok(InviteSlot {
            invites: Arc::clone(&self.pending_invites),
            key,
            id,
        })
    }

    /// Warn, once per device, that it registers through the fallback.
    fn warn_fallback(&self, device_id: &str, registrar: &str, fallback: &str) {
        let first = self
            .fallback_warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(device_id.to_string());
        if first {
            tracing::warn!(device = %device_id, %registrar, %fallback, "Device registrar has no SIP records in DNS; registering through the fallback registrar");
        } else {
            tracing::debug!(device = %device_id, %registrar, %fallback, "Registering through the fallback registrar");
        }
    }

    /// Start maintaining a SIP registration for a device.
    pub async fn register_device(
        &self,
        device_id: String,
        config: SipAccountConfig,
        push_manager: Arc<PushManager>,
        handoff: Arc<HandoffManager>,
    ) -> anyhow::Result<()> {
        self.start_registration(device_id, config, push_manager, handoff, None)
            .await
    }

    /// [`Self::register_device`]; with `restore` (at startup), takes over the
    /// device's saved calls before serving its socket, and connects in the
    /// background.
    async fn start_registration(
        &self,
        device_id: String,
        config: SipAccountConfig,
        push_manager: Arc<PushManager>,
        handoff: Arc<HandoffManager>,
        mut restore: Option<&mut restore::DeviceRestore>,
    ) -> anyhow::Result<()> {
        tracing::info!(
            device = %device_id,
            user = %config.username,
            domain = %config.domain,
            display_name = %config.display_name,
            "Starting proxy registration"
        );

        // Resolve server address via SRV lookup (with A record fallback, and
        // the fallback registrar for a registrar unknown to DNS).
        let registrar = config.effective_registrar().to_string();
        let prefetched = restore.as_deref_mut().and_then(|r| r.target.take());
        let target = match prefetched {
            Some(target) => target?,
            None => {
                self.resolver
                    .resolve_registrar(
                        &registrar,
                        config.port,
                        super::resolver::Wanted::parse(&config.transport),
                    )
                    .await?
            }
        };
        if target.fell_back {
            self.warn_fallback(&device_id, &registrar, &target.host);
        }
        let registrar_host = target.host;
        let resolved = target.resolution;
        anyhow::ensure!(
            !resolved.servers.is_empty(),
            "Failed to resolve {registrar}"
        );
        let started = std::time::Instant::now();
        #[allow(unused_mut)]
        let (mut machine, start_actions) = Machine::start(
            resolved.servers.clone(),
            resolved.ttl,
            self.refresh_after,
            started,
            super::failover::Rng::seeded(rand::random()),
        );
        #[cfg(test)]
        {
            machine.set_speedup(self.test_timing.speedup);
        }
        let server_addr = machine.current();
        let transport = resolved.transport;

        // A UDP registration takes back the socket of its calls.
        let saved_socket = restore
            .as_deref()
            .and_then(|r| r.restoring.as_ref())
            .filter(|_| transport == Transport::Udp)
            .map(|r| r.socket.clone());
        let takes_over = saved_socket.is_some();
        let socket = match saved_socket {
            Some(socket) => socket,
            None => self.new_socket(transport).await?,
        };
        let local_addr = match socket.flow() {
            // Known once the flow connects (on the first REGISTER).
            Some(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            None => {
                // Discover actual local IP by connecting to server
                let port = socket.local_addr()?.port();
                let probe = UdpSocket::bind("0.0.0.0:0").await?;
                probe.connect(server_addr).await?;
                SocketAddr::new(probe.local_addr()?.ip(), port)
            }
        };

        let call_id = message::generate_call_id();
        let from_tag = format!("{:08x}", rand::random::<u32>());

        let instance = message::instance_urn(&device_id);
        let (lookups_tx, lookups_rx) = tokio::sync::mpsc::unbounded_channel();
        let reg = Arc::new(RwLock::new(ProxyRegistration {
            device_id: device_id.clone(),
            config,
            registrar_host,
            socket: socket.clone(),
            server_addr,
            peers: SourcePolicy::new(
                trustable(
                    &self.resolver,
                    machine.servers().iter().map(|r| r.addr.ip()),
                    self.allow_local_targets,
                ),
                self.trusted.clone(),
            ),
            local_addr,
            call_id,
            from_tag,
            cseq: 0,
            state: ProxyState::Registering,
            auth_attempts: 0,
            stale_retries: 0,
            push_manager,
            handoff,
            stop: tokio::sync::watch::channel(false).0,
            unregistering: false,
            replaced: false,
            asked: tokio::sync::watch::channel(false).0,
            earlier: Vec::new(),
            predecessor: None,
            refresh_after: self.refresh_after,
            failover: Some(machine),
            allow_local_targets: self.allow_local_targets,
            resolver: Some(self.resolver.clone()),
            lookups: Some(lookups_tx),
            instance,
            options_cseq: 0,
            transport,
            tls: self.tls.clone(),
        }));

        handoff_of(&reg)
            .await
            .note_registration(&device_id, &socket);
        if takes_over {
            if let Some(restore) = restore.as_deref_mut() {
                if let Some(saved) = restore.restoring.take() {
                    let handoff = handoff_of(&reg).await;
                    saved.install(&handoff, &reg, &mut restore.installed).await;
                }
            }
        }

        // Store registration, retiring any previous one for this device
        // (heartbeat/re-registration): its refreshes, loop and socket end
        // instead of running alongside. The new REGISTER replaces its binding,
        // which is removed only if it is of another account.
        let previous = {
            let mut regs = self.registrations.write().await;
            let mut new = reg.write().await;
            new.earlier = self
                .ending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&device_id)
                .unwrap_or_default();
            let previous = regs.insert(device_id.clone(), reg.clone());
            if let Some(previous) = &previous {
                let mut old = previous.write().await;
                if old.shares_binding(&new.config) {
                    old.replaced = true;
                    new.earlier.extend(old.unanswered());
                    new.predecessor =
                        Some(old.predecessor.clone().unwrap_or_else(|| previous.clone()));
                } else {
                    new.earlier.extend(old.begin_ending().await);
                }
            }
            previous
        };
        if let Some(previous) = previous {
            tracing::info!(device = %device_id, "Replacing previous registration");
            if previous.read().await.replaced {
                Self::stop_after_grace(&previous).await;
            } else {
                tokio::spawn(async move { Self::retire(&previous).await });
            }
        }

        // Initial REGISTER (and the trust list) as the machine asks.
        let first = {
            let reg = reg.clone();
            async move {
                Self::await_earlier(&reg, EARLIER_ANSWERS).await;
                if Self::execute(&reg, start_actions).await {
                    Self::drive(&reg, Event::SocketError).await;
                }
                Self::spawn_supervisor(reg, lookups_rx);
            }
        };
        if restore.is_some() {
            tokio::spawn(first);
        } else {
            first.await;
        }

        // Spawn receive loop for this device
        let reg_clone = reg.clone();
        let socket_clone = socket;
        let device_id_clone = device_id;
        let mut stop = reg.read().await.stop.subscribe();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut consecutive_errors: u32 = 0;
            let mut stopping = false;
            loop {
                if stopping {
                    let handoff = reg_clone.read().await.handoff.clone();
                    if !handoff.socket_in_use(&socket_clone).await {
                        break;
                    }
                }
                // While retiring, wake up regularly to see if the socket is
                // still needed by a call.
                let wait = if stopping {
                    Duration::from_millis(250)
                } else {
                    Duration::from_secs(3600)
                };
                let received = tokio::select! {
                    changed = stop.changed(), if !stopping => {
                        if changed.is_err() || *stop.borrow() {
                            stopping = true;
                        }
                        continue;
                    }
                    r = tokio::time::timeout(wait, socket_clone.recv_from(&mut buf)) => match r {
                        Ok(r) => r,
                        Err(_) => continue,
                    },
                };
                match received {
                    Ok((len, from)) => {
                        consecutive_errors = 0;
                        let text = match std::str::from_utf8(&buf[..len]) {
                            Ok(s) => s.to_string(),
                            Err(_) => continue,
                        };

                        if let Err(e) = Self::handle_message(&reg_clone, &text, from).await {
                            tracing::error!(
                                device = %device_id_clone,
                                "Error handling SIP message: {}",
                                e
                            );
                        }
                    }
                    Err(e) => {
                        consecutive_errors += 1;
                        tracing::error!(
                            device = %device_id_clone,
                            errors = consecutive_errors,
                            "Socket recv error: {}",
                            e
                        );

                        if consecutive_errors >= 5 {
                            if stopping {
                                break;
                            }
                            tracing::error!(
                                device = %device_id_clone,
                                "Too many consecutive socket errors — failing over"
                            );
                            consecutive_errors = 0;
                            Self::drive(&reg_clone, Event::SocketError).await;
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }
            }
            if let Some(flow) = socket_clone.flow() {
                flow.shutdown();
            }
            tracing::debug!(device = %device_id_clone, "Registration receive loop ended");
        });

        Ok(())
    }

    /// Retire a registration marked by [`ProxyRegistration::begin_ending`]:
    /// send REGISTER with Expires: 0 (answering any challenge), and stop its
    /// refreshes and receive loop once the PBX confirms, or after a short
    /// grace period.
    async fn retire(reg: &Arc<RwLock<ProxyRegistration>>) {
        let predecessor = reg.write().await.predecessor.take();
        if let Some(old) = predecessor {
            let ending = old.read().await.unregistering;
            if ending {
                if let Err(e) = Self::send_register(&old).await {
                    tracing::debug!("Failed to unregister on the earlier flow: {e}");
                }
            }
        }
        Self::await_earlier(reg, ENDING_STEP).await;
        let connected = tokio::time::timeout(ENDING_STEP, Self::connect(reg)).await;
        let sent = match connected {
            Ok(Ok(())) => Self::send_register(reg).await,
            Ok(Err(e)) => Err(e.into()),
            Err(_) => Err(anyhow::anyhow!("not connected in time")),
        };
        if let Err(e) = sent {
            tracing::warn!("Failed to send unregister: {}", e);
            reg.read().await.asked.send_replace(false);
        }
        Self::stop_after_grace(reg).await;
    }

    /// Connect the registration's flow, if it has one, to its server.
    async fn connect(reg: &Arc<RwLock<ProxyRegistration>>) -> std::io::Result<()> {
        let (socket, to, name) = {
            let r = reg.read().await;
            (
                r.socket.clone(),
                r.server_addr,
                r.tls_name_for(r.server_addr),
            )
        };
        if let Some(flow) = socket.flow() {
            flow.ensure(to, &name).await?;
            if let Some(local) = flow.local_addr() {
                reg.write().await.local_addr = local;
            }
        }
        Ok(())
    }

    /// Wait, within bounds, until the PBX has answered the REGISTERs of the
    /// device's earlier registrations.
    async fn await_earlier(reg: &Arc<RwLock<ProxyRegistration>>, at_most: Duration) {
        let earlier = reg.read().await.earlier.clone();
        let answered = async {
            for mut asked in earlier {
                // An error means that registration is gone.
                let _ = asked.wait_for(|asked| !*asked).await;
            }
        };
        if tokio::time::timeout(at_most, answered).await.is_err() {
            tracing::debug!("An earlier REGISTER is still unanswered");
        }
        reg.write().await.earlier.clear();
    }

    /// End the refreshes and the receive loop after a short grace period.
    async fn stop_after_grace(reg: &Arc<RwLock<ProxyRegistration>>) {
        let (stop, grace) = {
            let r = reg.read().await;
            (r.stop.clone(), UNREGISTER_GRACE.min(r.refresh_after))
        };
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            stop.send_replace(true);
        });
    }

    /// Devices whose removed registrations are still kept account of.
    #[cfg(test)]
    pub(crate) fn ending_len(&self) -> usize {
        self.ending.lock().unwrap().len()
    }

    /// Unregister a device (send REGISTER with Expires: 0) without waiting
    /// on the network: the registration is gone when this returns, and the
    /// REGISTER is sent in the background. A registration made afterwards is
    /// not touched.
    pub async fn unregister_device(&self, device_id: &str) {
        let mut regs = self.registrations.write().await;
        let Some(reg) = regs.remove(device_id) else {
            return;
        };
        {
            // Before returning: no refresh may start once the caller has been
            // told the registration is gone, and a registration made from now
            // on waits for the answer to the Expires: 0.
            let awaited = reg.write().await.begin_ending().await;
            let mut ending = self
                .ending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // An error: that registration is gone.
            ending.retain(|_, asked| asked.iter().any(|a| *a.borrow() && a.has_changed().is_ok()));
            ending.insert(device_id.to_string(), awaited);
        }
        drop(regs);
        tokio::spawn(async move { Self::retire(&reg).await });
    }

    /// Get registration status for a device.
    pub async fn get_status(&self, device_id: &str) -> Option<String> {
        let regs = self.registrations.read().await;
        if let Some(reg) = regs.get(device_id) {
            let r = reg.read().await;
            Some(match &r.state {
                ProxyState::Registering => "registering".to_string(),
                ProxyState::Registered => "registered".to_string(),
                ProxyState::Error(msg) => format!("error: {}", msg),
            })
        } else {
            None
        }
    }

    async fn send_register(reg: &Arc<RwLock<ProxyRegistration>>) -> anyhow::Result<()> {
        let (msg, server_addr, socket) = {
            let mut r = reg.write().await;
            if r.replaced {
                return Ok(());
            }
            r.asked.send_replace(true);
            r.cseq += 1;
            let registrar = r.config.effective_registrar().to_string();
            let msg = message::build_register(
                &r.config.username,
                &r.config.domain,
                &registrar,
                &r.local_addr.ip().to_string(),
                r.local_addr.port(),
                r.transport.param(),
                &r.call_id,
                r.cseq,
                &r.from_tag,
                None,
                r.expires(),
                &r.instance,
                &r.config.user_agent(),
                r.config.originate,
            );
            (msg, r.server_addr, r.socket.clone())
        };

        if let Err(e) = socket.send_to(msg.as_bytes(), server_addr).await {
            reg.read().await.asked.send_replace(false);
            return Err(e.into());
        }
        tracing::debug!("Sent REGISTER to {}", server_addr);
        Ok(())
    }

    /// Feed `event` to the registration's failover machine and carry out
    /// what it asks (a send that fails is a socket error in turn).
    async fn drive(reg: &Arc<RwLock<ProxyRegistration>>, event: Event) {
        let mut events = vec![event];
        let mut rounds = 0;
        while let Some(event) = events.pop() {
            rounds += 1;
            if rounds > 8 {
                break;
            }
            let actions = {
                let mut r = reg.write().await;
                if r.is_ending() {
                    return;
                }
                match r.failover.as_mut() {
                    Some(m) => m.handle(event, std::time::Instant::now()),
                    None => return,
                }
            };
            if Self::execute(reg, actions).await {
                events.push(Event::SocketError);
            }
        }
    }

    /// Carry out failover actions; true if a send failed.
    async fn execute(reg: &Arc<RwLock<ProxyRegistration>>, actions: Vec<Action>) -> bool {
        let mut send_failed = false;
        for action in actions {
            match action {
                Action::Register(to) => {
                    let (device_id, moved) = {
                        let mut r = reg.write().await;
                        let moved = r.server_addr != to;
                        r.server_addr = to;
                        r.auth_attempts = 0;
                        r.stale_retries = 0;
                        r.state = ProxyState::Registering;
                        (r.device_id.clone(), moved)
                    };
                    let (socket, name) = {
                        let r = reg.read().await;
                        (r.socket.clone(), r.tls_name_for(to))
                    };
                    if let Some(flow) = socket.flow() {
                        // A stream: (re)connect to the target first. A flow
                        // already on it is kept.
                        if let Err(e) = flow.ensure(to, &name).await {
                            tracing::error!(device = %device_id, target = %to, "SIP flow connect failed: {e}");
                            send_failed = true;
                            continue;
                        }
                        if let Some(local) = flow.local_addr() {
                            reg.write().await.local_addr = local;
                        }
                        // Retired or removed while connecting: no REGISTER.
                        if reg.read().await.is_ending() {
                            continue;
                        }
                    } else if moved {
                        // The route to the new target may leave from another
                        // interface.
                        if let Some(ip) = Self::local_ip_towards(to).await {
                            let mut r = reg.write().await;
                            r.local_addr.set_ip(ip);
                        }
                    }
                    if let Err(e) = Self::send_register(reg).await {
                        tracing::error!(device = %device_id, target = %to, "REGISTER send failed: {e}");
                        send_failed = true;
                    }
                }
                Action::Options(to) => {
                    let (msg, socket, transport, tls, name, lookups) = {
                        let mut r = reg.write().await;
                        r.options_cseq += 1;
                        let msg = message::build_options(
                            &to.to_string(),
                            &r.config.username,
                            &r.config.domain,
                            &r.local_addr.ip().to_string(),
                            r.local_addr.port(),
                            &format!("gwping-{}", r.call_id),
                            r.options_cseq,
                        );
                        (
                            msg,
                            r.socket.clone(),
                            r.transport,
                            r.tls.clone(),
                            r.tls_name_for(to),
                            r.lookups.clone(),
                        )
                    };
                    if socket.flow().is_some_and(|f| f.peer() != Some(to)) {
                        // A failback probe of a target the flow is not on:
                        // ask it on a connection of its own.
                        if let Some(lookups) = lookups {
                            tokio::spawn(async move {
                                if super::transport::probe(
                                    transport,
                                    tls,
                                    to,
                                    &name,
                                    &msg,
                                    super::failover::OPTIONS_TIMEOUT,
                                )
                                .await
                                {
                                    let _ = lookups.send(Event::OptionsResponse { from: to });
                                }
                            });
                        }
                        continue;
                    }
                    if let Err(e) = socket.send_to(msg.as_bytes(), to).await {
                        tracing::debug!(target = %to, "OPTIONS send failed: {e}");
                        // Only the current target's health depends on it; a
                        // failed probe of another just times out.
                        let current = reg.read().await.server_addr;
                        send_failed |= current == to;
                    }
                }
                Action::Resolve => {
                    let (resolver, lookups, registrar, port, transport) = {
                        let r = reg.read().await;
                        (
                            r.resolver.clone(),
                            r.lookups.clone(),
                            // The name the registration resolved at the start
                            // (the fallback's, if it fell back).
                            r.registrar_host.clone(),
                            r.config.port,
                            r.transport,
                        )
                    };
                    if let (Some(resolver), Some(lookups)) = (resolver, lookups) {
                        tokio::spawn(async move {
                            // The same transport as at the start: a TLS
                            // registration never re-resolves to cleartext.
                            let wanted = super::resolver::Wanted::One(transport);
                            let event =
                                match resolver.resolve_wanted(&registrar, port, wanted).await {
                                    Ok(found) => Event::Resolved(found.servers, found.ttl),
                                    Err(e) => {
                                        tracing::warn!(%registrar, "SRV re-resolution failed: {e}");
                                        Event::ResolveFailed
                                    }
                                };
                            let _ = lookups.send(event);
                        });
                    }
                }
                Action::Trust(ips) => {
                    let mut r = reg.write().await;
                    let allow = r.allow_local_targets;
                    let ips = match &r.resolver {
                        Some(resolver) => trustable(resolver, ips, allow),
                        None => super::trust::trustable_targets(ips, allow),
                    };
                    r.peers.set_ips(ips);
                }
                Action::HealthCheckFailed(target) => {
                    let r = reg.read().await;
                    tracing::warn!(device = %r.device_id, %target, "Registrar missed its health checks; only target, refreshing instead of failing over");
                }
                Action::Moved { from, to } => {
                    let r = reg.read().await;
                    tracing::warn!(device = %r.device_id, %from, %to, "Registrar changed — re-registering");
                }
            }
        }
        send_failed
    }

    /// The local address the OS would use to reach `target`.
    async fn local_ip_towards(target: SocketAddr) -> Option<std::net::IpAddr> {
        let probe = UdpSocket::bind("0.0.0.0:0").await.ok()?;
        probe.connect(target).await.ok()?;
        Some(probe.local_addr().ok()?.ip())
    }

    /// Ticks the registration's failover machine: refreshes, the
    /// no-response timeout, health checks, failback probes and SRV
    /// re-resolution. Ends with the registration.
    fn spawn_supervisor(
        reg: Arc<RwLock<ProxyRegistration>>,
        mut lookups: tokio::sync::mpsc::UnboundedReceiver<Event>,
    ) {
        tokio::spawn(async move {
            let (mut stop, period, mut flow_failures) = {
                let r = reg.read().await;
                (
                    r.stop.subscribe(),
                    (r.refresh_after / 4).clamp(Duration::from_millis(20), Duration::from_secs(1)),
                    r.socket.flow().map(|f| f.failures()),
                )
            };
            loop {
                let flow_failed = async {
                    match flow_failures.as_mut() {
                        Some(rx) => rx.changed().await.is_ok(),
                        None => std::future::pending().await,
                    }
                };
                let event = tokio::select! {
                    _ = tokio::time::sleep(period) => Event::Tick,
                    Some(found) = lookups.recv() => found,
                    true = flow_failed => Event::FlowFailed,
                    _ = stop.wait_for(|stopped| *stopped) => return,
                };
                Self::drive(&reg, event).await;
            }
        });
    }

    async fn handle_message(
        reg: &Arc<RwLock<ProxyRegistration>>,
        text: &str,
        from: SocketAddr,
    ) -> anyhow::Result<()> {
        // Only the PBX/registrar this registration resolved to may talk to
        // it: anyone else could otherwise ring the phone, end its calls or
        // probe the gateway with OPTIONS.
        let (trusted, device_id) = {
            let r = reg.read().await;
            (r.is_trusted_peer(from), r.device_id.clone())
        };
        if !trusted {
            tracing::warn!(
                device = %device_id,
                %from,
                first_line = %text.lines().next().unwrap_or_default(),
                "Dropping SIP message from an unexpected source"
            );
            return Ok(());
        }
        if message::is_request(text) {
            Self::handle_request(reg, text, from).await
        } else {
            Self::handle_response(reg, text, from).await
        }
    }

    async fn handle_request(
        reg: &Arc<RwLock<ProxyRegistration>>,
        text: &str,
        from: SocketAddr,
    ) -> anyhow::Result<()> {
        let (handoff, socket) = {
            let r = reg.read().await;
            (r.handoff.clone(), r.socket.clone())
        };
        Self::handle_request_on(&handoff, &socket, Some(reg), text, from).await
    }

    /// Handle a request from the trusted peer `from` on `socket`. `reg` is
    /// the registration that owns the socket; it is `None` for an outgoing
    /// call's own socket, which only carries that call's dialog.
    async fn handle_request_on(
        handoff: &Arc<HandoffManager>,
        socket: &Arc<crate::sip::transport::SipSocket>,
        reg: Option<&Arc<RwLock<ProxyRegistration>>>,
        text: &str,
        from: SocketAddr,
    ) -> anyhow::Result<()> {
        let method = message::extract_method(text).unwrap_or_default();
        let call_id = message::extract_header(text, "Call-ID").unwrap_or_default();
        let in_dialog = message::extract_to_tag(text).is_some();

        // A retransmitted non-INVITE request we already answered gets the
        // same response again rather than being processed twice.
        if method != "ACK" && method != "INVITE" {
            if let Some(resp) = handoff.server_transactions().replay(socket, text) {
                socket.send_to(resp.as_bytes(), from).await?;
                return Ok(());
            }
        }

        match method.as_str() {
            "ACK" => {
                handoff.handle_ack(text, socket).await;
            }
            "INVITE" if in_dialog => {
                if handoff.handle_reinvite(text, from, socket).await.is_none() {
                    tracing::debug!(call_id = %call_id, "re-INVITE for an unknown dialog — 481");
                    Self::reply(socket, message::build_481(text), from).await?;
                }
            }
            "INVITE" => {
                let Some(reg) = reg else {
                    Self::reply(socket, message::build_481(text), from).await?;
                    return Ok(());
                };
                match handoff.classify_invite(text, from, socket).await {
                    InviteDisposition::Retransmission(resp) => {
                        tracing::debug!(call_id = %call_id, "INVITE retransmission — repeating our response");
                        socket.send_to(resp.as_bytes(), from).await?;
                    }
                    InviteDisposition::Merged => {
                        tracing::warn!(call_id = %call_id, "INVITE for a Call-ID already in use — 482");
                        let resp = message::build_simple_response(text, 482, "Loop Detected");
                        if let Some(resp) = resp {
                            handoff
                                .server_transactions()
                                .send_final(socket, from, text, resp);
                        }
                    }
                    InviteDisposition::New => {
                        Self::offer_incoming_call(reg, handoff, socket, text, from).await?;
                    }
                }
            }
            "BYE" => match handoff
                .handle_bye_from_pbx(&call_id, text, from, socket)
                .await
            {
                Ok(Some(owner)) => {
                    tracing::info!(owner = %owner, call_id = %call_id, "Call ended by PBX");
                }
                Ok(None) => {
                    tracing::debug!(call_id = %call_id, "BYE for unknown call — sending 481");
                    Self::reply(socket, message::build_481(text), from).await?;
                }
                Err(e) => {
                    tracing::error!(call_id = %call_id, "Error handling BYE: {}", e);
                }
            },
            "CANCEL" => {
                tracing::info!(call_id = %call_id, "CANCEL received");
                handoff.answer_cancel(text, from, socket).await?;
            }
            "NOTIFY" => {
                // An in-dialog NOTIFY (refer progress) must match one of this
                // socket's dialogs, else 481. Out-of-dialog NOTIFYs from the
                // registrar (e.g. unsolicited MWI) are acknowledged and ignored.
                let matched = if in_dialog {
                    handoff.handle_notify_on(&call_id, text, socket).await
                } else {
                    reg.is_some()
                };
                let resp = if matched {
                    message::build_simple_response(text, 200, "OK")
                } else {
                    message::build_481(text)
                };
                if let Some(resp) = resp {
                    handoff
                        .server_transactions()
                        .remember(socket, text, &resp, from);
                    socket.send_to(resp.as_bytes(), from).await?;
                }
            }
            // The PBX's REFER of an originate call (see
            // `HandoffManager::handle_originate_refer`); any other is ignored.
            "REFER" if in_dialog => {
                if !handoff
                    .handle_originate_refer(&call_id, text, from, socket)
                    .await?
                {
                    tracing::debug!("Ignoring REFER request");
                }
            }
            "OPTIONS" => {
                if let Some(resp) = message::build_simple_response(text, 200, "OK") {
                    handoff
                        .server_transactions()
                        .remember(socket, text, &resp, from);
                    socket.send_to(resp.as_bytes(), from).await?;
                }
            }
            _ => {
                tracing::debug!("Ignoring {} request", method);
            }
        }

        Ok(())
    }

    async fn reply(
        socket: &crate::sip::transport::SipSocket,
        resp: Option<String>,
        to: SocketAddr,
    ) -> anyhow::Result<()> {
        if let Some(resp) = resp {
            socket.send_to(resp.as_bytes(), to).await?;
        }
        Ok(())
    }

    /// A new incoming call: answer 100 Trying at once, hold the INVITE
    /// pending and push the device. The push runs in its own task so the
    /// receive loop keeps serving this socket (retransmissions, CANCEL)
    /// while APNs/FCM answer; once the provider accepts the push the PBX
    /// gets 180 Ringing, and if it fails a 480 with the reason.
    async fn offer_incoming_call(
        reg: &Arc<RwLock<ProxyRegistration>>,
        handoff: &Arc<HandoffManager>,
        socket: &Arc<crate::sip::transport::SipSocket>,
        text: &str,
        from: SocketAddr,
    ) -> anyhow::Result<()> {
        // 100 Trying first, before any lock or lookup: it stops the PBX's
        // INVITE retransmissions.
        Self::reply(socket, message::build_100_trying(text), from).await?;
        let received = std::time::Instant::now();

        let (unregistering, device_id, push_mgr) = {
            let r = reg.read().await;
            (r.unregistering, r.device_id.clone(), r.push_manager.clone())
        };
        if unregistering {
            // The binding is being removed; this registration takes no
            // new calls.
            if let Some(resp) = message::build_simple_response(text, 480, "Temporarily Unavailable")
            {
                handoff
                    .server_transactions()
                    .send_final(socket, from, text, resp);
            }
            return Ok(());
        }
        tracing::info!("Incoming INVITE for proxy device");

        let (caller_user, caller_domain) =
            message::extract_from_uri(text).unwrap_or(("unknown".into(), "unknown".into()));
        let caller_uri = format!("{caller_user}@{caller_domain}");
        let caller_name = message::extract_display_name(text);
        let extras = IncomingCallExtras::from_invite(text)
            .allowing_originate(reg.read().await.can_originate());
        let call_id = message::extract_header(text, "Call-ID").unwrap_or_default();

        if let Some((_, sdp)) = text.split_once("\r\n\r\n") {
            message::warn_if_sdes_in_clear(socket.transport(), &call_id, sdp, "INVITE from PBX");
        }
        // SDP passes through unchanged — phone talks directly to PBX relay
        let call_token = handoff
            .create_pending_call(
                device_id.clone(),
                call_id.clone(),
                text.to_string(),
                from,
                reg.clone(),
                None,
                String::new(),
                0,
                0,
            )
            .await;

        tracing::info!(
            device = %device_id,
            caller = %caller_uri,
            token = %call_token,
            "Sending push notification for incoming call"
        );
        let handoff = Arc::clone(handoff);
        tokio::spawn(async move {
            let result = push_mgr
                .send_incoming_call(
                    &device_id,
                    &call_token,
                    &caller_uri,
                    caller_name.as_deref(),
                    &extras,
                )
                .await;
            let push_ms = received.elapsed().as_millis() as u64;
            match result {
                Ok(()) => {
                    if handoff.ring(&call_token).await {
                        tracing::info!(call_id = %call_id, push_ms, "Push accepted — sent 180 Ringing");
                    }
                }
                Err(e) => {
                    if matches!(e, crate::push::PushError::NoPushToken) {
                        tracing::debug!(call_id = %call_id, device = %device_id, "Device has no push token — answering 480");
                    } else if matches!(e, crate::push::PushError::Quiet) {
                        tracing::info!(call_id = %call_id, device = %device_id, "Device is on do not disturb — answering 480");
                    } else {
                        tracing::warn!(
                            call_id = %call_id,
                            device = %device_id,
                            push_ms,
                            "Push failed — answering 480: {e}"
                        );
                    }
                    handoff.fail_pending(&call_token, e.sip_reason_text()).await;
                }
            }
        });
        Ok(())
    }

    async fn handle_response(
        reg: &Arc<RwLock<ProxyRegistration>>,
        text: &str,
        from: SocketAddr,
    ) -> anyhow::Result<()> {
        let status = match message::parse_status_code(text) {
            Some(s) => s,
            None => return Ok(()),
        };

        let method = message::extract_cseq_method(text).unwrap_or_default();

        match method.as_str() {
            "REGISTER" => Self::handle_register_response(reg, text, status).await,
            // An answer to a restored call's check, or to a health-check
            // ping: any final one of those proves the PBX is up.
            "OPTIONS" => {
                let (handoff, socket) = {
                    let r = reg.read().await;
                    (r.handoff.clone(), r.socket.clone())
                };
                if !handoff.handle_refer_response_on(text, &socket).await && status >= 200 {
                    Self::drive(reg, Event::OptionsResponse { from }).await;
                }
                Ok(())
            }
            "BYE" | "REFER" => {
                let (handoff, socket) = {
                    let r = reg.read().await;
                    (r.handoff.clone(), r.socket.clone())
                };
                handoff.handle_refer_response_on(text, &socket).await;
                Ok(())
            }
            // Responses to a media-update re-INVITE of ours.
            "INVITE" => {
                let (handoff, socket) = {
                    let r = reg.read().await;
                    (r.handoff.clone(), r.socket.clone())
                };
                if !handoff.handle_refer_response_on(text, &socket).await
                    && (200..300).contains(&status)
                {
                    handoff.repeat_reinvite_ack(text, &socket, from).await;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn handle_register_response(
        reg: &Arc<RwLock<ProxyRegistration>>,
        text: &str,
        status: u16,
    ) -> anyhow::Result<()> {
        let cseq = message::extract_header(text, "CSeq")
            .and_then(|v| v.split_whitespace().next()?.parse::<u32>().ok());
        match status {
            200 => {
                let mut r = reg.write().await;
                if cseq == Some(r.cseq) {
                    r.asked.send_replace(false);
                } else if r.unregistering {
                    // To a REGISTER from before the Expires: 0.
                    return Ok(());
                }
                r.auth_attempts = 0;
                r.stale_retries = 0;
                if r.unregistering {
                    // Binding removed: nothing more to refresh.
                    tracing::info!(device = %r.device_id, "Proxy registration removed");
                    r.state = ProxyState::Error("unregistered".into());
                    r.stop.send_replace(true);
                    return Ok(());
                }
                r.state = ProxyState::Registered;
                r.predecessor = None;
                if let Some(flow) = r.socket.flow() {
                    // RFC 5626 §4.4.1: ping at 80-100 % of the registrar's
                    // Flow-Timer, else every 25 s.
                    let flow_timer = message::extract_header(text, "Flow-Timer")
                        .and_then(|v| v.trim().parse::<u64>().ok());
                    flow.set_keepalive(super::transport::keepalive_interval(
                        flow_timer,
                        rand::random::<f64>(),
                    ));
                }
                tracing::info!(device = %r.device_id, server = %r.server_addr, transport = ?r.transport, "Proxy registration successful");
                drop(r);
                // The machine schedules the refresh.
                Self::drive(reg, Event::RegisterOk).await;
            }
            401 | 407 => {
                let (auth_header, server_addr, socket) = {
                    let mut r = reg.write().await;
                    if r.replaced {
                        r.asked.send_replace(false);
                        return Ok(());
                    }
                    // A stale nonce (RFC 7616 §3.3) does not count against
                    // the wrong-credentials limit, but is bounded itself.
                    let exhausted = if challenge_is_stale(text, status) {
                        r.stale_retries += 1;
                        r.stale_retries > MAX_STALE_RETRIES
                    } else {
                        r.auth_attempts += 1;
                        r.auth_attempts > 2
                    };

                    if exhausted {
                        r.state =
                            ProxyState::Error("Authentication failed — check credentials".into());
                        r.asked.send_replace(false);
                        tracing::error!(device = %r.device_id, "Too many auth attempts");
                        drop(r);
                        Self::drive(
                            reg,
                            Event::RegisterResponse {
                                status,
                                retry_after: None,
                            },
                        )
                        .await;
                        return Ok(());
                    }

                    let header_name = if status == 401 {
                        "WWW-Authenticate"
                    } else {
                        "Proxy-Authenticate"
                    };

                    let www_auth = match message::extract_header(text, header_name) {
                        Some(h) => h,
                        None => {
                            r.asked.send_replace(false);
                            r.state = ProxyState::Error("No auth challenge header".into());
                            return Ok(());
                        }
                    };

                    let registrar = r.config.effective_registrar().to_string();
                    let uri = format!("sip:{}", registrar);

                    let auth = match DigestAuth::from_challenge(
                        &www_auth,
                        r.config.effective_auth_username(),
                        &r.config.password,
                        &uri,
                        "REGISTER",
                    ) {
                        Some(a) => a,
                        None => {
                            r.asked.send_replace(false);
                            r.state = ProxyState::Error("Failed to parse auth challenge".into());
                            return Ok(());
                        }
                    };

                    r.cseq += 1;
                    let msg = message::build_register(
                        &r.config.username,
                        &r.config.domain,
                        &registrar,
                        &r.local_addr.ip().to_string(),
                        r.local_addr.port(),
                        r.transport.param(),
                        &r.call_id,
                        r.cseq,
                        &r.from_tag,
                        Some(&auth.to_header()),
                        r.expires(),
                        &r.instance,
                        &r.config.user_agent(),
                        r.config.originate,
                    );

                    (msg, r.server_addr, r.socket.clone())
                };

                Self::drive(reg, Event::RegisterChallenged).await;
                if let Err(e) = socket.send_to(auth_header.as_bytes(), server_addr).await {
                    reg.read().await.asked.send_replace(false);
                    return Err(e.into());
                }
                tracing::debug!("Sent authenticated REGISTER");
            }
            _ if status >= 400 => {
                {
                    let mut r = reg.write().await;
                    if cseq == Some(r.cseq) {
                        r.asked.send_replace(false);
                    }
                    r.state = ProxyState::Error(format!("Registration failed: {}", status));
                    tracing::error!(device = %r.device_id, status, server = %r.server_addr, "Registration failed");
                }
                // 408 and 5xx (503 with its Retry-After) move the
                // registration to the next target; other refusals end the cycle.
                let retry_after = message::retry_after_secs(text).map(Duration::from_secs);
                Self::drive(
                    reg,
                    Event::RegisterResponse {
                        status,
                        retry_after,
                    },
                )
                .await;
            }
            _ => {}
        }

        Ok(())
    }

    /// Originate an outgoing call on behalf of a mobile client.
    ///
    /// The INVITE transaction runs in its own task (see
    /// [`super::outgoing`]), which owns the socket until the transaction is
    /// over. This future only waits for its outcome: dropping it (the HTTP
    /// client went away) cancels a ringing call instead of abandoning it.
    /// Returns (call_token, sdp_answer).
    ///
    /// With a `client_ref`, the pending INVITE can also be cancelled through
    /// [`Self::cancel_outgoing_call`]; the call then fails with
    /// [`OriginateRefusal::Cancelled`]. With a `pull`, the INVITE carries
    /// [`PULL_HEADER`] so the PBX moves that call to this device.
    pub async fn originate_call(
        &self,
        destination_uri: &str,
        sdp_offer: &str,
        account: &SipAccountConfig,
        owner_user_id: &str,
        options: OriginateOptions<'_>,
        handoff: Arc<HandoffManager>,
    ) -> anyhow::Result<(String, String)> {
        let OriginateOptions {
            client_ref,
            pull,
            progress,
        } = options;
        anyhow::ensure!(pull.is_none_or(is_valid_pull), "invalid pull call id");
        // Track the INVITE under its client_ref first, so a cancel works from
        // the moment the request is accepted. The slot is removed on every
        // outcome when it drops.
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let (slot, keep_cancel) = match client_ref {
            Some(r) => (Some(self.track_invite(owner_user_id, r, cancel_tx)?), None),
            None => (None, Some(cancel_tx)),
        };

        let registrar = account
            .registrar
            .as_deref()
            .filter(|r| !r.is_empty())
            .unwrap_or(&account.domain)
            .to_string();
        let target = self
            .resolver
            .resolve_registrar(
                &registrar,
                account.port,
                super::resolver::Wanted::parse(&account.transport),
            )
            .await?;
        if target.fell_back {
            tracing::info!(%registrar, fallback = %target.host, "Outgoing call through the fallback registrar");
        }
        let registrar_host = target.host;
        let resolved = target.resolution;
        anyhow::ensure!(!resolved.servers.is_empty(), "Cannot resolve {registrar}");
        let socket = self.new_socket(resolved.transport).await?;
        let (server_addr, local_addr) = match socket.flow() {
            Some(flow) => {
                // The first target that takes a connection (in SRV order).
                let mut connected = None;
                for server in &resolved.servers {
                    let name = super::transport::tls_server_name(&registrar_host, &server.host);
                    if flow.ensure(server.addr, &name).await.is_ok() {
                        connected = flow.local_addr().map(|l| (server.addr, l));
                        break;
                    }
                }
                connected.ok_or_else(|| anyhow::anyhow!("Cannot connect to {registrar}"))?
            }
            None => {
                let server_addr = resolved.servers[0].addr;
                let local_port = socket.local_addr()?.port();
                let probe = UdpSocket::bind("0.0.0.0:0").await?;
                probe.connect(server_addr).await?;
                (
                    server_addr,
                    SocketAddr::new(probe.local_addr()?.ip(), local_port),
                )
            }
        };

        let target_uri = if destination_uri.starts_with("sip:") {
            destination_uri.to_string()
        } else {
            format!("sip:{}", destination_uri)
        };

        let invite = super::outgoing::OutgoingInvite {
            socket,
            server_addr,
            local_addr,
            account: account.clone(),
            target_uri,
            call_id: message::generate_call_id(),
            from_tag: message::generate_tag(),
            sdp_offer: sdp_offer.to_string(),
            pull: pull.map(str::to_string),
            progress: progress.cloned(),
            owner_user_id: owner_user_id.to_string(),
            handoff,
            ring_timeout: self.ring_timeout,
            sources: SourcePolicy::new(
                trustable(
                    &self.resolver,
                    resolved.servers.iter().map(|r| r.addr.ip()),
                    self.allow_local_targets,
                ),
                self.trusted.clone(),
            ),
        };
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _keep_cancel = keep_cancel;
            invite.run(slot, cancel_rx, result_tx).await;
        });
        result_rx
            .await
            .map_err(|_| anyhow::anyhow!("outgoing call task ended without a result"))?
    }

    /// Store an answered outgoing call as active and start its receive loop
    /// (which re-sends `ack` for retransmitted 2xx responses).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn connect_outgoing_call(
        handoff: &Arc<HandoffManager>,
        socket: &Arc<crate::sip::transport::SipSocket>,
        server_addr: SocketAddr,
        local_addr: SocketAddr,
        account: &SipAccountConfig,
        call_id: &str,
        from_tag: &str,
        ok: &str,
        ack: String,
        owner_user_id: &str,
        local_sdp: &str,
        sources: &SourcePolicy,
    ) -> String {
        let call_token = uuid::Uuid::new_v4().to_string();
        let proxy_reg = Arc::new(RwLock::new(ProxyRegistration::for_call(CallRegistration {
            device_id: format!("outgoing-{}", &call_token[..8]),
            config: account.clone(),
            registrar_host: account.effective_registrar().to_string(),
            socket: socket.clone(),
            server_addr,
            local_addr,
            peers: sources.clone(),
            call_id: call_id.to_string(),
            from_tag: from_tag.to_string(),
            handoff: handoff.clone(),
        })));
        let ended = handoff
            .register_active_call(
                call_token.clone(),
                call_id.to_string(),
                CallOwner::User(owner_user_id.to_string()),
                ok.to_string(),
                server_addr,
                proxy_reg,
                None,
                local_sdp.to_string(),
                format!(
                    "sip:{}@{}:{};transport={}",
                    account.username,
                    local_addr.ip(),
                    local_addr.port(),
                    socket.transport().param()
                ),
            )
            .await;
        handoff.keep_invite_ack(call_id, ok, &ack).await;
        tracing::info!(call_id = %call_id, "Outgoing call connected");
        Self::spawn_outgoing_call_loop(
            socket.clone(),
            sources.clone(),
            handoff.clone(),
            call_id.to_string(),
            ended,
            Some(ack),
        );
        call_token
    }

    /// Receive loop for an outgoing call's dedicated socket: answers BYE and
    /// NOTIFY from the PBX and routes REFER responses.
    ///
    /// The loop exits once the call stops being active (`ended` completes)
    /// — whether the app hung up, the PBX sent BYE or a transfer completed —
    /// and any BYE we sent has been answered (or timed out), so the task and
    /// its socket don't outlive the call.
    fn spawn_outgoing_call_loop(
        socket: Arc<crate::sip::transport::SipSocket>,
        sources: SourcePolicy,
        handoff: Arc<HandoffManager>,
        call_id: String,
        mut ended: tokio::sync::oneshot::Receiver<()>,
        ack: Option<String>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            // Once the call has ended, keep reading only while our BYE (or
            // REFER) transaction is open, so its response is delivered and
            // its retransmissions stop; then close.
            let mut linger_until: Option<tokio::time::Instant> = None;
            loop {
                if let Some(until) = linger_until {
                    if !handoff.has_client_transactions(&socket)
                        || tokio::time::Instant::now() >= until
                    {
                        break;
                    }
                }
                // Poll while lingering so the loop notices the transaction end.
                let wait = if linger_until.is_some() {
                    Duration::from_millis(100)
                } else {
                    Duration::from_secs(3600)
                };
                let received = tokio::select! {
                    biased;
                    _ = &mut ended, if linger_until.is_none() => {
                        linger_until = Some(
                            tokio::time::Instant::now()
                                + super::transaction::TIMEOUT
                                + Duration::from_secs(1),
                        );
                        continue;
                    }
                    r = tokio::time::timeout(wait, socket.recv_from(&mut buf)) => match r {
                        Ok(r) => r,
                        Err(_) => continue,
                    },
                };
                let (len, from) = match received {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::debug!(call_id = %call_id, "Outgoing call socket error: {}", e);
                        break;
                    }
                };
                let Ok(text) = std::str::from_utf8(&buf[..len]) else {
                    continue;
                };
                if !sources.admits(from) {
                    tracing::warn!(call_id = %call_id, %from, "Dropping SIP message from an unexpected source");
                    continue;
                }

                if message::is_request(text) {
                    if let Err(e) =
                        Self::handle_request_on(&handoff, &socket, None, text, from).await
                    {
                        tracing::warn!(call_id = %call_id, "Error handling SIP request: {}", e);
                    }
                } else {
                    match message::extract_cseq_method(text).as_deref() {
                        Some("REFER" | "BYE" | "OPTIONS") => {
                            handoff.handle_refer_response_on(text, &socket).await;
                        }
                        // The PBX didn't get our ACK and repeats its 2xx.
                        Some("INVITE") => {
                            // A response to our media-update re-INVITE, a
                            // repeated 2xx to it, or a repeated 2xx to the
                            // call's INVITE (our ACK was lost).
                            if handoff.handle_refer_response_on(text, &socket).await
                                || handoff.repeat_reinvite_ack(text, &socket, from).await
                            {
                                continue;
                            }
                            if message::parse_status_code(text)
                                .is_some_and(|c| (200..300).contains(&c))
                            {
                                if let Some(ack) = &ack {
                                    let _ = socket.send_to(ack.as_bytes(), from).await;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                // Other responses (200 OK to our BYE, etc.) are ignored.
            }
            if let Some(flow) = socket.flow() {
                flow.shutdown();
            }
            tracing::debug!(call_id = %call_id, "Outgoing call receive loop ended");
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handoff::CallOwner;
    use crate::push::mock::MockFcm;

    const OUTBOUND_200: &str = "\
SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP 127.0.0.1:40000;branch=z9hG4bK-out;rport\r\n\
From: <sip:1001@pbx.example.com>;tag=gwtag\r\n\
To: <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
Call-ID: out-call-1\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:2000@127.0.0.1:5060>\r\n\
Content-Length: 0\r\n\r\n";

    struct OutgoingCall {
        handoff: Arc<HandoffManager>,
        pbx: UdpSocket,
        gw_addr: SocketAddr,
        recv_loop: tokio::task::JoinHandle<()>,
    }

    /// An active outgoing call whose receive loop is running, with a UDP
    /// socket standing in for the PBX.
    async fn outgoing_call() -> OutgoingCall {
        outgoing_call_trusting(None).await
    }

    /// An outgoing call whose loop trusts `trusted` (default: the fake
    /// PBX's own IP).
    async fn outgoing_call_trusting(trusted: Option<SourcePolicy>) -> OutgoingCall {
        let handoff = Arc::new(HandoffManager::new());
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let gw_addr = gw.local_addr().unwrap();
        let reg = Arc::new(RwLock::new(ProxyRegistration::for_test(
            gw.clone(),
            "pbx.example.com",
            handoff.clone(),
        )));
        let ended = handoff
            .register_active_call(
                "tok".into(),
                "out-call-1".into(),
                CallOwner::User("alice".into()),
                OUTBOUND_200.into(),
                pbx.local_addr().unwrap(),
                reg,
                None,
                "v=0\r\n".into(),
                "sip:gw@127.0.0.1".into(),
            )
            .await;
        let sources = trusted
            .unwrap_or_else(|| SourcePolicy::new([pbx.local_addr().unwrap().ip()], Arc::default()));
        let recv_loop = SipProxyManager::spawn_outgoing_call_loop(
            gw,
            sources,
            handoff.clone(),
            "out-call-1".into(),
            ended,
            None,
        );
        OutgoingCall {
            handoff,
            pbx,
            gw_addr,
            recv_loop,
        }
    }

    async fn recv_text(sock: &UdpSocket) -> String {
        let mut buf = vec![0u8; 65535];
        let len = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
            .await
            .expect("timed out waiting for SIP message")
            .unwrap();
        String::from_utf8(buf[..len].to_vec()).unwrap()
    }

    async fn loop_exits(recv_loop: tokio::task::JoinHandle<()>) {
        tokio::time::timeout(Duration::from_secs(2), recv_loop)
            .await
            .expect("receive loop should exit once the call has ended")
            .unwrap();
    }

    fn bye(call_id: &str) -> String {
        format!(
            "BYE sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-bye\r\n\
             From: <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
             To: <sip:1001@pbx.example.com>;tag=gwtag\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: 5 BYE\r\n\
             Content-Length: 0\r\n\r\n"
        )
    }

    #[tokio::test]
    async fn outgoing_loop_exits_after_app_hangup() {
        let call = outgoing_call().await;
        call.handoff.hangup_call("tok").await.unwrap();
        let bye = recv_text(&call.pbx).await;
        assert!(bye.starts_with("BYE "));

        // Unanswered, the BYE is retransmitted and the socket stays open.
        assert_eq!(recv_text(&call.pbx).await, bye);
        assert!(!call.recv_loop.is_finished());

        let ok = message::build_simple_response(&bye, 200, "OK").unwrap();
        call.pbx.send_to(ok.as_bytes(), call.gw_addr).await.unwrap();
        loop_exits(call.recv_loop).await;
        nothing_arrives(&call.pbx).await;
    }

    #[tokio::test]
    async fn outgoing_loop_exits_after_bye_from_pbx() {
        let call = outgoing_call().await;
        call.pbx
            .send_to(bye("out-call-1").as_bytes(), call.gw_addr)
            .await
            .unwrap();
        assert!(recv_text(&call.pbx).await.starts_with("SIP/2.0 200 OK\r\n"));
        loop_exits(call.recv_loop).await;
        assert!(!call.handoff.is_call_active("out-call-1").await);
    }

    #[tokio::test]
    async fn outgoing_loop_keeps_running_while_the_call_is_up() {
        let call = outgoing_call().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!call.recv_loop.is_finished());
        call.recv_loop.abort();
    }

    #[tokio::test]
    async fn outgoing_loop_answers_481_to_bye_for_another_call() {
        let call = outgoing_call().await;
        call.pbx
            .send_to(bye("some-other-call").as_bytes(), call.gw_addr)
            .await
            .unwrap();
        let resp = recv_text(&call.pbx).await;
        assert!(
            resp.starts_with("SIP/2.0 481 Call/Transaction Does Not Exist\r\n"),
            "{resp}"
        );
        assert_eq!(
            message::extract_header(&resp, "CSeq").as_deref(),
            Some("5 BYE")
        );
        // Our own call is untouched and the loop keeps serving it.
        assert!(call.handoff.is_call_active("out-call-1").await);
        assert!(!call.recv_loop.is_finished());
        call.recv_loop.abort();
    }

    #[tokio::test]
    async fn registration_answers_481_to_bye_for_unknown_or_ended_call() {
        let handoff = Arc::new(HandoffManager::new());
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pbx_addr = pbx.local_addr().unwrap();
        let gw = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let reg = Arc::new(RwLock::new(ProxyRegistration::for_test(
            gw,
            "pbx.example.com",
            handoff.clone(),
        )));
        let _ended = handoff
            .register_active_call(
                "tok".into(),
                "out-call-1".into(),
                CallOwner::User("alice".into()),
                OUTBOUND_200.into(),
                pbx_addr,
                reg.clone(),
                None,
                "v=0\r\n".into(),
                "sip:gw@127.0.0.1".into(),
            )
            .await;

        // Unknown dialog.
        SipProxyManager::handle_request(&reg, &bye("nope"), pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 481 "));

        // First BYE ends the call with 200; its retransmission gets the
        // same 200 again, and a new BYE for the ended call gets 481.
        SipProxyManager::handle_request(&reg, &bye("out-call-1"), pbx_addr)
            .await
            .unwrap();
        let ok = recv_text(&pbx).await;
        assert!(ok.starts_with("SIP/2.0 200 OK\r\n"));
        SipProxyManager::handle_request(&reg, &bye("out-call-1"), pbx_addr)
            .await
            .unwrap();
        assert_eq!(recv_text(&pbx).await, ok);
        let new_bye = bye("out-call-1").replace("z9hG4bK-bye", "z9hG4bK-bye2");
        SipProxyManager::handle_request(&reg, &new_bye, pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 481 "));
    }

    // ── Source and dialog checks ────────────────────────────────────────────

    struct Registered {
        handoff: Arc<HandoffManager>,
        reg: Arc<RwLock<ProxyRegistration>>,
        pbx: UdpSocket,
        pbx_addr: SocketAddr,
        foreign: UdpSocket,
        foreign_addr: SocketAddr,
    }

    /// A registration that trusts `pbx`, with an active call on it, plus a
    /// foreign socket on another port.
    async fn registered_with_call() -> Registered {
        let handoff = Arc::new(HandoffManager::new());
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pbx_addr = pbx.local_addr().unwrap();
        let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let foreign_addr = foreign.local_addr().unwrap();
        let gw = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let mut r = ProxyRegistration::for_test(gw, "pbx.example.com", handoff.clone());
        r.trust_peer(pbx_addr);
        let reg = Arc::new(RwLock::new(r));
        let _call_ended = handoff
            .register_active_call(
                "tok".into(),
                "out-call-1".into(),
                CallOwner::User("alice".into()),
                OUTBOUND_200.into(),
                pbx_addr,
                reg.clone(),
                None,
                "v=0\r\n".into(),
                "sip:gw@127.0.0.1".into(),
            )
            .await;
        Registered {
            handoff,
            reg,
            pbx,
            pbx_addr,
            foreign,
            foreign_addr,
        }
    }

    async fn nothing_arrives(sock: &UdpSocket) {
        let mut buf = [0u8; 4096];
        assert!(
            tokio::time::timeout(Duration::from_millis(150), sock.recv(&mut buf))
                .await
                .is_err(),
            "expected no reply"
        );
    }

    const INBOUND_INVITE: &str = "INVITE sip:1001@127.0.0.1 SIP/2.0\r\n\
        Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-spoof\r\n\
        From: <sip:666@evil.example.com>;tag=e1\r\n\
        To: <sip:1001@pbx.example.com>\r\n\
        Call-ID: spoofed-invite\r\n\
        CSeq: 1 INVITE\r\n\
        Content-Length: 0\r\n\r\n";

    fn options() -> &'static str {
        "OPTIONS sip:1001@127.0.0.1 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-opt\r\n\
         From: <sip:probe@x>;tag=p\r\nTo: <sip:1001@x>\r\nCall-ID: opt-1\r\n\
         CSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    }

    fn refer_notify(call_id: &str) -> String {
        let frag = "SIP/2.0 200 OK\r\n";
        format!(
            "NOTIFY sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-n\r\n\
             From: <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
             To: <sip:1001@pbx.example.com>;tag=gwtag\r\n\
             Call-ID: {call_id}\r\nCSeq: 9 NOTIFY\r\nEvent: refer\r\n\
             Subscription-State: terminated\r\n\
             Content-Type: message/sipfrag\r\nContent-Length: {}\r\n\r\n{frag}",
            frag.len()
        )
    }

    #[tokio::test]
    async fn requests_from_foreign_sources_are_dropped() {
        let r = registered_with_call().await;
        // A foreign IP (TEST-NET-1); loopback aliases aren't available on
        // every host, and a dropped message is never answered anyway.
        let foreign: SocketAddr = "192.0.2.66:5060".parse().unwrap();

        for msg in [
            INBOUND_INVITE.to_string(),
            bye("out-call-1"),
            refer_notify("out-call-1"),
            options().to_string(),
        ] {
            SipProxyManager::handle_message(&r.reg, &msg, foreign)
                .await
                .unwrap();
        }
        nothing_arrives(&r.pbx).await;
        assert_eq!(r.handoff.pending_count().await, 0, "no call may be offered");
        assert!(r.handoff.is_call_active("out-call-1").await);

        // The PBX's IP is trusted on any source port.
        SipProxyManager::handle_message(&r.reg, options(), r.foreign_addr)
            .await
            .unwrap();
        assert!(recv_text(&r.foreign).await.starts_with("SIP/2.0 200 OK"));
    }

    #[tokio::test]
    async fn loopback_is_dropped_unless_resolved_or_allowlisted() {
        let r = registered_with_call().await;
        let policy = |allow: &str| {
            SourcePolicy::new(
                ["192.0.2.1".parse().unwrap()],
                Arc::new(TrustedSources::parse(allow).unwrap()),
            )
        };

        // Only 192.0.2.1 is trusted: the loopback PBX is dropped.
        r.reg.write().await.set_sources(policy(""));
        SipProxyManager::handle_message(&r.reg, options(), r.pbx_addr)
            .await
            .unwrap();
        nothing_arrives(&r.pbx).await;

        // An allowlisted CIDR admits it.
        r.reg
            .write()
            .await
            .set_sources(policy("10.0.0.0/8, 127.0.0.0/8"));
        SipProxyManager::handle_message(&r.reg, options(), r.pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&r.pbx).await.starts_with("SIP/2.0 200 OK"));
    }

    #[tokio::test]
    async fn bye_with_wrong_tags_gets_481_and_the_call_stays_up() {
        let r = registered_with_call().await;
        for bad in [
            bye("out-call-1").replace("tag=pbxtag", "tag=someone-else"),
            bye("out-call-1").replace("tag=gwtag", "tag=not-ours"),
            bye("out-call-1").replace(";tag=gwtag", ""),
        ] {
            SipProxyManager::handle_message(&r.reg, &bad, r.pbx_addr)
                .await
                .unwrap();
            assert!(recv_text(&r.pbx).await.starts_with("SIP/2.0 481 "));
        }
        assert!(r.handoff.is_call_active("out-call-1").await);

        // A wrong-tag NOTIFY is refused too.
        let notify = refer_notify("out-call-1").replace("tag=pbxtag", "tag=x");
        SipProxyManager::handle_message(&r.reg, &notify, r.pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&r.pbx).await.starts_with("SIP/2.0 481 "));
    }

    #[tokio::test]
    async fn bye_on_another_registrations_socket_does_not_end_the_call() {
        let r = registered_with_call().await;
        let other_gw = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let mut other = ProxyRegistration::for_test(other_gw, "pbx.example.com", r.handoff.clone());
        other.trust_peer(r.pbx_addr);
        let other = Arc::new(RwLock::new(other));

        SipProxyManager::handle_message(&other, &bye("out-call-1"), r.pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&r.pbx).await.starts_with("SIP/2.0 481 "));
        assert!(r.handoff.is_call_active("out-call-1").await);

        // On its own socket it ends the call.
        SipProxyManager::handle_message(&r.reg, &bye("out-call-1"), r.pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&r.pbx).await.starts_with("SIP/2.0 200 OK"));
        assert!(!r.handoff.is_call_active("out-call-1").await);
    }

    #[tokio::test]
    async fn outgoing_loop_drops_foreign_sources() {
        // The dialled server is 192.0.2.1: our loopback "PBX" is foreign.
        let call = outgoing_call_trusting(Some(SourcePolicy::new(
            ["192.0.2.1".parse().unwrap()],
            Arc::default(),
        )))
        .await;
        call.pbx
            .send_to(bye("out-call-1").as_bytes(), call.gw_addr)
            .await
            .unwrap();
        nothing_arrives(&call.pbx).await;
        assert!(call.handoff.is_call_active("out-call-1").await);
        call.recv_loop.abort();

        // From the server's IP, any port is accepted.
        let call = outgoing_call().await;
        let other_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        other_port
            .send_to(bye("out-call-1").as_bytes(), call.gw_addr)
            .await
            .unwrap();
        assert!(recv_text(&other_port).await.starts_with("SIP/2.0 200 OK"));
        call.recv_loop.abort();
    }

    // ── INVITE server transactions ──────────────────────────────────────────

    struct Ringing {
        handoff: Arc<HandoffManager>,
        reg: Arc<RwLock<ProxyRegistration>>,
        pbx: UdpSocket,
        pbx_addr: SocketAddr,
        invite: String,
        token: String,
        /// The 180 Ringing sent once the push was accepted.
        ringing: String,
        /// The provider the push went to.
        fcm: MockFcm,
    }

    fn incoming_invite(branch: &str) -> String {
        incoming_invite_with(branch, "")
    }

    /// [`incoming_invite`] plus `extra`, header lines ending in CRLF.
    fn incoming_invite_with(branch: &str, extra: &str) -> String {
        let sdp = "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 4000 RTP/AVP 0\r\n";
        format!(
            "INVITE sip:1001@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}\r\n\
             Via: SIP/2.0/UDP 10.9.9.9:5060;branch=z9hG4bK-upstream\r\n\
             Record-Route: <sip:edge.example.com;lr>\r\n\
             From: \"Bob\" <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
             To: <sip:1001@pbx.example.com>\r\n\
             Call-ID: in-1\r\nCSeq: 10 INVITE\r\n\
             Contact: <sip:2000@127.0.0.1:5060>\r\n{extra}\
             Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        )
    }

    /// A registration that trusts a fake PBX and pushes to `fcm`.
    async fn registration_pushing_to(
        fcm: &MockFcm,
    ) -> (
        Arc<HandoffManager>,
        Arc<RwLock<ProxyRegistration>>,
        UdpSocket,
        SocketAddr,
    ) {
        let handoff = Arc::new(HandoffManager::new());
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pbx_addr = pbx.local_addr().unwrap();
        let gw = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let mut r = ProxyRegistration::for_test(gw, "pbx.example.com", handoff.clone());
        r.trust_peer(pbx_addr);
        r.set_originate(true);
        r.push_manager = fcm.manager("test-device").await;
        (handoff, Arc::new(RwLock::new(r)), pbx, pbx_addr)
    }

    /// An incoming call ringing on a registration that trusts the fake PBX;
    /// the 100 Trying and the 180 Ringing have been consumed.
    async fn ringing() -> Ringing {
        ringing_with("").await
    }

    /// [`ringing`] for an INVITE that carries the header lines `extra`.
    async fn ringing_with(extra: &str) -> Ringing {
        let mut fcm = MockFcm::start().await;
        let (handoff, reg, pbx, pbx_addr) = registration_pushing_to(&fcm).await;
        let invite = incoming_invite_with("z9hG4bK-in1", extra);
        SipProxyManager::handle_message(&reg, &invite, pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 100 Trying"));
        let ringing = recv_text(&pbx).await;
        assert!(ringing.starts_with("SIP/2.0 180 Ringing\r\n"), "{ringing}");
        let token = handoff.pending_token("in-1").await.unwrap();
        assert_eq!(fcm.delivered.recv().await.unwrap().0, token);
        Ringing {
            handoff,
            reg,
            pbx,
            pbx_addr,
            invite,
            token,
            ringing,
            fcm,
        }
    }

    fn ack_for(response: &str, branch: &str) -> String {
        let h = |n: &str| message::extract_header(response, n).unwrap();
        format!(
            "ACK sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}\r\n\
             From: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {} ACK\r\n\
             Content-Length: 0\r\n\r\n",
            h("From"),
            h("To"),
            h("Call-ID"),
            h("CSeq").split_whitespace().next().unwrap()
        )
    }

    #[tokio::test]
    async fn invite_retransmission_is_not_a_new_call() {
        let mut r = ringing().await;
        // Once ringing, a retransmission gets the same 180 again, and the
        // device is not pushed again.
        let _ = SipProxyManager::handle_message(&r.reg, &r.invite, r.pbx_addr).await;
        assert_eq!(recv_text(&r.pbx).await, r.ringing);
        assert_eq!(r.handoff.pending_count().await, 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(r.fcm.delivered.try_recv().is_err(), "pushed twice");

        // Same Call-ID on a different transaction: merged request.
        let merged = incoming_invite("z9hG4bK-other");
        let _ = SipProxyManager::handle_message(&r.reg, &merged, r.pbx_addr).await;
        let resp = recv_text(&r.pbx).await;
        assert!(resp.starts_with("SIP/2.0 482 Loop Detected"), "{resp}");
        assert_eq!(r.handoff.pending_count().await, 1);
    }

    #[tokio::test]
    async fn answered_call_retransmits_200_until_ack_and_repeats_it_for_retransmissions() {
        let r = ringing().await;
        r.handoff
            .accept_call(
                &r.token,
                "v=0\r\nc=IN IP4 10.1.1.1\r\nm=audio 5000 RTP/AVP 0\r\n".into(),
            )
            .await
            .unwrap();
        let ok = recv_text(&r.pbx).await;
        assert!(ok.starts_with("SIP/2.0 200 OK\r\n"));
        // All Vias in order, Record-Route echoed, our tag on To.
        let vias: Vec<&str> = ok.lines().filter(|l| l.starts_with("Via:")).collect();
        assert_eq!(vias.len(), 2);
        assert!(vias[0].contains("z9hG4bK-in1") && vias[1].contains("z9hG4bK-upstream"));
        assert!(ok.contains("Record-Route: <sip:edge.example.com;lr>\r\n"));
        assert!(message::extract_to_tag(&ok).is_some());
        // One early dialog: the 200 confirms the 180's.
        assert_eq!(
            message::extract_to_tag(&ok),
            message::extract_to_tag(&r.ringing)
        );

        // Unacknowledged: retransmitted.
        assert_eq!(recv_text(&r.pbx).await, ok);
        // A retransmitted INVITE gets the same 200.
        let _ = SipProxyManager::handle_message(&r.reg, &r.invite, r.pbx_addr).await;
        assert_eq!(recv_text(&r.pbx).await, ok);
        // The ACK stops the retransmissions.
        SipProxyManager::handle_message(&r.reg, &ack_for(&ok, "z9hG4bK-ack"), r.pbx_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut buf = [0u8; 4096];
        while r.pbx.try_recv(&mut buf).is_ok() {}
        nothing_arrives(&r.pbx).await;
    }

    #[tokio::test]
    async fn reinvite_is_answered_in_the_dialog_without_a_new_call() {
        let r = ringing().await;
        let answer = "v=0\r\nc=IN IP4 10.1.1.1\r\nm=audio 5000 RTP/AVP 0\r\n";
        r.handoff
            .accept_call(&r.token, answer.into())
            .await
            .unwrap();
        let ok = recv_text(&r.pbx).await;
        let our_tag = message::extract_to_tag(&ok).unwrap();

        // While the 200 is unacknowledged, a re-INVITE gets 491.
        let reinvite = |cseq: u32, branch: &str| {
            incoming_invite(branch)
                .replace(
                    "To: <sip:1001@pbx.example.com>",
                    &format!("To: <sip:1001@pbx.example.com>;tag={our_tag}"),
                )
                .replace("CSeq: 10 INVITE", &format!("CSeq: {cseq} INVITE"))
        };
        let _ =
            SipProxyManager::handle_message(&r.reg, &reinvite(11, "z9hG4bK-re1"), r.pbx_addr).await;
        let mut resp = recv_text(&r.pbx).await;
        while resp == ok {
            resp = recv_text(&r.pbx).await;
        }
        assert!(resp.starts_with("SIP/2.0 491 "), "{resp}");

        SipProxyManager::handle_message(&r.reg, &ack_for(&ok, "z9hG4bK-ack"), r.pbx_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        let mut buf = [0u8; 4096];
        while r.pbx.try_recv(&mut buf).is_ok() {}

        // Now a session-refresh re-INVITE gets 200 with our current SDP.
        let _ =
            SipProxyManager::handle_message(&r.reg, &reinvite(12, "z9hG4bK-re2"), r.pbx_addr).await;
        let ok2 = recv_text(&r.pbx).await;
        assert!(ok2.starts_with("SIP/2.0 200 OK\r\n"), "{ok2}");
        assert!(ok2.ends_with(answer));
        assert!(ok2.contains("CSeq: 12 INVITE"));
        assert_eq!(r.handoff.pending_count().await, 0);
        assert!(r.handoff.is_call_active("in-1").await);

        // A re-INVITE for an unknown dialog gets 481.
        let stray = reinvite(13, "z9hG4bK-re3").replace("Call-ID: in-1", "Call-ID: nope");
        let _ = SipProxyManager::handle_message(&r.reg, &stray, r.pbx_addr).await;
        let mut resp = recv_text(&r.pbx).await;
        while resp == ok2 {
            resp = recv_text(&r.pbx).await;
        }
        assert!(resp.starts_with("SIP/2.0 481 "), "{resp}");
    }

    #[tokio::test]
    async fn reject_sends_a_tagged_603_until_acked() {
        let r = ringing().await;
        r.handoff.reject_call(&r.token).await.unwrap();
        let decline = recv_text(&r.pbx).await;
        assert!(decline.starts_with("SIP/2.0 603 Decline"));
        assert!(message::extract_to_tag(&decline).is_some());
        assert_eq!(
            message::extract_to_tag(&decline),
            message::extract_to_tag(&r.ringing),
            "the final reuses the 180's To tag"
        );
        assert_eq!(decline.lines().filter(|l| l.starts_with("Via:")).count(), 2);
        assert_eq!(recv_text(&r.pbx).await, decline, "retransmitted until ACK");

        // The non-2xx ACK reuses the INVITE branch and stops it.
        SipProxyManager::handle_message(&r.reg, &ack_for(&decline, "z9hG4bK-in1"), r.pbx_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut buf = [0u8; 4096];
        while r.pbx.try_recv(&mut buf).is_ok() {}
        nothing_arrives(&r.pbx).await;
    }

    fn cancel_of(invite: &str) -> String {
        message::build_cancel(invite).unwrap()
    }

    #[tokio::test]
    async fn cancel_of_a_ringing_call_gets_200_and_a_tagged_487() {
        let r = ringing().await;
        SipProxyManager::handle_message(&r.reg, &cancel_of(&r.invite), r.pbx_addr)
            .await
            .unwrap();
        let ok = recv_text(&r.pbx).await;
        assert!(ok.starts_with("SIP/2.0 200 OK") && ok.contains("CSeq: 10 CANCEL"));
        let terminated = recv_text(&r.pbx).await;
        assert!(terminated.starts_with("SIP/2.0 487 Request Terminated"));
        assert!(terminated.contains("CSeq: 10 INVITE"));
        assert_eq!(
            message::extract_to_tag(&ok),
            message::extract_to_tag(&terminated)
        );
        assert_eq!(
            message::extract_to_tag(&terminated),
            message::extract_to_tag(&r.ringing)
        );
        assert_eq!(r.handoff.pending_count().await, 0);
    }

    #[tokio::test]
    async fn cancel_for_an_unknown_or_answered_invite() {
        let r = ringing().await;
        // Wrong branch: no such transaction.
        let wrong = cancel_of(&r.invite).replace("z9hG4bK-in1", "z9hG4bK-nope");
        SipProxyManager::handle_message(&r.reg, &wrong, r.pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&r.pbx).await.starts_with("SIP/2.0 481 "));
        assert_eq!(r.handoff.pending_count().await, 1);

        // After the answer, a CANCEL gets 200 but no 487 and the call stays.
        r.handoff
            .accept_call(&r.token, "v=0\r\n".into())
            .await
            .unwrap();
        let ok = recv_text(&r.pbx).await;
        SipProxyManager::handle_message(&r.reg, &ack_for(&ok, "z9hG4bK-ack"), r.pbx_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        let mut buf = [0u8; 4096];
        while r.pbx.try_recv(&mut buf).is_ok() {}
        SipProxyManager::handle_message(&r.reg, &cancel_of(&r.invite), r.pbx_addr)
            .await
            .unwrap();
        let resp = recv_text(&r.pbx).await;
        assert!(
            resp.starts_with("SIP/2.0 200 OK") && resp.contains("CANCEL"),
            "{resp}"
        );
        nothing_arrives(&r.pbx).await;
        assert!(r.handoff.is_call_active("in-1").await);
    }

    #[tokio::test]
    async fn accept_never_replaces_a_live_call() {
        let r = ringing().await;
        r.handoff
            .accept_call(&r.token, "v=0\r\n".into())
            .await
            .unwrap();
        // A second pending call that (bypassing classification) reuses the
        // Call-ID cannot be accepted over the live one.
        let token2 = r
            .handoff
            .create_pending_call(
                "test-device".into(),
                "in-1".into(),
                incoming_invite("z9hG4bK-dup"),
                r.pbx_addr,
                r.reg.clone(),
                None,
                String::new(),
                0,
                0,
            )
            .await;
        assert_eq!(
            r.handoff.accept_call(&token2, "v=0\r\n".into()).await,
            Err(crate::handoff::AcceptError::Conflict)
        );
        assert!(r.handoff.is_call_active("in-1").await);
    }

    // ── Registration lifecycle ──────────────────────────────────────────────

    async fn recv_from(sock: &UdpSocket) -> (String, SocketAddr) {
        let mut buf = vec![0u8; 65535];
        let (len, from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("timed out waiting for SIP message")
            .unwrap();
        (String::from_utf8(buf[..len].to_vec()).unwrap(), from)
    }

    fn account(pbx: &UdpSocket) -> SipAccountConfig {
        SipAccountConfig {
            username: "1001".into(),
            password: "pw".into(),
            domain: "pbx.example.com".into(),
            registrar: Some("127.0.0.1".into()),
            transport: "udp".into(),
            port: pbx.local_addr().unwrap().port(),
            auth_username: None,
            display_name: String::new(),
            platform: "android".into(),
            device_model: None,
            app_version: None,
            originate: false,
        }
    }

    /// Answer every REGISTER with 200 and return what arrived, for `ms`.
    async fn registrar_traffic(pbx: &UdpSocket, ms: u64) -> Vec<(String, SocketAddr)> {
        let mut seen = Vec::new();
        let mut buf = vec![0u8; 65535];
        let until = tokio::time::Instant::now() + Duration::from_millis(ms);
        while let Ok(Ok((len, from))) =
            tokio::time::timeout_at(until, pbx.recv_from(&mut buf)).await
        {
            let msg = String::from_utf8(buf[..len].to_vec()).unwrap();
            if msg.starts_with("REGISTER ") {
                let ok = message::build_simple_response(&msg, 200, "OK").unwrap();
                pbx.send_to(ok.as_bytes(), from).await.unwrap();
            }
            seen.push((msg, from));
        }
        seen
    }

    fn expires(msg: &str) -> String {
        message::extract_header(msg, "Expires").unwrap_or_default()
    }

    #[tokio::test]
    async fn unregistering_stops_refreshes_and_the_loop() {
        let mgr = SipProxyManager::new().with_refresh_after(Duration::from_millis(150));
        let handoff = Arc::new(HandoffManager::new());
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        mgr.register_device(
            "dev1".into(),
            account(&pbx),
            Arc::new(PushManager::new_noop()),
            handoff,
        )
        .await
        .unwrap();

        // Registered, then refreshed.
        let seen = registrar_traffic(&pbx, 400).await;
        assert!(seen.len() >= 2, "expected a refresh: {}", seen.len());
        assert!(seen.iter().all(|(m, _)| expires(m) == "3600"));
        let gw = seen[0].1;

        mgr.unregister_device("dev1").await;
        let after = registrar_traffic(&pbx, 600).await;
        // A refresh sent just before may still have been unread.
        let (last, earlier) = after.split_last().expect("no unregister");
        assert_eq!(
            expires(&last.0),
            "0",
            "only the unregister may follow: {after:?}"
        );
        assert!(
            earlier.len() <= 1 && earlier.iter().all(|(m, _)| expires(m) == "3600"),
            "only the unregister may follow: {after:?}"
        );
        assert_eq!(mgr.get_status("dev1").await, None);

        // The receive loop is gone: nothing answers on the old socket.
        let opts = "OPTIONS sip:1001@127.0.0.1 SIP/2.0\r\n\
            Via: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK-o\r\nFrom: <sip:x@y>;tag=1\r\n\
            To: <sip:1001@y>\r\nCall-ID: o1\r\nCSeq: 1 OPTIONS\r\n\r\n";
        pbx.send_to(opts.as_bytes(), gw).await.unwrap();
        nothing_arrives(&pbx).await;
    }

    #[tokio::test]
    async fn a_registrar_resolving_to_loopback_is_not_trusted_by_default() {
        let mgr = SipProxyManager::new().with_local_targets(false);
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        mgr.register_device(
            "dev1".into(),
            account(&pbx),
            Arc::new(PushManager::new_noop()),
            Arc::new(HandoffManager::new()),
        )
        .await
        .unwrap();
        let (_, gw) = recv_from(&pbx).await;
        let opts = "OPTIONS sip:1001@127.0.0.1 SIP/2.0\r\n\
            Via: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK-o\r\nFrom: <sip:x@y>;tag=1\r\n\
            To: <sip:1001@y>\r\nCall-ID: o1\r\nCSeq: 1 OPTIONS\r\n\r\n";
        pbx.send_to(opts.as_bytes(), gw).await.unwrap();
        nothing_arrives(&pbx).await;
    }

    /// A registrar DNS puts at a public address, overridden to a private
    /// one: the REGISTER goes to the override, its Via/Contact name the local
    /// address that reaches it, and that address (not DNS's) is the one the
    /// gateway takes SIP from, though it is loopback/private and local
    /// targets are not allowed.
    #[tokio::test]
    async fn an_overridden_registrar_is_registered_with_and_trusted_at_the_override() {
        use super::super::resolver::{AddressOverrides, StaticDns};
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut dns = StaticDns::default();
        dns.hosts.insert(
            "node.sip.example.test".into(),
            vec!["203.0.113.9".parse().unwrap()],
        );
        let resolver = SrvResolver::with_static(dns).with_overrides(
            AddressOverrides::parse([("node.sip.example.test", "127.0.0.1")]).unwrap(),
        );
        let mgr = SipProxyManager::new()
            .with_resolver(resolver)
            .with_local_targets(false);
        let mut acct = account(&pbx);
        acct.registrar = Some("node.sip.example.test".into());
        mgr.register_device(
            "dev1".into(),
            acct,
            Arc::new(PushManager::new_noop()),
            Arc::new(HandoffManager::new()),
        )
        .await
        .unwrap();
        let (register, gw) = recv_from(&pbx).await;
        assert!(register.starts_with("REGISTER "), "{register}");
        // Via and Contact carry the address that reaches the override.
        let via = message::extract_header(&register, "Via").unwrap();
        let contact = message::extract_header(&register, "Contact").unwrap();
        assert!(via.contains("127.0.0.1"), "{via}");
        assert!(contact.contains("127.0.0.1"), "{contact}");
        // The override address is trusted as a sender.
        let opts = "OPTIONS sip:1001@127.0.0.1 SIP/2.0\r\n\
            Via: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK-o\r\nFrom: <sip:x@y>;tag=1\r\n\
            To: <sip:1001@y>\r\nCall-ID: o1\r\nCSeq: 1 OPTIONS\r\n\r\n";
        pbx.send_to(opts.as_bytes(), gw).await.unwrap();
        let (answer, _) = recv_from(&pbx).await;
        assert!(answer.starts_with("SIP/2.0 200"), "{answer}");
    }

    #[test]
    fn only_override_targets_are_trusted_when_private() {
        use super::super::resolver::{AddressOverrides, StaticDns};
        let ip = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };
        let resolver = SrvResolver::with_static(StaticDns::default())
            .with_overrides(AddressOverrides::parse([("n1.example.test", "10.8.0.1")]).unwrap());
        let got = trustable(
            &resolver,
            [
                ip("10.8.0.1"),
                ip("10.8.0.9"),
                ip("203.0.113.1"),
                ip("127.0.0.1"),
            ],
            false,
        );
        assert_eq!(got, [ip("10.8.0.1"), ip("203.0.113.1")]);
        // Local development trusts everything, as before.
        assert_eq!(
            trustable(&resolver, [ip("10.8.0.9")], true),
            [ip("10.8.0.9")]
        );
    }

    #[tokio::test]
    async fn register_carries_rfc5626_instance_and_supported() {
        let mgr = SipProxyManager::new();
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        mgr.register_device(
            "dev1".into(),
            account(&pbx),
            Arc::new(PushManager::new_noop()),
            Arc::new(HandoffManager::new()),
        )
        .await
        .unwrap();
        let (register, _) = recv_from(&pbx).await;
        let instance = message::instance_urn("dev1");
        let contact = message::extract_header(&register, "Contact").unwrap();
        assert!(
            contact.ends_with(&format!(";+sip.instance=\"<{instance}>\";reg-id=1")),
            "{contact}"
        );
        assert_eq!(
            message::extract_header(&register, "Supported").as_deref(),
            Some("outbound, path")
        );
    }

    /// `request` answered with a digest challenge: `status` (401 or 407)
    /// with `params` appended to the challenge header.
    fn digest_challenge(request: &str, status: u16, params: &str) -> String {
        let (reason, header) = if status == 401 {
            ("Unauthorized", "WWW-Authenticate")
        } else {
            ("Proxy Authentication Required", "Proxy-Authenticate")
        };
        message::build_simple_response(request, status, reason)
            .unwrap()
            .replace(
                "Content-Length: 0\r\n",
                &format!(
                    "{header}: Digest realm=\"pbx.example.com\", nonce=\"n0nce\"{params}\r\nContent-Length: 0\r\n"
                ),
            )
    }

    /// The next message from the gateway that starts with `method`
    /// (ACKs and the like are skipped).
    async fn recv_method(sock: &UdpSocket, method: &str) -> (String, SocketAddr) {
        loop {
            let (text, from) = recv_from(sock).await;
            if text.starts_with(method) {
                return (text, from);
            }
        }
    }

    async fn silence(sock: &UdpSocket) {
        let mut buf = [0u8; 4096];
        assert!(
            tokio::time::timeout(Duration::from_millis(400), sock.recv(&mut buf))
                .await
                .is_err(),
            "no further request may be sent"
        );
    }

    const OPAQUE: &str = ", opaque=\"ab/cd+ef==\"";

    #[tokio::test]
    async fn register_answers_a_challenge_with_its_opaque_echoed() {
        for status in [401, 407] {
            for (params, echoed) in [(OPAQUE, true), ("", false)] {
                let mgr = SipProxyManager::new();
                let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                mgr.register_device(
                    "dev1".into(),
                    account(&pbx),
                    Arc::new(PushManager::new_noop()),
                    Arc::new(HandoffManager::new()),
                )
                .await
                .unwrap();
                let (first, gw) = recv_method(&pbx, "REGISTER").await;
                pbx.send_to(digest_challenge(&first, status, params).as_bytes(), gw)
                    .await
                    .unwrap();
                let (second, _) = recv_method(&pbx, "REGISTER").await;
                // The REGISTER always carries its credentials in
                // `Authorization`, as before.
                let creds = message::extract_header(&second, "Authorization").unwrap();
                assert_eq!(creds.contains("opaque="), echoed, "{status}: {creds}");
                if echoed {
                    assert!(creds.contains("opaque=\"ab/cd+ef==\""), "{creds}");
                }
            }
        }
    }

    #[tokio::test]
    async fn register_retries_a_stale_nonce_without_counting_a_failure() {
        let mgr = SipProxyManager::new();
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        mgr.register_device(
            "dev1".into(),
            account(&pbx),
            Arc::new(PushManager::new_noop()),
            Arc::new(HandoffManager::new()),
        )
        .await
        .unwrap();
        let (mut request, gw) = recv_method(&pbx, "REGISTER").await;
        pbx.send_to(digest_challenge(&request, 401, "").as_bytes(), gw)
            .await
            .unwrap();
        // Credentials sent; the nonce goes stale twice, then is accepted.
        for _ in 0..2 {
            (request, _) = recv_method(&pbx, "REGISTER").await;
            assert!(message::extract_header(&request, "Authorization").is_some());
            pbx.send_to(
                digest_challenge(&request, 401, ", stale=TRUE").as_bytes(),
                gw,
            )
            .await
            .unwrap();
        }
        (request, _) = recv_method(&pbx, "REGISTER").await;
        assert!(message::extract_header(&request, "Authorization").is_some());
        // A further plain challenge is still answered once: the stale ones
        // did not use up the credential attempts.
        pbx.send_to(digest_challenge(&request, 401, "").as_bytes(), gw)
            .await
            .unwrap();
        (request, _) = recv_method(&pbx, "REGISTER").await;
        let ok = message::build_simple_response(&request, 200, "OK").unwrap();
        pbx.send_to(ok.as_bytes(), gw).await.unwrap();
        silence(&pbx).await;
        assert_eq!(mgr.get_status("dev1").await.as_deref(), Some("registered"));
    }

    #[tokio::test]
    async fn register_gives_up_on_stale_challenges_past_the_bound() {
        let mgr = SipProxyManager::new();
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        mgr.register_device(
            "dev1".into(),
            account(&pbx),
            Arc::new(PushManager::new_noop()),
            Arc::new(HandoffManager::new()),
        )
        .await
        .unwrap();
        let (mut request, gw) = recv_method(&pbx, "REGISTER").await;
        pbx.send_to(digest_challenge(&request, 401, "").as_bytes(), gw)
            .await
            .unwrap();
        for _ in 0..3 {
            (request, _) = recv_method(&pbx, "REGISTER").await;
            pbx.send_to(
                digest_challenge(&request, 401, ", stale=true").as_bytes(),
                gw,
            )
            .await
            .unwrap();
        }
        silence(&pbx).await;
        assert_eq!(
            mgr.get_status("dev1").await.as_deref(),
            Some("error: Authentication failed — check credentials")
        );
    }

    #[tokio::test]
    async fn register_still_fails_on_a_plain_second_challenge() {
        let mgr = SipProxyManager::new();
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        mgr.register_device(
            "dev1".into(),
            account(&pbx),
            Arc::new(PushManager::new_noop()),
            Arc::new(HandoffManager::new()),
        )
        .await
        .unwrap();
        let (mut request, gw) = recv_method(&pbx, "REGISTER").await;
        // Two answered challenges, as before; the third is a failure.
        for _ in 0..3 {
            pbx.send_to(digest_challenge(&request, 401, "").as_bytes(), gw)
                .await
                .unwrap();
            if let Ok((next, _)) =
                tokio::time::timeout(Duration::from_millis(500), recv_method(&pbx, "REGISTER"))
                    .await
            {
                request = next;
            }
        }
        silence(&pbx).await;
        assert_eq!(
            mgr.get_status("dev1").await.as_deref(),
            Some("error: Authentication failed — check credentials")
        );
    }

    /// Place an outgoing call at `pbx` and return its result channel.
    fn place_call(
        mgr: SipProxyManager,
        pbx: &UdpSocket,
    ) -> tokio::task::JoinHandle<anyhow::Result<(String, String)>> {
        let account = account(pbx);
        tokio::spawn(async move {
            mgr.originate_call(
                "sip:2000@pbx.example.com",
                "v=0\r\n",
                &account,
                "alice",
                OriginateOptions::default(),
                Arc::new(HandoffManager::new()),
            )
            .await
        })
    }

    #[tokio::test]
    async fn outgoing_invite_answers_a_challenge_with_its_opaque_echoed() {
        for status in [401, 407] {
            for (params, echoed) in [(OPAQUE, true), ("", false)] {
                let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let call = place_call(SipProxyManager::new(), &pbx);
                let (first, gw) = recv_method(&pbx, "INVITE").await;
                pbx.send_to(digest_challenge(&first, status, params).as_bytes(), gw)
                    .await
                    .unwrap();
                let (second, _) = recv_method(&pbx, "INVITE").await;
                let header = if status == 401 {
                    "Authorization"
                } else {
                    "Proxy-Authorization"
                };
                let creds = message::extract_header(&second, header).unwrap();
                assert_eq!(creds.contains("opaque="), echoed, "{status}: {creds}");
                if echoed {
                    assert!(creds.contains("opaque=\"ab/cd+ef==\""), "{creds}");
                }
                let busy = message::build_simple_response(&second, 486, "Busy Here").unwrap();
                pbx.send_to(busy.as_bytes(), gw).await.unwrap();
                assert!(call.await.unwrap().is_err());
            }
        }
    }

    fn rejected_with(result: anyhow::Result<(String, String)>) -> Option<u16> {
        match result.unwrap_err().downcast_ref::<OriginateRefusal>() {
            Some(OriginateRefusal::Rejected(status)) => Some(*status),
            _ => None,
        }
    }

    #[tokio::test]
    async fn outgoing_invite_retries_a_stale_nonce_without_counting_a_failure() {
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let call = place_call(SipProxyManager::new(), &pbx);
        let (mut request, gw) = recv_method(&pbx, "INVITE").await;
        pbx.send_to(digest_challenge(&request, 407, "").as_bytes(), gw)
            .await
            .unwrap();
        for _ in 0..2 {
            (request, _) = recv_method(&pbx, "INVITE").await;
            assert!(message::extract_header(&request, "Proxy-Authorization").is_some());
            pbx.send_to(
                digest_challenge(&request, 407, ", stale=true").as_bytes(),
                gw,
            )
            .await
            .unwrap();
        }
        // The stale answers did not use up the credential attempts: a plain
        // challenge is still answered once (the second attempt), and the
        // next one is the refusal.
        (request, _) = recv_method(&pbx, "INVITE").await;
        pbx.send_to(digest_challenge(&request, 407, "").as_bytes(), gw)
            .await
            .unwrap();
        (request, _) = recv_method(&pbx, "INVITE").await;
        assert!(message::extract_header(&request, "Proxy-Authorization").is_some());
        pbx.send_to(digest_challenge(&request, 407, "").as_bytes(), gw)
            .await
            .unwrap();
        assert_eq!(rejected_with(call.await.unwrap()), Some(407));
    }

    #[tokio::test]
    async fn outgoing_invite_gives_up_on_stale_challenges_past_the_bound() {
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let call = place_call(SipProxyManager::new(), &pbx);
        let (mut request, gw) = recv_method(&pbx, "INVITE").await;
        pbx.send_to(digest_challenge(&request, 401, "").as_bytes(), gw)
            .await
            .unwrap();
        for _ in 0..3 {
            (request, _) = recv_method(&pbx, "INVITE").await;
            pbx.send_to(
                digest_challenge(&request, 401, ", stale=true").as_bytes(),
                gw,
            )
            .await
            .unwrap();
        }
        assert_eq!(rejected_with(call.await.unwrap()), Some(401));
    }

    #[tokio::test]
    async fn outgoing_invite_still_fails_on_a_plain_second_challenge() {
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let call = place_call(SipProxyManager::new(), &pbx);
        let (mut request, gw) = recv_method(&pbx, "INVITE").await;
        // Two answered challenges, as before; the third is the refusal.
        for _ in 0..3 {
            pbx.send_to(digest_challenge(&request, 401, "").as_bytes(), gw)
                .await
                .unwrap();
            if let Ok((next, _)) =
                tokio::time::timeout(Duration::from_millis(500), recv_method(&pbx, "INVITE")).await
            {
                request = next;
            }
        }
        assert_eq!(rejected_with(call.await.unwrap()), Some(401));
    }

    #[tokio::test]
    async fn reregistering_replaces_the_previous_registration() {
        let mgr = SipProxyManager::new().with_refresh_after(Duration::from_millis(150));
        let handoff = Arc::new(HandoffManager::new());
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let push = Arc::new(PushManager::new_noop());
        mgr.register_device("dev1".into(), account(&pbx), push.clone(), handoff.clone())
            .await
            .unwrap();
        let (first, old_gw) = recv_from(&pbx).await;
        let ok = message::build_simple_response(&first, 200, "OK").unwrap();
        pbx.send_to(ok.as_bytes(), old_gw).await.unwrap();

        // Heartbeat: register again.
        mgr.register_device("dev1".into(), account(&pbx), push, handoff)
            .await
            .unwrap();
        let seen = registrar_traffic(&pbx, 700).await;
        let from_old: Vec<_> = seen.iter().filter(|(_, f)| *f == old_gw).collect();
        assert!(
            from_old.is_empty(),
            "neither refreshes nor removes the binding: {from_old:?}"
        );
        let new_refreshes = seen
            .iter()
            .filter(|(m, f)| *f != old_gw && expires(m) == "3600")
            .count();
        assert!(new_refreshes >= 2, "new registration keeps refreshing");
    }

    #[tokio::test]
    async fn ringing_is_sent_once_the_push_is_accepted() {
        let r = ringing().await;
        let ringing = &r.ringing;
        // A dialog-creating provisional: our tag, Contact, the INVITE's
        // Vias and Record-Route, and no SDP (the app hasn't answered yet).
        assert!(message::extract_to_tag(ringing).is_some());
        assert!(ringing.contains("Contact: <sip:aria-gateway@127.0.0.1:"));
        assert!(ringing.contains("Record-Route: <sip:edge.example.com;lr>\r\n"));
        assert_eq!(ringing.lines().filter(|l| l.starts_with("Via:")).count(), 2);
        assert!(ringing.contains("CSeq: 10 INVITE\r\n"));
        assert!(ringing.ends_with("Content-Length: 0\r\n\r\n"));
        assert!(!ringing.contains("Content-Type"));
        assert_eq!(r.handoff.pending_count().await, 1);
    }

    /// The 480 the PBX gets for an INVITE whose push failed with `status`
    /// (or, with `None`, a device that has no push registration).
    async fn unavailable_after_push(status: Option<u16>) -> (String, Ringing) {
        let mut fcm = MockFcm::start().await;
        if let Some(status) = status {
            fcm.set_status(status);
        }
        let (handoff, reg, pbx, pbx_addr) = registration_pushing_to(&fcm).await;
        if status.is_none() {
            reg.write().await.device_id = "device-without-push".into();
        }
        let invite = incoming_invite("z9hG4bK-in1");
        SipProxyManager::handle_message(&reg, &invite, pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 100 Trying"));
        let resp = recv_text(&pbx).await;
        assert!(fcm.delivered.try_recv().is_err());
        assert_eq!(handoff.pending_count().await, 0, "the call is over");
        let r = Ringing {
            handoff,
            reg,
            pbx,
            pbx_addr,
            invite,
            token: String::new(),
            ringing: String::new(),
            fcm,
        };
        (resp, r)
    }

    #[tokio::test]
    async fn failed_push_answers_480_with_the_reason() {
        let (resp, r) = unavailable_after_push(Some(503)).await;
        assert!(
            resp.starts_with("SIP/2.0 480 Temporarily Unavailable\r\n"),
            "{resp}"
        );
        assert!(
            resp.contains("Reason: SIP;cause=480;text=\"Push rejected by provider\"\r\n"),
            "{resp}"
        );
        assert!(message::extract_to_tag(&resp).is_some());

        // Retransmitted until ACKed, and repeated for a retransmitted INVITE.
        assert_eq!(recv_text(&r.pbx).await, resp);
        SipProxyManager::handle_message(&r.reg, &r.invite, r.pbx_addr)
            .await
            .unwrap();
        assert_eq!(recv_text(&r.pbx).await, resp);
        SipProxyManager::handle_message(&r.reg, &ack_for(&resp, "z9hG4bK-in1"), r.pbx_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut buf = [0u8; 4096];
        while r.pbx.try_recv(&mut buf).is_ok() {}
        nothing_arrives(&r.pbx).await;
    }

    #[tokio::test]
    async fn device_without_push_answers_480() {
        let (resp, _r) = unavailable_after_push(None).await;
        assert!(
            resp.starts_with("SIP/2.0 480 Temporarily Unavailable\r\n"),
            "{resp}"
        );
        assert!(
            resp.contains("Reason: SIP;cause=480;text=\"No push device registered\"\r\n"),
            "{resp}"
        );
    }

    #[tokio::test]
    async fn a_quiet_device_gets_no_push_until_its_time_is_over() {
        let mut fcm = MockFcm::start().await;
        let (handoff, reg, pbx, pbx_addr) = registration_pushing_to(&fcm).await;
        let push = reg.read().await.push_manager.clone();
        let now = chrono::Utc::now().timestamp_millis();
        push.set_quiet("test-device", Some(now + 60_000)).await;
        let invite = incoming_invite("z9hG4bK-in1");
        SipProxyManager::handle_message(&reg, &invite, pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 100 Trying"));
        let resp = recv_text(&pbx).await;
        assert!(resp.starts_with("SIP/2.0 480 "), "{resp}");
        assert!(resp.contains("text=\"Do not disturb\""), "{resp}");
        assert!(fcm.delivered.try_recv().is_err(), "nothing was pushed");
        assert_eq!(handoff.pending_count().await, 0);
        SipProxyManager::handle_message(&reg, &ack_for(&resp, "z9hG4bK-in1"), pbx_addr)
            .await
            .unwrap();

        // Its time is over, with nobody telling the gateway.
        push.set_quiet("test-device", Some(now - 1)).await;
        let next = incoming_invite("z9hG4bK-in2").replace("in-1", "in-2");
        SipProxyManager::handle_message(&reg, &next, pbx_addr)
            .await
            .unwrap();
        assert!(fcm.delivered.recv().await.is_some(), "it rings again");
    }

    #[tokio::test]
    async fn retransmission_before_ringing_gets_100_and_no_second_push() {
        let mut fcm = MockFcm::start().await;
        fcm.set_latency(Duration::from_millis(300));
        let (handoff, reg, pbx, pbx_addr) = registration_pushing_to(&fcm).await;
        let invite = incoming_invite("z9hG4bK-in1");
        SipProxyManager::handle_message(&reg, &invite, pbx_addr)
            .await
            .unwrap();
        let trying = recv_text(&pbx).await;
        assert!(trying.starts_with("SIP/2.0 100 Trying"));

        // While the push is in flight, a retransmission gets the 100 again.
        SipProxyManager::handle_message(&reg, &invite, pbx_addr)
            .await
            .unwrap();
        assert_eq!(recv_text(&pbx).await, trying);
        assert_eq!(handoff.pending_count().await, 1);

        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 180 Ringing"));
        fcm.delivered.recv().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(fcm.delivered.try_recv().is_err(), "pushed twice");
    }

    #[tokio::test]
    async fn same_branch_from_another_source_is_not_a_retransmission() {
        let r = ringing().await;
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other_addr = other.local_addr().unwrap();
        r.reg.write().await.trust_peer(other_addr);
        SipProxyManager::handle_message(&r.reg, &r.invite, other_addr)
            .await
            .unwrap();
        let resp = recv_text(&other).await;
        assert!(resp.starts_with("SIP/2.0 482 "), "{resp}");
        assert_eq!(r.handoff.pending_count().await, 1);
    }

    #[tokio::test]
    async fn cancel_while_the_push_is_in_flight() {
        let mut fcm = MockFcm::start().await;
        fcm.set_latency(Duration::from_millis(300));
        let (handoff, reg, pbx, pbx_addr) = registration_pushing_to(&fcm).await;
        let invite = incoming_invite("z9hG4bK-in1");
        SipProxyManager::handle_message(&reg, &invite, pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 100 Trying"));

        // Answered at once, not after the push.
        let sent = std::time::Instant::now();
        SipProxyManager::handle_message(&reg, &cancel_of(&invite), pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 200 OK"));
        let terminated = recv_text(&pbx).await;
        assert!(terminated.starts_with("SIP/2.0 487 "), "{terminated}");
        assert!(sent.elapsed() < Duration::from_millis(200));
        assert_eq!(handoff.pending_count().await, 0);

        // The push lands afterwards: no 180 for the cancelled call.
        fcm.delivered.recv().await.unwrap();
        SipProxyManager::handle_message(&reg, &ack_for(&terminated, "z9hG4bK-in1"), pbx_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut buf = [0u8; 4096];
        while let Ok(n) = pbx.try_recv(&mut buf) {
            let msg = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(!msg.starts_with("SIP/2.0 180"), "{msg}");
        }
    }

    // ── Call-setup timeline ─────────────────────────────────────────────────

    /// How long the simulated provider takes to accept a push.
    const PUSH_LATENCY: Duration = Duration::from_millis(300);
    /// How long the simulated app takes from push delivery to fetching the
    /// offer and answering.
    const APP_WAKE: Duration = Duration::from_millis(1000);
    /// When the fake PBX retransmits the INVITE (RFC 3261 T1 is 500 ms; an
    /// earlier one keeps the test short and still lands mid-push).
    const RETRANSMIT_AT: Duration = Duration::from_millis(50);

    /// Milliseconds from INVITE to each response the PBX got.
    #[derive(Debug, Default)]
    struct Timeline {
        trying: Option<u128>,
        retransmission_answered: Option<u128>,
        ringing: Option<u128>,
        ok: Option<u128>,
        responses: Vec<String>,
    }

    /// Ring a registered device through the real receive loop: the PBX
    /// sends an INVITE (and a retransmission of it), the provider accepts
    /// the push after [`PUSH_LATENCY`], and the app answers [`APP_WAKE`]
    /// after delivery.
    async fn call_setup_timeline_run() -> Timeline {
        let mut fcm = MockFcm::start().await;
        fcm.set_latency(PUSH_LATENCY);
        let push = fcm.manager("dev1").await;
        let mgr = SipProxyManager::new();
        let handoff = Arc::new(HandoffManager::new());
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        mgr.register_device("dev1".into(), account(&pbx), push, handoff.clone())
            .await
            .unwrap();
        let (register, gw) = recv_from(&pbx).await;
        let ok = message::build_simple_response(&register, 200, "OK").unwrap();
        pbx.send_to(ok.as_bytes(), gw).await.unwrap();

        let app_handoff = handoff.clone();
        tokio::spawn(async move {
            let (token, _) = fcm.delivered.recv().await.unwrap();
            tokio::time::sleep(APP_WAKE).await;
            app_handoff.get_call_offer(&token).await.unwrap();
            app_handoff
                .accept_call(
                    &token,
                    "v=0\r\nc=IN IP4 10.1.1.1\r\nm=audio 5000 RTP/AVP 0\r\n".into(),
                )
                .await
                .unwrap();
        });

        let invite = incoming_invite("z9hG4bK-tl");
        let start = tokio::time::Instant::now();
        pbx.send_to(invite.as_bytes(), gw).await.unwrap();
        let mut retransmit = Box::pin(tokio::time::sleep(RETRANSMIT_AT));
        let mut retransmitted = false;
        let mut t = Timeline::default();
        let mut buf = vec![0u8; 65535];
        let deadline = start + Duration::from_secs(5);
        while t.ok.is_none() {
            tokio::select! {
                _ = &mut retransmit, if !retransmitted => {
                    retransmitted = true;
                    pbx.send_to(invite.as_bytes(), gw).await.unwrap();
                }
                r = tokio::time::timeout_at(deadline, pbx.recv(&mut buf)) => {
                    let len = r.expect("call never answered").unwrap();
                    let msg = String::from_utf8(buf[..len].to_vec()).unwrap();
                    let at = start.elapsed().as_millis();
                    let first = msg.lines().next().unwrap_or_default().to_string();
                    if first.starts_with("SIP/2.0 200") {
                        t.ok = Some(at);
                    } else if first.starts_with("SIP/2.0 180") {
                        t.ringing = t.ringing.or(Some(at));
                    } else if t.trying.is_none() {
                        t.trying = Some(at);
                    } else if retransmitted && t.retransmission_answered.is_none() {
                        t.retransmission_answered = Some(at);
                    }
                    t.responses.push(msg);
                }
            }
        }
        t
    }

    /// The PBX hears 100 at once and 180 as soon as the provider accepts
    /// the push, not when the app answers; the receive loop answers the
    /// retransmission while the push is still in flight. Run with
    /// `--nocapture` to see the timings.
    #[tokio::test]
    async fn call_setup_timeline() {
        let t = call_setup_timeline_run().await;
        println!(
            "call setup (push {PUSH_LATENCY:?}, app wake {APP_WAKE:?}): 100 Trying at {:?} ms, \
             retransmission answered at {:?} ms (sent at {RETRANSMIT_AT:?}), \
             180 Ringing at {:?} ms, 200 OK at {:?} ms",
            t.trying, t.retransmission_answered, t.ringing, t.ok
        );
        let push = PUSH_LATENCY.as_millis();
        let wake = APP_WAKE.as_millis();
        assert!(t.trying.unwrap() < 50, "{t:?}");
        let retransmission = t.retransmission_answered.expect("retransmission answered");
        assert!(
            retransmission < RETRANSMIT_AT.as_millis() + 50,
            "the receive loop waited for the push: {t:?}"
        );
        let ringing = t.ringing.expect("180 Ringing");
        assert!(
            ringing >= push && ringing < push + 150,
            "180 should follow the push: {t:?}"
        );
        let ok = t.ok.unwrap();
        assert!(ok >= push + wake && ok < push + wake + 300, "{t:?}");

        // One To tag across the 180 and the 200.
        let tags: Vec<_> = t
            .responses
            .iter()
            .filter(|m| !m.starts_with("SIP/2.0 100"))
            .map(|m| message::extract_to_tag(m))
            .collect();
        assert!(tags.len() >= 2 && tags.iter().all(|tag| tag.is_some() && *tag == tags[0]));
    }

    const ORIGINATE_ID: &str = "0b9f3a52-6c1e-4d57-8f0a-3f6f1c2d9e41";

    fn originate_header(to: &str) -> String {
        format!("Subject: Click to call\r\nX-Aria-Originate: {ORIGINATE_ID};to={to}\r\n")
    }

    /// An answered originate call: the gateway's 200 and the 200's dialog.
    async fn answered_originate(to: &str) -> (Ringing, String) {
        let r = ringing_with(&originate_header(to)).await;
        r.handoff
            .accept_call(
                &r.token,
                "v=0\r\nc=IN IP4 10.1.1.1\r\nm=audio 5000 RTP/AVP 0\r\n".into(),
            )
            .await
            .unwrap();
        let ok = recv_text(&r.pbx).await;
        assert!(ok.starts_with("SIP/2.0 200 OK\r\n"), "{ok}");
        SipProxyManager::handle_message(&r.reg, &ack_for(&ok, "z9hG4bK-ack"), r.pbx_addr)
            .await
            .unwrap();
        (r, ok)
    }

    /// The PBX's REFER in the dialog of `ok`.
    fn originate_refer(ok: &str, cseq: u32, refer_to: &str) -> String {
        let h = |n: &str| message::extract_header(ok, n).unwrap();
        format!(
            "REFER sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-refer{cseq}\r\n\
             From: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {cseq} REFER\r\n\
             Refer-To: <sip:{refer_to}@pbx.example.com>\r\n\
             Referred-By: <sip:1001@pbx.example.com>\r\nContent-Length: 0\r\n\r\n",
            h("From"),
            h("To"),
            h("Call-ID"),
        )
    }

    async fn status_json(r: &Ringing) -> String {
        serde_json::to_string(&r.handoff.get_call_status(&r.token).await).unwrap()
    }

    #[tokio::test]
    async fn the_offer_of_a_marked_invite_carries_the_originate_marker() {
        let r = ringing_with(&originate_header("+15551234567")).await;
        let offer =
            serde_json::to_value(r.handoff.get_call_offer(&r.token).await.unwrap()).unwrap();
        assert_eq!(
            offer["x_aria_originate"],
            serde_json::json!({"id": ORIGINATE_ID, "to": "+15551234567"})
        );
        assert_eq!(offer["caller_uri"], "2000@pbx.example.com");
    }

    #[tokio::test]
    async fn a_malformed_marker_is_an_ordinary_call() {
        for bad in [
            format!("X-Aria-Originate: {ORIGINATE_ID};to=12x\r\n"),
            format!("X-Aria-Originate: {ORIGINATE_ID};to={}\r\n", "1".repeat(33)),
            "X-Aria-Originate: garbage\r\n".to_string(),
            format!("X-Aria-Originate: {ORIGINATE_ID};to=1\r\nX-Aria-Originate: {ORIGINATE_ID};to=2\r\n"),
        ] {
            let r = ringing_with(&bad).await;
            let offer =
                serde_json::to_value(r.handoff.get_call_offer(&r.token).await.unwrap()).unwrap();
            assert!(offer.get("x_aria_originate").is_none(), "{bad}");
            assert_eq!(offer["caller_uri"], "2000@pbx.example.com", "still offered");
        }
    }

    #[tokio::test]
    async fn a_marked_invite_from_an_untrusted_source_is_dropped() {
        let mut fcm = MockFcm::start().await;
        let (handoff, reg, pbx, _pbx_addr) = registration_pushing_to(&fcm).await;
        let foreign: SocketAddr = "192.0.2.66:5060".parse().unwrap();
        let invite = incoming_invite_with("z9hG4bK-in1", &originate_header("1002"));
        SipProxyManager::handle_message(&reg, &invite, foreign)
            .await
            .unwrap();
        nothing_arrives(&pbx).await;
        assert_eq!(handoff.pending_count().await, 0, "no call may be offered");
        assert!(fcm.delivered.try_recv().is_err(), "no push may be sent");
    }

    #[tokio::test]
    async fn the_pbx_refer_of_a_marked_dialog_is_accepted_and_reported() {
        let (r, ok) = answered_originate("+15551234567").await;
        assert_eq!(status_json(&r).await, r#"{"status":"active"}"#);

        let refer = originate_refer(&ok, 3, "+15551234567");
        SipProxyManager::handle_message(&r.reg, &refer, r.pbx_addr)
            .await
            .unwrap();
        let accepted = recv_text(&r.pbx).await;
        assert!(
            accepted.starts_with("SIP/2.0 202 Accepted\r\n"),
            "{accepted}"
        );
        assert_eq!(
            message::extract_header(&accepted, "CSeq").unwrap(),
            "3 REFER"
        );

        // RFC 3515: a NOTIFY with 100 Trying, then the final one, on the
        // dialog, tied to the REFER by its CSeq.
        let first = recv_text(&r.pbx).await;
        let last = recv_text(&r.pbx).await;
        for (notify, status, state) in [
            (&first, "SIP/2.0 100 Trying\r\n", "active;expires=60"),
            (&last, "SIP/2.0 200 OK\r\n", "terminated;reason=noresource"),
        ] {
            assert!(notify.starts_with("NOTIFY "), "{notify}");
            assert_eq!(
                message::extract_header(notify, "Event").unwrap(),
                "refer;id=3"
            );
            assert_eq!(
                message::extract_header(notify, "Subscription-State").unwrap(),
                state
            );
            assert_eq!(
                message::extract_header(notify, "Content-Type").unwrap(),
                "message/sipfrag;version=2.0"
            );
            assert!(notify.ends_with(&format!("\r\n\r\n{status}")), "{notify}");
            assert_eq!(
                message::extract_header(notify, "Call-ID"),
                message::extract_header(&ok, "Call-ID")
            );
            // The gateway is the UAS of the INVITE: its tag is in From.
            assert_eq!(
                message::extract_header(notify, "From"),
                message::extract_header(&ok, "To")
            );
        }
        let cseq = |m: &str| -> u32 {
            message::extract_header(m, "CSeq")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .parse()
                .unwrap()
        };
        assert_eq!(cseq(&last), cseq(&first) + 1);

        // The app learns what to dial, in /status.
        let want = format!(
            r#"{{"status":"active","originate_refer":{{"id":"{ORIGINATE_ID}","to":"+15551234567"}}}}"#
        );
        assert_eq!(status_json(&r).await, want);

        // The PBX's BYE ends the call; the app still finds the instruction.
        let bye = bye("in-1").replace("gwtag", &message::extract_to_tag(&ok).unwrap());
        SipProxyManager::handle_message(&r.reg, &bye, r.pbx_addr)
            .await
            .unwrap();
        let ended = status_json(&r).await;
        assert!(ended.contains(r#""status":"ended""#), "{ended}");
        assert!(
            ended.contains(&format!(
                r#""originate_refer":{{"id":"{ORIGINATE_ID}","to":"+15551234567"}}"#
            )),
            "{ended}"
        );
    }

    #[tokio::test]
    async fn a_retransmitted_originate_refer_is_answered_again_not_notified_again() {
        let (r, ok) = answered_originate("1002").await;
        let refer = originate_refer(&ok, 3, "1002");
        SipProxyManager::handle_message(&r.reg, &refer, r.pbx_addr)
            .await
            .unwrap();
        for _ in 0..3 {
            recv_text(&r.pbx).await; // 202 and both NOTIFYs
        }
        SipProxyManager::handle_message(&r.reg, &refer, r.pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&r.pbx).await.starts_with("SIP/2.0 202"));
        nothing_arrives(&r.pbx).await;
    }

    #[tokio::test]
    async fn a_refer_to_another_target_is_not_accepted() {
        let (r, ok) = answered_originate("1002").await;
        for (cseq, target) in [(3, "1003"), (4, "+1002"), (5, "10022"), (6, "911")] {
            let refer = originate_refer(&ok, cseq, target);
            SipProxyManager::handle_message(&r.reg, &refer, r.pbx_addr)
                .await
                .unwrap();
        }
        nothing_arrives(&r.pbx).await;
        assert_eq!(status_json(&r).await, r#"{"status":"active"}"#);
        // The right one still works afterwards.
        SipProxyManager::handle_message(&r.reg, &originate_refer(&ok, 7, "1002"), r.pbx_addr)
            .await
            .unwrap();
        assert!(recv_text(&r.pbx).await.starts_with("SIP/2.0 202"));
    }

    #[tokio::test]
    async fn a_refer_on_an_unmarked_dialog_is_not_accepted() {
        let r = ringing().await;
        r.handoff
            .accept_call(
                &r.token,
                "v=0\r\nc=IN IP4 10.1.1.1\r\nm=audio 5000 RTP/AVP 0\r\n".into(),
            )
            .await
            .unwrap();
        let ok = recv_text(&r.pbx).await;
        SipProxyManager::handle_message(&r.reg, &ack_for(&ok, "z9hG4bK-ack"), r.pbx_addr)
            .await
            .unwrap();
        SipProxyManager::handle_message(&r.reg, &originate_refer(&ok, 3, "1002"), r.pbx_addr)
            .await
            .unwrap();
        nothing_arrives(&r.pbx).await;
        assert_eq!(status_json(&r).await, r#"{"status":"active"}"#);
    }

    #[tokio::test]
    async fn a_refer_that_is_out_of_dialog_or_from_a_stranger_is_not_accepted() {
        let (r, ok) = answered_originate("1002").await;
        // Wrong To tag: not this dialog.
        let stray = originate_refer(&ok, 3, "1002").replace("tag=gwtag", "tag=other");
        let stray = stray.replace(
            &format!("tag={}", message::extract_to_tag(&ok).unwrap()),
            "tag=other",
        );
        SipProxyManager::handle_message(&r.reg, &stray, r.pbx_addr)
            .await
            .unwrap();
        // Right dialog, wrong source address: dropped before any handling.
        let foreign: SocketAddr = "192.0.2.66:5060".parse().unwrap();
        SipProxyManager::handle_message(&r.reg, &originate_refer(&ok, 4, "1002"), foreign)
            .await
            .unwrap();
        nothing_arrives(&r.pbx).await;
        assert_eq!(status_json(&r).await, r#"{"status":"active"}"#);
    }

    #[tokio::test]
    async fn without_the_originate_flag_a_marked_invite_is_an_ordinary_call() {
        let mut fcm = MockFcm::start().await;
        let (handoff, reg, pbx, pbx_addr) = registration_pushing_to(&fcm).await;
        reg.write().await.set_originate(false);
        let invite = incoming_invite_with("z9hG4bK-in1", &originate_header("1002"));
        SipProxyManager::handle_message(&reg, &invite, pbx_addr)
            .await
            .unwrap();
        recv_text(&pbx).await; // 100
        recv_text(&pbx).await; // 180
        let token = handoff.pending_token("in-1").await.unwrap();
        assert_eq!(fcm.delivered.recv().await.unwrap().0, token);
        let offer = serde_json::to_value(handoff.get_call_offer(&token).await.unwrap()).unwrap();
        assert!(offer.get("x_aria_originate").is_none());

        // Answered, its REFER is ignored like any other.
        handoff
            .accept_call(
                &token,
                "v=0\r\nc=IN IP4 10.1.1.1\r\nm=audio 5000 RTP/AVP 0\r\n".into(),
            )
            .await
            .unwrap();
        let ok = recv_text(&pbx).await;
        SipProxyManager::handle_message(&reg, &ack_for(&ok, "z9hG4bK-ack"), pbx_addr)
            .await
            .unwrap();
        SipProxyManager::handle_message(&reg, &originate_refer(&ok, 3, "1002"), pbx_addr)
            .await
            .unwrap();
        nothing_arrives(&pbx).await;
        let status = serde_json::to_string(&handoff.get_call_status(&token).await).unwrap();
        assert_eq!(status, r#"{"status":"active"}"#);
    }

    #[test]
    fn the_push_extras_drop_the_marker_unless_allowed() {
        let raw = format!("INVITE sip:a@b SIP/2.0\r\n{}\r\n", originate_header("1002"));
        assert!(IncomingCallExtras::from_invite(&raw)
            .allowing_originate(true)
            .originate
            .is_some());
        assert!(IncomingCallExtras::from_invite(&raw)
            .allowing_originate(false)
            .originate
            .is_none());
    }

    #[tokio::test]
    async fn a_second_refer_after_acceptance_gets_no_answer_and_changes_nothing() {
        let (r, ok) = answered_originate("1002").await;
        SipProxyManager::handle_message(&r.reg, &originate_refer(&ok, 3, "1002"), r.pbx_addr)
            .await
            .unwrap();
        for _ in 0..3 {
            recv_text(&r.pbx).await;
        }
        let before = status_json(&r).await;
        SipProxyManager::handle_message(&r.reg, &originate_refer(&ok, 4, "1002"), r.pbx_addr)
            .await
            .unwrap();
        nothing_arrives(&r.pbx).await;
        assert_eq!(status_json(&r).await, before);
    }

    #[tokio::test]
    async fn a_refer_after_the_bye_gets_no_answer() {
        let (r, ok) = answered_originate("1002").await;
        let bye = bye("in-1").replace("gwtag", &message::extract_to_tag(&ok).unwrap());
        SipProxyManager::handle_message(&r.reg, &bye, r.pbx_addr)
            .await
            .unwrap();
        // The 200 to the BYE is on its way to the socket: wait for it, so that
        // what `nothing_arrives` watches for can only be an answer to the REFER.
        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), r.pbx.recv(&mut buf))
            .await
            .expect("the BYE is answered")
            .unwrap();
        let answer = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(answer.starts_with("SIP/2.0 200"), "{answer}");
        assert!(answer.contains("BYE"), "{answer}");
        while r.pbx.try_recv(&mut buf).is_ok() {}
        SipProxyManager::handle_message(&r.reg, &originate_refer(&ok, 3, "1002"), r.pbx_addr)
            .await
            .unwrap();
        nothing_arrives(&r.pbx).await;
        let ended = status_json(&r).await;
        assert!(!ended.contains("originate_refer"), "{ended}");
    }
}
