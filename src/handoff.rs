//! Call handoff protocol.
//!
//! When an INVITE arrives at the gateway, we hold it pending while sending
//! a push notification. The mobile app wakes up, connects to the gateway,
//! and provides an SDP answer. The gateway rewrites SDP to insert its own
//! RTP relay addresses and forwards the 200 OK to the PBX.
//!
//! After acceptance, the call becomes "active" — the gateway tracks it so it
//! can forward BYE in both directions, handle ACK, and stop the RTP relay.
//!
//! Active calls can also be blind-transferred: the gateway sends a REFER on
//! the PBX dialog and, once the PBX reports (via NOTIFY) that the transfer
//! target answered, ends its own leg with a BYE.
//!
//! An attended transfer joins two of the phone's calls, each either placed
//! or received: the REFER goes on the transferred call's dialog with a
//! `Replaces` naming the consultation dialog, and on success both of the
//! gateway's legs end as transferred.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{oneshot, RwLock};

use crate::call_store::{CallStore, OwedBye, SavedCall, SavedEnded, ENDED_RETENTION_SECS};

use crate::push::IncomingCallExtras;
use crate::sip::digest::{challenge_is_stale, DigestAuth, MAX_STALE_RETRIES};
use crate::sip::message;
use crate::sip::rtp_relay::RtpRelay;
use crate::sip::transaction::{self, ServerTransactions};

/// Who a call belongs to, for authorizing app requests on its token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CallOwner {
    /// An incoming call delivered to this registered device (owned by the
    /// device's user).
    Device(String),
    /// An outgoing call placed by this authenticated user.
    User(String),
}

impl std::fmt::Display for CallOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Device(id) => write!(f, "device {id}"),
            Self::User(id) => write!(f, "user {id}"),
        }
    }
}

/// A pending call waiting for the mobile app to respond.
struct PendingCall {
    device_id: String,
    call_id: String,
    /// The raw INVITE request from the PBX.
    invite_raw: String,
    /// Where to send the response (PBX address).
    pbx_addr: SocketAddr,
    /// The proxy registration's socket for sending responses.
    proxy_reg: Arc<RwLock<super::sip::proxy::ProxyRegistration>>,
    /// Pre-allocated RTP relay for this call (allocated when INVITE arrives).
    rtp_relay: Option<Arc<RtpRelay>>,
    /// The socket the INVITE arrived on (and its responses leave from).
    socket: Arc<crate::sip::transport::SipSocket>,
    /// Our To tag for every response to this INVITE.
    local_tag: String,
    /// Top Via branch of the INVITE (identifies its transaction).
    invite_branch: String,
    /// The latest provisional response sent (100 Trying, then 180 Ringing
    /// once the push is out); a retransmitted INVITE gets it again.
    last_provisional: String,
    /// The gateway's local IP for SDP rewriting.
    local_ip: String,
    /// The phone-side RTP relay port.
    phone_rtp_port: u16,
    /// The PBX-side RTP relay port.
    pbx_rtp_port: u16,
}

impl PendingCall {
    /// Answer the INVITE with 480 Temporarily Unavailable, our To tag and
    /// `Reason: SIP;cause=480;text="<reason>"` (RFC 3326).
    fn send_unavailable(&self, uas: &Arc<ServerTransactions>, reason: &str) {
        let header = format!(
            "Reason: SIP;cause=480;text=\"{}\"\r\n",
            reason.replace(['"', '\\', '\r', '\n'], "")
        );
        if let Some(resp) = message::build_response(
            &self.invite_raw,
            480,
            "Temporarily Unavailable",
            Some(&self.local_tag),
            false,
            &header,
            None,
        ) {
            uas.send_final(&self.socket, self.pbx_addr, &self.invite_raw, resp);
        }
    }
}

/// The Contact the gateway puts in its responses on a registration bound
/// to `local_addr`.
fn gateway_contact(local_addr: SocketAddr) -> String {
    format!("sip:aria-gateway@{}:{}", local_addr.ip(), local_addr.port())
}

/// What the app can learn about a transfer after the PBX accepted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum TransferProgress {
    /// No transfer accepted yet on this call.
    #[default]
    None,
    /// The PBX accepted the REFER; the outcome is not known yet.
    Pending,
    /// The transfer failed with this SIP status (408 if it never reported).
    Failed(u16),
}

/// How a call takes part in an attended transfer (both values are SIP
/// Call-IDs of active calls).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum TransferLink {
    /// The REFER went on this call with a `Replaces` naming this
    /// consultation call.
    Replaces(String),
    /// This is the consultation call replaced into this transferred call;
    /// it carries no REFER of its own and mirrors that call's outcome.
    ReplacedInto(String),
}

/// Transfer bookkeeping for one active call.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct TransferTrack {
    /// Bumped per accepted REFER so a stale watchdog can't touch a newer one.
    generation: u64,
    progress: TransferProgress,
    /// Whether any refer NOTIFY arrived for the current generation.
    notified: bool,
    /// The other call of the latest attended transfer, if it was one.
    link: Option<TransferLink>,
}

/// An active call (post-200 OK) tracked for mid-dialog request forwarding.
pub struct ActiveCall {
    /// The device (incoming) or user (outgoing) the call belongs to.
    pub owner: CallOwner,
    /// The app's handle for this call.
    token: String,
    created_at: chrono::DateTime<chrono::Utc>,
    /// The name the PBX's certificate was checked against (TLS).
    tls_name: Option<String>,
    /// The SIP account and local address, as saved for a restart.
    sip_username: String,
    sip_domain: String,
    local_addr: SocketAddr,
    pub pbx_addr: SocketAddr,
    pub proxy_reg: Arc<RwLock<super::sip::proxy::ProxyRegistration>>,
    /// The socket that owns this dialog; in-dialog requests are only
    /// accepted when they arrive on it.
    socket: Arc<crate::sip::transport::SipSocket>,
    /// Dialog identifiers and routing used for in-dialog requests (BYE, REFER).
    pub dialog: Dialog,
    /// Last CSeq number the gateway used for a request on this dialog.
    local_cseq: AtomicU32,
    /// Set while a REFER is outstanding or after the PBX accepted one, so a
    /// later NOTIFY/BYE is attributed to the transfer.
    transfer_pending: Arc<AtomicBool>,
    /// RTP relay for this call — stopped and dropped when the call ends.
    pub rtp_relay: Option<Arc<RtpRelay>>,
    /// Outcome of the latest accepted transfer, for `/status`.
    transfer: std::sync::Mutex<TransferTrack>,
    /// Our session description (sent again on a session-refresh re-INVITE).
    local_sdp: String,
    /// Our Contact URI on this dialog.
    contact: String,
    /// The PBX's `X-Aria-Originate` marker on the INVITE that started this
    /// dialog; only a dialog with one may be REFERred by the PBX.
    originate: Option<message::Originate>,
    /// Set once the PBX's REFER for that marker was accepted: the app is to
    /// place the call (`originate_refer` in `/status`).
    originate_refer: std::sync::Mutex<Option<message::Originate>>,
    /// Branch of the INVITE that created the dialog, for an incoming call.
    invite_branch: Option<String>,
    /// While a 2xx to an INVITE is being retransmitted: its CSeq number and
    /// the signal that stops it when the ACK arrives.
    ack_wait: std::sync::Mutex<Option<(u32, oneshot::Sender<()>)>>,
    /// The latest 2xx we sent to an INVITE on this dialog and its CSeq.
    last_2xx: std::sync::Mutex<Option<(u32, String)>>,
    /// Media updates for this call: whether a re-INVITE of ours is being
    /// run and the newest update waiting for it.
    media_queue: std::sync::Mutex<MediaQueue>,
    /// See [`SavedCall::offered_sdp`].
    offered_sdp: std::sync::Mutex<Option<String>>,
    /// A restored stream call of this device: the PBX may also send its
    /// requests on the device's registration.
    follows_registration: Option<String>,
    /// The ACK of our latest answered re-INVITE and its CSeq, re-sent if
    /// the PBX repeats its 2xx (our ACK was lost).
    reinvite_ack: std::sync::Mutex<Option<(u32, String)>>,
    /// Dropped together with the call, which wakes the receiver returned by
    /// [`HandoffManager::register_active_call`] however the call ended.
    _ended: Option<oneshot::Sender<()>>,
}

impl ActiveCall {
    fn new(
        identity: CallIdentity,
        pbx_addr: SocketAddr,
        proxy_reg: Arc<RwLock<super::sip::proxy::ProxyRegistration>>,
        socket: Arc<crate::sip::transport::SipSocket>,
        dialog: Dialog,
        initial_cseq: u32,
        rtp_relay: Option<Arc<RtpRelay>>,
    ) -> Self {
        Self {
            tls_name: socket.flow().and_then(|f| f.name_of(pbx_addr)),
            owner: identity.owner,
            token: identity.token,
            created_at: chrono::Utc::now(),
            sip_username: identity.sip_username,
            sip_domain: identity.sip_domain,
            local_addr: identity.local_addr,
            pbx_addr,
            proxy_reg,
            socket,
            dialog,
            local_cseq: AtomicU32::new(initial_cseq),
            transfer_pending: Arc::new(AtomicBool::new(false)),
            rtp_relay,
            transfer: std::sync::Mutex::new(TransferTrack::default()),
            local_sdp: String::new(),
            contact: String::new(),
            originate: None,
            originate_refer: std::sync::Mutex::new(None),
            invite_branch: None,
            ack_wait: std::sync::Mutex::new(None),
            last_2xx: std::sync::Mutex::new(None),
            media_queue: std::sync::Mutex::new(MediaQueue::default()),
            offered_sdp: Default::default(),
            follows_registration: None,
            reinvite_ack: std::sync::Mutex::new(None),
            _ended: None,
        }
    }

    /// Whether `request` from the PBX belongs to this call's dialog: same
    /// Call-ID, the PBX's tag in From and ours in To (RFC 3261 §12.2.2). The
    /// socket it arrived on is checked by [`HandoffManager::owns`].
    fn in_dialog(&self, request: &str) -> bool {
        message::extract_header(request, "Call-ID").as_deref() == Some(self.dialog.call_id.as_str())
            && message::extract_header(request, "From")
                .and_then(|v| message::header_param(&v, "tag"))
                == message::header_param(&self.dialog.remote, "tag")
            && message::extract_to_tag(request) == message::header_param(&self.dialog.local, "tag")
    }

    /// What a restart needs to carry on this dialog.
    fn offered_sdp(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.offered_sdp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn saved(&self) -> SavedCall {
        SavedCall {
            token: self.token.clone(),
            call_id: self.dialog.call_id.clone(),
            owner: self.owner.clone(),
            created_at: self.created_at,
            sip_username: self.sip_username.clone(),
            sip_domain: self.sip_domain.clone(),
            transport: self.socket.transport().param().to_string(),
            local_addr: self.local_addr,
            pbx_addr: self.pbx_addr,
            dialog: self.dialog.clone(),
            local_cseq: self.local_cseq.load(Ordering::SeqCst),
            local_sdp: self.local_sdp.clone(),
            offered_sdp: self.offered_sdp().clone(),
            contact: self.contact.clone(),
            originate: self.originate.clone(),
            originate_refer: self.originate_refer().clone(),
            invite_branch: self.invite_branch.clone(),
            awaiting_ack: self.ack_wait().as_ref().map(|(cseq, _)| *cseq),
            last_2xx: self.last_2xx().clone(),
            reinvite_ack: self.reinvite_ack().clone(),
            transfer_pending: self.transfer_pending.load(Ordering::SeqCst),
            transfer: self.transfer_track().clone(),
            relayed: self.rtp_relay.is_some(),
            owed_bye: None,
            tls_name: self.tls_name.clone(),
        }
    }

    fn reinvite_ack(&self) -> std::sync::MutexGuard<'_, Option<(u32, String)>> {
        self.reinvite_ack
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn ack_wait(&self) -> std::sync::MutexGuard<'_, Option<(u32, oneshot::Sender<()>)>> {
        self.ack_wait
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn last_2xx(&self) -> std::sync::MutexGuard<'_, Option<(u32, String)>> {
        self.last_2xx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn originate_refer(&self) -> std::sync::MutexGuard<'_, Option<message::Originate>> {
        self.originate_refer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn transfer_track(&self) -> std::sync::MutexGuard<'_, TransferTrack> {
        self.transfer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The transfer state the app sees.
    pub fn transfer_progress(&self) -> TransferProgress {
        self.transfer_track().progress
    }

    /// Mark the transfer failed with `code` and release the call for
    /// another transfer attempt.
    fn fail_transfer(&self, code: u16) {
        self.transfer_track().progress = TransferProgress::Failed(code);
        self.transfer_pending.store(false, Ordering::SeqCst);
    }

    /// Allocate the CSeq number for the next request the gateway sends.
    fn next_cseq(&self) -> u32 {
        self.local_cseq.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// The consultation call this call is being attended-transferred with,
    /// if its transfer is still pending and it links back to this call.
    fn pending_consult<'a>(
        &self,
        calls: &'a HashMap<String, ActiveCall>,
    ) -> Option<&'a ActiveCall> {
        let Some(TransferLink::Replaces(consult_id)) = self.transfer_track().link.clone() else {
            return None;
        };
        calls.get(&consult_id).filter(|c| {
            c.transfer_pending.load(Ordering::SeqCst)
                && c.transfer_track().link
                    == Some(TransferLink::ReplacedInto(self.dialog.call_id.clone()))
        })
    }
}

/// Who a new call is, and the account and address it is saved with.
struct CallIdentity {
    owner: CallOwner,
    token: String,
    sip_username: String,
    sip_domain: String,
    local_addr: SocketAddr,
}

impl CallIdentity {
    fn new(owner: CallOwner, token: &str, reg: &crate::sip::proxy::ProxyRegistration) -> Self {
        Self {
            owner,
            token: token.to_string(),
            sip_username: reg.sip_username().to_string(),
            sip_domain: reg.sip_domain().to_string(),
            local_addr: reg.local_addr,
        }
    }
}

/// Added to a restored call's CSeq, so it never goes backwards even when the
/// last writes before the restart were lost.
pub const RESTORE_CSEQ_JUMP: u32 = 100;
/// How long a media update waits for its offer to be written.
const OFFER_WRITE_WAIT: Duration = Duration::from_millis(250);

/// How often a restored call the PBX cannot reach is checked again.
const RECHECK_INTERVAL: Duration = Duration::from_secs(90);

/// A dialog changing form at the PBX (a transfer, a page, click-to-call) can
/// for a moment be in none of its tables: a call is over only when the check is
/// disowned twice, this far apart.
const CONFIRM_DELAY: Duration = Duration::from_secs(5);

/// The state of one SIP dialog between the gateway and the PBX, from the
/// gateway's point of view (RFC 3261 §12).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Dialog {
    pub call_id: String,
    /// Our end of the dialog — sent as `From` (carries the gateway's tag).
    pub local: String,
    /// The PBX's end of the dialog — sent as `To` (carries the PBX's tag).
    pub remote: String,
    /// Request-URI for in-dialog requests (the PBX's Contact).
    pub remote_target: String,
    /// `Route` header values, in the order they must be sent.
    pub route_set: Vec<String>,
}

impl Dialog {
    /// Dialog for a call the PBX sent to the gateway: we are the UAS.
    ///
    /// `ok_response` is the 200 OK the gateway sent, whose `To` carries the
    /// tag the gateway chose.
    pub fn from_uas(invite: &str, ok_response: &str, pbx_addr: SocketAddr) -> Self {
        let header = |msg: &str, name: &str| message::extract_header(msg, name).unwrap_or_default();
        Self {
            call_id: header(invite, "Call-ID"),
            local: message::extract_header(ok_response, "To")
                .unwrap_or_else(|| header(invite, "To")),
            remote: header(invite, "From"),
            remote_target: contact_uri(invite)
                .unwrap_or_else(|| format!("sip:unknown@{}", pbx_addr.ip())),
            route_set: split_header_values(&message::extract_all_headers(invite, "Record-Route")),
        }
    }

    /// Dialog for a call the gateway originated: we are the UAC, and
    /// `ok_response` is the PBX's 200 OK to our INVITE.
    pub fn from_uac(ok_response: &str, pbx_addr: SocketAddr) -> Self {
        let header = |name: &str| message::extract_header(ok_response, name).unwrap_or_default();
        let mut route_set =
            split_header_values(&message::extract_all_headers(ok_response, "Record-Route"));
        route_set.reverse();
        Self {
            call_id: header("Call-ID"),
            local: header("From"),
            remote: header("To"),
            remote_target: contact_uri(ok_response)
                .unwrap_or_else(|| format!("sip:unknown@{}", pbx_addr.ip())),
            route_set,
        }
    }

    /// The URI inside the local party's header (used for `Referred-By`).
    fn local_uri(&self) -> String {
        name_addr_uri(&self.local)
    }
}

/// The number in a message's CSeq header.
fn cseq_number(msg: &str) -> Option<u32> {
    message::extract_header(msg, "CSeq")?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Whether two handles name the same socket.
fn c_matches(
    a: &Arc<crate::sip::transport::SipSocket>,
    b: &Arc<crate::sip::transport::SipSocket>,
) -> bool {
    Arc::ptr_eq(a, b)
}

/// Fire-and-forget UDP send from synchronous context (a lock is held).
fn try_send(
    socket: &Arc<crate::sip::transport::SipSocket>,
    msg: &str,
    dest: SocketAddr,
) -> std::io::Result<usize> {
    socket.try_send_to(msg.as_bytes(), dest)
}

/// Extract the URI from the `Contact` header of a message.
fn contact_uri(msg: &str) -> Option<String> {
    let value = message::extract_header(msg, "Contact")?;
    let uri = name_addr_uri(&value);
    (!uri.is_empty()).then_some(uri)
}

/// Extract the URI from a name-addr (`"Name" <sip:..>;tag=x`) or addr-spec
/// (`sip:..;tag=x`) header value.
fn name_addr_uri(value: &str) -> String {
    if let (Some(start), Some(end)) = (value.find('<'), value.find('>')) {
        if start < end {
            return value[start + 1..end].trim().to_string();
        }
    }
    value
        .split([';', ','])
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Split comma-separated header values (e.g. several routes on one
/// `Record-Route` line), ignoring commas inside `<...>` or quotes.
fn split_header_values(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for line in lines {
        let mut depth = 0u32;
        let mut quoted = false;
        let mut current = String::new();
        for c in line.chars() {
            match c {
                '"' => quoted = !quoted,
                '<' if !quoted => depth += 1,
                '>' if !quoted => depth = depth.saturating_sub(1),
                ',' if !quoted && depth == 0 => {
                    let v = current.trim();
                    if !v.is_empty() {
                        out.push(v.to_string());
                    }
                    current.clear();
                    continue;
                }
                _ => {}
            }
            current.push(c);
        }
        let v = current.trim();
        if !v.is_empty() {
            out.push(v.to_string());
        }
    }
    out
}

/// Build an in-dialog request from the gateway to the PBX.
///
/// `extra_headers` must already be CRLF-terminated header lines.
pub fn build_in_dialog_request(
    method: &str,
    dialog: &Dialog,
    cseq: u32,
    local_addr: SocketAddr,
    branch: &str,
    extra_headers: &str,
) -> String {
    build_in_dialog_request_with_body(method, dialog, cseq, local_addr, branch, extra_headers, "")
}

/// [`build_in_dialog_request`] with a body; `extra_headers` then carries its
/// `Content-Type`.
pub fn build_in_dialog_request_with_body(
    method: &str,
    dialog: &Dialog,
    cseq: u32,
    local_addr: SocketAddr,
    branch: &str,
    extra_headers: &str,
    body: &str,
) -> String {
    let mut msg = format!(
        "{method} {target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {local_ip}:{local_port};branch={branch};rport\r\n\
         Max-Forwards: 70\r\n",
        target = dialog.remote_target,
        local_ip = local_addr.ip(),
        local_port = local_addr.port(),
    );
    for route in &dialog.route_set {
        msg.push_str(&format!("Route: {route}\r\n"));
    }
    msg.push_str(&format!(
        "From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {cid}\r\n\
         CSeq: {cseq} {method}\r\n",
        from = dialog.local,
        to = dialog.remote,
        cid = dialog.call_id,
    ));
    msg.push_str(extra_headers);
    msg.push_str(&format!(
        "User-Agent: Aria-Gateway/0.1.0\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    msg
}

/// A `refer` NOTIFY (RFC 3515 §2.4.4) on `dialog` reporting `sipfrag_status`
/// of the referred action. The subscription `terminated` with the final one.
fn build_refer_notify(
    dialog: &Dialog,
    cseq: u32,
    local_addr: SocketAddr,
    refer_cseq: u32,
    sipfrag_status: (u16, &str),
    contact: &str,
) -> String {
    let (code, reason) = sipfrag_status;
    let state = if code >= 200 {
        "terminated;reason=noresource"
    } else {
        "active;expires=60"
    };
    let extra = format!(
        "Contact: <{contact}>\r\n\
         Event: refer;id={refer_cseq}\r\n\
         Subscription-State: {state}\r\n\
         Content-Type: message/sipfrag;version=2.0\r\n"
    );
    build_in_dialog_request_with_body(
        "NOTIFY",
        dialog,
        cseq,
        local_addr,
        &message::generate_branch(),
        &extra,
        &format!("SIP/2.0 {code} {reason}\r\n"),
    )
}

/// Build a blind-transfer REFER (RFC 3515) on `dialog`.
///
/// `auth` is an optional `(header name, value)` pair answering a digest
/// challenge, e.g. `("Authorization", "Digest ...")`.
pub fn build_refer(
    dialog: &Dialog,
    cseq: u32,
    local_addr: SocketAddr,
    branch: &str,
    refer_to: &str,
    auth: Option<(&str, &str)>,
) -> String {
    let mut extra = format!(
        "Contact: <sip:aria-gateway@{ip}:{port}>\r\n\
         Refer-To: <{refer_to}>\r\n\
         Referred-By: <{referred_by}>\r\n\
         Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, REFER, NOTIFY\r\n",
        ip = local_addr.ip(),
        port = local_addr.port(),
        referred_by = dialog.local_uri(),
    );
    if let Some((name, value)) = auth {
        extra.push_str(&format!("{name}: {value}\r\n"));
    }
    build_in_dialog_request("REFER", dialog, cseq, local_addr, branch, &extra)
}

/// Percent-encode everything but RFC 3986 unreserved characters, so the
/// value is safe inside a URI header (`?Replaces=...`) and inside `<...>`.
fn uri_header_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `Refer-To` URI of an attended transfer (RFC 5589 §7): the
/// consultation call's remote party, with a `Replaces` header (RFC 3891)
/// naming the consultation dialog, each part percent-encoded.
///
/// RFC 3891 §3 matches `to-tag` against the local tag and `from-tag` against
/// the remote tag of the UA that receives the INVITE with `Replaces`: here
/// the PBX, the gateway's peer on that dialog. So `to-tag` is the PBX's tag
/// (our remote tag) and `from-tag` is ours (our local tag), whichever side
/// sent the dialog's INVITE: [`Dialog`] already keeps `local`/`remote` from
/// the gateway's point of view for both UAC and UAS dialogs.
pub fn replaces_refer_to(consult: &Dialog) -> String {
    let remote = name_addr_uri(&consult.remote);
    let target = remote.split('?').next().unwrap_or_default();
    let tag = |party: &str| message::header_param(party, "tag").unwrap_or_default();
    format!(
        "{target}?Replaces={call_id}%3Bto-tag%3D{to_tag}%3Bfrom-tag%3D{from_tag}",
        call_id = uri_header_escape(&consult.call_id),
        to_tag = uri_header_escape(&tag(&consult.remote)),
        from_tag = uri_header_escape(&tag(&consult.local)),
    )
}

/// Decode `%XX` escapes (invalid escapes are kept as-is).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(b) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Maximum accepted length of a transfer target, in bytes.
const MAX_TARGET_LEN: usize = 256;

/// A validated transfer destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferTarget {
    /// A bare number or extension (`1002`, `+15551234567`, `*97`).
    Number(String),
    /// A full `sip:`/`sips:` URI.
    Uri(String),
}

impl TransferTarget {
    /// Validate a client-supplied target.
    ///
    /// The result is placed verbatim into a `Refer-To` header, so anything
    /// that could break out of the `<...>` or the header line is rejected:
    /// control characters (including CR/LF), whitespace, `<`, `>`, `"`, `,`
    /// and `?` (URI-embedded headers). A `method=` URI parameter, which would
    /// make the PBX send something other than an INVITE, is also rejected.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let target = raw.trim();
        if target.is_empty() {
            return Err("target is empty");
        }
        if target.len() > MAX_TARGET_LEN {
            return Err("target is too long");
        }
        if !target.is_ascii() {
            return Err("target must be ASCII");
        }

        let lower = target.to_ascii_lowercase();
        if lower.starts_with("sip:") || lower.starts_with("sips:") {
            Self::parse_uri(target).map(Self::Uri)
        } else {
            let ok = target
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+*#.-_".contains(c));
            if ok {
                Ok(Self::Number(target.to_string()))
            } else {
                Err("target contains characters not allowed in a number or extension")
            }
        }
    }

    fn parse_uri(target: &str) -> Result<String, &'static str> {
        const ALLOWED_PUNCT: &str = "@.-_+*:;=%!~'()&$/[]";
        if !target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ALLOWED_PUNCT.contains(c))
        {
            return Err("target URI contains characters that are not allowed");
        }

        // Percent-escapes must be well-formed and must not smuggle in
        // control characters or header delimiters.
        let bytes = target.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hex = target
                    .get(i + 1..i + 3)
                    .ok_or("target URI has a truncated percent-escape")?;
                let decoded = u8::from_str_radix(hex, 16)
                    .map_err(|_| "target URI has an invalid percent-escape")?;
                if !(0x21..0x7f).contains(&decoded) || b"<>\",?".contains(&decoded) {
                    return Err("target URI has a disallowed percent-escape");
                }
                i += 3;
            } else {
                i += 1;
            }
        }

        let (_, rest) = target.split_once(':').ok_or("target URI is malformed")?;
        let hostport = rest
            .split(';')
            .next()
            .unwrap_or_default()
            .rsplit('@')
            .next()
            .unwrap_or_default();
        if hostport.is_empty() || hostport.starts_with(':') {
            return Err("target URI has no host");
        }
        if rest.starts_with('@') {
            return Err("target URI has an empty user part");
        }
        if rest.matches('@').count() > 1 {
            return Err("target URI is malformed");
        }
        // Parameters are compared after percent-decoding, so `%6dethod=BYE`
        // can't slip a method parameter past the check.
        if rest.split(';').skip(1).any(|p| {
            let decoded = percent_decode(p).to_ascii_lowercase();
            let name = decoded.split('=').next().unwrap_or_default().trim();
            name == "method"
        }) {
            return Err("target URI must not carry a method parameter");
        }
        Ok(target.to_string())
    }

    /// The `Refer-To` URI for this target; bare numbers are placed in `domain`.
    pub fn refer_to_uri(&self, domain: &str) -> String {
        match self {
            Self::Number(n) => format!("sip:{}@{}", n.replace('#', "%23"), domain),
            Self::Uri(u) => u.clone(),
        }
    }
}

/// Where a media update's outcome (the PBX's SDP answer) goes.
type MediaWaiter = oneshot::Sender<Result<String, MediaUpdateError>>;

/// The newest media update of a call waiting for the re-INVITE in flight.
/// Only one waits: a newer update supersedes it at once.
struct QueuedMedia {
    /// The phone's SDP offer.
    sdp: String,
    waiter: MediaWaiter,
}

/// Media-update bookkeeping for one active call: one re-INVITE at a time,
/// and only the newest update waits for it (a newer one supersedes it).
#[derive(Default)]
struct MediaQueue {
    /// Whether a task is running this call's re-INVITEs.
    running: bool,
    next: Option<QueuedMedia>,
}

fn lock_media(m: &std::sync::Mutex<MediaQueue>) -> std::sync::MutexGuard<'_, MediaQueue> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Longest a media update waits for its outcome, queue included: under
/// the 12 s aria-mobile-core allows one `update_media` attempt, so the
/// phone hears 504 rather than giving up on its own.
const MEDIA_UPDATE_WAIT: Duration = Duration::from_secs(11);

/// Why a media update (re-INVITE) failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaUpdateError {
    /// No active call has this token (or it ended before the update ran).
    NotFound,
    /// The SDP is not a usable audio offer.
    InvalidSdp(&'static str),
    /// A relayed call, whose media the gateway carries itself.
    Conflict,
    /// A newer update of the same call arrived while this one waited; only
    /// the newer one is sent.
    Superseded,
    /// The PBX refused the re-INVITE with this status; the call keeps its
    /// previous media.
    Rejected(u16),
    /// No final response from the PBX.
    Timeout,
    /// The re-INVITE could not be sent.
    Send(String),
}

impl std::fmt::Display for MediaUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "no such active call"),
            Self::InvalidSdp(why) => write!(f, "invalid SDP: {why}"),
            Self::Conflict => write!(f, "the gateway relays this call's media"),
            Self::Superseded => write!(f, "superseded by a newer update"),
            Self::Rejected(code) => write!(f, "PBX refused the re-INVITE with {code}"),
            Self::Timeout => write!(f, "no answer to the re-INVITE"),
            Self::Send(e) => write!(f, "send failed: {e}"),
        }
    }
}

/// Largest SDP accepted for a media update.
const MAX_MEDIA_SDP: usize = 8 * 1024;

/// Check an SDP offered for a media update: an audio session description
/// with a connection address, no control characters except line breaks.
fn validate_media_sdp(sdp: &str) -> Result<(), MediaUpdateError> {
    if sdp.len() > MAX_MEDIA_SDP {
        return Err(MediaUpdateError::InvalidSdp("too large"));
    }
    if !sdp.starts_with("v=0") {
        return Err(MediaUpdateError::InvalidSdp("must start with v=0"));
    }
    if sdp
        .chars()
        .any(|c| c.is_control() && c != '\r' && c != '\n')
    {
        return Err(MediaUpdateError::InvalidSdp("control characters"));
    }
    if message::extract_sdp_media_address(sdp).is_none() {
        return Err(MediaUpdateError::InvalidSdp(
            "no c= address and m=audio port",
        ));
    }
    Ok(())
}

/// `new` with the `o=` line of `previous`, its session version incremented
/// (RFC 3264 §8: a modified offer keeps the origin and bumps the version).
/// `new` is returned with CRLF line ends either way.
fn next_session_version(previous: &str, new: &str) -> String {
    let prev_origin = previous
        .lines()
        .find(|l| l.starts_with("o="))
        .map(str::trim_end);
    let bumped = prev_origin.and_then(|o| {
        let mut f: Vec<String> = o.split(' ').map(str::to_string).collect();
        let v: u64 = f.get(2)?.parse().ok()?;
        f[2] = (v + 1).to_string();
        Some(f.join(" "))
    });
    let mut out = String::with_capacity(new.len() + 16);
    for line in new.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("o=") {
            if let Some(o) = &bumped {
                out.push_str(o);
                out.push_str("\r\n");
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

/// Why a transfer request failed.
#[derive(Debug, PartialEq, Eq)]
pub enum TransferError {
    /// The target failed validation.
    InvalidTarget(&'static str),
    /// No active call has this token.
    NotFound,
    /// Another transfer of this call is already in progress.
    InProgress,
    /// An attended transfer named a call that is not answered (still
    /// ringing) or already over.
    NotEstablished,
    /// An attended transfer named the same call twice.
    SameCall,
    /// The PBX answered the REFER with a non-2xx final response.
    Rejected(u16),
    /// The PBX did not answer the REFER in time.
    Timeout,
    /// The REFER could not be sent.
    Send(String),
}

impl std::fmt::Display for TransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTarget(why) => write!(f, "invalid transfer target: {why}"),
            Self::NotFound => write!(f, "call token not found or not active"),
            Self::InProgress => write!(f, "a transfer of this call is already in progress"),
            Self::NotEstablished => write!(f, "both calls must be answered and active"),
            Self::SameCall => write!(f, "a call cannot replace itself"),
            Self::Rejected(status) => write!(f, "PBX rejected REFER with {status}"),
            Self::Timeout => write!(f, "no final response to REFER"),
            Self::Send(e) => write!(f, "failed to send REFER: {e}"),
        }
    }
}

/// How long to wait for the PBX's final response to a REFER.
const REFER_TIMEOUT: Duration = Duration::from_secs(8);
/// Initial UDP retransmission interval (RFC 3261 T1).
const SIP_T1: Duration = Duration::from_millis(500);
/// Maximum retransmission interval for non-INVITE requests (RFC 3261 T2).
const SIP_T2: Duration = Duration::from_secs(4);

/// Status code from the `message/sipfrag` body of a `refer` NOTIFY, or
/// `None` if the request is not a refer-subscription NOTIFY.
#[cfg(test)]
pub fn refer_notify_status(notify: &str) -> Option<u16> {
    parse_refer_notify(notify)?.status
}

/// Outstanding client transactions (REFER, BYE): Via branch -> where the
/// final response goes, and the socket the request was sent on (the only
/// one whose responses may complete it).
type PendingRefers = HashMap<
    String,
    (
        oneshot::Sender<String>,
        Arc<crate::sip::transport::SipSocket>,
    ),
>;

fn lock_refers(
    refers: &std::sync::Mutex<PendingRefers>,
) -> std::sync::MutexGuard<'_, PendingRefers> {
    refers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Hand `response` to the client transaction it answers, if it arrived on
/// that transaction's socket. Returns whether it is one of ours.
fn complete_transaction(
    refers: &std::sync::Mutex<PendingRefers>,
    response: &str,
    socket: &Arc<crate::sip::transport::SipSocket>,
) -> bool {
    let (Some(status), Some(branch)) = (
        message::parse_status_code(response),
        message::extract_via_branch(response),
    ) else {
        return false;
    };
    let mut refers = lock_refers(refers);
    if status < 200 {
        // A provisional response for a transaction of ours is ours.
        return refers.contains_key(&branch);
    }
    let slot = match refers.get(&branch) {
        Some((_, owner)) if Arc::ptr_eq(owner, socket) => refers.remove(&branch),
        Some(_) => {
            tracing::warn!(%branch, "REFER response arrived on the wrong socket — ignored");
            None
        }
        None => None,
    };
    match slot {
        Some((tx, _)) => {
            let _ = tx.send(response.to_string());
            true
        }
        None => false,
    }
}

/// What happens to a call's transfer claim when `transfer_call` stops.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClaimMode {
    /// Nothing reached the PBX, or it definitively refused: release it.
    Release,
    /// A REFER went out and its fate is unknown (no final response yet, the
    /// transaction timed out, or the HTTP request was dropped): the PBX may
    /// have accepted it, so keep the claim and let a NOTIFY, a BYE or the
    /// outcome timeout resolve it.
    Watch,
    /// Already handled by the caller.
    Keep,
}

/// A call's transfer claim. Its `Drop` covers every way `transfer_call` can
/// stop, including its future being dropped when the HTTP client
/// disconnects mid-transfer.
struct TransferClaim {
    /// The claimed calls' `transfer_pending` flags (the consultation call's
    /// too, for an attended transfer).
    flags: Vec<Arc<AtomicBool>>,
    mode: ClaimMode,
    active: Arc<RwLock<HashMap<String, ActiveCall>>>,
    store: Option<CallStore>,
    /// The call the REFER is sent on.
    call_id: String,
    /// The consultation call of an attended transfer.
    consult: Option<String>,
    timeout: Duration,
}

impl Drop for TransferClaim {
    fn drop(&mut self) {
        match self.mode {
            ClaimMode::Release => {
                for flag in &self.flags {
                    flag.store(false, Ordering::SeqCst);
                }
            }
            ClaimMode::Watch => {
                tokio::spawn(watch_transfer_outcome(
                    Arc::clone(&self.active),
                    self.store.clone(),
                    self.call_id.clone(),
                    self.consult.clone(),
                    self.timeout,
                    false,
                ));
            }
            ClaimMode::Keep => {}
        }
    }
}

/// Mark the call's transfer (and its consultation call's, for an attended
/// transfer) pending and wait for the outcome: if no refer NOTIFY arrives on
/// `call_id` within `timeout`, report it failed with 408 on both and release
/// them for another attempt. A consultation call whose transferred call is
/// gone by then is released the same way unless the PBX ended it.
async fn watch_transfer_outcome(
    active: Arc<RwLock<HashMap<String, ActiveCall>>>,
    store: Option<CallStore>,
    call_id: String,
    consult: Option<String>,
    timeout: Duration,
    // Waiting again, after a restart, for a transfer already under way.
    resumed: bool,
) {
    let ids: Vec<String> = std::iter::once(call_id).chain(consult).collect();
    let generations: Vec<Option<u64>> = {
        let calls = active.read().await;
        ids.iter()
            .map(|id| {
                let call = calls.get(id)?;
                let mut track = call.transfer_track();
                track.generation += 1;
                track.progress = TransferProgress::Pending;
                track.notified &= resumed;
                Some(track.generation)
            })
            .collect()
    };
    if generations.iter().all(Option::is_none) {
        return;
    }

    tokio::spawn(async move {
        tokio::time::sleep(timeout).await;
        let calls = active.read().await;
        let unresolved = |id: &String, generation: Option<u64>| {
            let call = calls.get(id)?;
            let track = call.transfer_track();
            (Some(track.generation) == generation && track.progress == TransferProgress::Pending)
                .then_some((call, track.notified))
        };
        let primary = unresolved(&ids[0], generations[0]);
        let primary_gone = !calls.contains_key(&ids[0]);
        let silent = primary.is_some_and(|(_, notified)| !notified);
        if let Some((call, _)) = primary.filter(|_| silent) {
            tracing::warn!(call_id = %ids[0], "No NOTIFY after REFER — transfer failed (408)");
            call.fail_transfer(408);
            if let Some(store) = &store {
                store.save(call.saved());
            }
        }
        if let (Some(id), Some(generation)) = (ids.get(1), generations.get(1)) {
            if let Some((call, _)) = unresolved(id, *generation) {
                if silent || primary_gone {
                    tracing::warn!(call_id = %id, "Attended transfer unresolved — consultation call released (408)");
                    call.fail_transfer(408);
                    if let Some(store) = &store {
                        store.save(call.saved());
                    }
                }
            }
        }
    });
}

/// Removes a REFER transaction's response slot when dropped.
struct ReferSlot<'a> {
    refers: &'a std::sync::Mutex<PendingRefers>,
    branch: &'a str,
}

impl Drop for ReferSlot<'_> {
    fn drop(&mut self) {
        lock_refers(self.refers).remove(self.branch);
    }
}

/// A NOTIFY for a `refer` event subscription (RFC 3515).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferNotify {
    /// Status code from the `message/sipfrag` body, if it parses.
    pub status: Option<u16>,
    /// `Subscription-State: terminated` — no further NOTIFYs will come.
    pub terminated: bool,
}

/// Parse a refer-subscription NOTIFY, or `None` for another event package.
pub fn parse_refer_notify(notify: &str) -> Option<ReferNotify> {
    let event = message::extract_header(notify, "Event")?;
    let package = event.split(';').next().unwrap_or_default().trim();
    if !package.eq_ignore_ascii_case("refer") {
        return None;
    }
    let terminated = message::extract_header(notify, "Subscription-State").is_some_and(|v| {
        v.split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("terminated")
    });
    let status = notify
        .split_once("\r\n\r\n")
        .and_then(|(_, body)| message::parse_sipfrag_status(body.trim_start()));
    Some(ReferNotify { status, terminated })
}

/// How long after the PBX accepts a REFER the gateway waits for the first
/// NOTIFY before reporting the transfer as failed (408).
const REFER_NOTIFY_TIMEOUT: Duration = Duration::from_secs(30);

/// Manages pending call handoffs and active calls.
/// The timers of a BYE the gateway owes the PBX.
#[derive(Clone, Copy)]
pub struct ByeTiming {
    /// How long it is pressed for, and how long a sent one waits for its
    /// answer (64·T1).
    pub window: Duration,
    /// How often one no connection took is tried again after that.
    pub retry: Duration,
    /// How long after the hang-up it is given up.
    pub give_up: Duration,
}

impl Default for ByeTiming {
    fn default() -> Self {
        Self {
            window: transaction::TIMEOUT,
            retry: Duration::from_secs(60),
            give_up: Duration::from_secs(600),
        }
    }
}

pub struct HandoffManager {
    pending: Arc<RwLock<HashMap<String, PendingCall>>>,
    /// Active calls keyed by SIP Call-ID (for mid-dialog routing).
    active: Arc<RwLock<HashMap<String, ActiveCall>>>,
    /// Reverse map: call_token -> call_id (so the app can end calls by token).
    token_to_call_id: Arc<RwLock<HashMap<String, String>>>,
    /// Calls that have been ended (by BYE or CANCEL). Keyed by call_token.
    /// Mobile app polls this to detect remote hangup.
    ended_calls: Arc<RwLock<HashMap<String, EndedCallInfo>>>,
    /// Outstanding REFER transactions keyed by Via branch; the sender gets
    /// the final response.
    pending_refers: Arc<std::sync::Mutex<PendingRefers>>,
    /// See [`REFER_NOTIFY_TIMEOUT`]; shortened in tests.
    refer_notify_timeout: Duration,
    /// Responses for retransmitted requests and ACKs of non-2xx finals.
    uas: Arc<ServerTransactions>,
    /// Where calls are saved for a restart; `None` keeps them in memory only.
    store: Option<CallStore>,
    /// Via branches of liveness checks in flight, and whether the PBX has
    /// sent anything back.
    /// The socket each device's registration is served on.
    registration_sockets:
        std::sync::Mutex<HashMap<String, std::sync::Weak<crate::sip::transport::SipSocket>>>,
    probe_timeout: Duration,
    recheck_interval: Duration,
    /// How long after a disowned check the PBX is asked again.
    confirm_delay: Duration,
    bye_timing: ByeTiming,
}

/// Why accepting a call failed.
#[derive(Debug, PartialEq, Eq)]
pub enum AcceptError {
    /// No pending call has this token (expired, cancelled or answered).
    NotFound,
    /// A call with this Call-ID is already active; it is never replaced.
    Conflict,
    /// The 200 OK could not be built or sent to the PBX.
    Send(String),
}

impl std::fmt::Display for AcceptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "call token not found or expired"),
            Self::Conflict => write!(f, "a call with this Call-ID is already active"),
            Self::Send(e) => write!(f, "failed to send 200 OK: {e}"),
        }
    }
}

/// How an incoming INVITE without a To tag relates to calls we know.
pub enum InviteDisposition {
    /// A new call.
    New,
    /// A retransmission of an INVITE we're handling: send this again.
    Retransmission(String),
    /// Same Call-ID as a call we know but a different transaction (loop or
    /// merged request): answer 482.
    Merged,
}

/// What a CANCEL from the PBX matched.
pub enum CancelOutcome {
    /// A ringing call: it is ended; answer 200 to the CANCEL and 487 to the
    /// INVITE (`invite`, sent to `dest` with our `local_tag`).
    Cancelled {
        invite: String,
        local_tag: String,
        dest: SocketAddr,
    },
    /// The INVITE was already answered; the CANCEL has no effect (200).
    AlreadyAnswered,
    /// No such INVITE transaction (481).
    Unknown,
}

/// Info about a call that has ended, available for mobile app polling.
#[derive(Clone, serde::Serialize)]
pub struct EndedCallInfo {
    pub reason: String,
    pub ended_at: chrono::DateTime<chrono::Utc>,
    /// Who the call belonged to; kept so `/status` stays owner-only.
    #[serde(skip)]
    pub owner: CallOwner,
    /// The call the PBX asked the app to place, when it did before the
    /// dialog ended (the PBX hangs up right after its REFER).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub originate_refer: Option<message::Originate>,
    /// With `"reason": "cancelled"`: why the PBX canceled the ringing call,
    /// from the CANCEL's `Reason` (RFC 3326). `answered_elsewhere` (another
    /// device or leg answered: not a missed call) or `round_ended` (a round
    /// of a call coming back timed out; it rings again). Omitted when the
    /// CANCEL gave neither (the caller gave up: a missed call).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancel_reason: Option<&'static str>,
    /// With `answered_elsewhere`: the display name of the extension that
    /// answered, from the CANCEL's `X-Aria-Answered-By`. Omitted when the PBX
    /// did not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_by_name: Option<String>,
    /// As `answered_by_name`: the extension's number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_by_number: Option<String>,
}

impl EndedCallInfo {
    fn saved(&self) -> SavedEnded {
        SavedEnded {
            reason: self.reason.clone(),
            ended_at: self.ended_at,
            owner: self.owner.clone(),
            originate_refer: self.originate_refer.clone(),
            cancel_reason: self.cancel_reason.map(str::to_string),
            answered_by_name: self.answered_by_name.clone(),
            answered_by_number: self.answered_by_number.clone(),
        }
    }
}

impl From<SavedEnded> for EndedCallInfo {
    fn from(saved: SavedEnded) -> Self {
        Self {
            reason: saved.reason,
            ended_at: saved.ended_at,
            owner: saved.owner,
            originate_refer: saved.originate_refer,
            cancel_reason: saved
                .cancel_reason
                .as_deref()
                .and_then(message::known_cancel_reason),
            answered_by_name: saved.answered_by_name,
            answered_by_number: saved.answered_by_number,
        }
    }
}

/// Header on a PBX BYE that releases a device into "Hold for me".
pub const HOLD_WAIT_HEADER: &str = "X-Aria-Hold-Wait";

/// Header on a PBX BYE that says why the PBX ended this leg; `moved` when
/// the call was moved or pulled to another device, `no_media` when the PBX
/// hung up a moved or pulled call because the new device sent no RTP.
pub const ENDED_HEADER: &str = "X-Aria-Ended";

/// Why a call ended, given the PBX's BYE: released into Hold for me, moved
/// to another device, hung up for lack of media, ended by a transfer, or
/// hung up by the far end. A blank hold-wait header does not count; an
/// `X-Aria-Ended` value other than `moved` or `no_media` is ignored.
fn bye_reason(bye_raw: &str, transfer_pending: bool) -> &'static str {
    let held =
        message::extract_header(bye_raw, HOLD_WAIT_HEADER).is_some_and(|v| !v.trim().is_empty());
    let ended = message::extract_header(bye_raw, ENDED_HEADER);
    let ended_is = |want: &str| {
        ended
            .as_ref()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(want))
    };
    if held {
        "held_for_you"
    } else if ended_is("moved") {
        "moved"
    } else if ended_is("no_media") {
        "no_media"
    } else if transfer_pending {
        "transferred"
    } else {
        "bye_from_remote"
    }
}

impl HandoffManager {
    pub fn new() -> Self {
        let ended = Arc::new(RwLock::new(HashMap::<String, EndedCallInfo>::new()));

        // Spawn a cleanup task to expire ended call records after 2 minutes
        let ended_ref = Arc::clone(&ended);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let now = chrono::Utc::now();
                let mut map = ended_ref.write().await;
                map.retain(|_, info| (now - info.ended_at).num_seconds() < 120);
            }
        });

        Self {
            pending: Arc::new(RwLock::new(HashMap::new())),
            active: Arc::new(RwLock::new(HashMap::new())),
            token_to_call_id: Arc::new(RwLock::new(HashMap::new())),
            ended_calls: ended,
            pending_refers: Arc::new(std::sync::Mutex::new(HashMap::new())),
            refer_notify_timeout: REFER_NOTIFY_TIMEOUT,
            uas: Arc::new(ServerTransactions::default()),
            store: None,
            registration_sockets: Default::default(),
            probe_timeout: transaction::TIMEOUT,
            recheck_interval: RECHECK_INTERVAL,
            confirm_delay: CONFIRM_DELAY,
            bye_timing: ByeTiming::default(),
        }
    }

    /// Save calls to `store`, so they survive a restart.
    pub fn with_store(mut self, store: CallStore) -> Self {
        self.store = Some(store);
        self
    }

    /// Forget every call without ending or unsaving it, so a test's dead
    /// gateway closes its sockets (a call and its registration hold each
    /// other).
    #[cfg(test)]
    pub async fn abandon_for_test(&self) {
        self.pending.write().await.clear();
        self.active.write().await.clear();
    }

    /// Shorten the liveness check's timers (tests only).
    #[cfg(test)]
    pub fn with_probe_timing(mut self, timeout: Duration, recheck: Duration) -> Self {
        self.probe_timeout = timeout;
        self.recheck_interval = recheck;
        self
    }

    #[cfg(test)]
    pub fn with_confirm_delay(mut self, delay: Duration) -> Self {
        self.confirm_delay = delay;
        self
    }

    #[cfg(test)]
    pub fn with_bye_timing(mut self, timing: ByeTiming) -> Self {
        self.bye_timing = timing;
        self
    }

    /// Wait for queued call state to reach the database.
    pub async fn flush(&self) {
        if let Some(store) = &self.store {
            store.flush().await;
        }
    }

    /// Queue `call`'s current state. Call it with the `active` lock held, so
    /// a save can never follow the removal of its call.
    fn save(&self, call: &ActiveCall) {
        if let Some(store) = &self.store {
            store.save(call.saved());
        }
    }

    async fn save_call(&self, call_id: &str) {
        if let Some(call) = self.active.read().await.get(call_id) {
            self.save(call);
        }
    }

    /// Record `tokens` as ended with `info`, and drop `call_id`'s saved state.
    async fn record_ended(
        &self,
        call_id: Option<&str>,
        tokens: Vec<String>,
        info: Option<EndedCallInfo>,
    ) {
        let mut rows = Vec::new();
        if let Some(info) = info {
            let mut ended = self.ended_calls.write().await;
            for token in tokens {
                ended.insert(token.clone(), info.clone());
                rows.push((token, info.saved()));
            }
        }
        if let Some(store) = &self.store {
            store.end(call_id.map(str::to_string), rows);
        }
    }

    /// Server transaction memory shared with the SIP receive loops.
    pub fn server_transactions(&self) -> &Arc<ServerTransactions> {
        &self.uas
    }

    /// Shorten the wait for the first refer NOTIFY (tests only).
    #[cfg(test)]
    pub(crate) fn with_refer_notify_timeout(mut self, timeout: Duration) -> Self {
        self.refer_notify_timeout = timeout;
        self
    }

    /// Create a pending call entry and return a unique call token.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_pending_call(
        &self,
        device_id: String,
        call_id: String,
        invite_raw: String,
        pbx_addr: SocketAddr,
        proxy_reg: Arc<RwLock<super::sip::proxy::ProxyRegistration>>,
        rtp_relay: Option<Arc<RtpRelay>>,
        local_ip: String,
        phone_rtp_port: u16,
        pbx_rtp_port: u16,
    ) -> String {
        let call_token = uuid::Uuid::new_v4().to_string();
        let socket = proxy_reg.read().await.socket.clone();
        let invite_branch = message::extract_via_branch(&invite_raw).unwrap_or_default();
        let last_provisional = message::build_100_trying(&invite_raw).unwrap_or_default();

        let pending = PendingCall {
            device_id,
            call_id,
            invite_raw,
            pbx_addr,
            proxy_reg,
            rtp_relay,
            socket,
            local_tag: message::generate_tag(),
            invite_branch,
            last_provisional,
            local_ip,
            phone_rtp_port,
            pbx_rtp_port,
        };

        let token = call_token.clone();
        {
            let mut calls = self.pending.write().await;
            calls.insert(call_token.clone(), pending);
        }

        // Spawn timeout — if app doesn't respond in 30s, send 480
        let pending_ref = Arc::clone(&self.pending);
        let uas = Arc::clone(&self.uas);
        let token_clone = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let mut calls = pending_ref.write().await;
            if let Some(call) = calls.remove(&token_clone) {
                tracing::warn!(
                    token = %token_clone,
                    "Call handoff timed out — sending 480"
                );
                call.send_unavailable(&uas, "App did not answer the push");
            }
        });

        token
    }

    /// The push for a pending call was accepted by APNs/FCM: send 180
    /// Ringing (our To tag, Contact, Record-Route, no SDP) so the caller
    /// hears ringback while the app wakes. Retransmitted INVITEs get the
    /// 180 from now on. Returns whether it was sent: not if the call was
    /// answered, rejected or cancelled meanwhile.
    pub async fn ring(&self, call_token: &str) -> bool {
        let mut pending = self.pending.write().await;
        let Some(call) = pending.get_mut(call_token) else {
            return false;
        };
        let local_addr = call.proxy_reg.read().await.local_addr;
        let Some(ringing) = message::build_180_ringing(
            &call.invite_raw,
            &gateway_contact(local_addr),
            &call.local_tag,
        ) else {
            return false;
        };
        call.last_provisional = ringing.clone();
        // Sent under the lock, so a 200 from a concurrent accept can't
        // overtake it.
        if let Err(e) = call.socket.send_to(ringing.as_bytes(), call.pbx_addr).await {
            tracing::warn!(token = %call_token, "Failed to send 180 Ringing: {e}");
            return false;
        }
        true
    }

    /// The push for a pending call failed: end it with 480 and `reason` in
    /// a `Reason` header, retransmitted until the PBX ACKs it. Returns
    /// whether the call was still pending.
    pub async fn fail_pending(&self, call_token: &str, reason: &str) -> bool {
        let Some(call) = self.pending.write().await.remove(call_token) else {
            return false;
        };
        call.send_unavailable(&self.uas, reason);
        true
    }

    /// Mobile app accepts the call with an SDP answer.
    ///
    /// The pending-calls lock is held until the call is in the active map,
    /// so nothing (status polls, ownership checks, hangup, CANCEL, the
    /// handoff timeout) can observe the call as neither pending nor active.
    ///
    /// The 200 OK is retransmitted until the PBX ACKs it; without an ACK
    /// within 64·T1 the call is ended with a BYE (RFC 3261 §13.3.1.4).
    pub async fn accept_call(
        self: &Arc<Self>,
        call_token: &str,
        sdp_answer: String,
    ) -> Result<(), AcceptError> {
        let mut pending = self.pending.write().await;
        let call_id = pending
            .get(call_token)
            .ok_or(AcceptError::NotFound)?
            .call_id
            .clone();
        if self.active.read().await.contains_key(&call_id) {
            tracing::warn!(call_id = %call_id, "accept for a Call-ID that is already active — refused");
            return Err(AcceptError::Conflict);
        }
        let call = pending.remove(call_token).ok_or(AcceptError::NotFound)?;

        // Extract the phone's RTP address from its SDP answer
        let phone_media = message::extract_sdp_media_address(&sdp_answer);
        if let Some((ip, port)) = &phone_media {
            tracing::info!(ip = %ip, port, "Phone SDP answer media address");
        }

        // Rewrite the app's SDP answer: replace phone's media address with
        // the gateway's PBX-side relay port (this is what the PBX sees).
        let rewritten_sdp = if call.rtp_relay.is_some() {
            message::rewrite_sdp_media_address(&sdp_answer, &call.local_ip, call.pbx_rtp_port)
        } else {
            sdp_answer.clone()
        };

        // Also extract PBX's RTP address from the original INVITE SDP offer
        let invite_sdp = call.invite_raw.split("\r\n\r\n").nth(1).unwrap_or("");
        let pbx_media = message::extract_sdp_media_address(invite_sdp);

        // Start the RTP relay if allocated
        if let Some(ref relay) = call.rtp_relay {
            if let Some((pbx_ip, pbx_port)) = &pbx_media {
                let pbx_addr: SocketAddr = format!("{}:{}", pbx_ip, pbx_port)
                    .parse()
                    .unwrap_or(call.pbx_addr);
                relay.start(pbx_addr);
                tracing::info!(
                    pbx_rtp = %pbx_addr,
                    "Started RTP relay for inbound call"
                );
            } else {
                tracing::warn!("Could not extract PBX media address from INVITE SDP");
            }
        }

        message::warn_if_sdes_in_clear(
            call.socket.transport(),
            &call.call_id,
            &rewritten_sdp,
            "200 OK to PBX",
        );

        // Build 200 OK with the rewritten SDP and send to PBX
        let local_addr = call.proxy_reg.read().await.local_addr;
        let contact_uri = gateway_contact(local_addr);
        let ok = message::build_200_ok_invite(
            &call.invite_raw,
            &rewritten_sdp,
            &contact_uri,
            &call.local_tag,
        )
        .ok_or_else(|| AcceptError::Send("INVITE is malformed".into()))?;
        call.socket
            .send_to(ok.as_bytes(), call.pbx_addr)
            .await
            .map_err(|e| AcceptError::Send(e.to_string()))?;
        tracing::info!(token = %call_token, "Sent 200 OK to PBX with rewritten SDP");

        // Move to active calls. The gateway has sent no requests on this
        // dialog yet, so its first one (BYE/REFER) uses CSeq 1.
        let dialog = Dialog::from_uas(&call.invite_raw, &ok, call.pbx_addr);
        let invite_cseq = cseq_number(&call.invite_raw).unwrap_or(0);
        let identity = CallIdentity::new(
            CallOwner::Device(call.device_id),
            call_token,
            &*call.proxy_reg.read().await,
        );
        let mut active_call = ActiveCall::new(
            identity,
            call.pbx_addr,
            call.proxy_reg.clone(),
            call.socket.clone(),
            dialog,
            0,
            call.rtp_relay,
        );
        active_call.local_sdp = rewritten_sdp;
        active_call.contact = contact_uri;
        active_call.originate = IncomingCallExtras::from_invite(&call.invite_raw)
            .allowing_originate(call.proxy_reg.read().await.can_originate())
            .originate;
        active_call.invite_branch = Some(call.invite_branch);
        let (ack_tx, ack_rx) = oneshot::channel();
        *active_call.ack_wait() = Some((invite_cseq, ack_tx));
        *active_call.last_2xx() = Some((invite_cseq, ok.clone()));

        {
            let mut active = self.active.write().await;
            active.insert(call.call_id.clone(), active_call);
        }
        {
            let mut map = self.token_to_call_id.write().await;
            map.insert(call_token.to_string(), call.call_id.clone());
        }
        self.save_call(&call.call_id).await;
        self.retransmit_2xx(call.call_id, call.socket, call.pbx_addr, ok, ack_rx);

        drop(pending);
        Ok(())
    }

    /// Retransmit a 2xx to an INVITE until its ACK arrives (`ack` fires, or
    /// is dropped with the call). Without an ACK the call is ended.
    fn retransmit_2xx(
        self: &Arc<Self>,
        call_id: String,
        socket: Arc<crate::sip::transport::SipSocket>,
        dest: SocketAddr,
        ok: String,
        ack: oneshot::Receiver<()>,
    ) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            // Already sent once; resume at the first retransmission.
            tokio::time::sleep(transaction::T1).await;
            let mut ack = ack;
            if ack.try_recv() != Err(oneshot::error::TryRecvError::Empty) {
                return;
            }
            if transaction::retransmit_until(&socket, dest, &ok, transaction::T2, ack).await {
                return;
            }
            tracing::warn!(call_id = %call_id, "No ACK for our 200 OK — ending the call");
            let _ = this.end_call_with_bye(&call_id, Some("no_ack")).await;
        });
    }

    /// Wait for any `accept_call` in flight to finish moving its call from
    /// pending to active.
    async fn settle_accepts(&self) {
        drop(self.pending.read().await);
    }

    /// Mobile app rejects the call.
    pub async fn reject_call(&self, call_token: &str) -> anyhow::Result<()> {
        let call = {
            let mut calls = self.pending.write().await;
            calls
                .remove(call_token)
                .ok_or_else(|| anyhow::anyhow!("Call token not found or expired"))?
        };

        // Send 603 Decline (retransmitted until the PBX ACKs it)
        let resp = message::build_response(
            &call.invite_raw,
            603,
            "Decline",
            Some(&call.local_tag),
            false,
            "",
            None,
        )
        .ok_or_else(|| anyhow::anyhow!("INVITE is malformed"))?;
        self.uas
            .send_final(&call.socket, call.pbx_addr, &call.invite_raw, resp);
        tracing::info!(token = %call_token, "Call rejected, sent 603");
        Ok(())
    }

    /// Get the SDP offer from a pending call (so the app can generate an answer).
    ///
    /// The SDP is rewritten so that the media address points to the gateway's
    /// phone-side RTP relay port — the phone will send its RTP there.
    pub async fn get_call_offer(&self, call_token: &str) -> anyhow::Result<CallOffer> {
        let calls = self.pending.read().await;
        let call = calls
            .get(call_token)
            .ok_or_else(|| anyhow::anyhow!("Call token not found or expired"))?;

        // Extract SDP from INVITE body
        let raw_sdp = call
            .invite_raw
            .split("\r\n\r\n")
            .nth(1)
            .unwrap_or("")
            .to_string();

        // Rewrite the SDP offer with the gateway's phone-side relay address
        let sdp = if call.rtp_relay.is_some() {
            message::rewrite_sdp_media_address(&raw_sdp, &call.local_ip, call.phone_rtp_port)
        } else {
            raw_sdp
        };

        let (caller_user, caller_domain) =
            message::extract_from_uri(&call.invite_raw).unwrap_or(("unknown".into(), "".into()));
        let caller_name = message::extract_display_name(&call.invite_raw);

        let extras = IncomingCallExtras::from_invite(&call.invite_raw)
            .allowing_originate(call.proxy_reg.read().await.can_originate());
        Ok(CallOffer {
            call_token: call_token.to_string(),
            caller_uri: format!("{}@{}", caller_user, caller_domain),
            caller_name,
            sdp_offer: sdp,
            x_aria_move: extras.move_id,
            x_aria_hold_return: extras.hold_return_id,
            x_aria_hold_return_name: extras.hold_return_name,
            x_aria_returning: extras.returning,
            x_aria_originate: extras.originate,
            x_aria_caller_verification: extras.caller_verification,
        })
    }

    /// Handle an ACK from the PBX: either for a non-2xx final we are
    /// retransmitting (same branch as the INVITE), or for a 2xx on one of
    /// this socket's dialogs (matching CSeq). Returns whether it matched.
    pub async fn handle_ack(
        &self,
        ack: &str,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> bool {
        if self.uas.ack(socket, ack) {
            return true;
        }
        let call_id = message::extract_header(ack, "Call-ID").unwrap_or_default();
        let active = self.active.read().await;
        let Some(call) = active.get(&call_id).filter(|c| self.owns(c, ack, socket)) else {
            tracing::debug!(call_id = %call_id, "ACK matches no transaction");
            return false;
        };
        let mut wait = call.ack_wait();
        if wait.as_ref().map(|(cseq, _)| *cseq) == cseq_number(ack) {
            if let Some((_, tx)) = wait.take() {
                let _ = tx.send(());
            }
            tracing::debug!(call_id = %call_id, "ACK received for our 200 OK");
        }
        drop(wait);
        self.save(call);
        true
    }

    /// Classify an INVITE without a To tag that arrived on `socket` from
    /// `from`. A retransmission has the same Call-ID, top Via branch, socket
    /// and source as the INVITE we are handling; it gets our latest response
    /// again (100 or 180 while ringing, the 200, or the final) and is not
    /// processed again. Anything else with a known Call-ID is merged.
    pub async fn classify_invite(
        &self,
        invite: &str,
        from: SocketAddr,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> InviteDisposition {
        let call_id = message::extract_header(invite, "Call-ID").unwrap_or_default();
        let branch = message::extract_via_branch(invite).unwrap_or_default();

        if let Some(call) = self
            .pending
            .read()
            .await
            .values()
            .find(|c| c.call_id == call_id)
        {
            let same = c_matches(&call.socket, socket)
                && call.invite_branch == branch
                && call.pbx_addr == from;
            return if same && !call.last_provisional.is_empty() {
                InviteDisposition::Retransmission(call.last_provisional.clone())
            } else {
                InviteDisposition::Merged
            };
        }
        if let Some(call) = self.active.read().await.get(&call_id) {
            let same = c_matches(&call.socket, socket)
                && call.invite_branch.as_deref() == Some(branch.as_str())
                && call.pbx_addr == from;
            return match call.last_2xx().clone() {
                Some((_, ok)) if same => InviteDisposition::Retransmission(ok),
                _ => InviteDisposition::Merged,
            };
        }
        match self.uas.replay_with_dest(socket, invite) {
            Some((resp, dest)) if dest == from => InviteDisposition::Retransmission(resp),
            Some(_) => InviteDisposition::Merged,
            None => InviteDisposition::New,
        }
    }

    /// Answer an in-dialog re-INVITE (session refresh, hold, ...) on one of
    /// `socket`'s dialogs with 200 OK and our current session description.
    /// A re-INVITE while our previous 2xx is still unacknowledged gets 491.
    /// Returns `None` if the request matches no dialog (the caller sends
    /// 481), else the response sent.
    pub async fn handle_reinvite(
        self: &Arc<Self>,
        invite: &str,
        from: SocketAddr,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> Option<String> {
        let call_id = message::extract_header(invite, "Call-ID").unwrap_or_default();
        let cseq = cseq_number(invite).unwrap_or(0);
        let (ok, ack_rx) = {
            let active = self.active.read().await;
            let call = active
                .get(&call_id)
                .filter(|c| self.owns(c, invite, socket))?;

            if let Some((last_cseq, last)) = call.last_2xx().clone() {
                if last_cseq == cseq {
                    // Retransmitted re-INVITE.
                    let _ = try_send(socket, &last, from);
                    return Some(last);
                }
            }
            if call.ack_wait().is_some() {
                let resp = message::build_simple_response(invite, 491, "Request Pending")?;
                self.uas.remember(socket, invite, &resp, from);
                let _ = try_send(socket, &resp, from);
                return Some(resp);
            }

            let ok = message::build_response(
                invite,
                200,
                "OK",
                None,
                false,
                &format!(
                    "Contact: <{}>\r\nAllow: INVITE, ACK, CANCEL, BYE, OPTIONS, REFER, NOTIFY\r\n",
                    call.contact
                ),
                Some(("application/sdp", &call.local_sdp)),
            )?;
            let (tx, rx) = oneshot::channel();
            *call.ack_wait() = Some((cseq, tx));
            *call.last_2xx() = Some((cseq, ok.clone()));
            self.save(call);
            (ok, rx)
        };
        tracing::info!(call_id = %call_id, "Answered re-INVITE with our current session");
        let _ = socket.send_to(ok.as_bytes(), from).await;
        self.retransmit_2xx(call_id, socket.clone(), from, ok.clone(), ack_rx);
        Some(ok)
    }

    /// Handle a CANCEL from the PBX. Only a CANCEL for a still-ringing INVITE
    /// on this socket (same Call-ID and branch) ends the call; one for an
    /// answered INVITE has no effect, and anything else is unknown.
    pub async fn handle_cancel(
        &self,
        cancel: &str,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> CancelOutcome {
        let call_id = message::extract_header(cancel, "Call-ID").unwrap_or_default();
        let branch = message::extract_via_branch(cancel).unwrap_or_default();

        let mut pending = self.pending.write().await;
        let token = pending
            .iter()
            .find(|(_, c)| {
                c.call_id == call_id && c.invite_branch == branch && c_matches(&c.socket, socket)
            })
            .map(|(t, _)| t.clone());

        if let Some(token) = token {
            let call = pending.remove(&token).expect("found above");
            drop(pending);
            let cancel_reason = message::cancel_reason(cancel);
            let answered_by = message::answered_by(cancel);
            tracing::info!(
                call_id = %call_id,
                token = %token,
                cancel_reason = cancel_reason.unwrap_or("none"),
                "Pending call cancelled"
            );

            // Record as ended so mobile app can detect cancellation, and why:
            // a call answered elsewhere is not a missed call.
            let info = EndedCallInfo {
                reason: "cancelled".to_string(),
                ended_at: chrono::Utc::now(),
                owner: CallOwner::Device(call.device_id),
                originate_refer: None,
                cancel_reason,
                answered_by_name: answered_by.name,
                answered_by_number: answered_by.number,
            };
            self.record_ended(None, vec![token], Some(info)).await;
            return CancelOutcome::Cancelled {
                invite: call.invite_raw,
                local_tag: call.local_tag,
                dest: call.pbx_addr,
            };
        }
        drop(pending);

        let answered = self.active.read().await.get(&call_id).is_some_and(|c| {
            c_matches(&c.socket, socket) && c.invite_branch.as_deref() == Some(branch.as_str())
        }) || self.uas.answered_invite(socket, &branch);
        if answered {
            CancelOutcome::AlreadyAnswered
        } else {
            CancelOutcome::Unknown
        }
    }

    /// Answer a CANCEL as [`Self::handle_cancel`] decides: 200 (and 487 to
    /// the INVITE) for a ringing call, 200 for an answered one, else 481.
    pub async fn answer_cancel(
        &self,
        cancel: &str,
        from: SocketAddr,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> anyhow::Result<()> {
        match self.handle_cancel(cancel, socket).await {
            CancelOutcome::Cancelled {
                invite,
                local_tag,
                dest,
            } => {
                if let Some(ok) =
                    message::build_response(cancel, 200, "OK", Some(&local_tag), false, "", None)
                {
                    socket.send_to(ok.as_bytes(), from).await?;
                    self.uas.remember(socket, cancel, &ok, from);
                }
                if let Some(terminated) = message::build_response(
                    &invite,
                    487,
                    "Request Terminated",
                    Some(&local_tag),
                    false,
                    "",
                    None,
                ) {
                    self.uas.send_final(socket, dest, &invite, terminated);
                }
            }
            CancelOutcome::AlreadyAnswered => {
                if let Some(ok) = message::build_simple_response(cancel, 200, "OK") {
                    socket.send_to(ok.as_bytes(), from).await?;
                    self.uas.remember(socket, cancel, &ok, from);
                }
            }
            CancelOutcome::Unknown => {
                if let Some(resp) = message::build_481(cancel) {
                    socket.send_to(resp.as_bytes(), from).await?;
                }
            }
        }
        Ok(())
    }

    /// Get the status of a call by token. Returns None if unknown,
    /// or an EndedCallInfo if the call was ended by the remote party.
    pub async fn get_call_status(&self, call_token: &str) -> CallStatus {
        // Check if still pending
        {
            let pending = self.pending.read().await;
            if pending.contains_key(call_token) {
                return CallStatus::Pending;
            }
        }

        // Check if active
        {
            let map = self.token_to_call_id.read().await;
            if let Some(call_id) = map.get(call_token) {
                let active = self.active.read().await;
                if let Some(call) = active.get(call_id) {
                    let mut status = CallStatus::active(call.transfer_progress());
                    if let CallStatus::Active {
                        originate_refer, ..
                    } = &mut status
                    {
                        *originate_refer = call.originate_refer().clone();
                    }
                    return status;
                }
            }
        }

        // Check if ended
        {
            let ended = self.ended_calls.read().await;
            if let Some(info) = ended.get(call_token) {
                return CallStatus::Ended(info.clone());
            }
        }

        CallStatus::Unknown
    }

    /// Who owns the call behind `call_token`, whether it is pending, active
    /// or recently ended. `None` if the token is unknown.
    pub async fn call_owner(&self, call_token: &str) -> Option<CallOwner> {
        if let Some(call) = self.pending.read().await.get(call_token) {
            return Some(CallOwner::Device(call.device_id.clone()));
        }
        let call_id = self.token_to_call_id.read().await.get(call_token).cloned();
        if let Some(call_id) = call_id {
            if let Some(call) = self.active.read().await.get(&call_id) {
                return Some(call.owner.clone());
            }
        }
        self.ended_calls
            .read()
            .await
            .get(call_token)
            .map(|info| info.owner.clone())
    }

    /// Handle an in-dialog REFER from the PBX. The gateway takes one kind
    /// only: a dialog the PBX started with `X-Aria-Originate`, whose
    /// `Refer-To` user is exactly the marker's `to`. It answers 202, reports
    /// the refer on its NOTIFYs (`100 Trying`, then `200 OK`, RFC 3515) and
    /// records the target for the app (`originate_refer` in `/status`): the
    /// app places the call itself, the gateway dials nothing.
    ///
    /// Returns whether it accepted. Any other REFER (an unmarked dialog, a
    /// different target, a second one, another socket or dialog) gets no
    /// answer from here, as before.
    pub async fn handle_originate_refer(
        &self,
        call_id: &str,
        refer: &str,
        from: SocketAddr,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> anyhow::Result<bool> {
        let notifies = {
            let active = self.active.read().await;
            let Some(call) = active.get(call_id).filter(|c| self.owns(c, refer, socket)) else {
                return Ok(false);
            };
            let Some(marker) = &call.originate else {
                tracing::debug!(call_id = %call_id, "REFER on a dialog the PBX did not start to originate");
                return Ok(false);
            };
            if message::refer_to_user(refer).as_deref() != Some(marker.to.as_str()) {
                tracing::warn!(call_id = %call_id, "REFER target differs from the originate marker — not accepted");
                return Ok(false);
            }
            {
                let mut taken = call.originate_refer();
                if taken.is_some() {
                    return Ok(false);
                }
                *taken = Some(marker.clone());
            }
            let local_addr = call.proxy_reg.read().await.local_addr;
            let refer_cseq = cseq_number(refer).unwrap_or(0);
            let notifies = [(100, "Trying"), (200, "OK")].map(|status| {
                build_refer_notify(
                    &call.dialog,
                    call.next_cseq(),
                    local_addr,
                    refer_cseq,
                    status,
                    &gateway_contact(local_addr),
                )
            });
            self.save(call);
            notifies
        };

        if let Some(resp) = message::build_simple_response(refer, 202, "Accepted") {
            self.uas.remember(socket, refer, &resp, from);
            socket.send_to(resp.as_bytes(), from).await?;
        }
        tracing::info!(call_id = %call_id, "REFER for an originate call accepted — the app places the call");
        for notify in notifies {
            socket.send_to(notify.as_bytes(), from).await?;
        }
        Ok(true)
    }

    /// Handle an incoming BYE from the PBX for an active call.
    /// Returns the call's owner, or `None` if no such call is active.
    ///
    /// The BYE must match the call's dialog (Call-ID and both tags) and
    /// arrive on the socket that owns it; otherwise it is treated as unknown.
    pub async fn handle_bye_from_pbx(
        &self,
        call_id: &str,
        bye_raw: &str,
        from: SocketAddr,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> anyhow::Result<Option<CallOwner>> {
        let call = {
            let mut active = self.active.write().await;
            match active.get(call_id) {
                Some(c) if self.owns(c, bye_raw, socket) => active.remove(call_id),
                Some(_) => {
                    tracing::warn!(call_id = %call_id, "BYE does not match the call's dialog or socket");
                    None
                }
                None => None,
            }
        };

        let Some(call) = call else {
            return Ok(None);
        };

        // Send 200 OK for the BYE (and repeat it for retransmissions)
        if let Some(resp) = message::build_simple_response(bye_raw, 200, "OK") {
            self.uas.remember(socket, bye_raw, &resp, from);
            socket.send_to(resp.as_bytes(), from).await?;
        }

        // Stop RTP relay
        if let Some(ref relay) = call.rtp_relay {
            relay.stop();
            tracing::info!(call_id = %call_id, "Stopped RTP relay for ended call");
        }

        tracing::info!(call_id = %call_id, "BYE from PBX — sent 200 OK, call ended");

        // Record as ended so mobile app can detect remote hangup
        let tokens = self.forget_tokens(call_id).await;
        let info = EndedCallInfo {
            reason: bye_reason(bye_raw, call.transfer_pending.load(Ordering::SeqCst)).to_string(),
            ended_at: chrono::Utc::now(),
            owner: call.owner.clone(),
            originate_refer: call.originate_refer().clone(),
            cancel_reason: None,
            answered_by_name: None,
            answered_by_number: None,
        };
        self.record_ended(Some(call_id), tokens, Some(info)).await;

        Ok(Some(call.owner))
    }

    /// Look up the SIP Call-ID of an active call by its token.
    async fn active_call_id(&self, call_token: &str) -> Option<String> {
        let call_id = self
            .token_to_call_id
            .read()
            .await
            .get(call_token)
            .cloned()?;
        self.active
            .read()
            .await
            .contains_key(&call_id)
            .then_some(call_id)
    }

    /// Simulate the PBX cancelling the ringing call `call_id` (tests only).
    #[cfg(test)]
    pub async fn cancel_pending(&self, call_id: &str) -> CancelOutcome {
        self.cancel_pending_with(call_id, "").await
    }

    /// As [`Self::cancel_pending`], with `extra` header lines (each ending
    /// in CRLF) on the CANCEL, such as a `Reason` (tests only).
    #[cfg(test)]
    pub async fn cancel_pending_with(&self, call_id: &str, extra: &str) -> CancelOutcome {
        let found = self
            .pending
            .read()
            .await
            .values()
            .find(|c| c.call_id == call_id)
            .map(|c| (message::build_cancel(&c.invite_raw), c.socket.clone()));
        match found {
            Some((Some(cancel), socket)) => {
                assert!(
                    cancel.contains("Content-Length:"),
                    "nowhere to add {extra:?}"
                );
                let cancel =
                    cancel.replacen("Content-Length:", &format!("{extra}Content-Length:"), 1);
                self.handle_cancel(&cancel, &socket).await
            }
            _ => CancelOutcome::Unknown,
        }
    }

    /// Token of the ringing call with this Call-ID (tests only).
    #[cfg(test)]
    pub async fn pending_token(&self, call_id: &str) -> Option<String> {
        self.pending
            .read()
            .await
            .iter()
            .find(|(_, c)| c.call_id == call_id)
            .map(|(t, _)| t.clone())
    }

    /// Number of calls waiting for the app to answer (tests only).
    #[cfg(test)]
    pub async fn pending_count(&self) -> usize {
        self.pending.read().await.len()
    }

    /// Whether a call with this SIP Call-ID is still active.
    /// Whether `device` has a call ringing on it or up: one delivered to it,
    /// or one its user placed with its SIP account.
    pub async fn has_call(&self, device: &crate::db::DeviceRecord) -> bool {
        // Pending first: `accept_call` holds that lock until the call is in
        // the active map, so a call cannot slip between the two.
        if self
            .pending
            .read()
            .await
            .values()
            .any(|call| call.device_id == device.id)
        {
            return true;
        }
        let mut placed = Vec::new();
        for call in self.active.read().await.values() {
            match &call.owner {
                CallOwner::Device(id) if *id == device.id => return true,
                CallOwner::User(user) if *user == device.user_id => {
                    placed.push(Arc::clone(&call.proxy_reg));
                }
                CallOwner::Device(_) | CallOwner::User(_) => {}
            }
        }
        for registration in placed {
            let registration = registration.read().await;
            if registration.sip_username() == device.sip_username
                && registration
                    .sip_domain()
                    .eq_ignore_ascii_case(&device.sip_domain)
            {
                return true;
            }
        }
        false
    }

    #[cfg(test)]
    pub async fn is_call_active(&self, call_id: &str) -> bool {
        self.active.read().await.contains_key(call_id)
    }

    /// Mobile app hangs up — send BYE to PBX.
    pub async fn hangup_call(self: &Arc<Self>, call_token: &str) -> anyhow::Result<()> {
        self.settle_accepts().await;
        let call_id = {
            let map = self.token_to_call_id.read().await;
            map.get(call_token).cloned()
        };

        let call_id =
            call_id.ok_or_else(|| anyhow::anyhow!("Call token not found or not active"))?;

        self.end_call_with_bye(&call_id, None).await
    }

    /// Remove an active call, send BYE to the PBX on its dialog, stop the RTP
    /// relay and drop its token mapping. If `ended_reason` is set, the call
    /// is also recorded as ended so the mobile app sees it when polling.
    async fn end_call_with_bye(
        self: &Arc<Self>,
        call_id: &str,
        ended_reason: Option<&str>,
    ) -> anyhow::Result<()> {
        self.end_call(call_id, ended_reason, true).await
    }

    /// [`Self::end_call_with_bye`], or without the BYE when the PBX no longer
    /// has the dialog. Returns once the call is over for the app and for a
    /// restart; the BYE goes on in the background. The work runs in its own
    /// task, so a caller that goes away (the app disconnecting) never leaves
    /// it half done.
    async fn end_call(
        self: &Arc<Self>,
        call_id: &str,
        ended_reason: Option<&str>,
        send_bye: bool,
    ) -> anyhow::Result<()> {
        let this = Arc::clone(self);
        let call_id = call_id.to_string();
        let ended_reason = ended_reason.map(str::to_string);
        tokio::spawn(async move {
            this.finish_call(&call_id, ended_reason.as_deref(), send_bye)
                .await
        })
        .await?
    }

    async fn finish_call(
        self: &Arc<Self>,
        call_id: &str,
        ended_reason: Option<&str>,
        send_bye: bool,
    ) -> anyhow::Result<()> {
        let call = {
            let mut active = self.active.write().await;
            let call = active.remove(call_id);
            // Hanging up a call mid attended transfer abandons it: release
            // the consultation call for another attempt.
            if let Some(consult) = call
                .as_ref()
                .filter(|_| ended_reason != Some("transferred"))
                .and_then(|c| c.pending_consult(&active))
            {
                tracing::info!(call_id = %call_id, "Transferred call ended — attended transfer abandoned (487)");
                consult.fail_transfer(487);
                self.save(consult);
            }
            call
        };

        let call = call.ok_or_else(|| anyhow::anyhow!("Call not active"))?;

        // The call may be held on for its BYE: nothing may go on waiting for
        // it.
        lock_media(&call.media_queue).next = None;
        *call.ack_wait() = None;

        // Stop RTP relay
        if let Some(ref relay) = call.rtp_relay {
            relay.stop();
            tracing::info!(call_id = %call_id, "Stopped RTP relay for ended call");
        }

        // Clean up token mapping
        let tokens = self.forget_tokens(call_id).await;
        let info = ended_reason.map(|reason| EndedCallInfo {
            reason: reason.to_string(),
            ended_at: chrono::Utc::now(),
            owner: call.owner.clone(),
            originate_refer: call.originate_refer().clone(),
            cancel_reason: None,
            answered_by_name: None,
            answered_by_number: None,
        });
        if !send_bye {
            self.record_ended(Some(call_id), tokens, info).await;
            return Ok(());
        }

        // The BYE is owed, on record, before anyone is told the call is over.
        let cseq = call.next_cseq();
        let owed = call.saved().owing_bye(cseq);
        if let Some(store) = &self.store {
            store.save(owed.clone());
        }
        // The row stays until the BYE is done with.
        self.record_ended(None, tokens, info).await;
        self.flush_soon(call_id).await;

        let (socket, local_addr) = {
            let reg = call.proxy_reg.read().await;
            (reg.socket.clone(), reg.local_addr)
        };
        tracing::info!(call_id = %call_id, "Sending BYE to PBX");
        let this = Arc::clone(self);
        tokio::spawn(async move {
            // The call is held until the BYE is done with: its receive loop
            // lasts as long as it does.
            let _call = call;
            this.deliver_bye(owed, socket, local_addr, None).await;
        });
        Ok(())
    }

    /// Wait, briefly, for queued state to be written.
    async fn flush_soon(&self, call_id: &str) {
        if tokio::time::timeout(OFFER_WRITE_WAIT, self.flush())
            .await
            .is_err()
        {
            tracing::error!(call_id = %call_id, "The call's state is not written yet");
        }
    }

    /// Put on record that `call` is over and is owed a BYE, for a sender of
    /// its own (which then calls [`Self::bye_settled`]).
    pub async fn owe_bye(&self, call: SavedCall) {
        let call_id = call.call_id.clone();
        if let Some(store) = &self.store {
            store.save(call);
        }
        self.flush_soon(&call_id).await;
    }

    /// The BYE owed for `call_id` was answered, or given up on.
    pub fn bye_settled(&self, call_id: &str) {
        if let Some(store) = &self.store {
            store.end(Some(call_id.to_string()), Vec::new());
        }
    }

    /// Send the BYE owed by `owed`, on a new connection if the one given
    /// cannot carry it. One a connection took waits 64·T1 for its answer
    /// (`answer_by`, if it already went out). One none took is pressed for
    /// as long, then tried now and then until [`ByeTiming::give_up`] after
    /// the hang-up.
    pub async fn deliver_bye(
        &self,
        owed: SavedCall,
        mut socket: Arc<crate::sip::transport::SipSocket>,
        local_addr: SocketAddr,
        mut answer_by: Option<tokio::time::Instant>,
    ) {
        let Some(OwedBye { cseq, since }) = owed.owed_bye else {
            return;
        };
        let timing = self.bye_timing;
        let dest = owed.pbx_addr;
        // A UDP or TCP connection checks no name.
        let tls_name = owed.tls_name.clone().unwrap_or_default();
        let pressed_until = tokio::time::Instant::now() + timing.window;
        let mut backoff = SIP_T1;
        let mut reader = None;
        loop {
            let connected = match socket.flow() {
                Some(flow) => flow.connect_home().await,
                None => Ok(()),
            };
            if connected.is_ok() {
                let now = tokio::time::Instant::now();
                let until = answer_by.unwrap_or(if now < pressed_until {
                    pressed_until
                } else {
                    now + timing.window
                });
                let local_addr = socket
                    .flow()
                    .and_then(|f| f.local_addr())
                    .unwrap_or(local_addr);
                let branch = message::generate_branch();
                let bye =
                    build_in_dialog_request("BYE", &owed.dialog, cseq, local_addr, &branch, "");
                let mut sent = false;
                let left = until.saturating_duration_since(now);
                match self
                    .transaction(&socket, dest, &bye, &branch, left, &mut sent)
                    .await
                {
                    Ok(_) => break,
                    Err(TransferError::Timeout) => {
                        tracing::warn!(call_id = %owed.call_id, "No response to our BYE");
                        break;
                    }
                    Err(e) => {
                        tracing::debug!(call_id = %owed.call_id, "Failed to send our BYE: {e}");
                    }
                }
                if sent {
                    answer_by = Some(until);
                }
            } else {
                tracing::debug!(call_id = %owed.call_id, "Cannot connect to send our BYE");
            }
            // A registration's connection is never pointed elsewhere, and a
            // call's own that closed does not reconnect: use a new one.
            if let Some(flow) = socket.flow().filter(|f| !f.has_home()) {
                socket = Arc::new(crate::sip::transport::SipSocket::stream(
                    flow.sibling(dest, tls_name.clone()),
                ));
                reader = Some(self.read_responses(socket.clone()));
            }
            let now = tokio::time::Instant::now();
            let end = answer_by.unwrap_or(pressed_until);
            let wait = if now < end {
                let wait = backoff.min(end - now);
                backoff = (backoff * 2).min(SIP_T2);
                wait
            } else if answer_by.is_some() {
                tracing::warn!(call_id = %owed.call_id, "No response to our BYE");
                break;
            } else if (chrono::Utc::now() - since).to_std().unwrap_or_default() >= timing.give_up {
                tracing::warn!(call_id = %owed.call_id, "Our BYE could not be sent — giving up");
                break;
            } else {
                timing.retry
            };
            tokio::time::sleep(wait).await;
        }
        if let Some(reader) = reader {
            reader.abort();
        }
        self.bye_settled(&owed.call_id);
    }

    /// Complete our transactions with what arrives on `socket`.
    pub fn read_responses(
        &self,
        socket: Arc<crate::sip::transport::SipSocket>,
    ) -> tokio::task::JoinHandle<()> {
        let refers = Arc::clone(&self.pending_refers);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((len, _)) = socket.recv_from(&mut buf).await {
                if let Ok(text) = std::str::from_utf8(&buf[..len]) {
                    complete_transaction(&refers, text, &socket);
                }
            }
        })
    }

    /// Drop the tokens that name `call_id` and return them.
    async fn forget_tokens(&self, call_id: &str) -> Vec<String> {
        let mut map = self.token_to_call_id.write().await;
        let tokens: Vec<String> = map
            .iter()
            .filter(|(_, v)| v.as_str() == call_id)
            .map(|(k, _)| k.clone())
            .collect();
        for token in &tokens {
            map.remove(token);
        }
        tokens
    }

    /// Whether `request` belongs to `call` and arrived on a socket that may
    /// carry its dialog.
    fn owns(
        &self,
        call: &ActiveCall,
        request: &str,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> bool {
        call.in_dialog(request)
            && (Arc::ptr_eq(&call.socket, socket)
                || call.follows_registration.as_ref().is_some_and(|device| {
                    self.registration_sockets()
                        .get(device)
                        .is_some_and(|s| std::ptr::eq(s.as_ptr(), Arc::as_ptr(socket)))
                }))
    }

    fn registration_sockets(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, std::sync::Weak<crate::sip::transport::SipSocket>>>
    {
        self.registration_sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Note the socket `device_id`'s registration is served on.
    pub fn note_registration(
        &self,
        device_id: &str,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) {
        self.registration_sockets()
            .insert(device_id.to_string(), Arc::downgrade(socket));
    }

    /// Whether a ringing or active call, or an open client transaction,
    /// still uses `socket` (so a retiring registration keeps it open).
    pub async fn socket_in_use(&self, socket: &Arc<crate::sip::transport::SipSocket>) -> bool {
        self.has_client_transactions(socket)
            || self
                .pending
                .read()
                .await
                .values()
                .any(|c| Arc::ptr_eq(&c.socket, socket))
            || self
                .active
                .read()
                .await
                .values()
                .any(|c| Arc::ptr_eq(&c.socket, socket))
    }

    /// Whether a client transaction (BYE/REFER) is still open on `socket`.
    pub fn has_client_transactions(&self, socket: &Arc<crate::sip::transport::SipSocket>) -> bool {
        lock_refers(&self.pending_refers)
            .values()
            .any(|(_, s)| Arc::ptr_eq(s, socket))
    }

    /// Blind-transfer an active call: send a REFER on the PBX dialog and wait
    /// for the PBX to accept it.
    ///
    /// On success the call stays active; it is torn down when the PBX sends
    /// BYE, or when a NOTIFY reports that the transfer target answered (see
    /// [`Self::handle_notify`]).
    pub async fn transfer_call(&self, call_token: &str, target: &str) -> Result<(), TransferError> {
        let target = TransferTarget::parse(target).map_err(TransferError::InvalidTarget)?;
        self.settle_accepts().await;

        let call_id = self
            .active_call_id(call_token)
            .await
            .ok_or(TransferError::NotFound)?;

        let (claim, dialog, pbx_addr, proxy_reg) = {
            let active = self.active.read().await;
            let call = active.get(&call_id).ok_or(TransferError::NotFound)?;
            // Claim the call for this transfer; a second concurrent one is
            // refused rather than racing the first on the same dialog.
            if call
                .transfer_pending
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return Err(TransferError::InProgress);
            }
            call.transfer_track().link = None;
            let claim = TransferClaim {
                flags: vec![call.transfer_pending.clone()],
                mode: ClaimMode::Release,
                active: Arc::clone(&self.active),
                store: self.store.clone(),
                call_id: call_id.clone(),
                consult: None,
                timeout: self.refer_notify_timeout,
            };
            (
                claim,
                call.dialog.clone(),
                call.pbx_addr,
                call.proxy_reg.clone(),
            )
        };

        self.run_transfer(claim, dialog, pbx_addr, proxy_reg, |domain| {
            target.refer_to_uri(domain)
        })
        .await
    }

    /// Attended-transfer: join the far end of one of the user's calls to the
    /// far end of another and drop the phone from both.
    ///
    /// The REFER goes on `call_token`'s dialog with a `Replaces` naming
    /// `replaces_token`'s dialog. Either call may be one the phone received
    /// or one it placed: the dialog's tags are kept from the gateway's point
    /// of view, so [`replaces_refer_to`] orients them for the PBX either way.
    /// Ownership of both tokens is the caller's to check.
    ///
    /// On success both calls stay active with their transfer pending; they
    /// end as `transferred` on the PBX's NOTIFY 200 or BYEs. A failure
    /// NOTIFY, or none within the timeout, fails the transfer on both and
    /// leaves both calls up.
    pub async fn attended_transfer(
        &self,
        call_token: &str,
        replaces_token: &str,
    ) -> Result<(), TransferError> {
        self.settle_accepts().await;
        let a = self
            .active_call_id(call_token)
            .await
            .ok_or(TransferError::NotEstablished)?;
        let b = self
            .active_call_id(replaces_token)
            .await
            .ok_or(TransferError::NotEstablished)?;
        if a == b {
            return Err(TransferError::SameCall);
        }

        let (claim, dialog, pbx_addr, proxy_reg, refer_to) = {
            let active = self.active.read().await;
            let (Some(call_a), Some(call_b)) = (active.get(&a), active.get(&b)) else {
                return Err(TransferError::NotEstablished);
            };
            // The REFER goes on the call named in the path; the other is
            // the one replaced. Either may be incoming or outgoing.
            let (call, consult) = (call_a, call_b);
            // Claim both calls: neither may carry another transfer meanwhile.
            let claim = |c: &ActiveCall| {
                c.transfer_pending
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            };
            if !claim(call) {
                return Err(TransferError::InProgress);
            }
            if !claim(consult) {
                call.transfer_pending.store(false, Ordering::SeqCst);
                return Err(TransferError::InProgress);
            }
            call.transfer_track().link =
                Some(TransferLink::Replaces(consult.dialog.call_id.clone()));
            consult.transfer_track().link =
                Some(TransferLink::ReplacedInto(call.dialog.call_id.clone()));
            let claim = TransferClaim {
                flags: vec![
                    call.transfer_pending.clone(),
                    consult.transfer_pending.clone(),
                ],
                mode: ClaimMode::Release,
                active: Arc::clone(&self.active),
                store: self.store.clone(),
                call_id: call.dialog.call_id.clone(),
                consult: Some(consult.dialog.call_id.clone()),
                timeout: self.refer_notify_timeout,
            };
            (
                claim,
                call.dialog.clone(),
                call.pbx_addr,
                call.proxy_reg.clone(),
                replaces_refer_to(&consult.dialog),
            )
        };

        self.run_transfer(claim, dialog, pbx_addr, proxy_reg, |_| refer_to)
            .await
    }

    /// Send the REFER for a claimed transfer on `dialog` and wait for the
    /// PBX to accept it; `refer_to` builds the `Refer-To` URI from the
    /// account's SIP domain.
    async fn run_transfer(
        &self,
        mut claim: TransferClaim,
        dialog: Dialog,
        pbx_addr: SocketAddr,
        proxy_reg: Arc<RwLock<super::sip::proxy::ProxyRegistration>>,
        refer_to: impl FnOnce(&str) -> String,
    ) -> Result<(), TransferError> {
        let call_id = claim.call_id.clone();
        let (socket, local_addr, domain, (auth_user, password)) = {
            let reg = proxy_reg.read().await;
            (
                reg.socket.clone(),
                reg.local_addr,
                reg.sip_domain().to_string(),
                reg.digest_credentials(),
            )
        };
        let domain = if domain.is_empty() {
            pbx_addr.ip().to_string()
        } else {
            domain
        };
        let refer_to = refer_to(&domain);

        tracing::info!(call_id = %call_id, refer_to = %refer_to, consult = ?claim.consult, "Sending REFER to PBX");

        // Send the REFER; if the PBX challenges it, resend once with digest
        // credentials from the registration that carried the call (and again
        // for each stale-nonce challenge, up to a bound).
        let mut credentials: Option<(&'static str, String)> = None;
        let mut stale_retries = 0;
        // From the first send on, the PBX may act on the REFER.
        claim.mode = ClaimMode::Watch;
        let result = loop {
            let Some(cseq) = self.next_cseq(&call_id).await else {
                break Err(TransferError::NotFound);
            };
            self.save_call(&call_id).await;
            let branch = message::generate_branch();
            let refer = build_refer(
                &dialog,
                cseq,
                local_addr,
                &branch,
                &refer_to,
                credentials.as_ref().map(|(n, v)| (*n, v.as_str())),
            );
            let response = match self
                .refer_transaction(&socket, pbx_addr, &refer, &branch)
                .await
            {
                Ok(r) => r,
                Err(e) => break Err(e),
            };
            let status = message::parse_status_code(&response).unwrap_or_default();
            match status {
                200..=299 => break Ok(()),
                401 | 407
                    if credentials.is_none()
                        || (stale_retries < MAX_STALE_RETRIES
                            && challenge_is_stale(&response, status)) =>
                {
                    // A stale nonce (RFC 7616 §3.3) is answered again, up to
                    // a bound; any other second challenge is a refusal.
                    if challenge_is_stale(&response, status) {
                        stale_retries += 1;
                    }
                    let (challenge_header, auth_header) = if status == 401 {
                        ("WWW-Authenticate", "Authorization")
                    } else {
                        ("Proxy-Authenticate", "Proxy-Authorization")
                    };
                    let auth = message::extract_header(&response, challenge_header).and_then(
                        |challenge| {
                            DigestAuth::from_challenge(
                                &challenge,
                                &auth_user,
                                &password,
                                &dialog.remote_target,
                                "REFER",
                            )
                        },
                    );
                    let Some(auth) = auth else {
                        tracing::warn!(call_id = %call_id, status, "REFER challenge could not be parsed");
                        break Err(TransferError::Rejected(status));
                    };
                    tracing::debug!(call_id = %call_id, status, "REFER challenged — resending with credentials");
                    credentials = Some((auth_header, auth.to_header()));
                }
                _ => break Err(TransferError::Rejected(status)),
            }
        };

        match &result {
            Ok(()) => {
                // Stay claimed until the NOTIFY/BYE resolves the transfer.
                claim.mode = ClaimMode::Keep;
                tracing::info!(call_id = %call_id, "PBX accepted REFER");
                self.watch_transfer(&call_id, claim.consult.clone(), false)
                    .await;
            }
            Err(TransferError::Timeout) => {
                // The PBX may still have acted on it: resolve via NOTIFY,
                // BYE or the outcome timeout.
                claim.mode = ClaimMode::Keep;
                tracing::warn!(call_id = %call_id, "No final response to REFER — outcome pending");
                self.watch_transfer(&call_id, claim.consult.clone(), false)
                    .await;
            }
            Err(e) => {
                claim.mode = ClaimMode::Release;
                tracing::warn!(call_id = %call_id, "Transfer failed: {}", e);
            }
        }
        // Releasing the claim comes first, so the released state is saved.
        drop(claim);
        self.save_call(&call_id).await;
        result
    }

    /// Move an answered call's media to a new address: send the PBX an
    /// in-dialog re-INVITE carrying `sdp` (the phone's new offer, e.g. after
    /// a network change), and return the PBX's SDP answer.
    ///
    /// One re-INVITE runs at a time per call. An update that arrives while
    /// one is in flight waits for it and is sent next; at most one waits:
    /// a newer update supersedes it, and the superseded caller gets
    /// [`MediaUpdateError::Superseded`] at once. A caller waits at most
    /// [`MEDIA_UPDATE_WAIT`] in all ([`MediaUpdateError::Timeout`] after
    /// that; its re-INVITE still runs). The re-INVITEs run in their own
    /// task, so a caller that goes away never leaves one half done.
    ///
    /// The offer keeps the call's previous `o=` line with the version
    /// incremented. A 2xx is ACKed (and the ACK repeated if the 2xx is);
    /// a refusal is ACKed per RFC 3261 §17.1.1.3 and leaves the call up on
    /// its previous media. Over UDP the INVITE is retransmitted until a
    /// final response or 8 s; over a stream it is sent once.
    pub async fn update_media(
        self: &Arc<Self>,
        call_token: &str,
        sdp: &str,
    ) -> Result<String, MediaUpdateError> {
        validate_media_sdp(sdp)?;
        self.settle_accepts().await;
        let call_id = self
            .active_call_id(call_token)
            .await
            .ok_or(MediaUpdateError::NotFound)?;

        let (tx, rx) = oneshot::channel();
        let start = {
            let active = self.active.read().await;
            let call = active.get(&call_id).ok_or(MediaUpdateError::NotFound)?;
            if call.rtp_relay.is_some() {
                return Err(MediaUpdateError::Conflict);
            }
            let mut queue = lock_media(&call.media_queue);
            if let Some(older) = queue.next.replace(QueuedMedia {
                sdp: sdp.to_string(),
                waiter: tx,
            }) {
                tracing::info!(call_id = %call_id, "A newer media update supersedes a queued one");
                let _ = older.waiter.send(Err(MediaUpdateError::Superseded));
            }
            !std::mem::replace(&mut queue.running, true)
        };
        if start {
            let mgr = Arc::clone(self);
            tokio::spawn(async move {
                let runner = Arc::clone(&mgr);
                let id = call_id.clone();
                let run = tokio::spawn(async move { runner.run_media_updates(&id).await });
                if run.await.is_err() {
                    // The runner panicked: free the call's queue so later
                    // updates are not left waiting forever behind it.
                    tracing::error!(call_id = %call_id, "Media update runner failed");
                    mgr.reset_media_queue(&call_id).await;
                }
            });
        }
        // The sender is dropped unanswered only if the call ends first.
        match tokio::time::timeout(MEDIA_UPDATE_WAIT, rx).await {
            Ok(outcome) => outcome.unwrap_or(Err(MediaUpdateError::NotFound)),
            Err(_) => Err(MediaUpdateError::Timeout),
        }
    }

    /// After a runner failed: no update is running for the call, and the
    /// queued one (if any) is dropped, so its waiters get `NotFound`.
    async fn reset_media_queue(&self, call_id: &str) {
        let active = self.active.read().await;
        if let Some(call) = active.get(call_id) {
            let mut queue = lock_media(&call.media_queue);
            queue.running = false;
            queue.next = None;
        }
    }

    /// Send a call's queued media updates one after another until none is
    /// left or the call is gone (its queue, and the waiters in it, go with
    /// it).
    async fn run_media_updates(&self, call_id: &str) {
        loop {
            // A restored call connects first, so the request names the
            // connection it goes on.
            if let Err(e) = self.connect_restored(call_id).await {
                tracing::debug!(call_id = %call_id, "Cannot reconnect to the PBX: {e}");
            }
            let (waiter, dialog, pbx_addr, proxy_reg, contact, offer, cseq) = {
                let active = self.active.read().await;
                let Some(call) = active.get(call_id) else {
                    return;
                };
                let mut queue = lock_media(&call.media_queue);
                let Some(job) = queue.next.take() else {
                    queue.running = false;
                    return;
                };
                let update = (
                    job.waiter,
                    call.dialog.clone(),
                    call.pbx_addr,
                    call.proxy_reg.clone(),
                    call.contact.clone(),
                    next_session_version(&call.local_sdp, &job.sdp),
                    call.next_cseq(),
                );
                drop(queue);
                *call.offered_sdp() = Some(update.5.clone());
                self.save(call);
                update
            };
            // Written before it is sent, so a crash from here on restores it.
            // A slow database does not hold up the call.
            if tokio::time::timeout(OFFER_WRITE_WAIT, self.flush())
                .await
                .is_err()
            {
                tracing::error!(call_id = %call_id, "A media offer is not written yet");
            }
            let result = self
                .run_reinvite(
                    call_id, &dialog, pbx_addr, &proxy_reg, &contact, &offer, cseq,
                )
                .await;
            let _ = waiter.send(result);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_reinvite(
        &self,
        call_id: &str,
        dialog: &Dialog,
        pbx_addr: SocketAddr,
        proxy_reg: &Arc<RwLock<super::sip::proxy::ProxyRegistration>>,
        contact: &str,
        offer: &str,
        cseq: u32,
    ) -> Result<String, MediaUpdateError> {
        let (socket, local_addr) = {
            let reg = proxy_reg.read().await;
            (reg.socket.clone(), reg.local_addr)
        };
        let branch = message::generate_branch();
        let invite = build_reinvite(dialog, cseq, local_addr, &branch, contact, offer);
        message::warn_if_sdes_in_clear(socket.transport(), call_id, offer, "re-INVITE to PBX");

        let mut sent = false;
        let response = match self
            .transaction(
                &socket,
                pbx_addr,
                &invite,
                &branch,
                REFER_TIMEOUT,
                &mut sent,
            )
            .await
        {
            Ok(response) => response,
            // The outcome is unknown: the offer stays.
            Err(TransferError::Timeout) => return Err(MediaUpdateError::Timeout),
            Err(other) => {
                // Once it has gone out the PBX may have taken it.
                if !sent {
                    self.withdraw_offer(call_id).await;
                }
                return Err(MediaUpdateError::Send(other.to_string()));
            }
        };
        let status = message::parse_status_code(&response).unwrap_or(500);
        if !(200..300).contains(&status) {
            // A non-2xx final response is ACKed in its own transaction.
            if let Some(ack) = message::build_non2xx_ack(&invite, &response) {
                let _ = socket.send_to(ack.as_bytes(), pbx_addr).await;
            }
            tracing::warn!(call_id = %call_id, status, "PBX refused the media update re-INVITE");
            self.withdraw_offer(call_id).await;
            return Err(MediaUpdateError::Rejected(status));
        }
        let ack = build_in_dialog_request(
            "ACK",
            dialog,
            cseq,
            local_addr,
            &message::generate_branch(),
            "",
        );
        let _ = socket.send_to(ack.as_bytes(), pbx_addr).await;
        let answer = response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body.to_string())
            .unwrap_or_default();
        if let Some(call) = self.active.write().await.get_mut(call_id) {
            call.local_sdp = offer.to_string();
            *call.offered_sdp() = None;
            *call.reinvite_ack() = Some((cseq, ack));
            self.save(call);
        }
        tracing::info!(call_id = %call_id, "Media update re-INVITE answered");
        Ok(answer)
    }

    /// The PBX did not take an offered description.
    async fn withdraw_offer(&self, call_id: &str) {
        if let Some(call) = self.active.read().await.get(call_id) {
            *call.offered_sdp() = None;
            self.save(call);
        }
    }

    /// The PBX repeated a 2xx to one of our re-INVITEs (our ACK was lost):
    /// send the ACK again. Returns whether `response` was such a 2xx.
    pub async fn repeat_reinvite_ack(
        &self,
        response: &str,
        socket: &Arc<crate::sip::transport::SipSocket>,
        from: SocketAddr,
    ) -> bool {
        let (Some(call_id), Some(cseq)) = (
            message::extract_header(response, "Call-ID"),
            cseq_number(response),
        ) else {
            return false;
        };
        let ack = {
            let active = self.active.read().await;
            let Some(call) = active.get(&call_id) else {
                return false;
            };
            let guard = call.reinvite_ack();
            match guard.as_ref() {
                Some((c, ack)) if *c == cseq => ack.clone(),
                _ => return false,
            }
        };
        let _ = socket.send_to(ack.as_bytes(), from).await;
        true
    }

    /// Keep the ACK of the 2xx that connected an outgoing call, to send again
    /// if the PBX repeats the 2xx.
    pub async fn keep_invite_ack(&self, call_id: &str, ok: &str, ack: &str) {
        if let (Some(cseq), Some(call)) = (cseq_number(ok), self.active.read().await.get(call_id)) {
            *call.reinvite_ack() = Some((cseq, ack.to_string()));
            self.save(call);
        }
    }

    /// Allocate the next local CSeq on an active call's dialog.
    async fn next_cseq(&self, call_id: &str) -> Option<u32> {
        self.active.read().await.get(call_id).map(|c| c.next_cseq())
    }

    /// Run one REFER client transaction: send `refer`, retransmitting per
    /// RFC 3261 §17.1.2 (UDP), until a final response arrives or we give up.
    async fn refer_transaction(
        &self,
        socket: &Arc<crate::sip::transport::SipSocket>,
        pbx_addr: SocketAddr,
        refer: &str,
        branch: &str,
    ) -> Result<String, TransferError> {
        self.transaction(socket, pbx_addr, refer, branch, REFER_TIMEOUT, &mut false)
            .await
    }

    /// [`Self::refer_transaction`] for any request, giving up after `timeout`.
    async fn transaction(
        &self,
        socket: &Arc<crate::sip::transport::SipSocket>,
        pbx_addr: SocketAddr,
        request: &str,
        branch: &str,
        timeout: Duration,
        sent: &mut bool,
    ) -> Result<String, TransferError> {
        let (tx, mut rx) = oneshot::channel();
        lock_refers(&self.pending_refers).insert(branch.to_string(), (tx, socket.clone()));
        let _slot = ReferSlot {
            refers: &self.pending_refers,
            branch,
        };

        let deadline = tokio::time::Instant::now() + timeout;
        let mut interval = SIP_T1;
        let result = loop {
            if let Err(e) = socket.send_to(request.as_bytes(), pbx_addr).await {
                break Err(TransferError::Send(e.to_string()));
            }
            *sent = true;
            let wait =
                interval.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            match tokio::time::timeout(wait, &mut rx).await {
                Ok(Ok(response)) => break Ok(response),
                Ok(Err(_)) => break Err(TransferError::Send("transaction dropped".into())),
                Err(_) if tokio::time::Instant::now() >= deadline => {
                    break Err(TransferError::Timeout)
                }
                Err(_) => interval = (interval * 2).min(SIP_T2),
            }
        };
        result
    }

    /// Deliver a response to a REFER the gateway sent. Provisional responses
    /// are ignored; the first final response completes the transaction.
    ///
    /// Only a response arriving on the socket the REFER was sent from can
    /// complete it.
    pub async fn handle_refer_response_on(
        &self,
        response: &str,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> bool {
        complete_transaction(&self.pending_refers, response, socket)
    }

    /// [`Self::handle_refer_response_on`] on the REFER's own socket (tests).
    #[cfg(test)]
    pub async fn handle_refer_response(&self, response: &str) {
        let socket = message::extract_via_branch(response).and_then(|b| {
            lock_refers(&self.pending_refers)
                .get(&b)
                .map(|(_, socket)| socket.clone())
        });
        if let Some(socket) = socket {
            self.handle_refer_response_on(response, &socket).await;
        }
    }

    /// Mark the call's transfer pending and start a watchdog: if no refer
    /// NOTIFY arrives within the timeout, the transfer is reported failed
    /// with 408 and the call (and `consult`, for an attended transfer) is
    /// released for another attempt.
    async fn watch_transfer(&self, call_id: &str, consult: Option<String>, resumed: bool) {
        watch_transfer_outcome(
            Arc::clone(&self.active),
            self.store.clone(),
            call_id.to_string(),
            consult,
            self.refer_notify_timeout,
            resumed,
        )
        .await;
    }

    /// Handle a NOTIFY from the PBX (already answered with 200 OK by the
    /// caller) for a refer subscription:
    ///
    /// - a 2xx sipfrag means the transfer completed: end our leg with a BYE;
    /// - a 3xx–6xx sipfrag means it failed: report it and keep the call up;
    /// - a terminated subscription without a 2xx also means it failed (408
    ///   when no final status was reported).
    ///
    /// For an attended transfer the outcome applies to the consultation call
    /// too: it is ended as transferred, or its transfer fails with the same
    /// code.
    ///
    /// Returns whether the NOTIFY belongs to a dialog owned by `socket`
    /// (Call-ID and both tags); the caller answers 481 when it doesn't.
    pub async fn handle_notify_on(
        self: &Arc<Self>,
        call_id: &str,
        notify: &str,
        socket: &Arc<crate::sip::transport::SipSocket>,
    ) -> bool {
        let in_dialog = self
            .active
            .read()
            .await
            .get(call_id)
            .is_some_and(|c| self.owns(c, notify, socket));
        if !in_dialog {
            tracing::debug!(call_id = %call_id, "NOTIFY matches no dialog on this socket");
            return false;
        }

        let Some(report) = parse_refer_notify(notify) else {
            tracing::debug!(call_id = %call_id, "NOTIFY is not a refer progress report");
            return true;
        };

        let (completed, consult) = {
            let active = self.active.read().await;
            let Some(call) = active.get(call_id).filter(|c| {
                c.transfer_pending.load(Ordering::SeqCst)
                    // A consultation call sent no REFER: nothing to report.
                    && !matches!(c.transfer_track().link, Some(TransferLink::ReplacedInto(_)))
            }) else {
                tracing::debug!(call_id = %call_id, ?report, "refer NOTIFY for a call with no transfer in progress");
                return true;
            };
            call.transfer_track().notified = true;
            let consult = call.pending_consult(&active);
            let fail = |status: u16| {
                call.fail_transfer(status);
                if let Some(consult) = consult {
                    consult.fail_transfer(status);
                }
            };

            let completed = match report.status {
                Some(200..=299) => true,
                Some(status @ 300..) => {
                    tracing::warn!(call_id = %call_id, status, "Transfer target failed — call stays up");
                    fail(status);
                    false
                }
                status if report.terminated => {
                    tracing::warn!(call_id = %call_id, ?status, "Refer subscription ended without success — call stays up");
                    fail(408);
                    false
                }
                status => {
                    tracing::debug!(call_id = %call_id, ?status, "Transfer in progress");
                    false
                }
            };
            self.save(call);
            if let Some(consult) = consult {
                self.save(consult);
            }
            (completed, consult.map(|c| c.dialog.call_id.clone()))
        };

        if completed {
            tracing::info!(call_id = %call_id, "Transfer completed — ending gateway leg");
            for id in std::iter::once(call_id).chain(consult.as_deref()) {
                if let Err(e) = self.end_call_with_bye(id, Some("transferred")).await {
                    tracing::warn!(call_id = %id, "Failed to end transferred call: {}", e);
                }
            }
        }
        true
    }

    /// [`Self::handle_notify_on`] on the call's own socket (tests only).
    #[cfg(test)]
    pub async fn handle_notify(self: &Arc<Self>, call_id: &str, notify: &str) {
        let socket = self
            .active
            .read()
            .await
            .get(call_id)
            .map(|c| c.socket.clone());
        if let Some(socket) = socket {
            self.handle_notify_on(call_id, notify, &socket).await;
        }
    }

    /// Register an active call directly (used for outgoing calls that skip the
    /// pending phase since we already have the SDP answer).
    ///
    /// `invite_raw` is the PBX's 200 OK to the gateway's INVITE.
    ///
    /// The returned receiver completes (with an error) once the call is no
    /// longer active — hung up by the app, ended by the PBX or transferred —
    /// so the caller can stop the call's receive loop.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_active_call(
        &self,
        call_token: String,
        call_id: String,
        owner: CallOwner,
        invite_raw: String,
        pbx_addr: SocketAddr,
        proxy_reg: Arc<RwLock<super::sip::proxy::ProxyRegistration>>,
        rtp_relay: Option<Arc<RtpRelay>>,
        local_sdp: String,
        contact: String,
    ) -> oneshot::Receiver<()> {
        let dialog = Dialog::from_uac(&invite_raw, pbx_addr);
        // Continue the CSeq space our INVITE started.
        let initial_cseq = message::extract_header(&invite_raw, "CSeq")
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap_or(1);
        let (ended_tx, ended_rx) = oneshot::channel();
        let (socket, identity) = {
            let reg = proxy_reg.read().await;
            (
                reg.socket.clone(),
                CallIdentity::new(owner, &call_token, &reg),
            )
        };
        let mut active_call = ActiveCall::new(
            identity,
            pbx_addr,
            proxy_reg,
            socket,
            dialog,
            initial_cseq,
            rtp_relay,
        );
        active_call._ended = Some(ended_tx);
        active_call.local_sdp = local_sdp;
        active_call.contact = contact;

        {
            let mut active = self.active.write().await;
            active.insert(call_id.clone(), active_call);
        }
        {
            let mut map = self.token_to_call_id.write().await;
            map.insert(call_token, call_id.clone());
        }
        self.save_call(&call_id).await;
        ended_rx
    }
}

/// Carrying calls over a restart.
impl HandoffManager {
    /// Keep answering `ended` for a call that ended before the restart.
    pub async fn restore_ended(&self, token: String, saved: SavedEnded) {
        let info = EndedCallInfo::from(saved);
        if (chrono::Utc::now() - info.ended_at).num_seconds() < ENDED_RETENTION_SECS {
            self.ended_calls.write().await.insert(token, info);
        }
    }

    /// Make `saved` an active call again on `proxy_reg`'s socket, whose local
    /// address becomes the call's. The returned receiver completes when the
    /// call is over.
    pub async fn restore_call(
        &self,
        saved: SavedCall,
        proxy_reg: Arc<RwLock<super::sip::proxy::ProxyRegistration>>,
        follows_registration: Option<String>,
    ) -> oneshot::Receiver<()> {
        let (socket, identity) = {
            let reg = proxy_reg.read().await;
            (
                reg.socket.clone(),
                CallIdentity::new(saved.owner, &saved.token, &reg),
            )
        };
        let local_addr = identity.local_addr;
        let mut call = ActiveCall::new(
            identity,
            saved.pbx_addr,
            proxy_reg,
            socket,
            saved.dialog,
            saved.local_cseq.saturating_add(RESTORE_CSEQ_JUMP),
            None,
        );
        call.created_at = saved.created_at;
        call.tls_name = saved.tls_name;
        call.follows_registration = follows_registration;
        // The offered description, if any: the phone has moved to it, and
        // the PBX may have accepted it.
        call.local_sdp = saved.offered_sdp.unwrap_or(saved.local_sdp);
        call.local_addr = local_addr;
        // The Contact names the address the PBX is to use from now on.
        call.contact = saved
            .contact
            .replace(&saved.local_addr.to_string(), &local_addr.to_string());
        call.originate = saved.originate;
        *call.originate_refer() = saved.originate_refer;
        call.invite_branch = saved.invite_branch;
        *call.last_2xx() = saved.last_2xx;
        *call.reinvite_ack() = saved.reinvite_ack;
        call.transfer_pending
            .store(saved.transfer_pending, Ordering::SeqCst);
        *call.transfer_track() = saved.transfer;
        let (ended_tx, ended_rx) = oneshot::channel();
        call._ended = Some(ended_tx);
        // A 2xx still unacknowledged is sent again. Without an ACK the
        // liveness check, not this, decides whether the call is over.
        let unacked = saved.awaiting_ack.and_then(|cseq| {
            let (last, ok) = call.last_2xx().clone()?;
            (last == cseq).then(|| {
                let (tx, rx) = oneshot::channel();
                *call.ack_wait() = Some((cseq, tx));
                (ok, rx)
            })
        });
        if let Some((ok, ack)) = unacked {
            let (socket, dest) = (call.socket.clone(), call.pbx_addr);
            tokio::spawn(async move {
                transaction::retransmit_until(&socket, dest, &ok, transaction::T2, ack).await;
            });
        }

        let call_id = saved.call_id;
        {
            let mut active = self.active.write().await;
            self.save(&call);
            active.insert(call_id.clone(), call);
        }
        self.token_to_call_id
            .write()
            .await
            .insert(saved.token, call_id);
        ended_rx
    }

    /// After a restore: end a call whose media stopped with the old process,
    /// else keep asking the PBX whether it still has the dialog: at once
    /// (which also shows it our new connection), when the connection is
    /// replaced, and slowly after that.
    pub async fn check_restored(self: &Arc<Self>, call_id: String, relayed: bool) {
        if relayed {
            tracing::warn!(call_id = %call_id, "Ending a relayed call: its media stopped with the restart");
            if let Err(e) = self.end_call_with_bye(&call_id, Some("no_media")).await {
                tracing::warn!(call_id = %call_id, "Failed to end a relayed call: {e}");
            }
            return;
        }
        self.resume_transfer(&call_id).await;
        let mut failures = self
            .active
            .read()
            .await
            .get(&call_id)
            .and_then(|c| c.socket.flow().map(|f| f.failures()));
        // Grows while questions fail to get through, and only an answer
        // resets it: a PBX that takes a connection and closes it is not asked
        // in a tight loop.
        let mut backoff = SIP_T1;
        // Whether a check was disowned (`unknown`, or 481) and no other answer
        // has come since. Silence and lost connections do not count.
        let mut disowned = false;
        loop {
            let (wait, unsent) = match self.check_dialog(&call_id).await {
                Check::Over => return,
                Check::Disowned if disowned => {
                    tracing::info!(call_id = %call_id, "Restored call is over at the PBX");
                    if let Err(e) = self
                        .end_call(&call_id, Some("bye_from_remote"), false)
                        .await
                    {
                        tracing::debug!(call_id = %call_id, "Call ended during the check: {e}");
                    }
                    return;
                }
                Check::Disowned => {
                    // Not to be hurried by a connection that drops meanwhile.
                    disowned = true;
                    backoff = SIP_T1;
                    tokio::time::sleep(self.confirm_delay).await;
                    continue;
                }
                Check::Answered => {
                    disowned = false;
                    backoff = SIP_T1;
                    (self.recheck_interval, false)
                }
                // The second answer is still to be had.
                Check::Silent if disowned => (self.confirm_delay, false),
                Check::Silent => (self.recheck_interval, false),
                Check::Unsent => (backoff.min(self.recheck_interval), true),
            };
            let replaced = async {
                if let Some(failures) = failures.as_mut() {
                    if failures.changed().await.is_ok() {
                        return;
                    }
                }
                std::future::pending().await
            };
            let lost = tokio::select! {
                _ = tokio::time::sleep(wait) => false,
                () = replaced => true,
            };
            if lost {
                tokio::time::sleep(backoff).await;
            }
            if lost || unsent {
                backoff = (backoff * 2).min(self.recheck_interval.max(SIP_T1));
            }
        }
    }

    /// Wait again for the outcome of a transfer the restart interrupted.
    async fn resume_transfer(&self, call_id: &str) {
        let consult = {
            let active = self.active.read().await;
            let Some(call) = active
                .get(call_id)
                .filter(|c| c.transfer_pending.load(Ordering::SeqCst))
            else {
                return;
            };
            let link = call.transfer_track().link.clone();
            match link {
                // Resumed with the call it is being replaced into.
                Some(TransferLink::ReplacedInto(_)) => return,
                Some(TransferLink::Replaces(consult)) => Some(consult),
                None => None,
            }
        };
        self.watch_transfer(call_id, consult, true).await;
    }

    /// Connect a restored stream call and put the connection's address in its
    /// Contact.
    async fn connect_restored(&self, call_id: &str) -> std::io::Result<()> {
        let (socket, proxy_reg) = match self.active.read().await.get(call_id) {
            Some(call) => (call.socket.clone(), call.proxy_reg.clone()),
            None => return Ok(()),
        };
        // Only a restored call has a connection of its own to keep up.
        let Some(flow) = socket.flow().filter(|f| f.has_home()) else {
            return Ok(());
        };
        flow.connect_home().await?;
        let Some(local_addr) = flow.local_addr() else {
            return Ok(());
        };
        proxy_reg.write().await.local_addr = local_addr;
        if let Some(call) = self.active.write().await.get_mut(call_id) {
            if call.local_addr != local_addr {
                call.contact = call
                    .contact
                    .replace(&call.local_addr.to_string(), &local_addr.to_string());
                call.local_addr = local_addr;
                self.save(call);
            }
        }
        Ok(())
    }

    /// Ask the PBX about a dialog with an OPTIONS inside it, which also shows
    /// it where we now are. It is disowned if the PBX says it does not know
    /// the dialog, or answers 481; [`Self::check_restored`] decides.
    async fn check_dialog(self: &Arc<Self>, call_id: &str) -> Check {
        if let Err(e) = self.connect_restored(call_id).await {
            tracing::debug!(call_id = %call_id, "Cannot reconnect to the PBX: {e}");
            return if self.active.read().await.contains_key(call_id) {
                Check::Unsent
            } else {
                Check::Over
            };
        }
        let (dialog, pbx_addr, proxy_reg, contact, cseq) = {
            let active = self.active.read().await;
            let Some(call) = active.get(call_id) else {
                return Check::Over;
            };
            let turn = (
                call.dialog.clone(),
                call.pbx_addr,
                call.proxy_reg.clone(),
                call.contact.clone(),
                call.next_cseq(),
            );
            self.save(call);
            turn
        };
        let (socket, local_addr) = {
            let reg = proxy_reg.read().await;
            (reg.socket.clone(), reg.local_addr)
        };
        let branch = message::generate_branch();
        let contact_header = if contact.is_empty() {
            String::new()
        } else {
            format!("Contact: <{contact}>\r\n")
        };
        let options = build_in_dialog_request(
            "OPTIONS",
            &dialog,
            cseq,
            local_addr,
            &branch,
            &contact_header,
        );
        // A connection that fails takes the question with it: a
        // retransmission on the next one would carry this one's Contact.
        let broken = socket.flow().map(|f| f.failures());
        let broken = async {
            if let Some(mut broken) = broken {
                if broken.changed().await.is_ok() {
                    return;
                }
            }
            std::future::pending().await
        };
        let mut sent = false;
        let answered = tokio::select! {
            biased;
            () = broken => return Check::Unsent,
            answered = self.transaction(&socket, pbx_addr, &options, &branch, self.probe_timeout, &mut sent) => answered,
        };
        let response = match answered {
            Ok(response) => response,
            Err(TransferError::Send(_)) => return Check::Unsent,
            Err(_) => return Check::Silent,
        };
        let unknown = message::parse_status_code(&response) == Some(481)
            || message::extract_header(&response, "X-Aria-Dialog")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("unknown"));
        if unknown {
            Check::Disowned
        } else {
            Check::Answered
        }
    }
}

/// What came of one check of a restored call.
enum Check {
    /// The call is no longer active.
    Over,
    /// The PBX answered; the call stays.
    Answered,
    /// The PBX answered that it has no such dialog.
    Disowned,
    /// The PBX was asked and said nothing; the call stays.
    Silent,
    /// The question could not be sent; the call stays.
    Unsent,
}

/// A re-INVITE on `dialog` offering `sdp`, with our Contact.
fn build_reinvite(
    dialog: &Dialog,
    cseq: u32,
    local_addr: SocketAddr,
    branch: &str,
    contact: &str,
    sdp: &str,
) -> String {
    let contact_header = if contact.is_empty() {
        String::new()
    } else {
        format!("Contact: <{contact}>\r\n")
    };
    let head = build_in_dialog_request(
        "INVITE",
        dialog,
        cseq,
        local_addr,
        branch,
        &format!("{contact_header}Content-Type: application/sdp\r\n"),
    );
    let head = head
        .strip_suffix("Content-Length: 0\r\n\r\n")
        .unwrap_or(&head);
    format!("{head}Content-Length: {}\r\n\r\n{sdp}", sdp.len())
}

/// Information about a pending incoming call, sent to the mobile app.
#[derive(serde::Serialize)]
pub struct CallOffer {
    pub call_token: String,
    pub caller_uri: String,
    pub caller_name: Option<String>,
    pub sdp_offer: String,
    /// The INVITE's `X-Aria-Move` value when the PBX is moving a call to
    /// this device; the app compares it with the move it requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_aria_move: Option<String>,
    /// The INVITE's `X-Aria-Hold-Return` value when a held call's far party
    /// is back, and the business name from `X-Aria-Hold-Return-Name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_aria_hold_return: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_aria_hold_return_name: Option<String>,
    /// The INVITE's `X-Aria-Returning` value (`move`) when the PBX is ringing
    /// the user's own call back to them after a failed move. Omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_aria_returning: Option<String>,
    /// The INVITE's `X-Aria-Originate` when the PBX asks the app to place a
    /// call: `{"id": <uuid>, "to": <destination>}`. Omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_aria_originate: Option<message::Originate>,
    /// The INVITE's `X-Aria-Caller-Verification` for a call from a carrier:
    /// `{"result": "passed", "attest": "A"}` (`attest` omitted when none).
    /// Omitted for an internal call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_aria_caller_verification: Option<message::CallerVerification>,
}

impl CallStatus {
    fn active(progress: TransferProgress) -> Self {
        let (transfer, transfer_code) = match progress {
            TransferProgress::None => (None, None),
            TransferProgress::Pending => (Some("pending"), None),
            TransferProgress::Failed(code) => (Some("failed"), Some(code)),
        };
        Self::Active {
            transfer,
            transfer_code,
            originate_refer: None,
        }
    }
}

/// Status of a call from the gateway's perspective.
#[derive(serde::Serialize)]
#[serde(tag = "status")]
pub enum CallStatus {
    #[serde(rename = "pending")]
    Pending,
    #[serde(rename = "active")]
    Active {
        /// `"pending"` or `"failed"` once a transfer was accepted; omitted
        /// otherwise.
        #[serde(skip_serializing_if = "Option::is_none")]
        transfer: Option<&'static str>,
        /// SIP status of a failed transfer (408 if it never reported).
        #[serde(skip_serializing_if = "Option::is_none")]
        transfer_code: Option<u16>,
        /// Set once the PBX REFERred the call to the destination it
        /// announced in `x_aria_originate`: `{"id", "to"}`. The app places
        /// the outgoing call itself.
        #[serde(skip_serializing_if = "Option::is_none")]
        originate_refer: Option<message::Originate>,
    },
    #[serde(rename = "ended")]
    Ended(EndedCallInfo),
    #[serde(rename = "unknown")]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    const PBX: &str = "10.0.0.1:5060";

    fn pbx_addr() -> SocketAddr {
        PBX.parse().unwrap()
    }

    fn local_addr() -> SocketAddr {
        "192.168.1.10:40000".parse().unwrap()
    }

    const INBOUND_INVITE: &str = "\
INVITE sip:1001@192.168.1.10:40000 SIP/2.0\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-inv\r\n\
Record-Route: <sip:10.0.0.1;lr>, <sip:edge.example.com;lr>\r\n\
Record-Route: <sip:core.example.com;lr>\r\n\
From: \"Bob\" <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
To: <sip:1001@pbx.example.com>\r\n\
Call-ID: inbound-call-1\r\n\
CSeq: 102 INVITE\r\n\
Contact: <sip:2000@10.0.0.1:5060;transport=udp>\r\n\
Content-Length: 0\r\n\r\n";

    const INBOUND_200: &str = "\
SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-inv\r\n\
From: \"Bob\" <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
To: <sip:1001@pbx.example.com>;tag=gwtag\r\n\
Call-ID: inbound-call-1\r\n\
CSeq: 102 INVITE\r\n\
Contact: <sip:aria-gateway@192.168.1.10:40000>\r\n\
Content-Length: 0\r\n\r\n";

    const OUTBOUND_200: &str = "\
SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP 192.168.1.10:40000;branch=z9hG4bK-out;rport\r\n\
Record-Route: <sip:a.example.com;lr>\r\n\
Record-Route: <sip:b.example.com;lr>\r\n\
From: \"Alice\" <sip:1001@pbx.example.com>;tag=gwtag\r\n\
To: <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
Call-ID: outbound-call-1\r\n\
CSeq: 2 INVITE\r\n\
Contact: <sip:2000@10.0.0.1:5060>\r\n\
Content-Length: 0\r\n\r\n";

    // ── Target validation ───────────────────────────────────────────────────

    /// Who answered survives a restart, and a row an older gateway wrote is
    /// still read.
    #[test]
    fn a_saved_ended_call_keeps_who_answered() {
        let info = EndedCallInfo {
            reason: "cancelled".to_string(),
            ended_at: chrono::Utc::now(),
            owner: CallOwner::Device("d".into()),
            originate_refer: None,
            cancel_reason: Some(message::CANCEL_ANSWERED_ELSEWHERE),
            answered_by_name: Some("Ben".to_string()),
            answered_by_number: Some("1004".to_string()),
        };
        let mut row = serde_json::to_value(info.saved()).unwrap();
        let read = |row: &serde_json::Value| {
            EndedCallInfo::from(serde_json::from_value::<SavedEnded>(row.clone()).unwrap())
        };
        assert_eq!(read(&row).answered_by_name.as_deref(), Some("Ben"));
        assert_eq!(read(&row).answered_by_number.as_deref(), Some("1004"));
        let fields = row.as_object_mut().unwrap();
        fields.remove("answered_by_name");
        fields.remove("answered_by_number");
        let old = read(&row);
        assert_eq!(old.cancel_reason, Some("answered_elsewhere"));
        assert_eq!((old.answered_by_name, old.answered_by_number), (None, None));
    }

    #[test]
    fn accepts_numbers_and_extensions() {
        for t in ["1002", "+15551234567", "*97", "1#", "ext.2_a-b"] {
            assert_eq!(
                TransferTarget::parse(t),
                Ok(TransferTarget::Number(t.to_string())),
                "{t}"
            );
        }
        assert_eq!(
            TransferTarget::parse("  1002 "),
            Ok(TransferTarget::Number("1002".into()))
        );
    }

    #[test]
    fn accepts_sip_uris() {
        for t in [
            "sip:1002@pbx.example.com",
            "SIP:bob@10.0.0.5",
            "sips:alice@example.com:5061;transport=tls",
            "sip:+15551234567@pbx.example.com;user=phone",
            "sip:pbx.example.com",
            "sip:1%23@pbx.example.com",
        ] {
            assert_eq!(
                TransferTarget::parse(t),
                Ok(TransferTarget::Uri(t.to_string())),
                "{t}"
            );
        }
    }

    #[test]
    fn rejects_empty_and_oversized_targets() {
        assert!(TransferTarget::parse("").is_err());
        assert!(TransferTarget::parse("   ").is_err());
        assert!(TransferTarget::parse(&"1".repeat(MAX_TARGET_LEN + 1)).is_err());
        assert!(TransferTarget::parse(&"1".repeat(MAX_TARGET_LEN)).is_ok());
    }

    #[test]
    fn rejects_header_injection() {
        for t in [
            "1002\r\nX-Evil: 1",
            "1002\nX-Evil: 1",
            "1002\rX",
            "sip:a@b\r\nX-Evil: 1",
            "sip:a@b>\r\nX-Evil: 1",
            "<sip:a@b>",
            "sip:a@b>",
            "sip:<a@b",
            "sip:\"x\"@b",
            "sip:a@b,sip:c@d",
            "sip:a@b?Replaces=abc",
            "sip:a@b;method=BYE",
            "sip:a@b;METHOD=INVITE",
            "sip:a@b;%6dethod=BYE",
            "sip:a@b;%4D%45%54%48%4F%44=BYE",
            "sip:a@b;user=phone;meth%6Fd=BYE",
            "sip:a@b;method",
            "sip:a%0d%0aX@b",
            "sip:a%0A@b",
            "sip:a%3e@b",
            "sip:a%00@b",
            "1002\0",
            "10 02",
            "10\t02",
            "1002>",
        ] {
            assert!(
                TransferTarget::parse(t).is_err(),
                "{t:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_malformed_targets() {
        for t in [
            "sip:",
            "sip:@host",
            "sip:a@",
            "sip:a@b@c",
            "sip:a@:5060",
            "sip:a%zz@b",
            "sip:a%2",
            "tel:+15551234567",
            "1002@host",
            "ünïcode",
        ] {
            assert!(
                TransferTarget::parse(t).is_err(),
                "{t:?} should be rejected"
            );
        }
    }

    #[test]
    fn refer_to_uri_places_numbers_in_pbx_domain() {
        let n = TransferTarget::parse("1002").unwrap();
        assert_eq!(
            n.refer_to_uri("pbx.example.com"),
            "sip:1002@pbx.example.com"
        );

        let hash = TransferTarget::parse("*72#").unwrap();
        assert_eq!(
            hash.refer_to_uri("pbx.example.com"),
            "sip:*72%23@pbx.example.com"
        );

        let uri = TransferTarget::parse("sip:2000@other.example.com").unwrap();
        assert_eq!(
            uri.refer_to_uri("pbx.example.com"),
            "sip:2000@other.example.com"
        );
    }

    // ── Dialog construction ─────────────────────────────────────────────────

    #[test]
    fn uas_dialog_swaps_from_and_to_and_keeps_our_tag() {
        let d = Dialog::from_uas(INBOUND_INVITE, INBOUND_200, pbx_addr());
        assert_eq!(d.call_id, "inbound-call-1");
        assert_eq!(d.local, "<sip:1001@pbx.example.com>;tag=gwtag");
        assert_eq!(d.remote, "\"Bob\" <sip:2000@pbx.example.com>;tag=pbxtag");
        assert_eq!(d.remote_target, "sip:2000@10.0.0.1:5060;transport=udp");
        assert_eq!(
            d.route_set,
            vec![
                "<sip:10.0.0.1;lr>",
                "<sip:edge.example.com;lr>",
                "<sip:core.example.com;lr>"
            ]
        );
    }

    #[test]
    fn uac_dialog_keeps_from_and_to_and_reverses_routes() {
        let d = Dialog::from_uac(OUTBOUND_200, pbx_addr());
        assert_eq!(d.call_id, "outbound-call-1");
        assert_eq!(d.local, "\"Alice\" <sip:1001@pbx.example.com>;tag=gwtag");
        assert_eq!(d.remote, "<sip:2000@pbx.example.com>;tag=pbxtag");
        assert_eq!(d.remote_target, "sip:2000@10.0.0.1:5060");
        assert_eq!(
            d.route_set,
            vec!["<sip:b.example.com;lr>", "<sip:a.example.com;lr>"]
        );
    }

    #[test]
    fn dialog_falls_back_to_pbx_address_without_contact() {
        let invite =
            INBOUND_INVITE.replace("Contact: <sip:2000@10.0.0.1:5060;transport=udp>\r\n", "");
        let d = Dialog::from_uas(&invite, INBOUND_200, pbx_addr());
        assert_eq!(d.remote_target, "sip:unknown@10.0.0.1");
    }

    #[test]
    fn split_header_values_ignores_commas_inside_brackets_and_quotes() {
        let lines = vec![
            "<sip:a;lr>, \"x, y\" <sip:b;lr>".to_string(),
            "<sip:c;foo=1,2>".to_string(),
        ];
        assert_eq!(
            split_header_values(&lines),
            vec!["<sip:a;lr>", "\"x, y\" <sip:b;lr>", "<sip:c;foo=1,2>"]
        );
    }

    // ── REFER construction ──────────────────────────────────────────────────

    fn header_lines(msg: &str) -> Vec<&str> {
        msg.split("\r\n\r\n")
            .next()
            .unwrap()
            .split("\r\n")
            .collect()
    }

    #[test]
    fn refer_is_built_on_the_dialog() {
        let d = Dialog::from_uas(INBOUND_INVITE, INBOUND_200, pbx_addr());
        let refer = build_refer(
            &d,
            1,
            local_addr(),
            "z9hG4bK-ref",
            "sip:1002@pbx.example.com",
            None,
        );
        let lines = header_lines(&refer);

        assert_eq!(
            lines[0],
            "REFER sip:2000@10.0.0.1:5060;transport=udp SIP/2.0"
        );
        assert_eq!(
            lines[1],
            "Via: SIP/2.0/UDP 192.168.1.10:40000;branch=z9hG4bK-ref;rport"
        );
        for expected in [
            "Max-Forwards: 70",
            "Route: <sip:10.0.0.1;lr>",
            "Route: <sip:edge.example.com;lr>",
            "Route: <sip:core.example.com;lr>",
            "From: <sip:1001@pbx.example.com>;tag=gwtag",
            "To: \"Bob\" <sip:2000@pbx.example.com>;tag=pbxtag",
            "Call-ID: inbound-call-1",
            "CSeq: 1 REFER",
            "Contact: <sip:aria-gateway@192.168.1.10:40000>",
            "Refer-To: <sip:1002@pbx.example.com>",
            "Referred-By: <sip:1001@pbx.example.com>",
            "Content-Length: 0",
        ] {
            assert!(
                lines.contains(&expected),
                "missing {expected:?} in\n{refer}"
            );
        }
        assert!(refer.ends_with("Content-Length: 0\r\n\r\n"));

        // Routes come in route-set order, before From.
        let pos = |h: &str| lines.iter().position(|l| *l == h).unwrap();
        assert!(pos("Route: <sip:10.0.0.1;lr>") < pos("Route: <sip:edge.example.com;lr>"));
        assert!(
            pos("Route: <sip:core.example.com;lr>")
                < pos("From: <sip:1001@pbx.example.com>;tag=gwtag")
        );

        // Every header line is well-formed and nothing is duplicated.
        for line in &lines[1..] {
            assert!(line.contains(": "), "malformed header line {line:?}");
        }
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("Refer-To:")).count(),
            1
        );
    }

    #[test]
    fn refer_for_outgoing_call_does_not_swap_parties() {
        let d = Dialog::from_uac(OUTBOUND_200, pbx_addr());
        let refer = build_refer(
            &d,
            3,
            local_addr(),
            "z9hG4bK-x",
            "sip:1002@pbx.example.com",
            None,
        );
        let lines = header_lines(&refer);
        assert_eq!(lines[0], "REFER sip:2000@10.0.0.1:5060 SIP/2.0");
        assert!(lines.contains(&"From: \"Alice\" <sip:1001@pbx.example.com>;tag=gwtag"));
        assert!(lines.contains(&"To: <sip:2000@pbx.example.com>;tag=pbxtag"));
        assert!(lines.contains(&"CSeq: 3 REFER"));
        assert!(lines.contains(&"Route: <sip:b.example.com;lr>"));
    }

    #[test]
    fn refer_header_cannot_be_split_by_a_validated_target() {
        let d = Dialog::from_uas(INBOUND_INVITE, INBOUND_200, pbx_addr());
        let target = TransferTarget::parse("sip:1002@pbx.example.com;user=phone").unwrap();
        let refer = build_refer(&d, 1, local_addr(), "b", &target.refer_to_uri("pbx"), None);
        let lines = header_lines(&refer);
        assert!(lines.contains(&"Refer-To: <sip:1002@pbx.example.com;user=phone>"));
    }

    #[test]
    fn bye_uses_same_dialog_and_given_cseq() {
        let d = Dialog::from_uas(INBOUND_INVITE, INBOUND_200, pbx_addr());
        let bye = build_in_dialog_request("BYE", &d, 2, local_addr(), "z9hG4bK-bye", "");
        let lines = header_lines(&bye);
        assert_eq!(lines[0], "BYE sip:2000@10.0.0.1:5060;transport=udp SIP/2.0");
        assert!(lines.contains(&"CSeq: 2 BYE"));
        assert!(lines.contains(&"From: <sip:1001@pbx.example.com>;tag=gwtag"));
        assert!(!bye.contains("Refer-To"));
    }

    // ── NOTIFY / response handling ──────────────────────────────────────────

    fn notify(event: &str, frag: &str) -> String {
        notify_with_state(event, frag, "active;expires=60")
    }

    fn notify_with_state(event: &str, frag: &str, state: &str) -> String {
        format!(
            "NOTIFY sip:aria-gateway@192.168.1.10:40000 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-n\r\n\
             From: <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
             To: <sip:1001@pbx.example.com>;tag=gwtag\r\n\
             Call-ID: outbound-call-1\r\n\
             CSeq: 103 NOTIFY\r\n\
             Event: {event}\r\n\
             Subscription-State: {state}\r\n\
             Content-Type: message/sipfrag;version=2.0\r\n\
             Content-Length: {}\r\n\r\n{frag}",
            frag.len()
        )
    }

    #[test]
    fn refer_notify_status_reads_sipfrag() {
        assert_eq!(
            refer_notify_status(&notify("refer", "SIP/2.0 200 OK\r\n")),
            Some(200)
        );
        assert_eq!(
            refer_notify_status(&notify("refer;id=7", "SIP/2.0 100 Trying\r\n")),
            Some(100)
        );
        assert_eq!(
            refer_notify_status(&notify("REFER", "SIP/2.0 486 Busy Here\r\n")),
            Some(486)
        );
        assert_eq!(
            refer_notify_status(&notify("dialog", "SIP/2.0 200 OK\r\n")),
            None
        );
        assert_eq!(refer_notify_status(&notify("refer", "garbage")), None);
    }

    #[tokio::test]
    async fn refer_final_response_is_delivered_by_branch() {
        let mgr = HandoffManager::new();
        let (tx, rx) = oneshot::channel();
        let own = Arc::new(crate::sip::transport::SipSocket::from(
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let other = Arc::new(crate::sip::transport::SipSocket::from(
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        lock_refers(&mgr.pending_refers).insert("z9hG4bK-ref".into(), (tx, own.clone()));

        let resp = |status: &str, branch: &str| {
            format!(
                "SIP/2.0 {status}\r\n\
                 Via: SIP/2.0/UDP 192.168.1.10:40000;branch={branch};rport\r\n\
                 Call-ID: inbound-call-1\r\n\
                 CSeq: 1 REFER\r\n\
                 Content-Length: 0\r\n\r\n"
            )
        };

        // Provisional and unrelated responses don't complete the transaction.
        mgr.handle_refer_response(&resp("100 Trying", "z9hG4bK-ref"))
            .await;
        mgr.handle_refer_response(&resp("202 Accepted", "z9hG4bK-other"))
            .await;
        assert!(lock_refers(&mgr.pending_refers).contains_key("z9hG4bK-ref"));

        // A response on another socket can't complete it either.
        mgr.handle_refer_response_on(&resp("202 Accepted", "z9hG4bK-ref"), &other)
            .await;
        assert!(lock_refers(&mgr.pending_refers).contains_key("z9hG4bK-ref"));

        mgr.handle_refer_response_on(&resp("202 Accepted", "z9hG4bK-ref"), &own)
            .await;
        assert_eq!(rx.await, Ok(resp("202 Accepted", "z9hG4bK-ref")));
        assert!(lock_refers(&mgr.pending_refers).is_empty());
    }

    #[tokio::test]
    async fn transfer_rejects_bad_target_before_lookup_and_unknown_token() {
        let mgr = HandoffManager::new();
        assert_eq!(
            mgr.transfer_call("no-such-token", "1002\r\nX: y").await,
            Err(TransferError::InvalidTarget(
                "target contains characters not allowed in a number or extension"
            ))
        );
        assert_eq!(
            mgr.transfer_call("no-such-token", "1002").await,
            Err(TransferError::NotFound)
        );
    }

    // ── End-to-end over UDP with a fake PBX ─────────────────────────────────

    struct Harness {
        mgr: Arc<HandoffManager>,
        pbx: tokio::net::UdpSocket,
    }

    async fn outgoing_call_harness() -> Harness {
        outgoing_call_harness_with(HandoffManager::new()).await
    }

    async fn outgoing_call_harness_with(mgr: HandoffManager) -> Harness {
        use crate::sip::proxy::ProxyRegistration;
        use tokio::net::UdpSocket;

        let mgr = Arc::new(mgr);
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let reg = Arc::new(RwLock::new(ProxyRegistration::for_test(
            gw,
            "pbx.example.com",
            mgr.clone(),
        )));
        mgr.register_active_call(
            "tok".into(),
            "outbound-call-1".into(),
            CallOwner::User("alice".into()),
            OUTBOUND_200.into(),
            pbx.local_addr().unwrap(),
            reg,
            None,
            "v=0\r\n".into(),
            "sip:gw@127.0.0.1".into(),
        )
        .await;
        Harness { mgr, pbx }
    }

    async fn recv_text(sock: &tokio::net::UdpSocket) -> String {
        let mut buf = vec![0u8; 65535];
        let len = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
            .await
            .expect("timed out waiting for SIP message")
            .unwrap();
        String::from_utf8(buf[..len].to_vec()).unwrap()
    }

    fn response_to(request: &str, status: &str) -> String {
        format!(
            "SIP/2.0 {status}\r\n\
             Via: {}\r\n\
             Call-ID: {}\r\n\
             CSeq: {}\r\n\
             Content-Length: 0\r\n\r\n",
            message::extract_header(request, "Via").unwrap(),
            message::extract_header(request, "Call-ID").unwrap(),
            message::extract_header(request, "CSeq").unwrap(),
        )
    }

    #[tokio::test]
    async fn accepted_transfer_then_notify_200_ends_the_call() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;

        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };

        let refer = recv_text(&pbx).await;
        assert!(refer.starts_with("REFER sip:2000@10.0.0.1:5060 SIP/2.0\r\n"));
        // Continues the CSeq space after our INVITE (CSeq 2).
        assert_eq!(message::extract_header(&refer, "CSeq").unwrap(), "3 REFER");
        assert_eq!(
            message::extract_header(&refer, "Refer-To").unwrap(),
            "<sip:1002@pbx.example.com>"
        );

        mgr.handle_refer_response(&response_to(&refer, "202 Accepted"))
            .await;
        assert_eq!(task.await.unwrap(), Ok(()));
        assert!(matches!(
            mgr.get_call_status("tok").await,
            CallStatus::Active { .. }
        ));

        // Progress NOTIFYs leave the call alone; a 200 sipfrag ends it.
        mgr.handle_notify(
            "outbound-call-1",
            &notify("refer", "SIP/2.0 180 Ringing\r\n"),
        )
        .await;
        assert!(mgr.is_call_active("outbound-call-1").await);
        mgr.handle_notify("outbound-call-1", &notify("refer", "SIP/2.0 200 OK\r\n"))
            .await;

        let bye = recv_text(&pbx).await;
        assert!(bye.starts_with("BYE sip:2000@10.0.0.1:5060 SIP/2.0\r\n"));
        assert_eq!(message::extract_header(&bye, "CSeq").unwrap(), "4 BYE");
        assert!(!mgr.is_call_active("outbound-call-1").await);
        match mgr.get_call_status("tok").await {
            CallStatus::Ended(info) => assert_eq!(info.reason, "transferred"),
            _ => panic!("call should be ended"),
        }
    }

    fn sdp_at(ip: &str, port: u16, version: u32) -> String {
        format!(
            "v=0\r\no=phone 42 {version} IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n"
        )
    }

    fn answer_to(request: &str, status: &str, body: &str) -> String {
        format!(
            "SIP/2.0 {status}\r\n\
             Via: {}\r\n\
             From: {}\r\n\
             To: {}\r\n\
             Call-ID: {}\r\n\
             CSeq: {}\r\n\
             Content-Type: application/sdp\r\n\
             Content-Length: {}\r\n\r\n{body}",
            message::extract_header(request, "Via").unwrap(),
            message::extract_header(request, "From").unwrap(),
            message::extract_header(request, "To").unwrap(),
            message::extract_header(request, "Call-ID").unwrap(),
            message::extract_header(request, "CSeq").unwrap(),
            body.len(),
        )
    }

    #[tokio::test]
    async fn media_update_re_invites_the_pbx_with_the_new_address_and_acks() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move {
                mgr.update_media("tok", &sdp_at("198.51.100.7", 40000, 1))
                    .await
            })
        };
        let invite = recv_text(&pbx).await;
        assert!(
            invite.starts_with("INVITE sip:2000@10.0.0.1:5060 SIP/2.0\r\n"),
            "{invite}"
        );
        assert_eq!(
            message::extract_header(&invite, "CSeq").unwrap(),
            "3 INVITE"
        );
        assert_eq!(
            message::extract_header(&invite, "Call-ID").unwrap(),
            "outbound-call-1"
        );
        assert!(message::extract_to_tag(&invite).is_some(), "in-dialog");
        assert_eq!(
            message::extract_header(&invite, "Content-Type").unwrap(),
            "application/sdp"
        );
        let body = invite.split_once("\r\n\r\n").unwrap().1;
        assert!(body.contains("c=IN IP4 198.51.100.7\r\n"));
        assert!(body.contains("m=audio 40000 "));
        assert_eq!(
            message::extract_header(&invite, "Content-Length").unwrap(),
            body.len().to_string()
        );

        let answer = sdp_at("203.0.113.9", 30000, 2);
        mgr.handle_refer_response(&answer_to(&invite, "200 OK", &answer))
            .await;
        assert_eq!(task.await.unwrap().unwrap(), answer);
        let ack = recv_text(&pbx).await;
        assert!(
            ack.starts_with("ACK sip:2000@10.0.0.1:5060 SIP/2.0\r\n"),
            "{ack}"
        );
        assert_eq!(message::extract_header(&ack, "CSeq").unwrap(), "3 ACK");
        assert!(mgr.is_call_active("outbound-call-1").await);
    }

    #[tokio::test]
    async fn a_repeated_2xx_to_the_re_invite_gets_the_ack_again() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move {
                mgr.update_media("tok", &sdp_at("198.51.100.7", 40000, 1))
                    .await
            })
        };
        let invite = recv_text(&pbx).await;
        let ok = answer_to(&invite, "200 OK", &sdp_at("203.0.113.9", 30000, 2));
        mgr.handle_refer_response(&ok).await;
        task.await.unwrap().unwrap();
        let ack = recv_text(&pbx).await;
        let reg = mgr.active.read().await["outbound-call-1"].proxy_reg.clone();
        let gw = reg.read().await.socket.clone();
        let pbx_addr = pbx.local_addr().unwrap();
        assert!(mgr.repeat_reinvite_ack(&ok, &gw, pbx_addr).await);
        assert_eq!(recv_text(&pbx).await, ack);
    }

    #[tokio::test]
    async fn a_second_media_update_bumps_the_session_version_again() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        for (round, want) in [(0u32, "o=phone 42 6 "), (1, "o=phone 42 7 ")] {
            let task = {
                let mgr = mgr.clone();
                // The phone restarts its own numbering; the gateway keeps
                // the dialog's origin and increments it.
                let first = round == 0;
                tokio::spawn(async move {
                    let sdp = if first {
                        sdp_at("198.51.100.7", 40000, 6)
                    } else {
                        sdp_at("192.0.2.1", 41000, 1)
                    };
                    mgr.update_media("tok", &sdp).await
                })
            };
            let invite = recv_text(&pbx).await;
            // First: the call's original SDP had no o= line, so the
            // phone's is used. Then the previous origin, version + 1.
            assert!(invite.contains(want), "{invite}");
            mgr.handle_refer_response(&answer_to(&invite, "200 OK", "v=0\r\n"))
                .await;
            task.await.unwrap().unwrap();
            let _ack = recv_text(&pbx).await;
        }
    }

    #[tokio::test]
    async fn a_refused_media_update_keeps_the_call_and_acks_the_refusal() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move {
                mgr.update_media("tok", &sdp_at("198.51.100.7", 40000, 1))
                    .await
            })
        };
        let invite = recv_text(&pbx).await;
        mgr.handle_refer_response(&answer_to(&invite, "488 Not Acceptable Here", ""))
            .await;
        assert_eq!(task.await.unwrap(), Err(MediaUpdateError::Rejected(488)));
        let ack = recv_text(&pbx).await;
        assert!(ack.starts_with("ACK "), "{ack}");
        assert_eq!(
            message::extract_via_branch(&ack),
            message::extract_via_branch(&invite),
            "non-2xx ACK is in the INVITE's transaction"
        );
        assert!(mgr.is_call_active("outbound-call-1").await);
    }

    #[tokio::test]
    async fn media_updates_are_validated_and_need_a_live_call() {
        let Harness { mgr, .. } = outgoing_call_harness().await;
        assert!(matches!(
            mgr.update_media("tok", "not sdp").await,
            Err(MediaUpdateError::InvalidSdp(_))
        ));
        assert!(matches!(
            mgr.update_media("tok", "v=0\r\ns=-\r\n").await,
            Err(MediaUpdateError::InvalidSdp(_))
        ));
        assert!(matches!(
            mgr.update_media("tok", &format!("{}a=x:\u{0}\r\n", sdp_at("1.2.3.4", 5, 1)))
                .await,
            Err(MediaUpdateError::InvalidSdp(_))
        ));
        assert_eq!(
            mgr.update_media("nope", &sdp_at("1.2.3.4", 5, 1)).await,
            Err(MediaUpdateError::NotFound)
        );
    }

    /// Start a media update of call "tok" to `ip` in its own task.
    fn spawn_update(
        mgr: &Arc<HandoffManager>,
        ip: &str,
    ) -> tokio::task::JoinHandle<Result<String, MediaUpdateError>> {
        let mgr = mgr.clone();
        let sdp = sdp_at(ip, 40000, 1);
        tokio::spawn(async move { mgr.update_media("tok", &sdp).await })
    }

    /// Wait until the update to `ip` is the one queued behind the re-INVITE
    /// in flight: the queue itself says so, so no timing is assumed.
    async fn queued(mgr: &Arc<HandoffManager>, ip: &str) {
        let want = format!("c=IN IP4 {ip}\r\n");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            {
                let active = mgr.active.read().await;
                let call = &active["outbound-call-1"];
                if lock_media(&call.media_queue)
                    .next
                    .as_ref()
                    .is_some_and(|q| q.sdp.contains(&want))
                {
                    return;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the update to {ip} was never queued"
            );
            tokio::task::yield_now().await;
        }
    }

    /// Wait until nothing arrives on `sock` for `ms`.
    async fn nothing_for(sock: &tokio::net::UdpSocket, ms: u64) {
        let mut buf = vec![0u8; 65535];
        let got = tokio::time::timeout(Duration::from_millis(ms), sock.recv(&mut buf)).await;
        assert!(
            got.is_err(),
            "unexpected: {}",
            String::from_utf8_lossy(&buf[..got.unwrap().unwrap()])
        );
    }

    #[tokio::test]
    async fn a_media_update_during_another_waits_and_is_sent_next() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let first = spawn_update(&mgr, "198.51.100.7");
        let invite1 = recv_text(&pbx).await;
        let second = spawn_update(&mgr, "198.51.100.8");
        queued(&mgr, "198.51.100.8").await;
        // One re-INVITE at a time.
        nothing_for(&pbx, 300).await;
        assert!(!second.is_finished(), "the second update is not refused");

        let answer1 = sdp_at("203.0.113.9", 30000, 2);
        mgr.handle_refer_response(&answer_to(&invite1, "200 OK", &answer1))
            .await;
        assert_eq!(first.await.unwrap().unwrap(), answer1);
        let ack1 = recv_text(&pbx).await;
        assert!(ack1.starts_with("ACK "), "{ack1}");

        let invite2 = recv_text(&pbx).await;
        assert!(invite2.starts_with("INVITE "), "{invite2}");
        assert!(invite2.contains("c=IN IP4 198.51.100.8\r\n"), "{invite2}");
        assert_eq!(
            message::extract_header(&invite2, "CSeq").unwrap(),
            "4 INVITE"
        );
        let answer2 = sdp_at("203.0.113.9", 30002, 3);
        mgr.handle_refer_response(&answer_to(&invite2, "200 OK", &answer2))
            .await;
        assert_eq!(second.await.unwrap().unwrap(), answer2);
    }

    /// Only the newest queued update waits: an older one is answered
    /// `Superseded` at once (never another offer's answer), and only the
    /// newest offer is sent.
    #[tokio::test]
    async fn a_newer_queued_media_update_supersedes_an_older_one() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let first = spawn_update(&mgr, "198.51.100.7");
        let invite1 = recv_text(&pbx).await;
        let older = spawn_update(&mgr, "198.51.100.8");
        queued(&mgr, "198.51.100.8").await;
        let newer = spawn_update(&mgr, "198.51.100.9");
        assert_eq!(older.await.unwrap(), Err(MediaUpdateError::Superseded));
        queued(&mgr, "198.51.100.9").await;

        mgr.handle_refer_response(&answer_to(&invite1, "200 OK", "v=0\r\n"))
            .await;
        first.await.unwrap().unwrap();
        let _ack1 = recv_text(&pbx).await;

        let invite2 = recv_text(&pbx).await;
        assert!(invite2.contains("c=IN IP4 198.51.100.9\r\n"), "{invite2}");
        let answer = sdp_at("203.0.113.9", 30004, 4);
        mgr.handle_refer_response(&answer_to(&invite2, "200 OK", &answer))
            .await;
        let _ack2 = recv_text(&pbx).await;
        nothing_for(&pbx, 300).await;
        assert_eq!(newer.await.unwrap().unwrap(), answer);
    }

    /// Three updates arrive while one is in flight: the first two are
    /// superseded in turn, and only the third is sent, next.
    #[tokio::test]
    async fn of_many_concurrent_media_updates_only_the_newest_is_sent() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let first = spawn_update(&mgr, "198.51.100.7");
        let invite1 = recv_text(&pbx).await;
        let mut waiting = Vec::new();
        for ip in ["198.51.100.10", "198.51.100.11", "198.51.100.12"] {
            waiting.push(spawn_update(&mgr, ip));
            queued(&mgr, ip).await;
        }
        let last = waiting.pop().unwrap();
        for task in waiting {
            assert_eq!(task.await.unwrap(), Err(MediaUpdateError::Superseded));
        }
        mgr.handle_refer_response(&answer_to(&invite1, "200 OK", "v=0\r\n"))
            .await;
        first.await.unwrap().unwrap();
        let _ack1 = recv_text(&pbx).await;
        let invite2 = recv_text(&pbx).await;
        assert!(invite2.contains("c=IN IP4 198.51.100.12\r\n"), "{invite2}");
        assert_eq!(
            message::extract_header(&invite2, "CSeq").unwrap(),
            "4 INVITE"
        );
        mgr.handle_refer_response(&answer_to(&invite2, "200 OK", "v=0\r\n"))
            .await;
        assert_eq!(last.await.unwrap().unwrap(), "v=0\r\n");
        let _ack2 = recv_text(&pbx).await;
        nothing_for(&pbx, 300).await;
    }

    /// The re-INVITE in flight is refused (488, 491): its caller hears so,
    /// and the queued update is still sent next.
    #[tokio::test]
    async fn a_failed_media_update_does_not_stop_the_queued_one() {
        for refusal in ["488 Not Acceptable Here", "491 Request Pending"] {
            let Harness { mgr, pbx } = outgoing_call_harness().await;
            let first = spawn_update(&mgr, "198.51.100.7");
            let invite1 = recv_text(&pbx).await;
            let second = spawn_update(&mgr, "198.51.100.8");
            queued(&mgr, "198.51.100.8").await;
            mgr.handle_refer_response(&answer_to(&invite1, refusal, ""))
                .await;
            let code: u16 = refusal[..3].parse().unwrap();
            assert_eq!(
                first.await.unwrap(),
                Err(MediaUpdateError::Rejected(code)),
                "{refusal}"
            );
            let ack1 = recv_text(&pbx).await;
            assert!(ack1.starts_with("ACK "), "{refusal}: {ack1}");
            let invite2 = recv_text(&pbx).await;
            assert!(invite2.contains("c=IN IP4 198.51.100.8\r\n"), "{invite2}");
            mgr.handle_refer_response(&answer_to(&invite2, "200 OK", "v=0\r\n"))
                .await;
            assert_eq!(second.await.unwrap().unwrap(), "v=0\r\n", "{refusal}");
        }
    }

    /// The re-INVITE in flight gets no answer at all: its caller hears
    /// `Timeout`, and the queued update is still sent next.
    #[tokio::test]
    async fn a_timed_out_media_update_does_not_stop_the_queued_one() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let first = spawn_update(&mgr, "198.51.100.7");
        let _invite1 = recv_text(&pbx).await;
        let second = spawn_update(&mgr, "198.51.100.8");
        queued(&mgr, "198.51.100.8").await;
        assert_eq!(first.await.unwrap(), Err(MediaUpdateError::Timeout));
        // Retransmissions of the first, then the second.
        let invite2 = loop {
            let mut buf = vec![0u8; 65535];
            let len = tokio::time::timeout(Duration::from_secs(10), pbx.recv(&mut buf))
                .await
                .expect("the queued update was never sent")
                .unwrap();
            let msg = String::from_utf8_lossy(&buf[..len]).into_owned();
            if msg.contains("c=IN IP4 198.51.100.8\r\n") {
                break msg;
            }
        };
        mgr.handle_refer_response(&answer_to(&invite2, "200 OK", "v=0\r\n"))
            .await;
        assert_eq!(second.await.unwrap().unwrap(), "v=0\r\n");
    }

    /// A relayed call's media is the gateway's own: an update is refused.
    #[tokio::test]
    async fn a_relayed_calls_media_update_is_a_conflict() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        {
            let (relay, _, _) = crate::sip::rtp_relay::RtpRelay::allocate().await.unwrap();
            let mut active = mgr.active.write().await;
            active.get_mut("outbound-call-1").unwrap().rtp_relay = Some(Arc::new(relay));
        }
        assert_eq!(
            mgr.update_media("tok", &sdp_at("198.51.100.7", 40000, 1))
                .await,
            Err(MediaUpdateError::Conflict)
        );
        nothing_for(&pbx, 200).await;
    }

    /// A runner that failed leaves the call able to take updates again.
    #[tokio::test]
    async fn a_reset_media_queue_takes_updates_again() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        {
            let active = mgr.active.read().await;
            let mut queue = lock_media(&active["outbound-call-1"].media_queue);
            // As a runner that died mid-update leaves it.
            queue.running = true;
        }
        mgr.reset_media_queue("outbound-call-1").await;
        let task = spawn_update(&mgr, "198.51.100.7");
        let invite = recv_text(&pbx).await;
        mgr.handle_refer_response(&answer_to(&invite, "200 OK", "v=0\r\n"))
            .await;
        assert_eq!(task.await.unwrap().unwrap(), "v=0\r\n");
    }

    #[tokio::test]
    async fn a_media_update_whose_caller_left_still_completes_and_the_next_runs() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let first = spawn_update(&mgr, "198.51.100.7");
        let invite1 = recv_text(&pbx).await;
        // The HTTP request of the first update goes away.
        first.abort();
        let second = spawn_update(&mgr, "198.51.100.8");
        queued(&mgr, "198.51.100.8").await;
        mgr.handle_refer_response(&answer_to(&invite1, "200 OK", "v=0\r\n"))
            .await;
        let ack1 = recv_text(&pbx).await;
        assert!(
            ack1.starts_with("ACK "),
            "the abandoned update is ACKed: {ack1}"
        );
        let invite2 = recv_text(&pbx).await;
        assert!(invite2.contains("c=IN IP4 198.51.100.8\r\n"), "{invite2}");
        mgr.handle_refer_response(&answer_to(&invite2, "200 OK", "v=0\r\n"))
            .await;
        assert_eq!(second.await.unwrap().unwrap(), "v=0\r\n");
    }

    #[tokio::test]
    async fn a_queued_media_update_of_a_call_that_ends_is_not_found() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let first = spawn_update(&mgr, "198.51.100.7");
        let invite1 = recv_text(&pbx).await;
        let second = spawn_update(&mgr, "198.51.100.8");
        queued(&mgr, "198.51.100.8").await;
        mgr.hangup_call("tok").await.unwrap();
        assert_eq!(second.await.unwrap(), Err(MediaUpdateError::NotFound));
        // Finish the first re-INVITE so it does not retransmit on.
        mgr.handle_refer_response(&answer_to(&invite1, "200 OK", "v=0\r\n"))
            .await;
        first.abort();
    }

    #[tokio::test]
    async fn rejected_refer_keeps_the_call_up() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;

        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "sip:9999@pbx.example.com").await })
        };
        let refer = recv_text(&pbx).await;
        mgr.handle_refer_response(&response_to(&refer, "603 Decline"))
            .await;
        assert_eq!(task.await.unwrap(), Err(TransferError::Rejected(603)));

        // A stray NOTIFY 200 must not end a call whose transfer failed.
        mgr.handle_notify("outbound-call-1", &notify("refer", "SIP/2.0 200 OK\r\n"))
            .await;
        assert!(mgr.is_call_active("outbound-call-1").await);
    }

    #[tokio::test]
    async fn unanswered_refer_is_retransmitted() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;

        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        let first = recv_text(&pbx).await;
        let second = recv_text(&pbx).await;
        assert_eq!(first, second, "retransmission must be byte-identical");
        mgr.handle_refer_response(&response_to(&second, "202 Accepted"))
            .await;
        assert_eq!(task.await.unwrap(), Ok(()));
    }

    fn challenge_to(request: &str, status: &str, header: &str) -> String {
        response_to(request, status).replace(
            "Content-Length: 0\r\n",
            &format!(
                "{header}: Digest realm=\"pbx.example.com\", nonce=\"n0nce\"\r\nContent-Length: 0\r\n"
            ),
        )
    }

    #[tokio::test]
    async fn challenged_refer_is_resent_with_digest_credentials() {
        for (status, challenge, authorization) in [
            ("401 Unauthorized", "WWW-Authenticate", "Authorization"),
            (
                "407 Proxy Authentication Required",
                "Proxy-Authenticate",
                "Proxy-Authorization",
            ),
        ] {
            let Harness { mgr, pbx } = outgoing_call_harness().await;
            let task = {
                let mgr = mgr.clone();
                tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
            };

            let first = recv_text(&pbx).await;
            assert_eq!(message::extract_header(&first, "CSeq").unwrap(), "3 REFER");
            assert!(message::extract_header(&first, authorization).is_none());
            mgr.handle_refer_response(&challenge_to(&first, status, challenge))
                .await;

            let second = recv_text(&pbx).await;
            assert_eq!(message::extract_header(&second, "CSeq").unwrap(), "4 REFER");
            assert_ne!(
                message::extract_via_branch(&first),
                message::extract_via_branch(&second),
                "a new transaction needs a new branch"
            );
            assert_eq!(
                message::extract_header(&second, "Refer-To"),
                message::extract_header(&first, "Refer-To")
            );
            let creds = message::extract_header(&second, authorization)
                .unwrap_or_else(|| panic!("missing {authorization} in\n{second}"));
            let expected = DigestAuth::from_challenge(
                "Digest realm=\"pbx.example.com\", nonce=\"n0nce\"",
                "1001",
                "secret",
                "sip:2000@10.0.0.1:5060",
                "REFER",
            )
            .unwrap();
            assert_eq!(creds, expected.to_header());
            assert!(creds.contains("uri=\"sip:2000@10.0.0.1:5060\""));

            mgr.handle_refer_response(&response_to(&second, "202 Accepted"))
                .await;
            assert_eq!(task.await.unwrap(), Ok(()), "{status}");
            assert!(mgr.is_call_active("outbound-call-1").await);
        }
    }

    /// A challenge with `params` appended to the digest header.
    fn challenge_with(request: &str, status: &str, header: &str, params: &str) -> String {
        response_to(request, status).replace(
            "Content-Length: 0\r\n",
            &format!(
                "{header}: Digest realm=\"pbx.example.com\", nonce=\"n0nce\"{params}\r\nContent-Length: 0\r\n"
            ),
        )
    }

    #[tokio::test]
    async fn refer_credentials_echo_the_challenges_opaque() {
        for (status, challenge, authorization) in [
            ("401 Unauthorized", "WWW-Authenticate", "Authorization"),
            (
                "407 Proxy Authentication Required",
                "Proxy-Authenticate",
                "Proxy-Authorization",
            ),
        ] {
            for (params, echoed) in [(", opaque=\"ab/cd+ef==\"", true), ("", false)] {
                let Harness { mgr, pbx } = outgoing_call_harness().await;
                let task = {
                    let mgr = mgr.clone();
                    tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
                };
                let first = recv_text(&pbx).await;
                mgr.handle_refer_response(&challenge_with(&first, status, challenge, params))
                    .await;
                let second = recv_text(&pbx).await;
                let creds = message::extract_header(&second, authorization).unwrap();
                assert_eq!(creds.contains("opaque="), echoed, "{status}: {creds}");
                if echoed {
                    assert!(creds.contains("opaque=\"ab/cd+ef==\""), "{creds}");
                }
                mgr.handle_refer_response(&response_to(&second, "202 Accepted"))
                    .await;
                assert_eq!(task.await.unwrap(), Ok(()));
            }
        }
    }

    #[tokio::test]
    async fn stale_refer_challenges_are_retried_without_counting_as_a_failure() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        let mut request = recv_text(&pbx).await;
        mgr.handle_refer_response(&challenge_to(
            &request,
            "401 Unauthorized",
            "WWW-Authenticate",
        ))
        .await;
        // Credentials were sent; the nonce then goes stale, twice.
        for _ in 0..2 {
            request = recv_text(&pbx).await;
            assert!(message::extract_header(&request, "Authorization").is_some());
            mgr.handle_refer_response(&challenge_with(
                &request,
                "401 Unauthorized",
                "WWW-Authenticate",
                ", stale=true",
            ))
            .await;
        }
        request = recv_text(&pbx).await;
        assert!(message::extract_header(&request, "Authorization").is_some());
        mgr.handle_refer_response(&response_to(&request, "202 Accepted"))
            .await;
        assert_eq!(task.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn stale_refer_challenges_past_the_bound_fail_cleanly() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        let mut request = recv_text(&pbx).await;
        mgr.handle_refer_response(&challenge_to(
            &request,
            "401 Unauthorized",
            "WWW-Authenticate",
        ))
        .await;
        // Two stale answers are retried; the third is a refusal.
        for _ in 0..3 {
            request = recv_text(&pbx).await;
            mgr.handle_refer_response(&challenge_with(
                &request,
                "401 Unauthorized",
                "WWW-Authenticate",
                ", stale=true",
            ))
            .await;
        }
        assert_eq!(task.await.unwrap(), Err(TransferError::Rejected(401)));
        let mut buf = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(400), pbx.recv(&mut buf))
                .await
                .is_err(),
            "no further REFER may be sent"
        );
        assert!(mgr.is_call_active("outbound-call-1").await);
    }

    #[tokio::test]
    async fn a_non_stale_challenge_after_a_stale_one_still_fails() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        let first = recv_text(&pbx).await;
        mgr.handle_refer_response(&challenge_to(
            &first,
            "401 Unauthorized",
            "WWW-Authenticate",
        ))
        .await;
        let second = recv_text(&pbx).await;
        mgr.handle_refer_response(&challenge_with(
            &second,
            "401 Unauthorized",
            "WWW-Authenticate",
            ", stale=true",
        ))
        .await;
        let third = recv_text(&pbx).await;
        mgr.handle_refer_response(&challenge_to(
            &third,
            "401 Unauthorized",
            "WWW-Authenticate",
        ))
        .await;
        assert_eq!(task.await.unwrap(), Err(TransferError::Rejected(401)));
    }

    #[tokio::test]
    async fn refer_is_retried_with_credentials_only_once() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };

        let first = recv_text(&pbx).await;
        mgr.handle_refer_response(&challenge_to(
            &first,
            "401 Unauthorized",
            "WWW-Authenticate",
        ))
        .await;
        let second = recv_text(&pbx).await;
        assert!(message::extract_header(&second, "Authorization").is_some());
        mgr.handle_refer_response(&challenge_to(
            &second,
            "407 Proxy Authentication Required",
            "Proxy-Authenticate",
        ))
        .await;

        assert_eq!(task.await.unwrap(), Err(TransferError::Rejected(407)));
        // No third attempt, and the call is left up.
        let mut buf = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(700), pbx.recv(&mut buf))
                .await
                .is_err(),
            "no further REFER may be sent"
        );
        assert!(mgr.is_call_active("outbound-call-1").await);
    }

    #[tokio::test]
    async fn challenge_without_a_parseable_header_fails_the_transfer() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        let first = recv_text(&pbx).await;
        mgr.handle_refer_response(&response_to(&first, "401 Unauthorized"))
            .await;
        assert_eq!(task.await.unwrap(), Err(TransferError::Rejected(401)));
    }

    #[tokio::test]
    async fn second_concurrent_transfer_is_refused() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let first = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        let refer = recv_text(&pbx).await;

        // While the first REFER is outstanding...
        assert_eq!(
            mgr.transfer_call("tok", "1003").await,
            Err(TransferError::InProgress)
        );

        // ...and after the PBX accepted it, until the transfer resolves.
        mgr.handle_refer_response(&response_to(&refer, "202 Accepted"))
            .await;
        assert_eq!(first.await.unwrap(), Ok(()));
        assert_eq!(
            mgr.transfer_call("tok", "1003").await,
            Err(TransferError::InProgress)
        );

        // A failed transfer releases the call for another attempt.
        mgr.handle_notify(
            "outbound-call-1",
            &notify("refer", "SIP/2.0 486 Busy Here\r\n"),
        )
        .await;
        let retry = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1003").await })
        };
        let refer = recv_text(&pbx).await;
        assert_eq!(
            message::extract_header(&refer, "Refer-To").unwrap(),
            "<sip:1003@pbx.example.com>"
        );
        mgr.handle_refer_response(&response_to(&refer, "202 Accepted"))
            .await;
        assert_eq!(retry.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn rejected_transfer_releases_the_call() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        let refer = recv_text(&pbx).await;
        mgr.handle_refer_response(&response_to(&refer, "603 Decline"))
            .await;
        assert_eq!(task.await.unwrap(), Err(TransferError::Rejected(603)));

        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        let refer = recv_text(&pbx).await;
        mgr.handle_refer_response(&response_to(&refer, "202 Accepted"))
            .await;
        assert_eq!(task.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn abandoned_transfer_stays_pending_until_its_outcome_is_known() {
        let Harness { mgr, pbx } = outgoing_call_harness_with(
            HandoffManager::new().with_refer_notify_timeout(Duration::from_millis(200)),
        )
        .await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        recv_text(&pbx).await;
        // The HTTP request is dropped after the REFER went out: the PBX may
        // have accepted it, so the call stays claimed and reports pending.
        task.abort();
        let _ = task.await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(lock_refers(&mgr.pending_refers).is_empty());
        assert_eq!(
            mgr.transfer_call("tok", "1003").await,
            Err(TransferError::InProgress)
        );
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active","transfer":"pending"}"#
        );

        // No NOTIFY: the outcome timeout fails it with 408 and frees the call.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active","transfer":"failed","transfer_code":408}"#
        );
        let retry = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1003").await })
        };
        let refer = recv_text(&pbx).await;
        assert!(refer.contains("Refer-To: <sip:1003@pbx.example.com>"));
        mgr.handle_refer_response(&response_to(&refer, "202 Accepted"))
            .await;
        assert_eq!(retry.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn abandoned_transfer_completes_on_a_later_notify() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let task = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("tok", "1002").await })
        };
        recv_text(&pbx).await;
        task.abort();
        let _ = task.await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        // The PBX did accept it and reports success: our leg is ended.
        mgr.handle_notify("outbound-call-1", &notify("refer", "SIP/2.0 200 OK\r\n"))
            .await;
        assert!(recv_text(&pbx).await.starts_with("BYE "));
        assert!(!mgr.is_call_active("outbound-call-1").await);
    }

    #[tokio::test]
    async fn accept_is_never_observed_half_done() {
        use crate::sip::proxy::ProxyRegistration;
        use tokio::net::UdpSocket;

        for _ in 0..20 {
            let mgr = Arc::new(HandoffManager::new());
            let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let gw = Arc::new(crate::sip::transport::SipSocket::from(
                UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            ));
            let reg = Arc::new(RwLock::new(ProxyRegistration::for_test(
                gw,
                "pbx.example.com",
                mgr.clone(),
            )));
            let token = mgr
                .create_pending_call(
                    "dev".into(),
                    "inbound-call-1".into(),
                    INBOUND_INVITE.into(),
                    pbx.local_addr().unwrap(),
                    reg,
                    None,
                    String::new(),
                    0,
                    0,
                )
                .await;

            // Pollers race the accept and must only ever see pending or active.
            let pollers: Vec<_> = (0..4)
                .map(|_| {
                    let mgr = mgr.clone();
                    let token = token.clone();
                    tokio::spawn(async move {
                        loop {
                            assert_eq!(
                                mgr.call_owner(&token).await,
                                Some(CallOwner::Device("dev".into())),
                                "call owner vanished during accept"
                            );
                            match mgr.get_call_status(&token).await {
                                CallStatus::Pending => tokio::task::yield_now().await,
                                CallStatus::Active { .. } => break,
                                _ => panic!("call reported neither pending nor active"),
                            }
                        }
                    })
                })
                .collect();

            tokio::task::yield_now().await;
            mgr.accept_call(&token, "v=0\r\n".into()).await.unwrap();
            for p in pollers {
                p.await.unwrap();
            }
            assert!(recv_text(&pbx).await.starts_with("SIP/2.0 200 OK"));
        }
    }

    #[tokio::test]
    async fn hangup_racing_accept_finds_the_call() {
        use crate::sip::proxy::ProxyRegistration;
        use tokio::net::UdpSocket;

        for _ in 0..20 {
            let mgr = Arc::new(HandoffManager::new());
            let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let gw = Arc::new(crate::sip::transport::SipSocket::from(
                UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            ));
            let reg = Arc::new(RwLock::new(ProxyRegistration::for_test(
                gw,
                "pbx.example.com",
                mgr.clone(),
            )));
            let token = mgr
                .create_pending_call(
                    "dev".into(),
                    "inbound-call-1".into(),
                    INBOUND_INVITE.into(),
                    pbx.local_addr().unwrap(),
                    reg,
                    None,
                    String::new(),
                    0,
                    0,
                )
                .await;
            let hangup = {
                let mgr = mgr.clone();
                let token = token.clone();
                tokio::spawn(async move {
                    // Hang up as soon as the call stops looking pending; it
                    // must then be found active, never unknown.
                    while matches!(mgr.get_call_status(&token).await, CallStatus::Pending) {
                        tokio::task::yield_now().await;
                    }
                    mgr.hangup_call(&token).await
                })
            };
            tokio::task::yield_now().await;
            mgr.accept_call(&token, "v=0\r\n".into()).await.unwrap();
            hangup
                .await
                .unwrap()
                .expect("hangup must find the accepted call");
            assert!(recv_text(&pbx).await.starts_with("SIP/2.0 200 OK"));
            assert!(recv_text(&pbx).await.starts_with("BYE "));
        }
    }

    #[tokio::test]
    async fn cancel_after_accept_does_not_end_the_answered_call() {
        use crate::sip::proxy::ProxyRegistration;
        use tokio::net::UdpSocket;

        let mgr = Arc::new(HandoffManager::new());
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let reg = Arc::new(RwLock::new(ProxyRegistration::for_test(
            gw,
            "pbx.example.com",
            mgr.clone(),
        )));
        let token = mgr
            .create_pending_call(
                "dev".into(),
                "inbound-call-1".into(),
                INBOUND_INVITE.into(),
                pbx.local_addr().unwrap(),
                reg,
                None,
                String::new(),
                0,
                0,
            )
            .await;
        let accept = {
            let mgr = mgr.clone();
            let token = token.clone();
            tokio::spawn(async move { mgr.accept_call(&token, "v=0\r\n".into()).await })
        };
        let cancel = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.cancel_pending("inbound-call-1").await })
        };
        accept.await.unwrap().unwrap();
        cancel.await.unwrap();
        // Whichever ran first, the call is never left unknown: either the
        // CANCEL won (ended) or the answer did (active).
        match mgr.get_call_status(&token).await {
            CallStatus::Active { .. } | CallStatus::Ended(_) => {}
            _ => panic!("call left in an unknown state"),
        }
    }

    // ── Transfer outcome reporting ──────────────────────────────────────────

    fn status_json(status: &CallStatus) -> String {
        serde_json::to_string(status).unwrap()
    }

    /// Start a transfer and have the PBX accept the REFER.
    async fn accepted_transfer(
        mgr: &Arc<HandoffManager>,
        pbx: &tokio::net::UdpSocket,
        target: &str,
    ) {
        let task = {
            let mgr = mgr.clone();
            let target = target.to_string();
            tokio::spawn(async move { mgr.transfer_call("tok", &target).await })
        };
        let refer = recv_text(pbx).await;
        mgr.handle_refer_response(&response_to(&refer, "202 Accepted"))
            .await;
        assert_eq!(task.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn status_reports_no_transfer_until_one_is_accepted() {
        let Harness { mgr, .. } = outgoing_call_harness().await;
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active"}"#
        );
    }

    #[tokio::test]
    async fn failed_transfer_is_reported_and_releases_the_call() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        accepted_transfer(&mgr, &pbx, "1002").await;
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active","transfer":"pending"}"#
        );

        // Progress keeps it pending; a 486 sipfrag fails it.
        mgr.handle_notify(
            "outbound-call-1",
            &notify("refer", "SIP/2.0 180 Ringing\r\n"),
        )
        .await;
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active","transfer":"pending"}"#
        );
        mgr.handle_notify(
            "outbound-call-1",
            &notify_with_state(
                "refer",
                "SIP/2.0 486 Busy Here\r\n",
                "terminated;reason=noresource",
            ),
        )
        .await;
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active","transfer":"failed","transfer_code":486}"#
        );
        assert!(mgr.is_call_active("outbound-call-1").await);

        // A new transfer is allowed and resets the state to pending.
        accepted_transfer(&mgr, &pbx, "1003").await;
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active","transfer":"pending"}"#
        );
    }

    #[tokio::test]
    async fn terminated_subscription_without_success_fails_with_408() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        accepted_transfer(&mgr, &pbx, "1002").await;
        mgr.handle_notify(
            "outbound-call-1",
            &notify_with_state(
                "refer",
                "SIP/2.0 180 Ringing\r\n",
                "terminated;reason=timeout",
            ),
        )
        .await;
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active","transfer":"failed","transfer_code":408}"#
        );
        assert!(mgr.is_call_active("outbound-call-1").await);
    }

    #[tokio::test]
    async fn no_notify_after_accept_fails_with_408_and_clears_the_lock() {
        let Harness { mgr, pbx } = outgoing_call_harness_with(
            HandoffManager::new().with_refer_notify_timeout(Duration::from_millis(100)),
        )
        .await;
        accepted_transfer(&mgr, &pbx, "1002").await;
        assert_eq!(
            mgr.transfer_call("tok", "1003").await,
            Err(TransferError::InProgress)
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active","transfer":"failed","transfer_code":408}"#
        );
        // No longer locked: another transfer goes out.
        accepted_transfer(&mgr, &pbx, "1003").await;
    }

    #[tokio::test]
    async fn a_notify_before_the_timeout_disarms_the_watchdog() {
        let Harness { mgr, pbx } = outgoing_call_harness_with(
            HandoffManager::new().with_refer_notify_timeout(Duration::from_millis(100)),
        )
        .await;
        accepted_transfer(&mgr, &pbx, "1002").await;
        mgr.handle_notify(
            "outbound-call-1",
            &notify("refer", "SIP/2.0 100 Trying\r\n"),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            status_json(&mgr.get_call_status("tok").await),
            r#"{"status":"active","transfer":"pending"}"#
        );
    }

    #[test]
    fn refer_notify_reads_subscription_state() {
        let n = parse_refer_notify(&notify_with_state("refer", "garbage", "terminated")).unwrap();
        assert_eq!(
            n,
            ReferNotify {
                status: None,
                terminated: true
            }
        );
        let n = parse_refer_notify(&notify("refer", "SIP/2.0 200 OK\r\n")).unwrap();
        assert_eq!(
            n,
            ReferNotify {
                status: Some(200),
                terminated: false
            }
        );
        assert!(parse_refer_notify(&notify("dialog", "SIP/2.0 200 OK\r\n")).is_none());
    }

    #[tokio::test]
    async fn bye_is_retransmitted_until_answered() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        mgr.hangup_call("tok").await.unwrap();
        let bye = recv_text(&pbx).await;
        assert!(bye.starts_with("BYE "));
        assert_eq!(recv_text(&pbx).await, bye, "Timer E retransmission");
        mgr.handle_refer_response(&response_to(&bye, "200 OK"))
            .await;
        let mut buf = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(1200), pbx.recv(&mut buf))
                .await
                .is_err(),
            "no retransmission after the 200"
        );
    }

    // ── Attended transfer ───────────────────────────────────────────────────

    #[test]
    fn replaces_refer_to_escapes_the_consultation_dialog() {
        let consult = Dialog {
            call_id: "a1 b+c@10.0.0.9".into(),
            local: "\"Alice\" <sip:1001@pbx.example.com>;tag=our%tag".into(),
            remote: "<sip:1002@pbx.example.com;user=phone>;tag=their;tag".into(),
            remote_target: "sip:1002@10.0.0.1".into(),
            route_set: vec![],
        };
        assert_eq!(
            replaces_refer_to(&consult),
            "sip:1002@pbx.example.com;user=phone?Replaces=a1%20b%2Bc%4010.0.0.9\
             %3Bto-tag%3Dtheir%3Bfrom-tag%3Dour%25tag"
        );
    }

    /// The Call-ID of the consultation (outgoing) call in [`attended_harness`].
    const CONSULT_CALL_ID: &str = "c0nsult@10.0.0.9";

    /// An answered incoming call (`in`, from `pbx_in`, PBX tag `pbxin`) and
    /// an outgoing call (`out`, to `pbx_out`, Call-ID [`CONSULT_CALL_ID`])
    /// on one manager.
    struct AttendedHarness {
        mgr: Arc<HandoffManager>,
        in_token: String,
        pbx_in: tokio::net::UdpSocket,
        pbx_out: tokio::net::UdpSocket,
        /// The gateway socket of the incoming call.
        gw_in: SocketAddr,
        /// The gateway socket of the outgoing call.
        gw_out: SocketAddr,
        /// The tag the gateway put in its 200 OK to the incoming call.
        in_gw_tag: String,
    }

    fn test_registration(
        mgr: &Arc<HandoffManager>,
        gw: Arc<crate::sip::transport::SipSocket>,
    ) -> Arc<RwLock<crate::sip::proxy::ProxyRegistration>> {
        Arc::new(RwLock::new(crate::sip::proxy::ProxyRegistration::for_test(
            gw,
            "pbx.example.com",
            mgr.clone(),
        )))
    }

    /// An incoming call `call_id` (PBX tag `pbx_tag`) answered and ACKed on
    /// its own sockets: its token, the PBX socket, the gateway socket's
    /// address and the tag of the gateway's 200 OK.
    async fn answered_incoming(
        mgr: &Arc<HandoffManager>,
        call_id: &str,
        pbx_tag: &str,
    ) -> (String, tokio::net::UdpSocket, SocketAddr, String) {
        use tokio::net::UdpSocket;
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let gw_addr = gw.local_addr().unwrap();
        let token = mgr
            .create_pending_call(
                "dev".into(),
                call_id.into(),
                INBOUND_INVITE
                    .replace("inbound-call-1", call_id)
                    .replace("tag=pbxtag", &format!("tag={pbx_tag}")),
                pbx.local_addr().unwrap(),
                test_registration(mgr, gw.clone()),
                None,
                String::new(),
                0,
                0,
            )
            .await;
        mgr.accept_call(&token, "v=0\r\n".into()).await.unwrap();
        let ok = recv_text(&pbx).await;
        let to = message::extract_header(&ok, "To").unwrap();
        let ack = format!(
            "ACK sip:aria-gateway@{gw_addr} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-ack\r\n\
             From: {}\r\nTo: {to}\r\nCall-ID: {call_id}\r\n\
             CSeq: 102 ACK\r\nContent-Length: 0\r\n\r\n",
            message::extract_header(&ok, "From").unwrap(),
        );
        assert!(mgr.handle_ack(&ack, &gw).await);
        let gw_tag = message::header_param(&to, "tag").unwrap();
        (token, pbx, gw_addr, gw_tag)
    }

    /// An outgoing call `call_id` registered as `token` with the given
    /// gateway (From) and PBX (To) tags: the PBX socket and the gateway
    /// socket's address.
    async fn answered_outgoing(
        mgr: &Arc<HandoffManager>,
        token: &str,
        call_id: &str,
        gw_tag: &str,
        pbx_tag: &str,
    ) -> (tokio::net::UdpSocket, SocketAddr) {
        use tokio::net::UdpSocket;
        let pbx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw = Arc::new(crate::sip::transport::SipSocket::from(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let gw_addr = gw.local_addr().unwrap();
        mgr.register_active_call(
            token.into(),
            call_id.into(),
            CallOwner::User("alice".into()),
            OUTBOUND_200
                .replace("outbound-call-1", call_id)
                .replace("tag=gwtag", &format!("tag={gw_tag}"))
                .replace("tag=pbxtag", &format!("tag={pbx_tag}")),
            pbx.local_addr().unwrap(),
            test_registration(mgr, gw),
            None,
            "v=0\r\n".into(),
            "sip:gw@127.0.0.1".into(),
        )
        .await;
        (pbx, gw_addr)
    }

    async fn attended_harness_with(mgr: HandoffManager) -> AttendedHarness {
        let mgr = Arc::new(mgr);
        let (in_token, pbx_in, gw_in, in_gw_tag) =
            answered_incoming(&mgr, "inbound-call-1", "pbxin").await;
        let (pbx_out, gw_out) =
            answered_outgoing(&mgr, "out", CONSULT_CALL_ID, "gwtag", "pbxtag").await;
        AttendedHarness {
            mgr,
            in_token,
            pbx_in,
            pbx_out,
            gw_in,
            gw_out,
            in_gw_tag,
        }
    }

    async fn attended_harness() -> AttendedHarness {
        attended_harness_with(HandoffManager::new()).await
    }

    /// A request from the PBX on the dialog of `ours` (a request we sent).
    fn pbx_request_on(ours: &str, method: &str, extra: &str, body: &str) -> String {
        let h = |name| message::extract_header(ours, name).unwrap();
        format!(
            "{method} sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-{}\r\n\
             From: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 900 {method}\r\n\
             {extra}Content-Length: {}\r\n\r\n{body}",
            message::generate_branch(),
            h("To"),
            h("From"),
            h("Call-ID"),
            body.len()
        )
    }

    fn refer_notify_on(refer: &str, frag: &str, state: &str) -> String {
        pbx_request_on(
            refer,
            "NOTIFY",
            &format!(
                "Event: refer\r\nSubscription-State: {state}\r\n\
                 Content-Type: message/sipfrag;version=2.0\r\n"
            ),
            frag,
        )
    }

    /// Run an attended transfer of the harness calls with `token` in the
    /// path, check the REFER goes on that call with a `Replaces` naming the
    /// other, and have the PBX accept it; returns the REFER.
    async fn accepted_attended(h: &AttendedHarness, token: &str, replaces: &str) -> String {
        let task = {
            let mgr = h.mgr.clone();
            let (token, replaces) = (token.to_string(), replaces.to_string());
            tokio::spawn(async move { mgr.attended_transfer(&token, &replaces).await })
        };
        // The Replaces tags are the dialog as the PBX sees it: to-tag is the
        // PBX's own tag, from-tag the gateway's.
        let (pbx, gw, call_id, request_uri, refer_to) = if token == h.in_token {
            (
                &h.pbx_in,
                h.gw_in,
                "inbound-call-1",
                "sip:2000@10.0.0.1:5060;transport=udp",
                "<sip:2000@pbx.example.com?Replaces=c0nsult%4010.0.0.9\
                 %3Bto-tag%3Dpbxtag%3Bfrom-tag%3Dgwtag>"
                    .to_string(),
            )
        } else {
            (
                &h.pbx_out,
                h.gw_out,
                CONSULT_CALL_ID,
                "sip:2000@10.0.0.1:5060",
                format!(
                    "<sip:2000@pbx.example.com?Replaces=inbound-call-1\
                     %3Bto-tag%3Dpbxin%3Bfrom-tag%3D{}>",
                    h.in_gw_tag
                ),
            )
        };
        let mut buf = vec![0u8; 65535];
        let (len, from) = tokio::time::timeout(Duration::from_secs(2), pbx.recv_from(&mut buf))
            .await
            .expect("no REFER on the transferred call")
            .unwrap();
        let refer = String::from_utf8(buf[..len].to_vec()).unwrap();
        assert_eq!(from, gw, "REFER leaves from the transferred call's socket");
        assert!(refer.starts_with(&format!("REFER {request_uri} SIP/2.0\r\n")));
        assert_eq!(message::extract_header(&refer, "Call-ID").unwrap(), call_id);
        assert_eq!(
            message::extract_header(&refer, "Refer-To").unwrap(),
            refer_to
        );
        assert_eq!(
            message::extract_header(&refer, "Referred-By").unwrap(),
            "<sip:1001@pbx.example.com>"
        );
        h.mgr
            .handle_refer_response(&response_to(&refer, "202 Accepted"))
            .await;
        assert_eq!(task.await.unwrap(), Ok(()));
        refer
    }

    async fn status_of(mgr: &HandoffManager, token: &str) -> String {
        status_json(&mgr.get_call_status(token).await)
    }

    const PENDING: &str = r#"{"status":"active","transfer":"pending"}"#;

    #[tokio::test]
    async fn attended_transfer_completes_on_notify_200() {
        let h = attended_harness().await;
        let refer = accepted_attended(&h, &h.in_token, "out").await;
        assert_eq!(status_of(&h.mgr, &h.in_token).await, PENDING);
        assert_eq!(status_of(&h.mgr, "out").await, PENDING);

        h.mgr
            .handle_notify(
                "inbound-call-1",
                &refer_notify_on(&refer, "SIP/2.0 100 Trying\r\n", "active"),
            )
            .await;
        assert!(h.mgr.is_call_active(CONSULT_CALL_ID).await);
        h.mgr
            .handle_notify(
                "inbound-call-1",
                &refer_notify_on(&refer, "SIP/2.0 200 OK\r\n", "terminated"),
            )
            .await;

        assert!(recv_text(&h.pbx_in).await.starts_with("BYE "));
        let bye = recv_text(&h.pbx_out).await;
        assert!(bye.starts_with("BYE "));
        assert_eq!(
            message::extract_header(&bye, "Call-ID").unwrap(),
            CONSULT_CALL_ID
        );
        for token in [h.in_token.as_str(), "out"] {
            match h.mgr.get_call_status(token).await {
                CallStatus::Ended(info) => assert_eq!(info.reason, "transferred"),
                _ => panic!("{token} should have ended"),
            }
        }
    }

    #[tokio::test]
    async fn attended_transfer_of_an_outgoing_call_replaces_the_incoming_one() {
        let h = attended_harness().await;
        // The outgoing call's token in the path: the REFER goes on it, with
        // a Replaces naming the incoming call (checked by `accepted_attended`).
        let refer = accepted_attended(&h, "out", &h.in_token.clone()).await;
        assert_eq!(status_of(&h.mgr, &h.in_token).await, PENDING);
        assert_eq!(status_of(&h.mgr, "out").await, PENDING);

        h.mgr
            .handle_notify(
                CONSULT_CALL_ID,
                &refer_notify_on(&refer, "SIP/2.0 200 OK\r\n", "terminated"),
            )
            .await;
        assert!(recv_text(&h.pbx_out).await.starts_with("BYE "));
        assert!(recv_text(&h.pbx_in).await.starts_with("BYE "));
        for token in [h.in_token.as_str(), "out"] {
            match h.mgr.get_call_status(token).await {
                CallStatus::Ended(info) => assert_eq!(info.reason, "transferred"),
                _ => panic!("{token} should have ended"),
            }
        }
    }

    #[tokio::test]
    async fn consultation_call_ends_as_transferred_on_the_pbx_bye() {
        let h = attended_harness().await;
        accepted_attended(&h, &h.in_token, "out").await;

        // The PBX releases both of the phone's legs itself.
        let socket_of = |call_id: &'static str| {
            let mgr = h.mgr.clone();
            async move { mgr.active.read().await[call_id].socket.clone() }
        };
        for (call_id, pbx, token) in [
            ("inbound-call-1", &h.pbx_in, h.in_token.as_str()),
            (CONSULT_CALL_ID, &h.pbx_out, "out"),
        ] {
            let (local, remote) = {
                let calls = h.mgr.active.read().await;
                let dialog = &calls[call_id].dialog;
                (dialog.local.clone(), dialog.remote.clone())
            };
            let bye = format!(
                "BYE sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
                 Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-bye\r\n\
                 From: {remote}\r\nTo: {local}\r\nCall-ID: {call_id}\r\n\
                 CSeq: 900 BYE\r\nContent-Length: 0\r\n\r\n"
            );
            let socket = socket_of(call_id).await;
            let owner = h
                .mgr
                .handle_bye_from_pbx(call_id, &bye, pbx.local_addr().unwrap(), &socket)
                .await
                .unwrap();
            assert!(owner.is_some(), "BYE matched {call_id}");
            match h.mgr.get_call_status(token).await {
                CallStatus::Ended(info) => assert_eq!(info.reason, "transferred"),
                _ => panic!("{token} should have ended"),
            }
        }
    }

    #[test]
    fn bye_reasons() {
        assert_eq!(
            bye_reason("BYE sip:a SIP/2.0\r\nX-Aria-Hold-Wait: hw-1\r\n\r\n", false),
            "held_for_you"
        );
        assert_eq!(bye_reason("BYE sip:a SIP/2.0\r\n\r\n", true), "transferred");
        assert_eq!(
            bye_reason("BYE sip:a SIP/2.0\r\nX-Aria-Hold-Wait: \r\n\r\n", false),
            "bye_from_remote"
        );
    }

    #[test]
    fn a_moved_bye_is_moved_even_mid_transfer() {
        for bye in [
            "BYE sip:a SIP/2.0\r\nX-Aria-Ended: moved\r\n\r\n",
            "BYE sip:a SIP/2.0\r\nx-aria-ended:  Moved \r\n\r\n",
        ] {
            assert_eq!(bye_reason(bye, false), "moved", "{bye}");
            assert_eq!(bye_reason(bye, true), "moved", "{bye}");
        }
        for other in ["", "transferred", "moved-ish"] {
            let bye = format!("BYE sip:a SIP/2.0\r\nX-Aria-Ended: {other}\r\n\r\n");
            assert_eq!(bye_reason(&bye, false), "bye_from_remote", "{bye}");
        }
    }

    #[test]
    fn a_no_media_bye_is_no_media_even_mid_transfer() {
        for bye in [
            "BYE sip:a SIP/2.0\r\nX-Aria-Ended: no_media\r\n\r\n",
            "BYE sip:a SIP/2.0\r\nx-aria-ended:  No_Media \r\n\r\n",
        ] {
            assert_eq!(bye_reason(bye, false), "no_media", "{bye}");
            assert_eq!(bye_reason(bye, true), "no_media", "{bye}");
        }
        // Hold for me still comes first.
        let both = "BYE sip:a SIP/2.0\r\nX-Aria-Hold-Wait: hw-1\r\nX-Aria-Ended: no_media\r\n\r\n";
        assert_eq!(bye_reason(both, false), "held_for_you");
    }

    #[test]
    fn a_hold_wait_bye_is_held_for_you_even_mid_transfer() {
        assert_eq!(
            bye_reason("BYE sip:a SIP/2.0\r\nX-Aria-Hold-Wait: hw-1\r\n\r\n", true),
            "held_for_you"
        );
    }

    #[tokio::test]
    async fn a_bye_from_the_pbx_with_hold_wait_ends_the_call_as_held_for_you() {
        let h = attended_harness().await;
        let call_id = "inbound-call-1";
        let (local, remote, socket) = {
            let calls = h.mgr.active.read().await;
            let c = &calls[call_id];
            (
                c.dialog.local.clone(),
                c.dialog.remote.clone(),
                c.socket.clone(),
            )
        };
        let bye = format!(
            "BYE sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-bye\r\n\
             From: {remote}\r\nTo: {local}\r\nCall-ID: {call_id}\r\n\
             CSeq: 900 BYE\r\nX-Aria-Hold-Wait: hw-1\r\nContent-Length: 0\r\n\r\n"
        );
        let owner = h
            .mgr
            .handle_bye_from_pbx(call_id, &bye, h.pbx_in.local_addr().unwrap(), &socket)
            .await
            .unwrap();
        assert!(owner.is_some());
        match h.mgr.get_call_status(&h.in_token).await {
            CallStatus::Ended(info) => assert_eq!(info.reason, "held_for_you"),
            _ => panic!("the call should have ended"),
        }
    }

    #[tokio::test]
    async fn a_moved_bye_from_the_pbx_ends_the_call_as_moved_in_its_status() {
        let h = attended_harness().await;
        let call_id = "inbound-call-1";
        let (local, remote, socket) = {
            let calls = h.mgr.active.read().await;
            let c = &calls[call_id];
            (
                c.dialog.local.clone(),
                c.dialog.remote.clone(),
                c.socket.clone(),
            )
        };
        let bye = format!(
            "BYE sip:aria-gateway@127.0.0.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-bye\r\n\
             From: {remote}\r\nTo: {local}\r\nCall-ID: {call_id}\r\n\
             CSeq: 900 BYE\r\nX-Aria-Ended: moved\r\nContent-Length: 0\r\n\r\n"
        );
        let owner = h
            .mgr
            .handle_bye_from_pbx(call_id, &bye, h.pbx_in.local_addr().unwrap(), &socket)
            .await
            .unwrap();
        assert!(owner.is_some());
        match h.mgr.get_call_status(&h.in_token).await {
            CallStatus::Ended(info) => assert_eq!(info.reason, "moved"),
            _ => panic!("the call should have ended"),
        }
        let json = status_json(&h.mgr.get_call_status(&h.in_token).await);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["status"], "ended", "{json}");
        assert_eq!(v["reason"], "moved", "{json}");
    }

    #[tokio::test]
    async fn failed_attended_transfer_leaves_both_calls_up() {
        let h = attended_harness().await;
        let refer = accepted_attended(&h, &h.in_token, "out").await;
        h.mgr
            .handle_notify(
                "inbound-call-1",
                &refer_notify_on(&refer, "SIP/2.0 486 Busy Here\r\n", "terminated"),
            )
            .await;

        let failed = r#"{"status":"active","transfer":"failed","transfer_code":486}"#;
        assert_eq!(status_of(&h.mgr, &h.in_token).await, failed);
        assert_eq!(status_of(&h.mgr, "out").await, failed);
        assert!(h.mgr.is_call_active("inbound-call-1").await);
        assert!(h.mgr.is_call_active(CONSULT_CALL_ID).await);
        // Both calls are released for another attempt.
        accepted_attended(&h, "out", &h.in_token.clone()).await;
    }

    #[tokio::test]
    async fn silent_attended_transfer_fails_on_both_calls() {
        let h = attended_harness_with(
            HandoffManager::new().with_refer_notify_timeout(Duration::from_millis(100)),
        )
        .await;
        accepted_attended(&h, &h.in_token, "out").await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let failed = r#"{"status":"active","transfer":"failed","transfer_code":408}"#;
        assert_eq!(status_of(&h.mgr, &h.in_token).await, failed);
        assert_eq!(status_of(&h.mgr, "out").await, failed);
    }

    #[tokio::test]
    async fn rejected_attended_refer_releases_both_calls() {
        let h = attended_harness().await;
        let task = {
            let (mgr, token) = (h.mgr.clone(), h.in_token.clone());
            tokio::spawn(async move { mgr.attended_transfer(&token, "out").await })
        };
        let refer = recv_text(&h.pbx_in).await;
        h.mgr
            .handle_refer_response(&response_to(&refer, "481 Replaced Call Not Found"))
            .await;
        assert_eq!(task.await.unwrap(), Err(TransferError::Rejected(481)));
        assert!(h.mgr.is_call_active("inbound-call-1").await);
        assert!(h.mgr.is_call_active(CONSULT_CALL_ID).await);
        // Neither call stays claimed: a blind transfer of the consultation
        // call goes out.
        let blind = {
            let mgr = h.mgr.clone();
            tokio::spawn(async move { mgr.transfer_call("out", "1003").await })
        };
        assert!(recv_text(&h.pbx_out).await.starts_with("REFER "));
        blind.abort();
    }

    #[tokio::test]
    async fn attended_transfer_claims_both_calls() {
        let h = attended_harness().await;
        accepted_attended(&h, &h.in_token, "out").await;
        assert_eq!(
            h.mgr.transfer_call("out", "1003").await,
            Err(TransferError::InProgress)
        );
        assert_eq!(
            h.mgr.attended_transfer("out", &h.in_token).await,
            Err(TransferError::InProgress)
        );
    }

    #[tokio::test]
    async fn hanging_up_the_transferred_call_releases_the_consultation_call() {
        let h = attended_harness().await;
        accepted_attended(&h, &h.in_token, "out").await;
        h.mgr.hangup_call(&h.in_token).await.unwrap();
        assert_eq!(
            status_of(&h.mgr, "out").await,
            r#"{"status":"active","transfer":"failed","transfer_code":487}"#
        );
    }

    /// Start an attended transfer of `token` replacing `replaces`, take the
    /// REFER from `pbx` and accept it; returns the REFER.
    async fn accept_refer_on(
        mgr: &Arc<HandoffManager>,
        pbx: &tokio::net::UdpSocket,
        token: &str,
        replaces: &str,
    ) -> String {
        let task = {
            let mgr = mgr.clone();
            let (token, replaces) = (token.to_string(), replaces.to_string());
            tokio::spawn(async move { mgr.attended_transfer(&token, &replaces).await })
        };
        let refer = recv_text(pbx).await;
        mgr.handle_refer_response(&response_to(&refer, "202 Accepted"))
            .await;
        assert_eq!(task.await.unwrap(), Ok(()));
        refer
    }

    #[tokio::test]
    async fn attended_transfer_joins_two_outgoing_calls() {
        let Harness { mgr, pbx } = outgoing_call_harness().await;
        let (_pbx2, _) = answered_outgoing(&mgr, "tok2", "outbound-call-2", "gw2", "pbx2").await;
        assert_eq!(
            mgr.attended_transfer("tok", "tok").await,
            Err(TransferError::SameCall)
        );

        let refer = accept_refer_on(&mgr, &pbx, "tok", "tok2").await;
        assert!(refer.starts_with("REFER sip:2000@10.0.0.1:5060 SIP/2.0\r\n"));
        assert_eq!(
            message::extract_header(&refer, "Call-ID").unwrap(),
            "outbound-call-1"
        );
        assert_eq!(
            message::extract_header(&refer, "Refer-To").unwrap(),
            "<sip:2000@pbx.example.com?Replaces=outbound-call-2\
             %3Bto-tag%3Dpbx2%3Bfrom-tag%3Dgw2>"
        );
        assert_eq!(status_of(&mgr, "tok").await, PENDING);
        assert_eq!(status_of(&mgr, "tok2").await, PENDING);
    }

    #[tokio::test]
    async fn attended_transfer_joins_two_incoming_calls() {
        let mgr = Arc::new(HandoffManager::new());
        let (a, pbx_a, _, _) = answered_incoming(&mgr, "inbound-a", "pbxa").await;
        let (b, _pbx_b, _, b_gw_tag) = answered_incoming(&mgr, "inbound-b", "pbxb").await;

        let refer = accept_refer_on(&mgr, &pbx_a, &a, &b).await;
        assert!(refer.starts_with("REFER sip:2000@10.0.0.1:5060;transport=udp SIP/2.0\r\n"));
        assert_eq!(
            message::extract_header(&refer, "Call-ID").unwrap(),
            "inbound-a"
        );
        assert_eq!(
            message::extract_header(&refer, "Refer-To").unwrap(),
            format!(
                "<sip:2000@pbx.example.com?Replaces=inbound-b\
                 %3Bto-tag%3Dpbxb%3Bfrom-tag%3D{b_gw_tag}>"
            )
        );
        assert_eq!(status_of(&mgr, &a).await, PENDING);
        assert_eq!(status_of(&mgr, &b).await, PENDING);
    }

    #[tokio::test]
    async fn attended_transfer_needs_both_calls_answered() {
        let h = attended_harness().await;
        let (_pbx, ringing) = {
            let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let gw = Arc::new(crate::sip::transport::SipSocket::from(
                tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            ));
            let reg = test_registration(&h.mgr, gw);
            let token = h
                .mgr
                .create_pending_call(
                    "dev".into(),
                    "inbound-call-2".into(),
                    INBOUND_INVITE.replace("inbound-call-1", "inbound-call-2"),
                    pbx.local_addr().unwrap(),
                    reg,
                    None,
                    String::new(),
                    0,
                    0,
                )
                .await;
            (pbx, token)
        };
        assert_eq!(
            h.mgr.attended_transfer(&ringing, "out").await,
            Err(TransferError::NotEstablished)
        );
        assert_eq!(
            h.mgr.attended_transfer("out", &ringing).await,
            Err(TransferError::NotEstablished)
        );
        // An ended call is not established either.
        h.mgr.hangup_call(&h.in_token).await.unwrap();
        assert_eq!(
            h.mgr.attended_transfer(&h.in_token, "out").await,
            Err(TransferError::NotEstablished)
        );
        assert_eq!(status_of(&h.mgr, "out").await, r#"{"status":"active"}"#);
    }
}
