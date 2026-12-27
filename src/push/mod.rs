//! Push notification delivery for iOS (APNs) and Android (FCM).

use crate::config::{AppPushConfig, FcmConfig, PushConfig};
use crate::db::DeviceRecord;
use crate::sip::message;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};

/// Longest a push request may take, connect included. The INVITE is held
/// with no ringback while the push is in flight, so a provider that stalls
/// fails the call (480) after this rather than after the 30 s handoff
/// timeout.
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest a new connection to APNs/FCM may take to establish.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// HTTP/2 PING interval that keeps an idle provider connection open, so a
/// push after a quiet period doesn't pay DNS, TCP and TLS again.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// APNs JWTs are accepted for an hour; reuse one for 50 minutes.
const APNS_JWT_REUSE_SECS: i64 = 3000;
/// The background refresh mints a new APNs JWT once one is this old, well
/// before a push would have to mint one inline.
const APNS_JWT_REFRESH_SECS: i64 = 2700;
/// A cached FCM access token is used until this close to its expiry.
const FCM_TOKEN_MARGIN_SECS: i64 = 60;
/// The background refresh fetches a new FCM token this long before expiry.
const FCM_TOKEN_REFRESH_SECS: i64 = 600;
/// Retry delay after a failed background credential refresh.
const REFRESH_RETRY: Duration = Duration::from_secs(30);

const APNS_HOST: &str = "https://api.push.apple.com";
const APNS_SANDBOX_HOST: &str = "https://api.sandbox.push.apple.com";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// A push token its provider says is gone for good.
pub struct DeadToken {
    pub device_id: String,
    /// The refused token, never to be logged.
    pub token: String,
}

/// Why an incoming-call push was not accepted by the provider.
#[derive(Debug)]
pub enum PushError {
    /// No push registration for the device.
    NoDevice,
    /// The device's provider (`"APNs"` or `"FCM"`) is not configured.
    NotConfigured(&'static str),
    /// An iOS device with no alert token: its push token is a PushKit one,
    /// which cannot show an alert.
    NoAlertToken,
    /// The device registered with no push token (a watch before on-watch
    /// calling): there is nothing to push to, and that is not a failure.
    NoPushToken,
    /// The person turned calls off on this device for now.
    Quiet,
    /// The device has a platform the gateway can't push to.
    UnknownPlatform(String),
    /// The provider credential (APNs JWT, FCM access token) couldn't be had.
    Credentials(String),
    /// The provider answered with an error status.
    Rejected {
        provider: &'static str,
        status: u16,
        body: String,
    },
    /// The provider couldn't be reached, or didn't answer in time.
    Transport {
        provider: &'static str,
        error: String,
    },
}

impl std::fmt::Display for PushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoDevice => write!(f, "device not registered for push"),
            Self::NotConfigured(p) => write!(f, "{p} not configured"),
            Self::NoAlertToken => write!(f, "device has no alert token"),
            Self::NoPushToken => write!(f, "device has no push token"),
            Self::Quiet => write!(f, "device is on do not disturb"),
            Self::UnknownPlatform(p) => write!(f, "unknown platform: {p}"),
            Self::Credentials(e) => write!(f, "push credentials unavailable: {e}"),
            Self::Rejected {
                provider,
                status,
                body,
            } => write!(f, "{provider} error {status}: {body}"),
            Self::Transport { provider, error } => write!(f, "{provider} unreachable: {error}"),
        }
    }
}

impl std::error::Error for PushError {}

impl PushError {
    /// Whether the provider said the token will never work again: FCM's 404
    /// `UNREGISTERED` or APNs' 410 `Unregistered`, and nothing else.
    fn token_is_gone(&self) -> bool {
        let Self::Rejected {
            provider,
            status,
            body,
        } = self
        else {
            return false;
        };
        let Ok(body) = serde_json::from_str::<serde_json::Value>(body) else {
            return false;
        };
        match (*provider, *status) {
            ("FCM", 404) => body["error"]["details"]
                .as_array()
                .is_some_and(|d| d.iter().any(|d| d["errorCode"] == "UNREGISTERED")),
            ("APNs", 410) => body["reason"] == "Unregistered",
            _ => false,
        }
    }

    /// Text for the `Reason` header of the 480 the PBX gets.
    pub fn sip_reason_text(&self) -> &'static str {
        match self {
            Self::NoDevice => "No push device registered",
            Self::NotConfigured(_) => "Push provider not configured",
            Self::NoAlertToken => "No alert token",
            Self::NoPushToken => "No push token",
            Self::Quiet => "Do not disturb",
            Self::UnknownPlatform(_) => "Unsupported device platform",
            Self::Credentials(_) => "Push credentials unavailable",
            Self::Rejected { .. } => "Push rejected by provider",
            Self::Transport { .. } => "Push provider unreachable",
        }
    }
}

/// An HTTP client for a push provider: bounded connect and request times,
/// and a connection that is kept open between pushes.
fn provider_client(http2_prior_knowledge: bool) -> reqwest::Result<reqwest::Client> {
    crate::sip::transport::install_default_crypto_provider();
    let builder = reqwest::Client::builder()
        .use_rustls_tls()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(PUSH_TIMEOUT)
        .pool_idle_timeout(None)
        .tcp_keepalive(KEEPALIVE_INTERVAL)
        .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
        .http2_keep_alive_timeout(Duration::from_secs(10))
        .http2_keep_alive_while_idle(true);
    if http2_prior_knowledge {
        builder.http2_prior_knowledge().build()
    } else {
        builder.build()
    }
}

/// Whether the background refresh should mint a new APNs JWT.
fn apns_jwt_due(issued_at: Option<i64>, now: i64) -> bool {
    issued_at.is_none_or(|at| now - at >= APNS_JWT_REFRESH_SECS)
}

/// Whether the background refresh should fetch a new FCM access token.
fn fcm_token_due(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_none_or(|exp| now >= exp - FCM_TOKEN_REFRESH_SECS)
}

/// Push notification manager — routes to APNs or FCM based on device platform.
pub struct PushManager {
    apns: Option<ApnsClient>,
    fcm: Option<FcmClient>,
    /// Other apps with credentials of their own (`[push.apps]`), by bundle id
    /// or package name.
    apps: HashMap<String, AppClients>,
    /// Device records keyed by device_id — populated by the server when devices register.
    devices: RwLock<HashMap<String, DeviceRecord>>,
    /// Where refused tokens are reported, once someone listens.
    dead_tokens: OnceLock<mpsc::UnboundedSender<DeadToken>>,
}

/// The push clients of one app of `[push.apps]`.
struct AppClients {
    apns: AppApns,
    fcm: Option<FcmClient>,
}

/// How an app of `[push.apps]` reaches APNs.
enum AppApns {
    None,
    /// With the main app's key (same Apple team), to its own topic.
    Main,
    Own(Box<ApnsClient>),
}

/// Which calls this gateway can push to an app, by platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AppPush {
    pub ios: bool,
    pub android: bool,
}

struct ApnsClient {
    key_id: String,
    team_id: String,
    bundle_id: String,
    /// `https://api.push.apple.com` or the sandbox host.
    host: String,
    private_key_pem: Vec<u8>,
    http: reqwest::Client,
    /// Cached JWT and its issue time (APNs JWTs are valid for 1 hour)
    cached_jwt: RwLock<Option<(String, i64)>>,
}

struct FcmClient {
    /// The project's `messages:send` URL.
    send_url: String,
    /// Google's OAuth2 token endpoint.
    token_url: String,
    http: reqwest::Client,
    /// OAuth2 access token + expiry timestamp
    access_token: RwLock<Option<(String, i64)>>,
    /// Service account JSON fields
    client_email: String,
    private_key_pem: String,
}

#[derive(Serialize)]
struct ApnsPayload {
    aps: ApnsAps,
    #[serde(rename = "lineId", skip_serializing_if = "Option::is_none")]
    line_id: Option<String>,
    #[serde(rename = "callToken")]
    call_token: String,
    #[serde(rename = "callerUri")]
    caller_uri: String,
    #[serde(rename = "callerName", skip_serializing_if = "Option::is_none")]
    caller_name: Option<String>,
    /// The PBX's `X-Aria-Move` value, when this INVITE moves a call here.
    #[serde(rename = "moveId", skip_serializing_if = "Option::is_none")]
    move_id: Option<String>,
    /// Who the moved call is with (display name, else the caller's URI).
    #[serde(rename = "moveFrom", skip_serializing_if = "Option::is_none")]
    move_from: Option<String>,
    /// The PBX's `X-Aria-Hold-Return` value: a held call's far party is back.
    #[serde(rename = "holdReturnId", skip_serializing_if = "Option::is_none")]
    hold_return_id: Option<String>,
    /// Who is back (the business name from `X-Aria-Hold-Return-Name`).
    #[serde(rename = "holdReturnName", skip_serializing_if = "Option::is_none")]
    hold_return_name: Option<String>,
    /// The PBX's `X-Aria-Returning` value (`move`): the PBX is ringing the
    /// user's call back to them, here after a move that failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    returning: Option<String>,
    /// The PBX's `X-Aria-Originate` id: the app is asked to place a call.
    #[serde(rename = "originateId", skip_serializing_if = "Option::is_none")]
    originate_id: Option<String>,
    /// Where the app is asked to call.
    #[serde(rename = "originateTo", skip_serializing_if = "Option::is_none")]
    originate_to: Option<String>,
    /// The PBX's `X-Aria-Caller-Verification` result for a carrier call.
    #[serde(rename = "callerVerification", skip_serializing_if = "Option::is_none")]
    caller_verification: Option<message::CallerVerification>,
}

/// What the PBX's INVITE adds beyond the caller: the headers the gateway
/// passes on to the push and the call offer.
#[derive(Debug, Default, Clone)]
pub struct IncomingCallExtras {
    /// The owning extension, populated from the authenticated device at dispatch.
    /// Never read this from a SIP header or a caller's display name.
    pub line_id: Option<String>,
    /// `X-Aria-Move`: this INVITE moves a call to the device.
    pub move_id: Option<String>,
    /// `X-Aria-Hold-Return`: the far party of a held call is back.
    pub hold_return_id: Option<String>,
    /// `X-Aria-Hold-Return-Name`, cleaned and capped.
    pub hold_return_name: Option<String>,
    /// `X-Aria-Returning`: the PBX is ringing the user's own call back to
    /// them (`move` after a failed move), cleaned and capped.
    pub returning: Option<String>,
    /// `X-Aria-Originate`: the PBX asks the device to place a call to a
    /// number. Parsed strictly; an INVITE with a malformed one has none.
    pub originate: Option<message::Originate>,
    /// `X-Aria-Caller-Verification`: the STIR/SHAKEN result of a carrier
    /// call. Parsed strictly; absent or malformed means none.
    pub caller_verification: Option<message::CallerVerification>,
}

/// An account ID, not a credential. Old installations and non-PBX clients
/// without an extension UUID keep the original payload shape.
fn recipient_line(device: &DeviceRecord) -> Option<String> {
    matches!(device.platform.as_str(), "ios" | "android")
        .then(|| uuid::Uuid::parse_str(&device.user_id).ok())
        .flatten()
        .map(|id| id.to_string())
}

impl IncomingCallExtras {
    fn for_device(&self, device: &DeviceRecord) -> Self {
        Self {
            line_id: recipient_line(device),
            ..self.clone()
        }
    }

    /// Honor the originate marker only when `allowed` (the device registered
    /// with `originate: true`); otherwise the INVITE is an ordinary call.
    #[must_use]
    pub fn allowing_originate(mut self, allowed: bool) -> Self {
        if !allowed {
            self.originate = None;
        }
        self
    }

    pub fn from_invite(raw: &str) -> Self {
        let present = |name: &str| message::extract_header(raw, name).filter(|v| !v.is_empty());
        Self {
            line_id: None,
            move_id: present("X-Aria-Move"),
            hold_return_id: present("X-Aria-Hold-Return"),
            hold_return_name: message::extract_header(raw, "X-Aria-Hold-Return-Name")
                .map(|n| message::clean_header_text(&n, message::HOLD_RETURN_NAME_MAX))
                .filter(|n| !n.is_empty()),
            returning: message::extract_header(raw, "X-Aria-Returning")
                .map(|v| message::clean_header_text(&v, message::RETURNING_MAX))
                .filter(|v| !v.is_empty()),
            originate: message::parse_originate(raw),
            caller_verification: message::parse_caller_verification(raw),
        }
    }
}

#[derive(Serialize)]
struct ApnsAps {
    alert: ApnsAlert,
    sound: String,
    #[serde(rename = "content-available")]
    content_available: u8,
}

#[derive(Serialize)]
struct ApnsAlert {
    title: String,
    body: String,
}

/// An ordinary alert notification (not a call): what a text message sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub title: String,
    pub body: Option<String>,
    /// Alerts with the same id are grouped (iOS `thread-id`, Android tag).
    pub thread_id: Option<String>,
    /// iOS notification category (`aps.category`), for the app's actions.
    pub category: Option<String>,
    /// Delivered beside the alert.
    pub data: std::collections::BTreeMap<String, String>,
}

impl Alert {
    fn for_device(&self, device: &DeviceRecord) -> Self {
        let mut alert = self.clone();
        alert.data.remove("lineId");
        alert.data.remove("line_id");
        if let Some(id) = recipient_line(device) {
            alert.data.insert("lineId".into(), id);
        }
        alert
    }
}

/// The APNs body of an alert: a visible banner with the app's data beside
/// `aps`. The caller refuses a `data` key named `aps`.
fn apns_alert_payload(alert: &Alert) -> serde_json::Value {
    let mut aps_alert = serde_json::json!({ "title": alert.title });
    if let Some(body) = &alert.body {
        aps_alert["body"] = body.clone().into();
    }
    let mut aps = serde_json::json!({ "alert": aps_alert, "sound": "default" });
    if let Some(thread) = &alert.thread_id {
        aps["thread-id"] = thread.clone().into();
    }
    if let Some(category) = &alert.category {
        aps["category"] = category.clone().into();
    }
    let mut payload = serde_json::Map::new();
    for (k, v) in &alert.data {
        payload.insert(k.clone(), v.clone().into());
    }
    payload.insert("aps".into(), aps);
    payload.into()
}

/// The FCM message for an alert: a notification the system shows by itself,
/// with the app's data beside it.
/// The APNs topic for a push to `device`: its own `bundle_id` when it has one
/// (the Apple Watch app's `com.solutions5060.aria.ios.watchkitapp` is a topic
/// of its own, not the phone app's), else the gateway's configured bundle;
/// call pushes add the `.voip` suffix.
fn apns_topic(device: &DeviceRecord, default_bundle: &str, voip: bool) -> String {
    let bundle = device.bundle_id.as_deref().unwrap_or(default_bundle);
    if voip {
        format!("{bundle}.voip")
    } else {
        bundle.to_owned()
    }
}

fn fcm_alert_message(token: &str, alert: &Alert) -> serde_json::Value {
    let mut notification = serde_json::json!({ "title": alert.title });
    if let Some(body) = &alert.body {
        notification["body"] = body.clone().into();
    }
    let mut android_notification = serde_json::json!({ "channel_id": "messages" });
    if let Some(thread) = &alert.thread_id {
        android_notification["tag"] = thread.clone().into();
    }
    serde_json::json!({
        "message": {
            "token": token,
            "notification": notification,
            "data": alert.data,
            "android": {
                "priority": "HIGH",
                "ttl": "3600s",
                "notification": android_notification,
            }
        }
    })
}

/// Google OAuth2 token response.
#[derive(Deserialize)]
struct GoogleTokenResponse {
    access_token: String,
    expires_in: i64,
}

impl ApnsClient {
    fn open(
        key_path: &str,
        key_id: &str,
        team_id: &str,
        bundle_id: &str,
        sandbox: bool,
    ) -> anyhow::Result<Self> {
        let private_key_pem = std::fs::read(key_path)
            .map_err(|e| anyhow::anyhow!("Failed to read APNs key: {}", e))?;
        Ok(Self {
            key_id: key_id.to_owned(),
            team_id: team_id.to_owned(),
            bundle_id: bundle_id.to_owned(),
            host: if sandbox {
                APNS_SANDBOX_HOST
            } else {
                APNS_HOST
            }
            .to_string(),
            private_key_pem,
            http: provider_client(true)?,
            cached_jwt: RwLock::new(None),
        })
    }
}

impl FcmClient {
    fn open(config: &FcmConfig) -> anyhow::Result<Self> {
        let sa_data = std::fs::read_to_string(&config.service_account_path)
            .map_err(|e| anyhow::anyhow!("Failed to read FCM service account: {}", e))?;
        let service_account: serde_json::Value = serde_json::from_str(&sa_data)?;
        let client_email = service_account["client_email"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Missing client_email in service account JSON"))?
            .to_string();
        let private_key_pem = service_account["private_key"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Missing private_key in service account JSON"))?
            .to_string();
        Ok(Self {
            send_url: format!(
                "https://fcm.googleapis.com/v1/projects/{}/messages:send",
                config.project_id
            ),
            token_url: GOOGLE_TOKEN_URL.to_string(),
            http: provider_client(false)?,
            access_token: RwLock::new(None),
            client_email,
            private_key_pem,
        })
    }
}

impl AppClients {
    fn open(id: &str, config: &AppPushConfig, main_apns: bool) -> anyhow::Result<Self> {
        let apns = match (&config.apns, config.use_main_apns) {
            (Some(_), true) => anyhow::bail!("set use_main_apns or apns, not both"),
            (None, true) => {
                anyhow::ensure!(main_apns, "use_main_apns needs [push.apns]");
                AppApns::Main
            }
            (Some(c), false) => AppApns::Own(Box::new(ApnsClient::open(
                &c.key_path,
                &c.key_id,
                &c.team_id,
                id,
                c.sandbox,
            )?)),
            (None, false) => AppApns::None,
        };
        Ok(Self {
            apns,
            fcm: config.fcm.as_ref().map(FcmClient::open).transpose()?,
        })
    }
}

impl PushManager {
    /// Create a no-op PushManager (used for outgoing calls where we don't need push).
    pub fn new_noop() -> Self {
        Self {
            apns: None,
            fcm: None,
            apps: HashMap::new(),
            devices: RwLock::new(HashMap::new()),
            dead_tokens: OnceLock::new(),
        }
    }

    pub fn new(config: &PushConfig) -> anyhow::Result<Self> {
        let apns = config
            .apns
            .as_ref()
            .map(|c| ApnsClient::open(&c.key_path, &c.key_id, &c.team_id, &c.bundle_id, c.sandbox))
            .transpose()?;
        let fcm = config.fcm.as_ref().map(FcmClient::open).transpose()?;

        let mut apps = HashMap::new();
        for (id, app) in &config.apps {
            let clients = AppClients::open(id, app, apns.is_some())
                .map_err(|e| anyhow::anyhow!("[push.apps.{id:?}]: {e}"))?;
            apps.insert(id.clone(), clients);
        }

        Ok(Self {
            apns,
            fcm,
            apps,
            devices: RwLock::new(HashMap::new()),
            dead_tokens: OnceLock::new(),
        })
    }

    /// Report refused tokens to `listener`; the first listener stays.
    pub fn report_dead_tokens_to(&self, listener: mpsc::UnboundedSender<DeadToken>) {
        let _ = self.dead_tokens.set(listener);
    }

    /// Note what the provider said about `token`, one of `device`'s. Only a
    /// dead call token is reported: a dead alert token of its own says
    /// nothing about whether calls still reach the device.
    fn judge(
        &self,
        device: &DeviceRecord,
        token: &str,
        result: Result<(), PushError>,
    ) -> Result<(), PushError> {
        if result.as_ref().is_err_and(PushError::token_is_gone) {
            if token == device.push_token {
                if let Some(listener) = self.dead_tokens.get() {
                    let _ = listener.send(DeadToken {
                        device_id: device.id.clone(),
                        token: token.to_owned(),
                    });
                }
            } else {
                tracing::info!(device_id = %device.id, "Alert token is no longer registered; device kept");
            }
        }
        result
    }

    /// Ask FCM whether an Android device's token still works, delivering
    /// nothing (`validate_only`).
    pub async fn validate_token(&self, device: &DeviceRecord) -> Result<(), PushError> {
        let fcm = self.fcm_for(device)?;
        let access_token = Self::get_fcm_token(fcm)
            .await
            .map_err(|e| PushError::Credentials(e.to_string()))?;
        let resp = fcm
            .http
            .post(&fcm.send_url)
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&serde_json::json!({
                "validate_only": true,
                "message": { "token": device.push_token }
            }))
            .send()
            .await
            .map_err(|e| PushError::Transport {
                provider: "FCM",
                error: e.to_string(),
            })?;
        let result = if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Err(PushError::Rejected {
                provider: "FCM",
                status,
                body,
            })
        };
        self.judge(device, &device.push_token, result)
    }

    /// What this gateway can push to the app `bundle_id`, or `None` when
    /// `[push.apps]` does not list it.
    pub fn app_push(&self, bundle_id: &str) -> Option<AppPush> {
        self.apps.get(bundle_id).map(|app| AppPush {
            ios: match app.apns {
                AppApns::None => false,
                AppApns::Main => self.apns.is_some(),
                AppApns::Own(_) => true,
            },
            android: app.fcm.is_some(),
        })
    }

    /// The bundle ids of `[push.apps]`.
    pub fn app_ids(&self) -> Vec<String> {
        self.apps.keys().cloned().collect()
    }

    fn app_of(&self, device: &DeviceRecord) -> Option<&AppClients> {
        self.apps.get(device.bundle_id.as_deref()?)
    }

    /// The APNs client for `device`'s app. A listed app never falls back to
    /// the main app's key unless it is configured to use it.
    fn apns_for(&self, device: &DeviceRecord) -> Result<&ApnsClient, PushError> {
        match self.app_of(device) {
            Some(app) => match &app.apns {
                AppApns::None => None,
                AppApns::Main => self.apns.as_ref(),
                AppApns::Own(own) => Some(own.as_ref()),
            },
            None => self.apns.as_ref(),
        }
        .ok_or(PushError::NotConfigured("APNs"))
    }

    /// The FCM client for `device`'s app. A listed app never falls back to
    /// the main app's project: its tokens belong to another one.
    fn fcm_for(&self, device: &DeviceRecord) -> Result<&FcmClient, PushError> {
        match self.app_of(device) {
            Some(app) => app.fcm.as_ref(),
            None => self.fcm.as_ref(),
        }
        .ok_or(PushError::NotConfigured("FCM"))
    }

    fn apns_clients(&self) -> impl Iterator<Item = &ApnsClient> {
        self.apns
            .iter()
            .chain(self.apps.values().filter_map(|app| match &app.apns {
                AppApns::Own(own) => Some(own.as_ref()),
                AppApns::None | AppApns::Main => None,
            }))
    }

    fn fcm_clients(&self) -> impl Iterator<Item = &FcmClient> {
        self.fcm
            .iter()
            .chain(self.apps.values().filter_map(|app| app.fcm.as_ref()))
    }

    /// Register a device record for push routing.
    pub async fn register_device(&self, device: DeviceRecord) {
        let mut devices = self.devices.write().await;
        devices.insert(device.id.clone(), device);
    }

    /// Remove a device.
    pub async fn unregister_device(&self, device_id: &str) {
        let mut devices = self.devices.write().await;
        devices.remove(device_id);
    }

    /// Do not disturb on one device, as [`DeviceRecord::quiet_until_ms`] has it.
    pub async fn set_quiet(&self, device_id: &str, until_ms: Option<i64>) {
        if let Some(device) = self.devices.write().await.get_mut(device_id) {
            device.quiet_until_ms = until_ms;
        }
    }

    /// Send an incoming call push notification.
    pub async fn send_incoming_call(
        &self,
        device_id: &str,
        call_token: &str,
        caller_uri: &str,
        caller_name: Option<&str>,
        extras: &IncomingCallExtras,
    ) -> Result<(), PushError> {
        let device = {
            let devices = self.devices.read().await;
            devices.get(device_id).cloned().ok_or(PushError::NoDevice)?
        };
        if device.push_token.is_empty() {
            return Err(PushError::NoPushToken);
        }
        if device.is_quiet(chrono::Utc::now().timestamp_millis()) {
            return Err(PushError::Quiet);
        }

        let extras = extras.for_device(&device);
        let result = match device.platform.as_str() {
            "ios" | "watchos" => {
                self.send_apns(&device, call_token, caller_uri, caller_name, &extras)
                    .await
            }
            "android" | "wearos" => {
                self.send_fcm(&device, call_token, caller_uri, caller_name, &extras)
                    .await
            }
            _ => Err(PushError::UnknownPlatform(device.platform.clone())),
        };
        self.judge(&device, &device.push_token, result)
    }

    /// Send an alert notification to `device`.
    pub async fn send_alert(&self, device: &DeviceRecord, alert: &Alert) -> Result<(), PushError> {
        if device.push_token.is_empty() && device.alert_token.is_none() {
            return Err(PushError::NoPushToken);
        }
        if device.platform == "android" && device.alert_token.as_deref() == Some("") {
            return Err(PushError::NoAlertToken);
        }
        let alert = alert.for_device(device);
        // The token the alert goes to.
        let token = match device.platform.as_str() {
            "ios" | "watchos" => device.alert_token.as_deref(),
            _ => Some(device.alert_token.as_deref().unwrap_or(&device.push_token)),
        };
        let result = match device.platform.as_str() {
            "ios" | "watchos" => self.send_apns_alert(device, &alert).await,
            "android" | "wearos" => self.send_fcm_alert(device, &alert).await,
            _ => Err(PushError::UnknownPlatform(device.platform.clone())),
        };
        self.judge(device, token.unwrap_or_default(), result)
    }

    async fn send_apns_alert(&self, device: &DeviceRecord, alert: &Alert) -> Result<(), PushError> {
        let token = device
            .alert_token
            .as_deref()
            .ok_or(PushError::NoAlertToken)?;
        let apns = self.apns_for(device)?;
        let jwt = Self::get_apns_jwt(apns)
            .await
            .map_err(|e| PushError::Credentials(e.to_string()))?;
        let topic = apns_topic(device, &apns.bundle_id, false);
        let resp = apns
            .http
            .post(format!("{}/3/device/{}", apns.host, token))
            .header("authorization", format!("bearer {}", jwt))
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-topic", topic)
            .json(&apns_alert_payload(alert))
            .send()
            .await
            .map_err(|e| PushError::Transport {
                provider: "APNs",
                error: e.without_url().to_string(),
            })?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Err(PushError::Rejected {
                provider: "APNs",
                status,
                body,
            })
        }
    }

    async fn send_fcm_alert(&self, device: &DeviceRecord, alert: &Alert) -> Result<(), PushError> {
        let fcm = self.fcm_for(device)?;
        // The same FCM token serves calls and alerts.
        let token = device.alert_token.as_deref().unwrap_or(&device.push_token);
        let access_token = Self::get_fcm_token(fcm)
            .await
            .map_err(|e| PushError::Credentials(e.to_string()))?;
        let resp = fcm
            .http
            .post(&fcm.send_url)
            .header("Authorization", format!("Bearer {}", access_token))
            .json(&fcm_alert_message(token, alert))
            .send()
            .await
            .map_err(|e| PushError::Transport {
                provider: "FCM",
                error: e.to_string(),
            })?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Err(PushError::Rejected {
                provider: "FCM",
                status,
                body,
            })
        }
    }

    async fn send_apns(
        &self,
        device: &DeviceRecord,
        call_token: &str,
        caller_uri: &str,
        caller_name: Option<&str>,
        extras: &IncomingCallExtras,
    ) -> Result<(), PushError> {
        let apns = self.apns_for(device)?;

        let payload = apns_payload(call_token, caller_uri, caller_name, extras);

        let jwt = Self::get_apns_jwt(apns)
            .await
            .map_err(|e| PushError::Credentials(e.to_string()))?;

        let url = format!("{}/3/device/{}", apns.host, device.push_token);
        let topic = apns_topic(device, &apns.bundle_id, true);

        let resp = apns
            .http
            .post(&url)
            .header("authorization", format!("bearer {}", jwt))
            .header("apns-push-type", "voip")
            .header("apns-priority", "10")
            .header("apns-topic", topic)
            .json(&payload)
            .send()
            .await
            .map_err(|e| PushError::Transport {
                provider: "APNs",
                error: e.without_url().to_string(),
            })?;

        if resp.status().is_success() {
            tracing::info!("APNs push sent successfully");
            Ok(())
        } else {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Err(PushError::Rejected {
                provider: "APNs",
                status,
                body,
            })
        }
    }

    async fn send_fcm(
        &self,
        device: &DeviceRecord,
        call_token: &str,
        caller_uri: &str,
        caller_name: Option<&str>,
        extras: &IncomingCallExtras,
    ) -> Result<(), PushError> {
        let fcm = self.fcm_for(device)?;

        let data = fcm_data(call_token, caller_uri, caller_name, extras);

        let payload = serde_json::json!({
            "message": {
                "token": device.push_token,
                "data": data,
                "android": {
                    "priority": "HIGH",
                    "ttl": "30s"
                }
            }
        });

        let access_token = Self::get_fcm_token(fcm)
            .await
            .map_err(|e| PushError::Credentials(e.to_string()))?;

        let resp = fcm
            .http
            .post(&fcm.send_url)
            .header("Authorization", format!("Bearer {}", access_token))
            .json(&payload)
            .send()
            .await
            .map_err(|e| PushError::Transport {
                provider: "FCM",
                error: e.to_string(),
            })?;

        if resp.status().is_success() {
            tracing::info!("FCM push sent successfully");
            Ok(())
        } else {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Err(PushError::Rejected {
                provider: "FCM",
                status,
                body,
            })
        }
    }

    /// Get or refresh an APNs JWT (ES256, valid for 1 hour).
    async fn get_apns_jwt(apns: &ApnsClient) -> anyhow::Result<String> {
        let now = chrono::Utc::now().timestamp();

        // Check cache — reuse if less than 50 minutes old
        {
            let cached = apns.cached_jwt.read().await;
            if let Some((ref token, issued_at)) = *cached {
                if now - issued_at < APNS_JWT_REUSE_SECS {
                    return Ok(token.clone());
                }
            }
        }
        Self::mint_apns_jwt(apns, now).await
    }

    /// Sign a new APNs JWT and cache it.
    async fn mint_apns_jwt(apns: &ApnsClient, now: i64) -> anyhow::Result<String> {
        // Build new JWT signed with ES256
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(apns.key_id.clone());

        #[derive(Serialize)]
        struct ApnsClaims {
            iss: String,
            iat: i64,
        }

        let claims = ApnsClaims {
            iss: apns.team_id.clone(),
            iat: now,
        };

        let key = EncodingKey::from_ec_pem(&apns.private_key_pem)
            .map_err(|e| anyhow::anyhow!("Invalid APNs .p8 key: {}", e))?;

        let token = encode(&header, &claims, &key)
            .map_err(|e| anyhow::anyhow!("Failed to sign APNs JWT: {}", e))?;

        // Cache it
        {
            let mut cached = apns.cached_jwt.write().await;
            *cached = Some((token.clone(), now));
        }

        tracing::debug!("Generated new APNs JWT");
        Ok(token)
    }

    /// Get or refresh an FCM OAuth2 access token via service account JWT.
    async fn get_fcm_token(fcm: &FcmClient) -> anyhow::Result<String> {
        let now = chrono::Utc::now().timestamp();

        // Check cache
        {
            let cached = fcm.access_token.read().await;
            if let Some((ref token, expires_at)) = *cached {
                if now < expires_at - FCM_TOKEN_MARGIN_SECS {
                    return Ok(token.clone());
                }
            }
        }
        Self::fetch_fcm_token(fcm, now).await
    }

    /// Exchange a signed service-account JWT for a new FCM access token and
    /// cache it.
    async fn fetch_fcm_token(fcm: &FcmClient, now: i64) -> anyhow::Result<String> {
        // Build a signed JWT for Google's token endpoint
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

        let header = Header::new(Algorithm::RS256);

        #[derive(Serialize)]
        struct GoogleClaims {
            iss: String,
            scope: String,
            aud: String,
            iat: i64,
            exp: i64,
        }

        let claims = GoogleClaims {
            iss: fcm.client_email.clone(),
            scope: "https://www.googleapis.com/auth/firebase.messaging".to_string(),
            aud: "https://oauth2.googleapis.com/token".to_string(),
            iat: now,
            exp: now + 3600,
        };

        let key = EncodingKey::from_rsa_pem(fcm.private_key_pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("Invalid FCM service account key: {}", e))?;

        let assertion = encode(&header, &claims, &key)
            .map_err(|e| anyhow::anyhow!("Failed to sign FCM JWT: {}", e))?;

        // Exchange JWT for access token
        let resp = fcm
            .http
            .post(&fcm.token_url)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", &assertion),
            ])
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!(
                "FCM token exchange failed {}: {}",
                status,
                body
            ));
        }

        let token_resp: GoogleTokenResponse = resp.json().await?;

        // Cache with expiry
        let expires_at = now + token_resp.expires_in;
        {
            let mut cached = fcm.access_token.write().await;
            *cached = Some((token_resp.access_token.clone(), expires_at));
        }

        tracing::debug!(
            "Obtained new FCM access token (expires in {}s)",
            token_resp.expires_in
        );
        Ok(token_resp.access_token)
    }
}

impl PushManager {
    /// Keep provider credentials fresh in the background, so no incoming
    /// call has to sign an APNs JWT or fetch an FCM access token (an HTTPS
    /// round trip to Google) while its INVITE waits for the push. The first
    /// refresh runs at once; the task ends when the manager is dropped.
    pub fn spawn_credential_refresh(self: &Arc<Self>) {
        if self.apns_clients().next().is_none() && self.fcm_clients().next().is_none() {
            return;
        }
        let manager = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(this) = manager.upgrade() else {
                    return;
                };
                let wait = this.refresh_credentials().await;
                drop(this);
                tokio::time::sleep(wait).await;
            }
        });
    }

    /// Renew whichever credentials are due; returns when to look again.
    async fn refresh_credentials(&self) -> Duration {
        let now = chrono::Utc::now().timestamp();
        // Seconds until the next credential is due.
        let mut next = i64::MAX;
        let mut failed = false;

        for apns in self.apns_clients() {
            let issued = apns.cached_jwt.read().await.as_ref().map(|(_, at)| *at);
            let issued = if apns_jwt_due(issued, now) {
                match Self::mint_apns_jwt(apns, now).await {
                    Ok(_) => Some(now),
                    Err(e) => {
                        tracing::error!("APNs JWT refresh failed: {e}");
                        failed = true;
                        None
                    }
                }
            } else {
                issued
            };
            if let Some(at) = issued {
                next = next.min(at + APNS_JWT_REFRESH_SECS - now);
            }
        }

        for fcm in self.fcm_clients() {
            let expiry = |t: &Option<(String, i64)>| t.as_ref().map(|(_, exp)| *exp);
            let mut expires_at = expiry(&*fcm.access_token.read().await);
            if fcm_token_due(expires_at, now) {
                match Self::fetch_fcm_token(fcm, now).await {
                    Ok(_) => expires_at = expiry(&*fcm.access_token.read().await),
                    Err(e) => {
                        tracing::error!("FCM access token refresh failed: {e}");
                        failed = true;
                        expires_at = None;
                    }
                }
            }
            if let Some(exp) = expires_at {
                next = next.min(exp - FCM_TOKEN_REFRESH_SECS - now);
            }
        }

        if failed {
            return REFRESH_RETRY;
        }
        Duration::from_secs(next.clamp(30, 3600) as u64)
    }
}

fn withheld_label(value: &str) -> bool {
    [
        "anonymous",
        "restricted",
        "private",
        "withheld",
        "unknown",
        "unknown caller",
        "unavailable",
    ]
    .iter()
    .any(|label| value.eq_ignore_ascii_case(label))
}

/// The name can identify a different server from the From host after forwarding.
/// Only match a whole host, never words or punctuation inside a person's name.
fn network_label(value: &str) -> bool {
    let raw = value.split([';', '?']).next().unwrap_or_default();
    if raw.parse::<std::net::SocketAddr>().is_ok()
        || raw
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok()
    {
        return true;
    }
    let host = match raw.rsplit_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => name,
        _ => raw,
    };
    let Some((prefix, suffix)) = host.strip_suffix('.').unwrap_or(host).rsplit_once('.') else {
        return false;
    };
    (2..=63).contains(&suffix.len())
        && suffix.as_bytes()[0].is_ascii_alphabetic()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && prefix.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

fn hold_label<'a>(uri: &'a str, display: &'a str, name: &'a str) -> &'a str {
    if withheld_label(display) {
        display
    } else {
        caller_label(uri, Some(name))
    }
}

/// The gateway builds caller_uri from the SIP From user and host. Some PBXs also
/// put that address (or just the host) in the display name. The push's callerUri
/// stays intact for call matching and callbacks. Only labels go through here.
fn caller_label<'a>(caller_uri: &'a str, name: Option<&'a str>) -> &'a str {
    let (user, host) = caller_uri.split_once('@').unwrap_or((caller_uri, ""));
    let user = user.split([';', '?']).next().unwrap_or_default().trim();
    if withheld_label(user) {
        return user;
    }
    let name = name
        .unwrap_or_default()
        .split('<')
        .next()
        .unwrap_or_default()
        .trim()
        .trim_matches('"')
        .trim();
    if !name.is_empty()
        && !name.contains('@')
        && !network_label(name)
        && !name.eq_ignore_ascii_case(host)
        && !name.eq_ignore_ascii_case(host.split(':').next().unwrap_or_default())
        && !name.split_once(':').is_some_and(|(scheme, _)| {
            ["sip", "sips", "tel"]
                .iter()
                .any(|v| scheme.eq_ignore_ascii_case(v))
        })
    {
        return name;
    }
    if user.is_empty() || (host.is_empty() && network_label(user)) {
        "Unknown"
    } else {
        user
    }
}

/// The VoIP push body for an incoming call. With `extras.move_id` (the
/// INVITE's `X-Aria-Move`) the push also carries `moveId` and `moveFrom`, so
/// the app can tell a call moved here from a new one; the hold-return values
/// ride along the same way, and `extras.originate` (the INVITE's
/// `X-Aria-Originate`) adds `originateId` and `originateTo`.
fn apns_payload(
    call_token: &str,
    caller_uri: &str,
    caller_name: Option<&str>,
    extras: &IncomingCallExtras,
) -> ApnsPayload {
    let display = caller_label(caller_uri, caller_name);
    ApnsPayload {
        aps: ApnsAps {
            alert: ApnsAlert {
                title: "Incoming Call".to_string(),
                body: format!("{} is calling", display),
            },
            sound: "ringtone.caf".to_string(),
            content_available: 1,
        },
        line_id: extras.line_id.clone(),
        call_token: call_token.to_string(),
        caller_uri: caller_uri.to_string(),
        // Installed iOS clients otherwise use callerUri as the CallKit name.
        // An exact user-part match still permits their contact lookup.
        caller_name: Some(display.to_string()),
        move_id: extras.move_id.clone(),
        move_from: extras.move_id.as_ref().map(|_| display.to_string()),
        hold_return_id: extras.hold_return_id.clone(),
        hold_return_name: extras
            .hold_return_name
            .as_deref()
            .map(|s| hold_label(caller_uri, display, s).to_string()),
        returning: extras.returning.clone(),
        originate_id: extras.originate.as_ref().map(|o| o.id.clone()),
        originate_to: extras.originate.as_ref().map(|o| o.to.clone()),
        caller_verification: extras.caller_verification,
    }
}

/// The FCM `data` map for an incoming call (same fields as the APNs body).
fn fcm_data(
    call_token: &str,
    caller_uri: &str,
    caller_name: Option<&str>,
    extras: &IncomingCallExtras,
) -> serde_json::Map<String, serde_json::Value> {
    let mut data = serde_json::Map::new();
    data.insert("type".into(), "incoming_call".into());
    data.insert("callToken".into(), call_token.into());
    if let Some(line_id) = &extras.line_id {
        data.insert("lineId".into(), line_id.as_str().into());
    }
    data.insert("callerUri".into(), caller_uri.into());
    // Android already falls back to the user part and can pick up a name
    // later from the offer when the push has none.
    let display = caller_label(caller_uri, caller_name);
    if caller_name.is_some() {
        data.insert("callerName".into(), display.into());
    }
    if let Some(id) = &extras.move_id {
        data.insert("moveId".into(), id.as_str().into());
        data.insert("moveFrom".into(), display.into());
    }
    if let Some(id) = &extras.hold_return_id {
        data.insert("holdReturnId".into(), id.as_str().into());
    }
    if let Some(name) = &extras.hold_return_name {
        data.insert(
            "holdReturnName".into(),
            hold_label(caller_uri, display, name).into(),
        );
    }
    if let Some(r) = &extras.returning {
        data.insert("returning".into(), r.as_str().into());
    }
    if let Some(o) = &extras.originate {
        data.insert("originateId".into(), o.id.as_str().into());
        data.insert("originateTo".into(), o.to.as_str().into());
    }
    if let Some(v) = &extras.caller_verification {
        data.insert("callerVerification".into(), v.result.as_str().into());
        if let Some(a) = v.attest {
            data.insert("callerAttest".into(), a.to_string().into());
        }
    }
    data
}

#[cfg(test)]
impl PushManager {
    /// Lists `bundle_id` as an app of its own with no provider.
    pub(crate) fn with_listed_app(mut self, bundle_id: &str) -> Self {
        self.apps.insert(
            bundle_id.to_owned(),
            AppClients {
                apns: AppApns::None,
                fcm: None,
            },
        );
        self
    }
}

#[cfg(test)]
pub(crate) fn test_device(id: &str, platform: &str) -> DeviceRecord {
    let now = chrono::Utc::now();
    DeviceRecord {
        id: id.into(),
        user_id: "user".into(),
        platform: platform.into(),
        push_token: format!("push-{id}"),
        bundle_id: None,
        alert_token: None,
        originate: false,
        device_model: None,
        app_version: None,
        sip_username: "1001".into(),
        sip_password: "pw".into(),
        sip_domain: "pbx.example.com".into(),
        sip_registrar: None,
        sip_transport: "udp".into(),
        sip_port: 5060,
        sip_auth_username: None,
        sip_display_name: String::new(),
        active: true,
        created_at: now,
        updated_at: now,
        last_register_at: None,
        quiet_until_ms: None,
    }
}

/// A stand-in for FCM: answers `messages:send` after a set latency with a
/// set status, and reports each accepted push's call token as delivered.
#[cfg(test)]
pub(crate) mod mock {
    use super::*;
    use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};

    struct State {
        latency_ms: AtomicU64,
        status: AtomicU16,
        /// The answer's body.
        body: std::sync::Mutex<String>,
        /// Every request body received.
        requests: std::sync::Mutex<Vec<serde_json::Value>>,
        delivered: mpsc::UnboundedSender<(String, std::time::Instant)>,
    }

    pub(crate) struct MockFcm {
        url: String,
        state: Arc<State>,
        /// Call tokens of accepted pushes, with when the push was accepted.
        pub(crate) delivered: mpsc::UnboundedReceiver<(String, std::time::Instant)>,
    }

    impl MockFcm {
        pub(crate) async fn start() -> Self {
            let (tx, rx) = mpsc::unbounded_channel();
            let state = Arc::new(State {
                latency_ms: AtomicU64::new(0),
                status: AtomicU16::new(200),
                body: std::sync::Mutex::new(r#"{"error":"mock"}"#.into()),
                requests: Default::default(),
                delivered: tx,
            });
            let app = axum::Router::new()
                .route("/v1/projects/test/messages:send", axum::routing::post(send))
                .with_state(state.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await });
            Self {
                url,
                state,
                delivered: rx,
            }
        }

        /// How long FCM takes to accept a push.
        pub(crate) fn set_latency(&self, latency: Duration) {
            self.state
                .latency_ms
                .store(latency.as_millis() as u64, Ordering::SeqCst);
        }

        /// The status FCM answers with.
        pub(crate) fn set_status(&self, status: u16) {
            self.state.status.store(status, Ordering::SeqCst);
        }

        /// The status and body FCM answers with.
        pub(crate) fn answer(&self, status: u16, body: &str) {
            self.set_status(status);
            *self.state.body.lock().unwrap() = body.to_string();
        }

        /// The bodies of the requests so far.
        pub(crate) fn requests(&self) -> Vec<serde_json::Value> {
            self.state.requests.lock().unwrap().clone()
        }

        /// A client of this mock with a valid cached access token.
        pub(super) fn client(&self) -> FcmClient {
            FcmClient {
                send_url: format!("{}/v1/projects/test/messages:send", self.url),
                token_url: format!("{}/token", self.url),
                http: provider_client(false).unwrap(),
                access_token: RwLock::new(Some((
                    "test-access-token".into(),
                    chrono::Utc::now().timestamp() + 3600,
                ))),
                client_email: String::new(),
                private_key_pem: String::new(),
            }
        }

        /// An FCM-only manager pushing here, with a valid cached access
        /// token, that knows the Android device `device_id`.
        pub(crate) async fn manager(&self, device_id: &str) -> Arc<PushManager> {
            let manager = PushManager {
                apns: None,
                fcm: Some(self.client()),
                apps: HashMap::new(),
                devices: RwLock::new(HashMap::new()),
                dead_tokens: OnceLock::new(),
            };
            manager
                .register_device(test_device(device_id, "android"))
                .await;
            Arc::new(manager)
        }
    }

    async fn send(
        axum::extract::State(state): axum::extract::State<Arc<State>>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> (axum::http::StatusCode, String) {
        state.requests.lock().unwrap().push(body.clone());
        let latency = state.latency_ms.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(latency)).await;
        let status = state.status.load(Ordering::SeqCst);
        if status == 200 {
            let token = body["message"]["data"]["callToken"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let _ = state.delivered.send((token, std::time::Instant::now()));
        }
        (
            axum::http::StatusCode::from_u16(status).unwrap(),
            state.body.lock().unwrap().clone(),
        )
    }

    /// A stand-in for APNs: answers every push with a set status and body.
    pub(crate) struct MockApns {
        url: String,
        state: Arc<ApnsState>,
    }

    #[derive(Default)]
    struct ApnsState {
        answer: std::sync::Mutex<(u16, String)>,
        requests: std::sync::atomic::AtomicUsize,
    }

    impl MockApns {
        pub(crate) async fn start() -> Self {
            let state = Arc::new(ApnsState {
                answer: std::sync::Mutex::new((200, String::new())),
                ..Default::default()
            });
            let app = axum::Router::new()
                .route("/3/device/{token}", axum::routing::post(apns_send))
                .with_state(state.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await });
            Self { url, state }
        }

        pub(crate) fn answer(&self, status: u16, body: &str) {
            *self.state.answer.lock().unwrap() = (status, body.to_string());
        }

        pub(crate) fn requests(&self) -> usize {
            self.state.requests.load(Ordering::SeqCst)
        }

        fn client(&self) -> ApnsClient {
            ApnsClient {
                key_id: String::new(),
                team_id: String::new(),
                bundle_id: "com.example.aria".into(),
                host: self.url.clone(),
                private_key_pem: Vec::new(),
                http: provider_client(false).unwrap(),
                cached_jwt: RwLock::new(Some(("test-jwt".into(), chrono::Utc::now().timestamp()))),
            }
        }
    }

    async fn apns_send(
        axum::extract::State(state): axum::extract::State<Arc<ApnsState>>,
    ) -> (axum::http::StatusCode, String) {
        state.requests.fetch_add(1, Ordering::SeqCst);
        let (status, body) = state.answer.lock().unwrap().clone();
        (axum::http::StatusCode::from_u16(status).unwrap(), body)
    }

    /// A manager pushing to these mocks, knowing no device.
    pub(crate) fn manager_of(fcm: &MockFcm, apns: &MockApns) -> PushManager {
        PushManager {
            fcm: Some(fcm.client()),
            apns: Some(apns.client()),
            ..PushManager::new_noop()
        }
    }
}

#[cfg(test)]
mod tests {
    /// Opt-in, needs the internet: `cargo test -- --ignored provider_hosts_complete_tls_over_the_real_internet --nocapture`.
    /// The real `provider_client`, no credentials; any HTTP status counts,
    /// a certificate or handshake error fails.
    #[tokio::test]
    #[ignore = "network: contacts Apple and Google"]
    async fn provider_hosts_complete_tls_over_the_real_internet() {
        crate::sip::transport::install_default_crypto_provider();
        let targets = [
            (APNS_HOST, true),
            (APNS_SANDBOX_HOST, true),
            ("https://fcm.googleapis.com/", false),
            (GOOGLE_TOKEN_URL, false),
        ];
        for (url, h2_only) in targets {
            let client = provider_client(h2_only).unwrap();
            let resp = client
                .get(url)
                .send()
                .await
                .unwrap_or_else(|e| panic!("{url}: {e:?}"));
            println!("{url}: {} {:?}", resp.status(), resp.version());
            if h2_only {
                assert_eq!(resp.version(), reqwest::Version::HTTP_2, "{url}");
            }
        }
    }

    use super::*;

    #[test]
    fn credentials_are_refreshed_ahead_of_their_inline_expiry() {
        let now = 1_000_000;
        assert!(apns_jwt_due(None, now));
        assert!(!apns_jwt_due(Some(now - APNS_JWT_REFRESH_SECS + 1), now));
        assert!(apns_jwt_due(Some(now - APNS_JWT_REFRESH_SECS), now));
        // Background refresh happens before a push would mint inline.
        const { assert!(APNS_JWT_REFRESH_SECS < APNS_JWT_REUSE_SECS) };

        assert!(fcm_token_due(None, now));
        assert!(!fcm_token_due(Some(now + FCM_TOKEN_REFRESH_SECS + 1), now));
        assert!(fcm_token_due(Some(now + FCM_TOKEN_REFRESH_SECS), now));
        const { assert!(FCM_TOKEN_REFRESH_SECS > FCM_TOKEN_MARGIN_SECS) };
    }

    #[tokio::test]
    async fn a_fresh_fcm_token_is_not_refetched() {
        let fcm = mock::MockFcm::start().await;
        let manager = fcm.manager("dev").await;
        // The cached token is good for an hour: nothing is fetched (the
        // mock has no token endpoint) and the next look is ~50 min away.
        let wait = manager.refresh_credentials().await;
        assert!(wait > Duration::from_secs(2900), "{wait:?}");
        assert!(wait <= Duration::from_secs(3000), "{wait:?}");
    }

    fn alert() -> Alert {
        Alert {
            title: "+15551230000".into(),
            body: Some("hello".into()),
            thread_id: Some("did:+15551230000".into()),
            category: None,
            data: [("type".to_string(), "sms".to_string())].into(),
        }
    }

    #[test]
    fn an_alert_with_a_category_sets_aps_category() {
        let mut a = alert();
        a.category = Some("HOLD_WAIT".into());
        assert_eq!(apns_alert_payload(&a)["aps"]["category"], "HOLD_WAIT");
        assert!(apns_alert_payload(&alert())["aps"]
            .get("category")
            .is_none());
        // FCM is unchanged.
        assert_eq!(
            fcm_alert_message("tok", &a),
            fcm_alert_message("tok", &alert())
        );
    }

    #[test]
    fn an_apns_alert_is_a_banner_with_the_data_beside_aps() {
        let p = apns_alert_payload(&alert());
        assert_eq!(p["aps"]["alert"]["title"], "+15551230000");
        assert_eq!(p["aps"]["alert"]["body"], "hello");
        assert_eq!(p["aps"]["thread-id"], "did:+15551230000");
        assert_eq!(p["type"], "sms");
        assert!(p["aps"].get("content-available").is_none());

        let mut quiet = alert();
        quiet.body = None;
        assert!(apns_alert_payload(&quiet)["aps"]["alert"]
            .get("body")
            .is_none());
    }

    #[test]
    fn an_fcm_alert_is_a_notification_message_with_the_data() {
        let m = fcm_alert_message("tok", &alert());
        assert_eq!(m["message"]["token"], "tok");
        assert_eq!(m["message"]["notification"]["title"], "+15551230000");
        assert_eq!(m["message"]["data"]["type"], "sms");
        assert_eq!(
            m["message"]["android"]["notification"]["tag"],
            "did:+15551230000"
        );
    }

    #[tokio::test]
    async fn a_device_with_no_push_token_is_never_pushed_to() {
        let manager = PushManager::new_noop();
        for platform in ["watchos", "wearos"] {
            let mut watch = test_device("w", platform);
            watch.push_token = String::new();
            let alert = Alert {
                title: "t".into(),
                body: Some("b".into()),
                thread_id: None,
                category: None,
                data: Default::default(),
            };
            // No provider is configured, so anything but NoPushToken would be
            // NotConfigured: the check comes first.
            assert!(matches!(
                manager.send_alert(&watch, &alert).await,
                Err(PushError::NoPushToken)
            ));
            manager.register_device(watch).await;
            let extras = IncomingCallExtras::default();
            assert!(matches!(
                manager
                    .send_incoming_call("w", "call", "sip:a@b", None, &extras)
                    .await,
                Err(PushError::NoPushToken)
            ));
        }
    }

    #[test]
    fn a_watch_pushes_to_its_own_apns_topic() {
        let phone = test_device("p", "ios");
        let mut watch = test_device("w", "watchos");
        watch.bundle_id = Some("com.solutions5060.aria.ios.watchkitapp".into());
        assert_eq!(
            apns_topic(&phone, "com.solutions5060.aria.ios", true),
            "com.solutions5060.aria.ios.voip"
        );
        assert_eq!(
            apns_topic(&watch, "com.solutions5060.aria.ios", true),
            "com.solutions5060.aria.ios.watchkitapp.voip"
        );
        assert_eq!(
            apns_topic(&watch, "com.solutions5060.aria.ios", false),
            "com.solutions5060.aria.ios.watchkitapp"
        );
    }

    #[tokio::test]
    async fn a_wear_os_device_is_pushed_through_fcm_like_android() {
        let fcm = mock::MockFcm::start().await;
        let manager = fcm.manager("dev").await;
        manager
            .send_alert(&test_device("dev", "wearos"), &alert())
            .await
            .unwrap();
        let err = manager
            .send_alert(&test_device("w", "watchos"), &alert())
            .await
            .unwrap_err();
        assert!(matches!(err, PushError::NoAlertToken), "{err}");
    }

    #[tokio::test]
    async fn an_android_line_can_receive_calls_without_message_alerts() {
        let mut fcm = mock::MockFcm::start().await;
        let manager = fcm.manager("dev").await;
        let mut line = test_device("dev", "android");
        line.alert_token = Some(String::new());
        manager.register_device(line.clone()).await;
        assert!(matches!(
            manager.send_alert(&line, &alert()).await,
            Err(PushError::NoAlertToken)
        ));
        manager
            .send_incoming_call(
                "dev",
                "call",
                "1001@pbx",
                None,
                &IncomingCallExtras::default(),
            )
            .await
            .unwrap();
        assert_eq!(fcm.delivered.recv().await.unwrap().0, "call");
    }

    #[tokio::test]
    async fn alerts_reach_android_and_an_ios_device_without_a_token_is_refused() {
        let fcm = mock::MockFcm::start().await;
        let manager = fcm.manager("dev").await;
        manager
            .send_alert(&test_device("dev", "android"), &alert())
            .await
            .unwrap();
        let err = manager
            .send_alert(&test_device("ios", "ios"), &alert())
            .await
            .unwrap_err();
        assert!(matches!(err, PushError::NoAlertToken), "{err}");
    }

    #[tokio::test]
    async fn push_outcomes() {
        let mut fcm = mock::MockFcm::start().await;
        let manager = fcm.manager("dev").await;

        manager
            .send_incoming_call(
                "dev",
                "tok-1",
                "2000@pbx",
                None,
                &IncomingCallExtras::default(),
            )
            .await
            .unwrap();
        assert_eq!(fcm.delivered.recv().await.unwrap().0, "tok-1");

        let err = manager
            .send_incoming_call(
                "ghost",
                "tok-2",
                "2000@pbx",
                None,
                &IncomingCallExtras::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, PushError::NoDevice), "{err}");

        fcm.set_status(404);
        let err = manager
            .send_incoming_call(
                "dev",
                "tok-3",
                "2000@pbx",
                None,
                &IncomingCallExtras::default(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, PushError::Rejected { status: 404, .. }),
            "{err}"
        );
        assert_eq!(err.sip_reason_text(), "Push rejected by provider");

        manager.register_device(test_device("ios-dev", "ios")).await;
        let err = manager
            .send_incoming_call(
                "ios-dev",
                "tok-4",
                "2000@pbx",
                None,
                &IncomingCallExtras::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, PushError::NotConfigured("APNs")), "{err}");
    }

    #[test]
    fn one_phone_receives_a_distinct_line_for_each_extension() {
        let mut device = test_device("device", "ios");
        let token = device.push_token.clone();
        let mut offer = IncomingCallExtras::from_invite(
            "INVITE sip:1001@test SIP/2.0\r\nX-Aria-Line-Id: spoofed\r\n\r\n",
        );
        assert_eq!(offer.line_id, None);
        offer.line_id = Some("spoofed".to_owned());
        let alert = Alert {
            title: "New message".to_owned(),
            body: None,
            thread_id: None,
            category: None,
            data: [
                ("lineId".to_owned(), "spoofed".to_owned()),
                ("line_id".to_owned(), "spoofed".to_owned()),
            ]
            .into(),
        };
        for platform in ["ios", "android"] {
            device.platform = platform.to_owned();
            for _ in 0..2 {
                let owner = uuid::Uuid::new_v4().to_string();
                device.user_id = owner.clone();
                let routed = offer.for_device(&device);
                let apns = serde_json::to_value(apns_payload("c", "sip:1001@test", None, &routed))
                    .unwrap();
                let android = fcm_data("c", "sip:1001@test", None, &routed);
                assert_eq!(apns["lineId"], owner);
                assert_eq!(android["lineId"], owner);
                let notice = alert.for_device(&device);
                assert_eq!(notice.data["lineId"], owner);
                assert!(!notice.data.contains_key("line_id"));
                assert_eq!(device.push_token, token);
            }
        }
        device.platform = "watchos".into();
        assert!(offer.for_device(&device).line_id.is_none());
        device.platform = "ios".into();
        device.user_id = "legacy".into();
        let legacy = offer.for_device(&device);
        assert!(fcm_data("c", "unknown", None, &legacy)
            .get("lineId")
            .is_none());
        assert!(
            serde_json::to_value(apns_payload("c", "unknown", None, &legacy))
                .unwrap()
                .get("lineId")
                .is_none()
        );
    }

    #[test]
    fn push_payloads_carry_the_hold_return_only_for_a_hold_return() {
        let extras = IncomingCallExtras {
            hold_return_id: Some("hw-1".into()),
            hold_return_name: Some("Acme Bank".into()),
            ..Default::default()
        };
        let apns = serde_json::to_value(apns_payload(
            "t",
            "+18005550100@pbx",
            Some("Acme Bank"),
            &extras,
        ))
        .unwrap();
        assert_eq!(apns["holdReturnId"], "hw-1");
        assert_eq!(apns["holdReturnName"], "Acme Bank");
        assert!(apns.get("moveId").is_none());
        let fcm = fcm_data("t", "+18005550100@pbx", Some("Acme Bank"), &extras);
        assert_eq!(fcm["holdReturnId"], "hw-1");
        assert_eq!(fcm["holdReturnName"], "Acme Bank");
        let plain = serde_json::to_value(apns_payload(
            "t",
            "2000@pbx",
            None,
            &IncomingCallExtras::default(),
        ))
        .unwrap();
        assert!(plain.get("holdReturnId").is_none() && plain.get("holdReturnName").is_none());
    }

    #[test]
    fn move_and_hold_return_travel_independently() {
        let raw = "INVITE sip:a@b SIP/2.0\r\nX-Aria-Move: m-1\r\nX-Aria-Hold-Return: hw-1\r\n\r\n";
        let e = IncomingCallExtras::from_invite(raw);
        assert_eq!(
            (e.move_id.as_deref(), e.hold_return_id.as_deref()),
            (Some("m-1"), Some("hw-1"))
        );
    }

    #[test]
    fn the_returning_header_is_read_in_any_case_and_dropped_when_empty() {
        let present = IncomingCallExtras::from_invite(
            "INVITE sip:a@b SIP/2.0\r\nX-Aria-Returning: move\r\n\r\n",
        );
        assert_eq!(present.returning.as_deref(), Some("move"));
        let lower = IncomingCallExtras::from_invite(
            "INVITE sip:a@b SIP/2.0\r\nx-aria-returning: move\r\n\r\n",
        );
        assert_eq!(lower.returning.as_deref(), Some("move"));
        let empty =
            IncomingCallExtras::from_invite("INVITE sip:a@b SIP/2.0\r\nX-Aria-Returning: \r\n\r\n");
        assert!(empty.returning.is_none());
        let blank = IncomingCallExtras::from_invite(
            "INVITE sip:a@b SIP/2.0\r\nX-Aria-Returning:    \r\n\r\n",
        );
        assert!(blank.returning.is_none());
        let absent = IncomingCallExtras::from_invite("INVITE sip:a@b SIP/2.0\r\n\r\n");
        assert!(absent.returning.is_none());
        let dirty = IncomingCallExtras::from_invite(&format!(
            "INVITE sip:a@b SIP/2.0\r\nX-Aria-Returning: <move>\"{}\r\n\r\n",
            "x".repeat(100)
        ));
        let dirty = dirty.returning.expect("kept");
        assert!(dirty.starts_with("move"));
        assert_eq!(dirty.chars().count(), message::RETURNING_MAX);
    }

    #[test]
    fn push_payloads_carry_returning_only_for_a_returning_call() {
        let extras = IncomingCallExtras {
            returning: Some("move".into()),
            ..Default::default()
        };
        let apns =
            serde_json::to_value(apns_payload("t", "+15551230000@pbx", Some("Ann"), &extras))
                .unwrap();
        assert_eq!(apns["returning"], "move");
        assert_eq!(apns["callerName"], "Ann");
        assert!(apns.get("moveId").is_none());
        let fcm = fcm_data("t", "+15551230000@pbx", Some("Ann"), &extras);
        assert_eq!(fcm["returning"], "move");
        let plain = IncomingCallExtras::default();
        let apns = serde_json::to_value(apns_payload("t", "2000@pbx", None, &plain)).unwrap();
        assert!(apns.get("returning").is_none());
        assert!(!fcm_data("t", "2000@pbx", None, &plain).contains_key("returning"));
    }

    #[test]
    fn an_empty_hold_return_header_is_absent() {
        let e = IncomingCallExtras::from_invite(
            "INVITE sip:a@b SIP/2.0\r\nX-Aria-Hold-Return: \r\n\r\n",
        );
        assert!(e.hold_return_id.is_none());
    }

    #[test]
    fn a_dirty_hold_return_name_is_cleaned_at_the_invite() {
        let raw = format!(
            "INVITE sip:a@b SIP/2.0\r\nX-Aria-Hold-Return: hw-1\r\nX-Aria-Hold-Return-Name: \"Acme\" <Bank>\\ {}\r\n\r\n",
            "\u{e9}".repeat(200)
        );
        let e = IncomingCallExtras::from_invite(&raw);
        let name = e.hold_return_name.expect("name kept");
        assert_eq!(name.chars().count(), 64);
        assert!(!name.contains(['"', '<', '>', '\\']));
        assert_eq!(
            name,
            format!("Acme Bank {}", "\u{e9}".repeat(64 - "Acme Bank ".len()))
        );

        let empty = IncomingCallExtras::from_invite(
            "INVITE sip:a@b SIP/2.0\r\nX-Aria-Hold-Return: hw-1\r\nX-Aria-Hold-Return-Name: <>\r\n\r\n",
        );
        assert_eq!(empty.hold_return_name, None);
    }

    #[test]
    fn push_labels_keep_the_name_or_number_without_changing_the_address() {
        let uri = "+14155550123@tenant.example:5061";
        let extras = IncomingCallExtras {
            line_id: Some("line-2".into()),
            move_id: Some("move-2".into()),
            ..Default::default()
        };
        for (name, expected) in [
            (None, "+14155550123"),
            (Some("  "), "+14155550123"),
            (Some(uri), "+14155550123"),
            (Some("tenant.example"), "+14155550123"),
            (Some("TENANT.EXAMPLE:5061"), "+14155550123"),
            (
                Some("SIPS:1001@tenant.example;transport=tls"),
                "+14155550123",
            ),
            (Some("\"Ana María\" <sip:1001@tenant.example>"), "Ana María"),
            (Some(" D'Angelo, Jo "), "D'Angelo, Jo"),
            (Some("Private"), "Private"),
        ] {
            let ios = serde_json::to_value(apns_payload("id", uri, name, &extras)).unwrap();
            let android = fcm_data("id", uri, name, &extras);
            assert_eq!(
                ios["aps"]["alert"]["body"],
                format!("{expected} is calling")
            );
            assert_eq!(ios["callerName"], expected);
            assert_eq!(
                android.get("callerName").and_then(|v| v.as_str()),
                name.map(|_| expected)
            );
            for payload in [ios, serde_json::Value::Object(android)] {
                assert_eq!(payload["callerUri"], uri);
                assert_eq!(payload["lineId"], "line-2");
                assert_eq!(payload["callToken"], "id");
                assert_eq!(payload["moveFrom"], expected);
                assert_eq!(payload["moveId"], "move-2");
            }
        }
    }

    #[test]
    fn pushes_hide_standalone_hosts_other_than_the_from_host() {
        let uri = "204@192.0.2.10";
        for name in [
            "office.ariaroute.com",
            "phone.example.net:5061",
            "pbx.example.",
            "192.0.2.9:5060",
            "[2001:db8::5]:5061",
            "trunk.example;transport=tcp",
        ] {
            let extra = IncomingCallExtras {
                move_id: Some("move".into()),
                hold_return_id: Some("hold".into()),
                hold_return_name: Some(name.into()),
                ..Default::default()
            };
            let ios = serde_json::to_value(apns_payload("id", uri, Some(name), &extra)).unwrap();
            let android = fcm_data("id", uri, Some(name), &extra);
            for field in ["callerName", "moveFrom", "holdReturnName"] {
                assert_eq!(ios[field], "204", "{field} {name}");
                assert_eq!(android[field], "204", "{field} {name}");
            }
            assert_eq!(ios["aps"]["alert"]["body"], "204 is calling");
            assert_eq!(ios["callerUri"], uri);
            assert_eq!(android["callerUri"], uri);
        }
        for name in [
            "Dr. María Lee",
            "R. J.",
            "J.R.",
            "Sales 2.0",
            "Tech Support",
            "303.555.0142",
        ] {
            assert_eq!(caller_label(uri, Some(name)), name);
        }
    }

    #[test]
    fn a_privacy_marker_wins_over_a_conflicting_name_or_number() {
        for user in ["anonymous", "Restricted", "PRIVATE", "Withheld"] {
            let uri = format!("{user}@anonymous.invalid");
            for name in ["5550142", "Pat Lee"] {
                assert_eq!(caller_label(&uri, Some(name)), user);
            }
        }
        let uri = "204@pbx.example";
        let extra = IncomingCallExtras {
            hold_return_id: Some("hold".into()),
            hold_return_name: Some("Pat Lee".into()),
            ..Default::default()
        };
        let ios = serde_json::to_value(apns_payload("id", uri, Some("Private"), &extra)).unwrap();
        let android = fcm_data("id", uri, Some("Private"), &extra);
        assert_eq!(ios["callerName"], "Private");
        assert_eq!(ios["holdReturnName"], "Private");
        assert_eq!(android["holdReturnName"], "Private");
        assert_eq!(ios["callerUri"], uri);
    }

    #[test]
    fn hold_return_and_unnamed_call_labels_hide_the_host() {
        let extras = IncomingCallExtras {
            hold_return_id: Some("held".into()),
            hold_return_name: Some("sip:2000@tenant.example".into()),
            ..Default::default()
        };
        let ios =
            serde_json::to_value(apns_payload("id", "2000@tenant.example", None, &extras)).unwrap();
        assert_eq!(ios["holdReturnName"], "2000");
        assert_eq!(
            fcm_data("id", "2000@tenant.example", None, &extras)["holdReturnName"],
            "2000"
        );
        assert_eq!(
            caller_label("anonymous@anonymous.invalid", None),
            "anonymous"
        );
        assert_eq!(caller_label("@tenant.example", None), "Unknown");
        assert_eq!(caller_label("route.tenant.example", None), "Unknown");
        assert_eq!(caller_label("", Some("Pat Lee")), "Pat Lee");
        assert_eq!(
            caller_label("2000;phone-context=tenant.example@pbx", None),
            "2000"
        );
    }

    #[test]
    fn push_payloads_carry_the_move_id_only_for_a_move() {
        let moved_extras = IncomingCallExtras {
            move_id: Some("m-1".into()),
            ..Default::default()
        };
        let plain = serde_json::to_value(apns_payload(
            "t",
            "2000@pbx",
            Some("Bob"),
            &IncomingCallExtras::default(),
        ))
        .unwrap();
        assert!(plain.get("moveId").is_none() && plain.get("moveFrom").is_none());
        let moved = serde_json::to_value(apns_payload("t", "2000@pbx", Some("Bob"), &moved_extras))
            .unwrap();
        assert_eq!(moved["moveId"], "m-1");
        assert_eq!(moved["moveFrom"], "Bob");
        assert_eq!(moved["callToken"], "t");
        let no_name =
            serde_json::to_value(apns_payload("t", "2000@pbx", None, &moved_extras)).unwrap();
        assert_eq!(no_name["moveFrom"], "2000");

        let plain = fcm_data("t", "2000@pbx", Some("Bob"), &IncomingCallExtras::default());
        assert!(!plain.contains_key("moveId") && !plain.contains_key("moveFrom"));
        let moved = fcm_data("t", "2000@pbx", Some("Bob"), &moved_extras);
        assert_eq!(moved["moveId"], "m-1");
        assert_eq!(moved["moveFrom"], "Bob");
        assert_eq!(moved["type"], "incoming_call");
    }

    fn verification_invite(headers: &str) -> String {
        format!("INVITE sip:a@b SIP/2.0\r\nSubject: x\r\n{headers}\r\n\r\n")
    }

    #[test]
    fn caller_verification_reads_each_valid_form() {
        for (value, result, attest) in [
            ("passed", "passed", None),
            ("passed; attest=A", "passed", Some("A")),
            ("passed;attest=b;source=carrier", "passed", Some("B")),
            (
                "  PASSED ;  ATTEST = c  ; source=carrier",
                "passed",
                Some("C"),
            ),
            ("Failed", "failed", None),
            ("failed; attest=C", "failed", Some("C")),
            ("none", "none", None),
            ("none; source=carrier", "none", None),
            (
                "passed; attest=A; foo=bar; source=carrier",
                "passed",
                Some("A"),
            ),
            ("passed;\tattest=A", "passed", Some("A")),
        ] {
            let raw = verification_invite(&format!("X-Aria-Caller-Verification: {value}"));
            let extras = IncomingCallExtras::from_invite(&raw);
            let v = extras
                .caller_verification
                .unwrap_or_else(|| panic!("{value}"));
            assert_eq!(v.result.as_str(), result, "{value}");
            assert_eq!(
                v.attest.map(String::from),
                attest.map(String::from),
                "{value}"
            );
        }
        // A folded header and a repeated identical header read the same.
        let folded = verification_invite("X-Aria-Caller-Verification: passed;\r\n attest=A");
        assert!(IncomingCallExtras::from_invite(&folded)
            .caller_verification
            .is_some());
        let twice = verification_invite(
            "X-Aria-Caller-Verification: passed; attest=A\r\nX-Aria-Caller-Verification: PASSED;attest=a",
        );
        assert!(IncomingCallExtras::from_invite(&twice)
            .caller_verification
            .is_some());
    }

    #[test]
    fn caller_verification_invalid_forms_yield_nothing() {
        let long = format!("passed; source={}", "x".repeat(80));
        for value in [
            "",
            "maybe",
            "passed attest=A",
            "passed, failed",
            "passed;",
            "passed; ;attest=A",
            "passed; attest=D",
            "passed; attest=",
            "passed; attest=AB",
            "passed; attest=A; attest=B",
            "passed; attest",
            "pass\u{0}ed",
            "passed\u{7}",
            "p\u{e4}ssed",
            "passed; source=\u{1b}[31m",
            long.as_str(),
        ] {
            let raw = verification_invite(&format!("X-Aria-Caller-Verification: {value}"));
            let extras = IncomingCallExtras::from_invite(&raw);
            assert!(extras.caller_verification.is_none(), "{value:?}");
            let apns = serde_json::to_value(apns_payload("t", "2000@pbx", None, &extras)).unwrap();
            assert!(apns.get("callerVerification").is_none());
            let fcm = fcm_data("t", "2000@pbx", None, &extras);
            assert!(!fcm.contains_key("callerVerification") && !fcm.contains_key("callerAttest"));
        }
        // Different values in two headers, a bare line break: nothing.
        for raw in [
            verification_invite(
                "X-Aria-Caller-Verification: passed; attest=A\r\nX-Aria-Caller-Verification: failed",
            ),
            verification_invite(
                "X-Aria-Caller-Verification: passed; attest=A\r\nX-Aria-Caller-Verification: passed; attest=B",
            ),
            verification_invite(
                "X-Aria-Caller-Verification: passed\r\nX-Aria-Caller-Verification: garbage",
            ),
            "INVITE sip:a@b SIP/2.0\r\nX-Aria-Caller-Verification: passed\rX-Evil: 1\r\n\r\n"
                .to_string(),
        ] {
            assert!(
                IncomingCallExtras::from_invite(&raw)
                    .caller_verification
                    .is_none(),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn an_internal_call_carries_no_caller_verification() {
        let extras = IncomingCallExtras::from_invite("INVITE sip:a@b SIP/2.0\r\n\r\n");
        assert!(extras.caller_verification.is_none());
        let apns = serde_json::to_value(apns_payload("t", "2000@pbx", None, &extras)).unwrap();
        assert!(apns.get("callerVerification").is_none());
        let fcm = fcm_data("t", "2000@pbx", None, &extras);
        assert!(!fcm.contains_key("callerVerification") && !fcm.contains_key("callerAttest"));
    }

    #[test]
    fn push_payloads_carry_the_caller_verification_in_the_apps_shapes() {
        let raw =
            verification_invite("X-Aria-Caller-Verification: Passed; attest=a; source=carrier");
        let extras = IncomingCallExtras::from_invite(&raw);
        let apns = serde_json::to_value(apns_payload("t", "2000@pbx", None, &extras)).unwrap();
        assert_eq!(
            apns["callerVerification"],
            serde_json::json!({"result": "passed", "attest": "A"})
        );
        let fcm = fcm_data("t", "2000@pbx", None, &extras);
        assert_eq!(fcm["callerVerification"], "passed");
        assert_eq!(fcm["callerAttest"], "A");
        // The same INVITE, a second push (retry, another device): same value.
        let again = IncomingCallExtras::from_invite(&raw);
        assert_eq!(
            serde_json::to_value(apns_payload("t2", "2000@pbx", None, &again)).unwrap()
                ["callerVerification"],
            apns["callerVerification"]
        );

        // No attestation: `attest` and `callerAttest` are omitted.
        let raw = verification_invite("X-Aria-Caller-Verification: none");
        let extras = IncomingCallExtras::from_invite(&raw);
        let apns = serde_json::to_value(apns_payload("t", "2000@pbx", None, &extras)).unwrap();
        assert_eq!(
            apns["callerVerification"],
            serde_json::json!({"result": "none"})
        );
        let fcm = fcm_data("t", "2000@pbx", None, &extras);
        assert_eq!(fcm["callerVerification"], "none");
        assert!(!fcm.contains_key("callerAttest"));
    }

    #[test]
    fn push_payloads_carry_originate_only_for_a_marked_invite() {
        const ID: &str = "0b9f3a52-6c1e-4d57-8f0a-3f6f1c2d9e41";
        let raw = format!(
            "INVITE sip:a@b SIP/2.0\r\nSubject: Click to call\r\nX-Aria-Originate: {ID};to=+15551234567\r\n\r\n"
        );
        let extras = IncomingCallExtras::from_invite(&raw);
        let apns =
            serde_json::to_value(apns_payload("t", "2000@pbx", Some("Bob"), &extras)).unwrap();
        assert_eq!(apns["originateId"], ID);
        assert_eq!(apns["originateTo"], "+15551234567");
        assert!(apns.get("moveId").is_none());
        let fcm = fcm_data("t", "2000@pbx", Some("Bob"), &extras);
        assert_eq!(fcm["originateId"], ID);
        assert_eq!(fcm["originateTo"], "+15551234567");
        assert_eq!(fcm["type"], "incoming_call");

        // No marker, or a malformed one: an ordinary call without the fields.
        for raw in [
            "INVITE sip:a@b SIP/2.0\r\n\r\n".to_string(),
            format!("INVITE sip:a@b SIP/2.0\r\nX-Aria-Originate: {ID};to=12x\r\n\r\n"),
            format!("INVITE sip:a@b SIP/2.0\r\nX-Aria-Originate: {ID}\r\n\r\n"),
        ] {
            let extras = IncomingCallExtras::from_invite(&raw);
            assert!(extras.originate.is_none(), "{raw}");
            let apns =
                serde_json::to_value(apns_payload("t", "2000@pbx", Some("Bob"), &extras)).unwrap();
            assert!(apns.get("originateId").is_none() && apns.get("originateTo").is_none());
            let fcm = fcm_data("t", "2000@pbx", Some("Bob"), &extras);
            assert!(!fcm.contains_key("originateId") && !fcm.contains_key("originateTo"));
        }
    }

    const OTHER: &str = "com.example.other";

    /// An app's Android calls go to its own Firebase project, and a listed app
    /// without one is refused rather than pushed to with the main app's.
    #[tokio::test]
    async fn another_apps_calls_use_its_own_firebase_project() {
        crate::sip::transport::install_default_crypto_provider();
        let mut main = mock::MockFcm::start().await;
        let mut other = mock::MockFcm::start().await;
        let mut manager = PushManager::new_noop();
        manager.fcm = Some(main.client());
        manager.apps.insert(
            OTHER.into(),
            AppClients {
                apns: AppApns::None,
                fcm: Some(other.client()),
            },
        );
        let mut manager = manager.with_listed_app("com.example.bare");
        for (id, bundle) in [
            ("main", None),
            ("unlisted", Some("com.solutions5060.aria")),
            ("other", Some(OTHER)),
            ("bare", Some("com.example.bare")),
        ] {
            let mut device = test_device(id, "android");
            device.bundle_id = bundle.map(str::to_owned);
            manager.register_device(device).await;
        }
        let extras = IncomingCallExtras::default();
        for id in ["main", "unlisted", "other"] {
            manager
                .send_incoming_call(id, id, "sip:100@example.com", None, &extras)
                .await
                .unwrap();
        }
        assert_eq!(main.delivered.recv().await.unwrap().0, "main");
        assert_eq!(main.delivered.recv().await.unwrap().0, "unlisted");
        assert_eq!(other.delivered.recv().await.unwrap().0, "other");
        assert!(main.delivered.try_recv().is_err());
        assert!(matches!(
            manager
                .send_incoming_call("bare", "bare", "sip:100@example.com", None, &extras)
                .await,
            Err(PushError::NotConfigured("FCM"))
        ));

        assert_eq!(
            manager.app_push(OTHER),
            Some(AppPush {
                ios: false,
                android: true
            })
        );
        assert_eq!(manager.app_push("com.solutions5060.aria"), None);
        // `use_main_apns` is worth nothing without a main key.
        manager.apps.get_mut(OTHER).unwrap().apns = AppApns::Main;
        assert!(!manager.app_push(OTHER).unwrap().ios);
    }

    #[test]
    fn contradictory_app_credentials_refuse_to_start() {
        let open = |toml: &str, main_apns| {
            AppClients::open(OTHER, &toml::from_str(toml).unwrap(), main_apns).map(|_| ())
        };
        assert!(open("use_main_apns = true", true).is_ok());
        assert!(open("use_main_apns = true", false).is_err());
        assert!(open(
            "use_main_apns = true\n[apns]\nkey_path='k'\nkey_id='i'\nteam_id='t'",
            true
        )
        .is_err());
        assert!(open(
            "[fcm]\nservice_account_path='/nonexistent'\nproject_id='p'",
            true
        )
        .is_err());
    }
}
