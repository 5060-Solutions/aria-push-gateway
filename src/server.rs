//! HTTP API server for the push gateway.

use std::sync::Arc;

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};

use crate::auth::{self, AuthUser, JwtSecret};
use crate::db::{Database, DeviceRecord};
use crate::handoff::{
    self, AcceptError, CallOwner, HandoffManager, MediaUpdateError, TransferError,
};
use crate::lifecycle::Lifecycle;
use crate::peers::{Kind, Notice, WireNotice, NOTICE_PATH};
use crate::push::PushManager;
use crate::sip::proxy::{is_valid_client_ref, is_valid_pull, OriginateOptions, OriginateRefusal};
use crate::sip::{validate, SipProxyManager};

#[derive(Clone)]
struct AppState {
    db: Database,
    sip_proxy: Arc<SipProxyManager>,
    push_manager: Arc<PushManager>,
    handoff: Arc<HandoffManager>,
    lifecycle: Arc<Lifecycle>,
    jwt_secret: String,
    token_expiry_secs: u64,
    /// Key a trusted backend must present to mint tokens; `None` disables
    /// the token endpoint.
    token_issuer_key: Option<Arc<str>>,
}

pub fn build_router(
    lifecycle: Arc<Lifecycle>,
    jwt_secret: String,
    token_expiry_secs: u64,
    token_issuer_key: Option<String>,
) -> Router {
    let state = AppState {
        db: lifecycle.db.clone(),
        sip_proxy: lifecycle.sip_proxy.clone(),
        push_manager: lifecycle.push_manager.clone(),
        handoff: lifecycle.handoff.clone(),
        lifecycle,
        jwt_secret: jwt_secret.clone(),
        token_expiry_secs,
        token_issuer_key: token_issuer_key.map(Arc::from),
    };

    Router::new()
        // Auth
        .route("/v1/auth/token", post(create_token))
        // Notifications a trusted backend asks for
        .route("/v1/notify", post(notify_user))
        // Device management
        .route(
            "/v1/devices",
            post(register_device).delete(unregister_devices),
        )
        .route("/v1/devices/{id}", get(get_device_status))
        .route("/v1/devices/{id}", delete(unregister_device))
        .route("/v1/devices/{id}/heartbeat", post(device_heartbeat))
        .route("/v1/devices/{id}/quiet", put(set_device_quiet))
        .route("/v1/push/apps/{bundle_id}", get(app_push))
        // Another gateway instance
        .route(NOTICE_PATH, post(peer_retire))
        // Call signaling
        .route("/v1/calls", post(make_call))
        .route("/v1/calls/cancel", post(cancel_call))
        .route("/v1/calls/{token}", get(get_call_offer))
        .route("/v1/calls/{token}/accept", post(accept_call))
        .route("/v1/calls/{token}/reject", post(reject_call))
        .route("/v1/calls/{token}/hangup", post(hangup_call))
        .route("/v1/calls/{token}/transfer", post(transfer_call))
        .route("/v1/calls/{token}/media", post(update_media))
        .route("/v1/calls/{token}/status", get(get_call_status))
        // Health check
        .route("/health", get(health_check))
        .layer(axum::Extension(JwtSecret(jwt_secret)))
        .with_state(state)
}

// ── Health ───────────────────────────────────────────────────────────────────

async fn health_check() -> &'static str {
    "ok"
}

// ── Auth ─────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct TokenRequest {
    /// User identifier the token is issued for (the JWT `sub`).
    user_id: String,
    /// Must equal the configured `TOKEN_ISSUER_KEY`.
    #[serde(default)]
    api_key: Option<String>,
}

#[derive(Serialize)]
struct TokenResponse {
    token: String,
    expires_in: u64,
}

/// Whether `presented` matches the issuer key, compared in constant time.
fn issuer_key_matches(presented: &str, expected: &str) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(presented.as_bytes().ct_eq(expected.as_bytes()))
}

/// Whether `presented` is the issuer key. A missing, empty, `"auto"` or wrong
/// key is 401; with no issuer key configured the backend-only endpoints are
/// disabled (503).
fn check_issuer_key(state: &AppState, presented: Option<&str>) -> Result<(), StatusCode> {
    let Some(expected) = state.token_issuer_key.as_deref() else {
        tracing::warn!("backend request refused: TOKEN_ISSUER_KEY is not configured");
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let presented = presented.unwrap_or_default();
    if presented.is_empty()
        || presented.eq_ignore_ascii_case("auto")
        || !issuer_key_matches(presented, expected)
    {
        tracing::warn!("backend request refused: invalid api_key");
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

/// Mint a JWT for `user_id`.
///
/// Only a trusted backend holding `TOKEN_ISSUER_KEY` may call this. A missing,
/// empty, `"auto"` or wrong key gets 401; if no issuer key is configured the
/// endpoint is disabled and answers 503.
async fn create_token(
    State(state): State<AppState>,
    body: Result<Json<TokenRequest>, JsonRejection>,
) -> Result<Json<TokenResponse>, StatusCode> {
    let Json(req) = body.map_err(|_| StatusCode::BAD_REQUEST)?;
    check_issuer_key(&state, req.api_key.as_deref())?;

    if req.user_id.trim().is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let expiry = state.token_expiry_secs;
    let token = auth::create_token(&req.user_id, &state.jwt_secret, expiry)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(TokenResponse {
        token,
        expires_in: expiry,
    }))
}

// ── Notifications ────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct NotifyRequest {
    /// Must equal the configured `TOKEN_ISSUER_KEY`.
    #[serde(default)]
    api_key: Option<String>,
    /// The user whose devices are notified (the same id the token was issued
    /// for).
    user_id: String,
    /// What the notification is: `message` (a text message) is the only
    /// kind. It is an ordinary alert, never a VoIP push.
    kind: String,
    title: String,
    /// Left out, the alert shows the title only.
    #[serde(default)]
    body: Option<String>,
    /// Alerts with the same id are grouped (iOS thread, Android tag).
    #[serde(default)]
    thread_id: Option<String>,
    /// iOS notification category (1-64 characters of `[A-Z_]`).
    #[serde(default)]
    category: Option<String>,
    /// Delivered with the alert, for the app to open the right screen.
    #[serde(default)]
    data: std::collections::BTreeMap<String, String>,
    /// Gateway device ids (the `device_id` registration returned, which is the
    /// `+sip.instance` the device's REGISTER carries) that get no alert: the
    /// backend withholds a watch while the same person's phone is nearby.
    /// They count as `skipped`. Ids that match no device are ignored.
    #[serde(default)]
    skip_device_ids: Vec<String>,
}

#[derive(Serialize)]
struct NotifyResponse {
    /// Devices the provider accepted the alert for.
    sent: usize,
    /// Devices the provider refused or could not be reached for.
    failed: usize,
    /// Devices that cannot take an alert (an iOS app that sent no alert token).
    skipped: usize,
}

const MAX_NOTIFY_DATA: usize = 20;
const MAX_NOTIFY_SKIPS: usize = 32;

/// Check the shape of a notification the backend asked for.
fn validate_notify(req: &NotifyRequest) -> Result<(), StatusCode> {
    let ok = req.kind == "message"
        && !req.user_id.trim().is_empty()
        && !req.title.trim().is_empty()
        && req.title.chars().count() <= 200
        && req
            .body
            .as_deref()
            .is_none_or(|b| b.chars().count() <= 1000)
        && req.thread_id.as_deref().is_none_or(|t| t.len() <= 200)
        && req.category.as_deref().is_none_or(|c| {
            (1..=64).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
        })
        && req.skip_device_ids.len() <= MAX_NOTIFY_SKIPS
        && req.data.len() <= MAX_NOTIFY_DATA
        && req
            .data
            .iter()
            .all(|(k, v)| !k.is_empty() && k.len() <= 64 && k != "aps" && v.len() <= 1000);
    if ok {
        Ok(())
    } else {
        Err(StatusCode::BAD_REQUEST)
    }
}

/// Send an alert to every active device of `user_id`.
///
/// Backend only, with `TOKEN_ISSUER_KEY` like the token endpoint. The answer
/// counts devices: it is 200 even when none accepted, and the caller (the
/// PBX) logs the counts.
async fn notify_user(
    State(state): State<AppState>,
    body: Result<Json<NotifyRequest>, JsonRejection>,
) -> Result<Json<NotifyResponse>, StatusCode> {
    let Json(req) = body.map_err(|_| StatusCode::BAD_REQUEST)?;
    check_issuer_key(&state, req.api_key.as_deref())?;
    validate_notify(&req)?;

    let devices = state
        .db
        .list_active_devices_for_user(&req.user_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let alert = crate::push::Alert {
        title: req.title,
        body: req.body,
        thread_id: req.thread_id,
        category: req.category,
        data: req.data,
    };
    let mut out = NotifyResponse {
        sent: 0,
        failed: 0,
        skipped: 0,
    };
    for device in &devices {
        if req.skip_device_ids.contains(&device.id) {
            out.skipped += 1;
            continue;
        }
        match state.push_manager.send_alert(device, &alert).await {
            Ok(()) => out.sent += 1,
            Err(crate::push::PushError::NoAlertToken | crate::push::PushError::NoPushToken) => {
                out.skipped += 1;
            }
            Err(e) => {
                tracing::warn!(device_id = %device.id, error = %e, "alert push failed");
                out.failed += 1;
            }
        }
    }
    Ok(Json(out))
}

// ── Ownership ────────────────────────────────────────────────────────────────
//
// Every device and call route answers 404 when the resource exists but
// belongs to someone else, so a caller can't probe for other users' IDs.

/// Load device `id` if it belongs to `user`; 404 otherwise.
async fn owned_device(
    state: &AppState,
    user: &AuthUser,
    id: &str,
) -> Result<DeviceRecord, StatusCode> {
    let device = state
        .db
        .get_device(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if device.user_id != user.user_id {
        tracing::warn!(device_id = %id, user = %user.user_id, "device request by non-owner");
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(device)
}

/// Whether the call behind `token` belongs to `user`: an incoming call must
/// have been delivered to one of the user's devices, an outgoing call must
/// have been placed by the user. Unknown tokens are not owned.
async fn owns_call(state: &AppState, user: &AuthUser, token: &str) -> Result<bool, StatusCode> {
    let owned = match state.handoff.call_owner(token).await {
        None => false,
        Some(CallOwner::User(owner)) => owner == user.user_id,
        Some(CallOwner::Device(device_id)) => state
            .db
            .get_device(&device_id)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .is_some_and(|d| d.user_id == user.user_id),
    };
    Ok(owned)
}

/// 404 unless the call behind `token` belongs to `user`.
async fn require_call_owner(
    state: &AppState,
    user: &AuthUser,
    token: &str,
) -> Result<(), StatusCode> {
    if owns_call(state, user, token).await? {
        Ok(())
    } else {
        tracing::debug!(user = %user.user_id, "call request for a token the user does not own");
        Err(StatusCode::NOT_FOUND)
    }
}

// ── Device Registration ──────────────────────────────────────────────────────

#[derive(Deserialize)]
struct RegisterDeviceRequest {
    platform: String,
    /// A watch may register without one (no pushes until on-watch calling);
    /// a phone may not. Absent and empty both mean none.
    #[serde(default)]
    push_token: String,
    bundle_id: Option<String>,
    /// Token for ordinary notifications (text messages); see
    /// `DeviceRecord::alert_token`.
    #[serde(default)]
    alert_token: Option<String>,
    /// The app places a call itself when the PBX asks (it handles
    /// `x_aria_originate` and `originate_refer`). Older builds omit it.
    #[serde(default)]
    originate: bool,
    /// The device's model, e.g. `Pixel 8 Pro`, shown by the PBX in its list of
    /// registrations through the REGISTER's User-Agent. Optional; omitted or
    /// null leaves a stored value unchanged. At most 64 characters after
    /// trimming, printable ASCII without `(`, `)`, `;` or `,`; an empty or
    /// blank string counts as omitted; anything else is 400 naming the field.
    #[serde(default)]
    device_model: Option<String>,
    /// The app's version, e.g. `1.4.2`. Same rules as `device_model`.
    #[serde(default)]
    app_version: Option<String>,
    sip_username: String,
    sip_password: String,
    sip_domain: String,
    sip_registrar: Option<String>,
    #[serde(default = "default_transport")]
    sip_transport: String,
    #[serde(default = "default_port")]
    sip_port: u16,
    sip_auth_username: Option<String>,
    #[serde(default)]
    sip_display_name: String,
}

fn default_transport() -> String {
    "udp".to_string()
}
fn default_port() -> u16 {
    5060
}

#[derive(Serialize)]
struct RegisterDeviceResponse {
    device_id: String,
    status: String,
}

/// Why a registration was refused: a bare status, or a `400` naming the field
/// (`{"error":"invalid_field","field":"device_model"}`).
enum RegisterError {
    Status(StatusCode),
    Field(&'static str),
}

impl From<StatusCode> for RegisterError {
    fn from(status: StatusCode) -> Self {
        Self::Status(status)
    }
}

impl IntoResponse for RegisterError {
    fn into_response(self) -> Response {
        match self {
            Self::Status(status) => status.into_response(),
            Self::Field(field) => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_field", "field": field })),
            )
                .into_response(),
        }
    }
}

/// Trim an optional device label (`device_model`, `app_version`); blank means
/// omitted, and an invalid one is a 400 naming `field`.
fn clean_device_label(
    field: &'static str,
    raw: Option<&str>,
) -> Result<Option<String>, RegisterError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) if validate::is_valid_device_label(v) => Ok(Some(v.to_owned())),
        Some(_) => Err(RegisterError::Field(field)),
    }
}

/// Reject a registration whose fields would not be safe to place into SIP
/// messages (CR/LF, URI or quoted-string delimiters, unknown transport).
fn validate_registration(req: &mut RegisterDeviceRequest) -> Result<(), RegisterError> {
    let tokenless_ok = matches!(req.platform.as_str(), "watchos" | "wearos");
    let valid = (tokenless_ok || !req.push_token.is_empty())
        && matches!(
            req.platform.as_str(),
            "ios" | "android" | "watchos" | "wearos"
        )
        && req.alert_token.as_deref().is_none_or(|t| {
            t.len() <= 512 && !t.chars().any(|c| c.is_control() || c.is_whitespace())
        })
        && validate::is_valid_sip_user(&req.sip_username)
        && validate::is_valid_host(&req.sip_domain)
        && req
            .sip_registrar
            .as_deref()
            .is_none_or(|r| r.is_empty() || validate::is_valid_host(r))
        && req
            .sip_auth_username
            .as_deref()
            .is_none_or(|u| u.is_empty() || validate::is_valid_auth_user(u))
        && validate::is_valid_display_name(&req.sip_display_name)
        && !req.sip_password.chars().any(char::is_control)
        && req.sip_port != 0
        // An Apple Watch app is a topic of its own: its pushes cannot fall
        // back to the phone app's bundle, so one that registers a token
        // names its bundle.
        && !(req.platform == "watchos"
            && !req.push_token.is_empty()
            && req.bundle_id.as_deref().is_none_or(str::is_empty));
    if !valid {
        return Err(StatusCode::BAD_REQUEST.into());
    }
    req.sip_transport =
        validate::normalize_transport(&req.sip_transport).ok_or(StatusCode::BAD_REQUEST)?;
    req.device_model = clean_device_label("device_model", req.device_model.as_deref())?;
    req.app_version = clean_device_label("app_version", req.app_version.as_deref())?;
    Ok(())
}

async fn register_device(
    State(state): State<AppState>,
    auth: AuthUser,
    body: Result<Json<RegisterDeviceRequest>, JsonRejection>,
) -> Result<Json<RegisterDeviceResponse>, RegisterError> {
    let arrived = chrono::Utc::now();
    let Json(mut req) = body.map_err(|_| StatusCode::BAD_REQUEST)?;
    validate_registration(&mut req)?;
    // In a task of its own: a phone that drops the connection half way must
    // not leave the registration, or what the peers are told, half done.
    tokio::spawn(register(state, auth, req, arrived))
        .await
        .map_err(|e| {
            tracing::error!("Registration task failed: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
}

/// Register `req`'s device for `auth`; the request arrived at `arrived`.
async fn register(
    state: AppState,
    auth: AuthUser,
    req: RegisterDeviceRequest,
    arrived: chrono::DateTime<chrono::Utc>,
) -> Result<Json<RegisterDeviceResponse>, RegisterError> {
    let mut req = req;
    let guard = state.lifecycle.lock_user(&auth.user_id).await;
    // A phone keeps its device id, and so its `+sip.instance`, across
    // registrations: each start of the app would otherwise leave one more
    // device at the PBX until its binding expired.
    let device_id = match state
        .db
        .device_id_for_token(&auth.user_id, &req.push_token)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => uuid::Uuid::new_v4().to_string(),
        Err(e) => {
            tracing::warn!(user = %auth.user_id, %e, "could not look up the phone's earlier device");
            uuid::Uuid::new_v4().to_string()
        }
    };
    // Values the app left out stay as they were stored for this device, and so
    // does its do not disturb.
    let mut quiet_until_ms = None;
    match state.db.get_device(&device_id).await {
        Ok(Some(stored)) if stored.user_id == auth.user_id => {
            req.device_model = req.device_model.or(stored.device_model);
            req.app_version = req.app_version.or(stored.app_version);
            quiet_until_ms = stored.quiet_until_ms;
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(user = %auth.user_id, %e, "could not read what is stored for the device");
        }
    }
    let now = chrono::Utc::now();

    let record = DeviceRecord {
        id: device_id.clone(),
        user_id: auth.user_id,
        // FCM normally uses the call token for alerts. Preserve an explicit
        // opt-out for a calling line that has no inbox on this phone.
        alert_token: req
            .alert_token
            .filter(|t| !t.is_empty() || req.platform == "android"),
        platform: req.platform,
        push_token: req.push_token,
        bundle_id: req.bundle_id,
        originate: req.originate,
        device_model: req.device_model,
        app_version: req.app_version,
        sip_username: req.sip_username,
        sip_password: req.sip_password,
        sip_domain: req.sip_domain,
        sip_registrar: req.sip_registrar,
        sip_transport: req.sip_transport,
        sip_port: req.sip_port as i64,
        sip_auth_username: req.sip_auth_username,
        sip_display_name: req.sip_display_name,
        active: true,
        created_at: now,
        updated_at: now,
        last_register_at: None,
        quiet_until_ms,
    };

    // Replace the caller's own earlier registrations for the same SIP user or
    // the same push token (one physical device shouldn't be registered as
    // several extensions). Only the caller's devices are touched: a matching
    // username or push token on another user's device is left alone, since
    // nothing here proves the caller owns that SIP account or phone.
    //
    // Their SIP registrations and push entries end too: a deactivated
    // device's binding would otherwise keep refreshing next to the new one
    // (a second binding for the same phone, which the PBX forks to).
    let mut replaced = Vec::new();
    match state
        .db
        .user_devices_for_sip_user(
            &record.user_id,
            &record.sip_username,
            matches!(record.platform.as_str(), "watchos" | "wearos"),
            record.bundle_id.as_deref(),
            &state.push_manager.app_ids(),
        )
        .await
    {
        Ok(ids) => replaced.extend(ids),
        Err(e) => {
            tracing::warn!(user = %record.user_id, %e, "failed to deactivate old devices by SIP user")
        }
    }
    match state
        .db
        .user_devices_for_token(&record.user_id, &record.push_token)
        .await
    {
        Ok(ids) => replaced.extend(ids),
        Err(e) => {
            tracing::warn!(user = %record.user_id, %e, "failed to deactivate old devices by token")
        }
    }
    replaced.sort();
    replaced.dedup();
    // The id being reused is registered again below, which retires its
    // earlier session itself.
    replaced.retain(|id| *id != device_id);
    for old in &replaced {
        if let Err(e) = state
            .lifecycle
            .retire(old, "replaced by a new registration")
            .await
        {
            tracing::warn!(user = %record.user_id, device_id = %old, %e, "failed to remove an old device");
        }
    }
    match state
        .db
        .count_other_users_devices_for_token(&record.user_id, &record.push_token)
        .await
    {
        Ok(0) => {}
        Ok(n) => tracing::warn!(
            user = %record.user_id,
            device_id = %record.id,
            other_devices = n,
            "push token is also registered by another user — keeping both registrations"
        ),
        Err(e) => tracing::warn!(%e, "failed to check push token reuse"),
    }

    // Save to database
    state
        .db
        .upsert_device(&record)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    // Register for push notifications
    state.push_manager.register_device(record.clone()).await;
    state.lifecycle.seen(&device_id);
    // The network is not waited for with the lock held.
    drop(guard);

    // Start SIP proxy registration
    let sip_config = record.sip_config();
    state
        .sip_proxy
        .register_device(
            device_id.clone(),
            sip_config,
            state.push_manager.clone(),
            state.handoff.clone(),
        )
        .await
        .map_err(|e| {
            tracing::error!("SIP proxy registration failed: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let _guard = state.lifecycle.lock_user(&record.user_id).await;
    if registered_still_wanted(&state, &device_id).await? {
        // This instance has the phone now; the others should let it go. The
        // time told is when the phone asked: what it did elsewhere since
        // then counts as later.
        let app = record
            .bundle_id
            .clone()
            .filter(|b| state.push_manager.app_ids().contains(b));
        state
            .lifecycle
            .announce(
                &record.user_id,
                &Notice {
                    kind: Kind::Moved,
                    platform: record.platform.clone(),
                    push_token: record.push_token.clone(),
                    app: app.unwrap_or_default(),
                    bundle_id: record.bundle_id.clone().unwrap_or_default(),
                    sip_username: Some(record.sip_username.clone()),
                },
                arrived.timestamp_millis(),
                Some(&device_id),
            )
            .await;
    }

    Ok(Json(RegisterDeviceResponse {
        device_id,
        status: "registering".to_string(),
    }))
}

/// After a SIP registration made without the user's lock, which is now held
/// again: note it if the device is still wanted, and end the SIP registration
/// if it was removed meanwhile. The phone's contact stays the time it asked: it
/// may have moved to a peer while this took its time.
async fn registered_still_wanted(state: &AppState, device_id: &str) -> Result<bool, StatusCode> {
    let active = state
        .db
        .get_device(device_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .is_some_and(|d| d.active);
    if active {
        state
            .db
            .note_registered(device_id)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    } else {
        state.sip_proxy.unregister_device(device_id).await;
    }
    Ok(active)
}

/// Whether this gateway can ring an app of `[push.apps]`:
/// `{"ios": bool, "android": bool}`, or 404 for an app it does not list. An app
/// other than the main one asks before it registers a device, since a
/// registration here takes calls that no push would announce.
async fn app_push(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(bundle_id): Path<String>,
) -> Result<Json<crate::push::AppPush>, StatusCode> {
    state
        .push_manager
        .app_push(&bundle_id)
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

// ── Device Status / Unregister ───────────────────────────────────────────────

#[derive(Serialize)]
struct DeviceStatusResponse {
    device_id: String,
    sip_status: String,
    active: bool,
}

async fn get_device_status(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<Json<DeviceStatusResponse>, StatusCode> {
    let device = owned_device(&state, &auth, &id).await?;

    let sip_status = state
        .sip_proxy
        .get_status(&id)
        .await
        .unwrap_or_else(|| "unknown".to_string());

    Ok(Json(DeviceStatusResponse {
        device_id: device.id,
        sip_status,
        active: device.active,
    }))
}

async fn unregister_device(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    let _guard = state.lifecycle.lock_user(&auth.user_id).await;
    owned_device(&state, &auth, &id).await?;
    // Peers are not told: an app that moved removes the registration it left
    // behind with this, which looks no different from a sign-out. The PBX's
    // `DELETE /v1/devices` is what tells them of one.
    state
        .lifecycle
        .retire(&id, "removed by the app")
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct UnregisterDevicesRequest {
    platform: String,
    /// Required for a phone. A watch with no token is found by platform alone.
    #[serde(default)]
    push_token: Option<String>,
}

#[derive(Serialize)]
struct UnregisterDevicesResponse {
    /// The gateway ids of the devices removed (each is its `+sip.instance`,
    /// `urn:uuid:<id>`), none when there was nothing to remove.
    removed: Vec<String>,
}

/// Remove the caller's devices by what the PBX knows of them: `platform` and,
/// for a phone, its `push_token`. The PBX calls this with a token it minted for
/// the extension (its issuer key) when the app unregisters a device, so one call
/// to the PBX removes the device here as well: its SIP registration ends and no
/// more pushes are sent. Only the caller's own devices match; nothing matching
/// is not an error.
async fn unregister_devices(
    State(state): State<AppState>,
    auth: AuthUser,
    body: Result<Json<UnregisterDevicesRequest>, JsonRejection>,
) -> Result<Json<UnregisterDevicesResponse>, StatusCode> {
    let Json(req) = body.map_err(|_| StatusCode::BAD_REQUEST)?;
    let watch = matches!(req.platform.as_str(), "watchos" | "wearos");
    if !watch && !matches!(req.platform.as_str(), "ios" | "android") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let token = req.push_token.as_deref().filter(|t| !t.is_empty());
    if !watch && token.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let _guard = state.lifecycle.lock_user(&auth.user_id).await;
    let ids = state
        .db
        .active_devices_matching(&auth.user_id, &req.platform, token)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    for id in &ids {
        state
            .lifecycle
            .retire(id, "signed out")
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    // Also with nothing to remove here: the phone may be registered on a
    // peer.
    let notice = Notice {
        kind: Kind::Removed,
        platform: req.platform,
        push_token: token.unwrap_or_default().to_string(),
        app: String::new(),
        bundle_id: String::new(),
        sip_username: None,
    };
    state
        .lifecycle
        .announce(
            &auth.user_id,
            &notice,
            chrono::Utc::now().timestamp_millis(),
            None,
        )
        .await;
    Ok(Json(UnregisterDevicesResponse { removed: ids }))
}

#[derive(Deserialize)]
struct QuietRequest {
    /// Whether calls stay off this device.
    on: bool,
    /// When they ring again by themselves (Unix milliseconds); left out, when
    /// the app says so.
    #[serde(default)]
    until_ms: Option<i64>,
}

/// Do not disturb on one device: no call is pushed to it meanwhile, and the PBX
/// gets a 480 for its binding at once, so the person's other devices ring and a
/// call nobody else can take goes on to voicemail. The binding stays, the end
/// comes by itself, and calls placed from the device work as before.
async fn set_device_quiet(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    body: Result<Json<QuietRequest>, JsonRejection>,
) -> Result<StatusCode, StatusCode> {
    let Json(req) = body.map_err(|_| StatusCode::BAD_REQUEST)?;
    let _guard = state.lifecycle.lock_user(&auth.user_id).await;
    let device = owned_device(&state, &auth, &id).await?;
    if !device.active {
        return Err(StatusCode::GONE);
    }
    let until = req
        .on
        .then(|| req.until_ms.unwrap_or(crate::db::QUIET_UNTIL_TOLD));
    state
        .db
        .set_quiet(&id, until)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    state.push_manager.set_quiet(&id, until).await;
    tracing::info!(device_id = %id, on = req.on, "device do not disturb");
    Ok(StatusCode::NO_CONTENT)
}

/// Device heartbeat — re-registers the SIP proxy connection after network change.
///
/// Called by mobile clients when they detect a network change (WiFi→cellular,
/// reconnect after sleep, etc.). Forces a fresh SIP REGISTER to the PBX so
/// the device's registration binding is updated with the new IP/port.
async fn device_heartbeat(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    let guard = state.lifecycle.lock_user(&auth.user_id).await;
    let device = owned_device(&state, &auth, &id).await?;

    if !device.active {
        return Err(StatusCode::GONE);
    }

    tracing::info!(device_id = %id, user = %device.sip_username, "device heartbeat — re-registering SIP");

    // The phone is here, whatever becomes of the REGISTER.
    let _ = state.db.touch_device(&id).await;
    state.lifecycle.seen(&id);
    drop(guard);

    // Force SIP re-registration with fresh socket
    let sip_config = device.sip_config();
    if let Err(e) = state
        .sip_proxy
        .register_device(
            id.clone(),
            sip_config,
            state.push_manager.clone(),
            state.handoff.clone(),
        )
        .await
    {
        tracing::warn!(device_id = %id, %e, "heartbeat SIP re-registration failed");
        return Err(StatusCode::BAD_GATEWAY);
    }

    let _guard = state.lifecycle.lock_user(&auth.user_id).await;
    if !registered_still_wanted(&state, &id).await? {
        return Err(StatusCode::GONE);
    }

    Ok(StatusCode::NO_CONTENT)
}

// ── Peers ──

/// Another instance says a user's phone registered or signed out there. The
/// token names the user, and only that user's devices are looked at. Never
/// passed on to a further peer.
async fn peer_retire(
    State(state): State<AppState>,
    auth: AuthUser,
    body: Result<Json<WireNotice>, JsonRejection>,
) -> Result<StatusCode, StatusCode> {
    let Json(wire) = body.map_err(|_| StatusCode::BAD_REQUEST)?;
    // The same devices a `DELETE /v1/devices` could name: never every phone
    // of a user at once.
    let notice = &wire.notice;
    let watch = matches!(notice.platform.as_str(), "watchos" | "wearos");
    let known = watch || matches!(notice.platform.as_str(), "ios" | "android");
    let named = match notice.kind {
        Kind::Moved => notice.sip_username.is_some(),
        Kind::Removed => !notice.push_token.is_empty() || watch,
    };
    if !known || !named {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .lifecycle
        .apply_notice(&auth.user_id, wire)
        .await
        .map_err(|e| {
            tracing::error!(user = %auth.user_id, "Failed to apply a peer's notice: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Call Signaling ───────────────────────────────────────────────────────────

/// Body of `POST /v1/calls`.
///
/// Only `sip_username` and `sip_domain` select the SIP account; the call is
/// placed with the stored credentials of the caller's active device for that
/// account. Older clients also send `sip_password`, `sip_registrar`,
/// `sip_transport`, `sip_port`, `sip_auth_username` and `sip_display_name`;
/// those are accepted and ignored.
#[derive(Deserialize)]
struct MakeCallRequest {
    destination_uri: String,
    sdp_offer: String,
    sip_username: String,
    sip_domain: String,
    /// Optional client-chosen handle (1-64 of `[A-Za-z0-9_-]`) for
    /// cancelling the call while it rings via `POST /v1/calls/cancel`.
    #[serde(default)]
    client_ref: Option<String>,
    /// Optional call id (1-128 of `[A-Za-z0-9_.:-]`) of the user's call to
    /// pull to this device: sent to the PBX as `X-Aria-Pull: <id>`.
    #[serde(default)]
    pull: Option<String>,
}

/// An error status, optionally with a `{"error": "<code>"}` body, plus
/// `"sip_status": <code>` when the PBX's SIP final response caused it.
struct ApiError {
    status: StatusCode,
    code: Option<&'static str>,
    sip_status: Option<u16>,
}

impl ApiError {
    fn coded(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code: Some(code),
            sip_status: None,
        }
    }

    /// 502 for a request the PBX refused with SIP `sip_status`:
    /// `{"error":"media_not_acceptable","sip_status":488}` when it would not
    /// take the offered media (488 / 606, e.g. an `RTP/SAVP` offer to a PBX
    /// without SRTP; the app may retry with `RTP/AVP`), otherwise
    /// `{"error":"<other>","sip_status":<code>}`.
    fn pbx_rejected(other: &'static str, sip_status: u16) -> Self {
        let code = match sip_status {
            488 | 606 => "media_not_acceptable",
            _ => other,
        };
        Self {
            status: StatusCode::BAD_GATEWAY,
            code: Some(code),
            sip_status: Some(sip_status),
        }
    }
}

impl From<StatusCode> for ApiError {
    fn from(status: StatusCode) -> Self {
        Self {
            status,
            code: None,
            sip_status: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match (self.code, self.sip_status) {
            (Some(code), Some(sip)) => (
                self.status,
                Json(serde_json::json!({ "error": code, "sip_status": sip })),
            )
                .into_response(),
            (Some(code), None) => {
                (self.status, Json(serde_json::json!({ "error": code }))).into_response()
            }
            (None, _) => self.status.into_response(),
        }
    }
}

#[derive(Serialize)]
struct MakeCallResponse {
    call_token: String,
    sdp_answer: String,
}

/// Initiate an outgoing call via the gateway B2BUA.
///
/// The gateway sends a SIP INVITE to the destination on behalf of the
/// mobile client, waits for a 200 OK with SDP answer, and returns both
/// the call_token (for subsequent hangup) and the SDP answer (so the
/// mobile app can set up RTP directly with the remote party).
///
/// The SIP account must belong to an active device the caller owns;
/// otherwise 404. A `pull` (400 `{"error":"invalid_pull"}` when malformed;
/// an empty one is the same as none)
/// is passed to the PBX as `X-Aria-Pull`, asking it to move that call to
/// this device. With a `client_ref` the ringing call can be cancelled,
/// in which case this answers 409 `{"error":"cancelled"}`. A final non-2xx
/// from the PBX is 502 `{"error":"media_not_acceptable","sip_status":488}`
/// for 488/606 and `{"error":"call_failed","sip_status":<code>}` otherwise;
/// other failures (timeout, unreachable PBX) stay a bare 502.
async fn make_call(
    State(state): State<AppState>,
    auth: AuthUser,
    headers: axum::http::HeaderMap,
    body: Result<Json<MakeCallRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let streaming = headers
        .get(axum::http::header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| {
            accept
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("application/x-ndjson"))
        });
    let Json(mut req) = body.map_err(|_| ApiError::from(StatusCode::BAD_REQUEST))?;
    // An empty pull is no pull.
    req.pull = req.pull.filter(|p| !p.is_empty());
    if req
        .client_ref
        .as_deref()
        .is_some_and(|r| !is_valid_client_ref(r))
    {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_client_ref",
        ));
    }
    if req.pull.as_deref().is_some_and(|p| !is_valid_pull(p)) {
        return Err(ApiError::coded(StatusCode::BAD_REQUEST, "invalid_pull"));
    }

    let device = state
        .db
        .find_active_device_for_account(&auth.user_id, &req.sip_username, &req.sip_domain)
        .await
        .map_err(|_| ApiError::from(StatusCode::INTERNAL_SERVER_ERROR))?
        .ok_or_else(|| {
            tracing::warn!(
                user = %auth.user_id,
                sip_user = %req.sip_username,
                "outgoing call for a SIP account with no active device of the caller"
            );
            ApiError::from(StatusCode::NOT_FOUND)
        })?;

    let destination = validate::destination_uri(&req.destination_uri, &device.sip_domain)
        .ok_or_else(|| ApiError::coded(StatusCode::BAD_REQUEST, "invalid_destination"))?;

    let originate = move |progress: Option<
        tokio::sync::mpsc::Sender<crate::sip::outgoing::Provisional>,
    >| async move {
        let (call_token, sdp_answer) = state
            .sip_proxy
            .originate_call(
                &destination,
                &req.sdp_offer,
                &device.sip_config(),
                &auth.user_id,
                OriginateOptions {
                    client_ref: req.client_ref.as_deref(),
                    pull: req.pull.as_deref(),
                    progress: progress.as_ref(),
                },
                state.handoff.clone(),
            )
            .await
            .map_err(|e| match e.downcast_ref::<OriginateRefusal>() {
                Some(OriginateRefusal::Cancelled) => {
                    ApiError::coded(StatusCode::CONFLICT, "cancelled")
                }
                Some(OriginateRefusal::ClientRefInUse) => {
                    ApiError::coded(StatusCode::CONFLICT, "client_ref_in_use")
                }
                Some(OriginateRefusal::Rejected(sip_status)) => {
                    tracing::warn!(sip_status, "Outgoing call rejected by the PBX");
                    ApiError::pbx_rejected("call_failed", *sip_status)
                }
                None => {
                    tracing::error!("Outgoing call failed: {}", e);
                    ApiError::from(StatusCode::BAD_GATEWAY)
                }
            })?;

        Ok(Json(MakeCallResponse {
            call_token,
            sdp_answer,
        }))
    };
    if !streaming {
        return originate(None).await.map(IntoResponse::into_response);
    }

    // Each response body owns its INVITE. Closing the HTTP stream drops the
    // oneshot receiver, so the same cancellation logic as a normal POST runs.
    let (updates, mut pending) = tokio::sync::mpsc::channel(4);
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        let result = originate(Some(updates));
        tokio::pin!(result);
        loop {
            let (event, done) = tokio::select! {
                biased;
                () = sender.closed() => return,
                answer = &mut result => {
                    let event = match answer {
                        Ok(Json(answer)) => serde_json::json!({
                            "event":"answered", "call_token":answer.call_token,
                            "sdp_answer":answer.sdp_answer,
                        }),
                        Err(error) => serde_json::json!({
                            "event":"failed", "http_status":error.status.as_u16(),
                            "error":error.code, "sip_status":error.sip_status,
                        }),
                    };
                    (event, true)
                }
                Some(progress) = pending.recv() => (serde_json::json!({
                    "event":"progress", "sip_status":progress.status, "sdp":progress.sdp,
                }), false),
            };
            let line = Ok::<_, std::convert::Infallible>(format!("{event}\n"));
            if sender.send(line).await.is_err() || done {
                return;
            }
        }
    });
    let stream = tokio_stream::wrappers::ReceiverStream::new(receiver);
    Ok((
        [
            ("content-type", "application/x-ndjson"),
            ("cache-control", "no-store, no-transform"),
            ("x-accel-buffering", "no"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response())
}

#[derive(Deserialize)]
struct CancelCallRequest {
    client_ref: String,
}

/// Cancel the caller's own outgoing call that is still ringing, by the
/// `client_ref` given to `POST /v1/calls`. 202 once the CANCEL is under way;
/// 404 if no such call is pending (unknown ref, another user's, or already
/// answered or ended).
async fn cancel_call(
    State(state): State<AppState>,
    auth: AuthUser,
    body: Result<Json<CancelCallRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let Json(req) = body.map_err(|_| ApiError::from(StatusCode::BAD_REQUEST))?;
    if !is_valid_client_ref(&req.client_ref) {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_client_ref",
        ));
    }
    if state
        .sip_proxy
        .cancel_outgoing_call(&auth.user_id, &req.client_ref)
    {
        Ok(StatusCode::ACCEPTED)
    } else {
        Err(ApiError::from(StatusCode::NOT_FOUND))
    }
}

async fn get_call_offer(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(token): Path<String>,
) -> Result<Json<handoff::CallOffer>, StatusCode> {
    require_call_owner(&state, &auth, &token).await?;
    let offer = state
        .handoff
        .get_call_offer(&token)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;

    Ok(Json(offer))
}

#[derive(Deserialize)]
struct AcceptCallRequest {
    sdp_answer: String,
}

async fn accept_call(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(token): Path<String>,
    body: Result<Json<AcceptCallRequest>, JsonRejection>,
) -> Result<StatusCode, StatusCode> {
    // Ownership first: a token that isn't the caller's is 404 whatever the
    // body says.
    require_call_owner(&state, &auth, &token).await?;
    let Json(req) = body.map_err(|_| StatusCode::BAD_REQUEST)?;
    state
        .handoff
        .accept_call(&token, req.sdp_answer)
        .await
        .map_err(|e| {
            tracing::error!("Accept call failed: {}", e);
            match e {
                AcceptError::NotFound => StatusCode::NOT_FOUND,
                AcceptError::Conflict => StatusCode::CONFLICT,
                AcceptError::Send(_) => StatusCode::BAD_GATEWAY,
            }
        })?;

    Ok(StatusCode::OK)
}

async fn reject_call(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(token): Path<String>,
) -> Result<StatusCode, StatusCode> {
    require_call_owner(&state, &auth, &token).await?;
    state
        .handoff
        .reject_call(&token)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;

    Ok(StatusCode::OK)
}

async fn hangup_call(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(token): Path<String>,
) -> Result<StatusCode, StatusCode> {
    require_call_owner(&state, &auth, &token).await?;
    state.handoff.hangup_call(&token).await.map_err(|e| {
        tracing::error!("Hangup failed: {}", e);
        StatusCode::NOT_FOUND
    })?;

    Ok(StatusCode::OK)
}

/// Poll a call's state.
///
/// Unlike the other call routes this never answers 404: clients rely on
/// `{"status":"unknown"}` (200) to learn that a call is gone, so a call that
/// belongs to someone else reports `unknown` too, exactly like a token the
/// gateway has never seen.
async fn get_call_status(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(token): Path<String>,
) -> Result<Json<handoff::CallStatus>, StatusCode> {
    if !owns_call(&state, &auth, &token).await? {
        return Ok(Json(handoff::CallStatus::Unknown));
    }
    Ok(Json(state.handoff.get_call_status(&token).await))
}

#[derive(Deserialize)]
struct TransferCallRequest {
    /// Dial string / extension (`1002`) or full `sip:` URI.
    #[serde(default)]
    target: String,
    /// Token of another of the caller's calls: makes this an attended
    /// transfer joining the two calls' far ends (`target` is then ignored).
    #[serde(default)]
    replaces: Option<String>,
}

/// Transfer an active call by sending a REFER to the PBX: blind to `target`,
/// or attended (joined to the call named by `replaces`).
///
/// Returns 202 once the PBX accepts the REFER; the call(s) then end through
/// the normal BYE/NOTIFY flow and `/status` reports them as ended.
async fn transfer_call(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(token): Path<String>,
    body: Result<Json<TransferCallRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    require_call_owner(&state, &auth, &token).await?;
    let Json(req) = body.map_err(|_| StatusCode::BAD_REQUEST)?;

    let result = match &req.replaces {
        Some(replaces) => {
            // Both calls must be the caller's; another user's (or an
            // unknown) token is 404 like on every call route.
            require_call_owner(&state, &auth, replaces).await?;
            state.handoff.attended_transfer(&token, replaces).await
        }
        None => state.handoff.transfer_call(&token, &req.target).await,
    };
    result.map_err(|e| {
        tracing::warn!(token = %token, "Transfer failed: {}", e);
        match e {
            TransferError::InvalidTarget(_) => StatusCode::BAD_REQUEST.into(),
            TransferError::SameCall => ApiError::coded(StatusCode::BAD_REQUEST, "same_call"),
            TransferError::NotFound => StatusCode::NOT_FOUND.into(),
            TransferError::InProgress => StatusCode::CONFLICT.into(),
            TransferError::NotEstablished => {
                ApiError::coded(StatusCode::CONFLICT, "call_not_established")
            }
            TransferError::Rejected(_) | TransferError::Send(_) => StatusCode::BAD_GATEWAY.into(),
            TransferError::Timeout => StatusCode::GATEWAY_TIMEOUT.into(),
        }
    })?;

    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
struct UpdateMediaRequest {
    /// The phone's new SDP offer (its new address after a network change).
    sdp: String,
}

#[derive(Serialize)]
struct UpdateMediaResponse {
    sdp_answer: String,
}

/// Move an answered call's media: the gateway re-INVITEs the PBX with the
/// phone's new SDP and returns the PBX's answer.
///
/// An update that arrives while another of the same call is in flight waits
/// for it and is sent next; a newer one arriving meanwhile supersedes it,
/// and the superseded request is answered 409 `{"error":"superseded"}` at
/// once (only the newest offer is sent). A request waits at most 11 s in
/// all, then 504.
///
/// 200 `{"sdp_answer": ...}` with the answer; 400 for an unusable SDP; 404
/// for an unknown call (or one that ended before the update ran); 409 for
/// a call whose media the gateway relays itself (no body) or a superseded
/// update (`{"error":"superseded"}`); 502 when the PBX refuses
/// (the call stays up on its previous media), with
/// `{"error":"media_not_acceptable"|"media_update_rejected","sip_status":N}`;
/// 504 when the PBX does not answer.
async fn update_media(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(token): Path<String>,
    body: Result<Json<UpdateMediaRequest>, JsonRejection>,
) -> Result<Json<UpdateMediaResponse>, ApiError> {
    require_call_owner(&state, &auth, &token).await?;
    let Json(req) = body.map_err(|_| StatusCode::BAD_REQUEST)?;
    let sdp_answer = state
        .handoff
        .update_media(&token, &req.sdp)
        .await
        .map_err(|e| {
            tracing::warn!(token = %token, "Media update failed: {e}");
            match e {
                MediaUpdateError::InvalidSdp(_) => StatusCode::BAD_REQUEST.into(),
                MediaUpdateError::NotFound => StatusCode::NOT_FOUND.into(),
                MediaUpdateError::Conflict => StatusCode::CONFLICT.into(),
                MediaUpdateError::Superseded => ApiError::coded(StatusCode::CONFLICT, "superseded"),
                MediaUpdateError::Rejected(sip_status) => {
                    ApiError::pbx_rejected("media_update_rejected", sip_status)
                }
                MediaUpdateError::Send(_) => StatusCode::BAD_GATEWAY.into(),
                MediaUpdateError::Timeout => StatusCode::GATEWAY_TIMEOUT.into(),
            }
        })?;
    Ok(Json(UpdateMediaResponse { sdp_answer }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Method, Request};
    use tower::ServiceExt;

    const JWT_SECRET: &str = "test-jwt-secret";
    const ISSUER_KEY: &str = "test-issuer-key-0123456789abcdef0123";

    struct TestApp {
        router: Router,
        db: Database,
        handoff: Arc<HandoffManager>,
    }

    async fn test_app(issuer_key: Option<&str>) -> TestApp {
        test_app_with(issuer_key, SipProxyManager::new()).await
    }

    async fn test_app_with(issuer_key: Option<&str>, sip: SipProxyManager) -> TestApp {
        test_app_pushing(issuer_key, sip, PushManager::new_noop()).await
    }

    async fn test_app_pushing(
        issuer_key: Option<&str>,
        sip: SipProxyManager,
        push: PushManager,
    ) -> TestApp {
        let db = Database::connect_in_memory().await.unwrap();
        let handoff = Arc::new(HandoffManager::new());
        let lifecycle = Lifecycle::new(
            db.clone(),
            Arc::new(sip),
            Arc::new(push),
            handoff.clone(),
            Vec::new(),
            JWT_SECRET.to_string(),
            crate::lifecycle::Timing::default(),
        );
        let router = build_router(
            lifecycle,
            JWT_SECRET.to_string(),
            3600,
            issuer_key.map(str::to_string),
        );
        TestApp {
            router,
            db,
            handoff,
        }
    }

    impl TestApp {
        async fn send(&self, req: Request<Body>) -> (StatusCode, String) {
            let resp = self.router.clone().oneshot(req).await.unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }

        async fn post_json(&self, path: &str, body: serde_json::Value) -> (StatusCode, String) {
            self.send(
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
        }

        async fn call(&self, method: Method, path: &str, user: &str) -> (StatusCode, String) {
            let jwt = auth::create_token(user, JWT_SECRET, 3600).unwrap();
            let mut req = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"));
            let body = if method == Method::POST {
                req = req.header(header::CONTENT_TYPE, "application/json");
                if path.ends_with("/accept") {
                    r#"{"sdp_answer":"v=0\r\n"}"#
                } else if path.ends_with("/transfer") {
                    r#"{"target":"1002"}"#
                } else {
                    "{}"
                }
            } else {
                ""
            };
            self.send(req.body(Body::from(body)).unwrap()).await
        }

        async fn add_device(&self, id: &str, user_id: &str, active: bool) {
            self.add_device_with(
                id,
                user_id,
                &format!("sip-{id}"),
                &format!("push-{id}"),
                active,
            )
            .await;
        }

        async fn add_device_with(
            &self,
            id: &str,
            user_id: &str,
            sip_username: &str,
            push_token: &str,
            active: bool,
        ) {
            self.add_device_full(id, user_id, sip_username, push_token, "android", active)
                .await;
        }

        async fn add_device_platform(
            &self,
            id: &str,
            user_id: &str,
            sip_username: &str,
            push_token: &str,
            platform: &str,
        ) {
            self.add_device_full(id, user_id, sip_username, push_token, platform, true)
                .await;
        }

        async fn add_device_full(
            &self,
            id: &str,
            user_id: &str,
            sip_username: &str,
            push_token: &str,
            platform: &str,
            active: bool,
        ) {
            let now = chrono::Utc::now();
            self.db
                .upsert_device(&DeviceRecord {
                    id: id.into(),
                    user_id: user_id.into(),
                    platform: platform.into(),
                    push_token: push_token.into(),
                    bundle_id: None,
                    alert_token: None,
                    originate: false,
                    device_model: None,
                    app_version: None,
                    sip_username: sip_username.into(),
                    sip_password: "pw".into(),
                    sip_domain: "pbx.example.com".into(),
                    sip_registrar: None,
                    sip_transport: "udp".into(),
                    sip_port: 5060,
                    sip_auth_username: None,
                    sip_display_name: String::new(),
                    active,
                    created_at: now,
                    updated_at: now,
                    last_register_at: None,
                    quiet_until_ms: None,
                })
                .await
                .unwrap();
        }

        async fn device_active(&self, id: &str) -> bool {
            self.db.get_device(id).await.unwrap().unwrap().active
        }
    }

    /// A UDP socket standing in for the PBX, and a registration that sends
    /// to it from a gateway-side socket.
    async fn fake_pbx(
        handoff: &Arc<HandoffManager>,
    ) -> (
        tokio::net::UdpSocket,
        Arc<tokio::sync::RwLock<crate::sip::proxy::ProxyRegistration>>,
    ) {
        use crate::sip::proxy::ProxyRegistration;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw = Arc::new(crate::sip::transport::SipSocket::from(
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let mut r = ProxyRegistration::for_test(gw, "pbx.example.com", handoff.clone());
        r.set_originate(true);
        let reg = Arc::new(tokio::sync::RwLock::new(r));
        (pbx, reg)
    }

    async fn recv_text(sock: &tokio::net::UdpSocket) -> String {
        let mut buf = vec![0u8; 65535];
        let len = tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv(&mut buf))
            .await
            .expect("timed out waiting for SIP message")
            .unwrap();
        String::from_utf8(buf[..len].to_vec()).unwrap()
    }

    const INVITE: &str = "\
INVITE sip:1001@127.0.0.1 SIP/2.0\r\n\
Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-inv\r\n\
From: \"Bob\" <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
To: <sip:1001@pbx.example.com>\r\n\
Call-ID: in-call-1\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:2000@127.0.0.1:5060>\r\n\
Content-Type: application/sdp\r\n\
Content-Length: 10\r\n\r\n\
v=0\r\no=x\r\n";

    const OK_200: &str = "\
SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP 127.0.0.1:40000;branch=z9hG4bK-out;rport\r\n\
From: <sip:1001@pbx.example.com>;tag=gwtag\r\n\
To: <sip:2000@pbx.example.com>;tag=pbxtag\r\n\
Call-ID: out-call-1\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:2000@127.0.0.1:5060>\r\n\
Content-Length: 0\r\n\r\n";

    // ── Token minting ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn token_is_issued_for_the_correct_issuer_key() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (status, body) = app
            .post_json(
                "/v1/auth/token",
                serde_json::json!({"user_id": "ext-1", "api_key": ISSUER_KEY}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["expires_in"], 3600);
        let claims = auth::verify_token(json["token"].as_str().unwrap(), JWT_SECRET).unwrap();
        assert_eq!(claims.sub, "ext-1");
    }

    fn notify_body(key: &str, user: &str) -> serde_json::Value {
        serde_json::json!({
            "api_key": key, "user_id": user, "kind": "message",
            "title": "+15551230000", "body": "hi", "thread_id": "t",
            "data": {"type": "sms"}
        })
    }

    #[tokio::test]
    async fn notify_needs_the_issuer_key_and_a_valid_body() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (s, _) = app.post_json("/v1/notify", notify_body("wrong", "u")).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _) = app.post_json("/v1/notify", notify_body("auto", "u")).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        for mutate in [
            serde_json::json!({"kind": "call"}),
            serde_json::json!({"title": " "}),
            serde_json::json!({"user_id": ""}),
            serde_json::json!({"data": {"aps": "x"}}),
        ] {
            let mut body = notify_body(ISSUER_KEY, "u");
            for (k, v) in mutate.as_object().unwrap() {
                body[k] = v.clone();
            }
            let (s, _) = app.post_json("/v1/notify", body.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        }
        let off = test_app(None).await;
        let (s, _) = off.post_json("/v1/notify", notify_body("k", "u")).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_bad_category_is_refused() {
        let app = test_app(Some(ISSUER_KEY)).await;
        for bad in [
            serde_json::json!("hold wait"),
            serde_json::json!("x".repeat(65)),
            serde_json::json!("HOLD-WAIT"),
            serde_json::json!("hold_wait"),
            serde_json::json!(""),
        ] {
            let mut body = notify_body(ISSUER_KEY, "u");
            body["category"] = bad;
            let (s, _) = app.post_json("/v1/notify", body.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        }
        let mut body = notify_body(ISSUER_KEY, "u");
        body["category"] = "HOLD_WAIT".into();
        let (s, _) = app.post_json("/v1/notify", body).await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn notify_counts_the_users_active_devices_only() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("a1", "u", true).await;
        app.add_device("a2", "u", false).await;
        app.add_device("b1", "other", true).await;
        // No FCM is configured in the test app: the one active Android
        // device is a failure, and nothing else is counted.
        let (s, body) = app
            .post_json("/v1/notify", notify_body(ISSUER_KEY, "u"))
            .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v, serde_json::json!({"sent": 0, "failed": 1, "skipped": 0}));
        let (_, body) = app
            .post_json("/v1/notify", notify_body(ISSUER_KEY, "nobody"))
            .await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v, serde_json::json!({"sent": 0, "failed": 0, "skipped": 0}));
    }

    #[tokio::test]
    async fn notify_skips_the_devices_the_backend_names() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("a1", "u", true).await;
        app.add_device("a2", "u", true).await;
        app.add_device("b1", "other", true).await;
        let mut body = notify_body(ISSUER_KEY, "u");
        // Another user's device and an unknown id are ignored.
        body["skip_device_ids"] = serde_json::json!(["a1", "b1", "nope"]);
        let (s, resp) = app.post_json("/v1/notify", body).await;
        assert_eq!(s, StatusCode::OK, "{resp}");
        let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
        // a1 skipped; a2 is the one Android device with no FCM here (failed).
        assert_eq!(v, serde_json::json!({"sent": 0, "failed": 1, "skipped": 1}));
        let mut body = notify_body(ISSUER_KEY, "u");
        body["skip_device_ids"] = serde_json::json!(vec!["x"; 33]);
        let (s, _) = app.post_json("/v1/notify", body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_is_refused_without_the_issuer_key() {
        let app = test_app(Some(ISSUER_KEY)).await;
        for body in [
            serde_json::json!({"user_id": "ext-1"}),
            serde_json::json!({"user_id": "ext-1", "api_key": null}),
            serde_json::json!({"user_id": "ext-1", "api_key": ""}),
            serde_json::json!({"user_id": "ext-1", "api_key": "auto"}),
            serde_json::json!({"user_id": "ext-1", "api_key": "wrong"}),
            serde_json::json!({"user_id": "ext-1", "api_key": &ISSUER_KEY[1..]}),
            serde_json::json!({"user_id": "ext-1", "api_key": format!("{ISSUER_KEY}x")}),
            // The JWT signing secret is no longer accepted as a key.
            serde_json::json!({"user_id": "ext-1", "api_key": JWT_SECRET}),
        ] {
            let (status, _) = app.post_json("/v1/auth/token", body.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        }
    }

    #[tokio::test]
    async fn token_endpoint_is_disabled_without_a_configured_key() {
        let app = test_app(None).await;
        for key in ["", "auto", "anything", JWT_SECRET] {
            let (status, _) = app
                .post_json(
                    "/v1/auth/token",
                    serde_json::json!({"user_id": "ext-1", "api_key": key}),
                )
                .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{key:?}");
        }
    }

    #[tokio::test]
    async fn token_requires_a_user_id() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (status, _) = app
            .post_json(
                "/v1/auth/token",
                serde_json::json!({"user_id": "  ", "api_key": ISSUER_KEY}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    // ── Device ownership ────────────────────────────────────────────────────

    #[tokio::test]
    async fn device_routes_hide_other_users_devices() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;

        for (method, path) in [
            (Method::GET, "/v1/devices/bob-dev"),
            (Method::DELETE, "/v1/devices/bob-dev"),
            (Method::POST, "/v1/devices/bob-dev/heartbeat"),
        ] {
            let (status, _) = app.call(method.clone(), path, "alice").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
            // Indistinguishable from a device that doesn't exist.
            let missing = path.replace("bob-dev", "no-such-dev");
            let (status, _) = app.call(method.clone(), &missing, "alice").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {missing}");
        }
        assert!(
            app.device_active("bob-dev").await,
            "alice must not deactivate bob's device"
        );
    }

    #[tokio::test]
    async fn device_routes_work_for_the_owner() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        app.add_device("bob-old", "bob", false).await;

        let (status, body) = app.call(Method::GET, "/v1/devices/bob-dev", "bob").await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["device_id"], "bob-dev");
        assert_eq!(json["active"], true);

        // Ownership passes; the inactive device is then reported gone.
        let (status, _) = app
            .call(Method::POST, "/v1/devices/bob-old/heartbeat", "bob")
            .await;
        assert_eq!(status, StatusCode::GONE);

        let (status, _) = app.call(Method::DELETE, "/v1/devices/bob-dev", "bob").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(!app.device_active("bob-dev").await);
    }

    #[tokio::test]
    async fn only_the_owner_turns_calls_off_on_a_device() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        app.add_device("bob-old", "bob", false).await;
        let quiet = |id: &str, user: &str, body: &str| {
            let jwt = auth::create_token(user, JWT_SECRET, 3600).unwrap();
            app.send(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/v1/devices/{id}/quiet"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_owned()))
                    .unwrap(),
            )
        };
        let kept = || async {
            let device = app.db.get_device("bob-dev").await.unwrap().unwrap();
            device.quiet_until_ms
        };

        let (status, _) = quiet("bob-dev", "eve", r#"{"on":true}"#).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = quiet("bob-old", "bob", r#"{"on":true}"#).await;
        assert_eq!(status, StatusCode::GONE);
        let (status, _) = quiet("bob-dev", "bob", "{}").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(kept().await, None);

        let (status, _) = quiet("bob-dev", "bob", r#"{"on":true,"until_ms":5000}"#).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(kept().await, Some(5000));
        let device = app.db.get_device("bob-dev").await.unwrap().unwrap();
        assert!(device.is_quiet(4999));
        assert!(!device.is_quiet(5000), "it ends by itself");
        // Registering again writes the row and leaves this.
        app.add_device("bob-dev", "bob", true).await;
        assert_eq!(kept().await, Some(5000));

        let (status, _) = quiet("bob-dev", "bob", r#"{"on":true}"#).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(kept().await, Some(crate::db::QUIET_UNTIL_TOLD));
        let (status, _) = quiet("bob-dev", "bob", r#"{"on":false}"#).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(kept().await, None);
    }

    #[tokio::test]
    async fn device_routes_require_a_token() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (status, _) = app
            .send(
                Request::builder()
                    .uri("/v1/devices/bob-dev")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // ── Call ownership ──────────────────────────────────────────────────────

    async fn pending_call_for(app: &TestApp, device_id: &str) -> (tokio::net::UdpSocket, String) {
        pending_call_with(app, device_id, INVITE).await
    }

    async fn pending_call_with(
        app: &TestApp,
        device_id: &str,
        invite: &str,
    ) -> (tokio::net::UdpSocket, String) {
        let (pbx, reg) = fake_pbx(&app.handoff).await;
        let token = app
            .handoff
            .create_pending_call(
                device_id.into(),
                "in-call-1".into(),
                invite.into(),
                pbx.local_addr().unwrap(),
                reg,
                None,
                String::new(),
                0,
                0,
            )
            .await;
        (pbx, token)
    }

    async fn outgoing_call_for(app: &TestApp, user: &str) -> (tokio::net::UdpSocket, String) {
        let (pbx, reg) = fake_pbx(&app.handoff).await;
        app.handoff
            .register_active_call(
                "out-tok".into(),
                "out-call-1".into(),
                CallOwner::User(user.into()),
                OK_200.into(),
                pbx.local_addr().unwrap(),
                reg,
                None,
                "v=0\r\n".into(),
                "sip:gw@127.0.0.1".into(),
            )
            .await;
        (pbx, "out-tok".into())
    }

    fn call_routes(token: &str) -> Vec<(Method, String)> {
        vec![
            (Method::GET, format!("/v1/calls/{token}")),
            (Method::POST, format!("/v1/calls/{token}/accept")),
            (Method::POST, format!("/v1/calls/{token}/reject")),
            (Method::POST, format!("/v1/calls/{token}/hangup")),
            (Method::POST, format!("/v1/calls/{token}/transfer")),
        ]
    }

    #[tokio::test]
    async fn incoming_call_is_hidden_from_other_users() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (_pbx, token) = pending_call_for(&app, "bob-dev").await;

        for (method, path) in call_routes(&token) {
            let (status, _) = app.call(method.clone(), &path, "alice").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        }
        let (status, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}/status"), "alice")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, r#"{"status":"unknown"}"#);

        // Alice's attempts left bob's call untouched.
        let (_, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}/status"), "bob")
            .await;
        assert_eq!(body, r#"{"status":"pending"}"#);
    }

    #[tokio::test]
    async fn incoming_call_works_for_the_device_owner() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (pbx, token) = pending_call_for(&app, "bob-dev").await;

        let (status, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}"), "bob")
            .await;
        assert_eq!(status, StatusCode::OK);
        let offer: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(offer["call_token"], token.as_str());
        assert_eq!(offer["caller_uri"], "2000@pbx.example.com");

        let (status, _) = app
            .call(Method::POST, &format!("/v1/calls/{token}/reject"), "bob")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 603 Decline\r\n"));
    }

    #[tokio::test]
    async fn the_call_offer_carries_the_hold_return() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let invite = INVITE.replace(
            "Content-Length",
            "X-Aria-Hold-Return: hw-1\r\nX-Aria-Hold-Return-Name: Acme Bank\r\nContent-Length",
        );
        let (_pbx, token) = pending_call_with(&app, "bob-dev", &invite).await;
        let (status, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}"), "bob")
            .await;
        assert_eq!(status, StatusCode::OK);
        let offer: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(offer["x_aria_hold_return"], "hw-1");
        assert_eq!(offer["x_aria_hold_return_name"], "Acme Bank");

        let (_pbx2, plain_token) = pending_call_for(&app, "bob-dev").await;
        let (_, body) = app
            .call(Method::GET, &format!("/v1/calls/{plain_token}"), "bob")
            .await;
        let plain: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(plain.get("x_aria_hold_return").is_none());
        assert!(plain.get("x_aria_hold_return_name").is_none());
    }

    #[tokio::test]
    async fn the_call_offer_carries_returning() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let invite = INVITE.replace("Content-Length", "X-Aria-Returning: move\r\nContent-Length");
        let (_pbx, token) = pending_call_with(&app, "bob-dev", &invite).await;
        let (status, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}"), "bob")
            .await;
        assert_eq!(status, StatusCode::OK);
        let offer: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(offer["x_aria_returning"], "move");

        let (_pbx2, plain_token) = pending_call_for(&app, "bob-dev").await;
        let (_, body) = app
            .call(Method::GET, &format!("/v1/calls/{plain_token}"), "bob")
            .await;
        let plain: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(plain.get("x_aria_returning").is_none());
    }

    #[tokio::test]
    async fn incoming_call_can_be_accepted_by_the_owner() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (pbx, token) = pending_call_for(&app, "bob-dev").await;

        let (status, _) = app
            .call(Method::POST, &format!("/v1/calls/{token}/accept"), "bob")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(recv_text(&pbx).await.starts_with("SIP/2.0 200 OK\r\n"));

        // Once active, the call is still bob's and still hidden from alice.
        let status_path = format!("/v1/calls/{token}/status");
        let (_, body) = app.call(Method::GET, &status_path, "bob").await;
        assert_eq!(body, r#"{"status":"active"}"#);
        let (status, _) = app
            .call(Method::POST, &format!("/v1/calls/{token}/hangup"), "alice")
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = app
            .call(Method::POST, &format!("/v1/calls/{token}/hangup"), "bob")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(recv_text(&pbx).await.starts_with("BYE "));
    }

    #[tokio::test]
    async fn call_for_an_unknown_device_belongs_to_nobody() {
        let app = test_app(Some(ISSUER_KEY)).await;
        // The call names a device that isn't in the database at all.
        let (_pbx, token) = pending_call_for(&app, "ghost-dev").await;
        let (status, _) = app
            .call(Method::GET, &format!("/v1/calls/{token}"), "bob")
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn outgoing_call_is_hidden_from_other_users() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (_pbx, token) = outgoing_call_for(&app, "bob").await;

        for (method, path) in call_routes(&token) {
            let (status, _) = app.call(method.clone(), &path, "alice").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        }
        let status_path = format!("/v1/calls/{token}/status");
        let (_, body) = app.call(Method::GET, &status_path, "alice").await;
        assert_eq!(body, r#"{"status":"unknown"}"#);
        assert!(app.handoff.is_call_active("out-call-1").await);
    }

    #[tokio::test]
    async fn outgoing_call_can_be_hung_up_by_its_caller() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, token) = outgoing_call_for(&app, "bob").await;

        let status_path = format!("/v1/calls/{token}/status");
        let (_, body) = app.call(Method::GET, &status_path, "bob").await;
        assert_eq!(body, r#"{"status":"active"}"#);

        let (status, _) = app
            .call(Method::POST, &format!("/v1/calls/{token}/hangup"), "bob")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(recv_text(&pbx).await.starts_with("BYE "));
        assert!(!app.handoff.is_call_active("out-call-1").await);
    }

    #[tokio::test]
    async fn ended_call_status_stays_owner_only() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (pbx, token) = pending_call_for(&app, "bob-dev").await;
        app.handoff.cancel_pending("in-call-1").await;
        drop(pbx);

        let status_path = format!("/v1/calls/{token}/status");
        let (_, body) = app.call(Method::GET, &status_path, "bob").await;
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["status"], "ended");
        assert_eq!(json["reason"], "cancelled");
        assert!(json.get("owner").is_none());

        let (_, body) = app.call(Method::GET, &status_path, "alice").await;
        assert_eq!(body, r#"{"status":"unknown"}"#);
    }

    /// The status of a call the PBX cancelled with `extra` headers.
    async fn status_after_cancel(extra: &str) -> serde_json::Value {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (pbx, token) = pending_call_for(&app, "bob-dev").await;
        app.handoff.cancel_pending_with("in-call-1", extra).await;
        drop(pbx);
        let (_, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}/status"), "bob")
            .await;
        serde_json::from_str(&body).unwrap()
    }

    #[tokio::test]
    async fn a_call_answered_elsewhere_reports_why_it_was_cancelled() {
        let json =
            status_after_cancel("Reason: SIP;cause=200;text=\"Call completed elsewhere\"\r\n")
                .await;
        assert_eq!(json["status"], "ended");
        assert_eq!(json["reason"], "cancelled");
        assert_eq!(json["cancel_reason"], "answered_elsewhere");
        // A PBX that does not say who: as before.
        assert!(json.get("answered_by_name").is_none());
        assert!(json.get("answered_by_number").is_none());
    }

    #[tokio::test]
    async fn a_call_answered_elsewhere_reports_who_answered_it() {
        let by = "X-Aria-Answered-By: \"Ben \\\"B\\\"\" <sip:1004@office.example>\r\n";
        let json = status_after_cancel(&format!(
            "Reason: SIP;cause=200;text=\"Call completed elsewhere\"\r\n{by}"
        ))
        .await;
        assert_eq!(json["reason"], "cancelled");
        assert_eq!(json["cancel_reason"], "answered_elsewhere");
        assert_eq!(json["answered_by_name"], "Ben \"B\"");
        assert_eq!(json["answered_by_number"], "1004");

        // Only with that reason.
        for reason in ["", "Reason: SIP;cause=480\r\n"] {
            let json = status_after_cancel(&format!("{reason}{by}")).await;
            assert_eq!(json["reason"], "cancelled");
            assert!(json.get("answered_by_name").is_none(), "{json}");
            assert!(json.get("answered_by_number").is_none(), "{json}");
        }
    }

    #[tokio::test]
    async fn a_returning_round_that_ended_reports_why_it_was_cancelled() {
        let json = status_after_cancel(
            "Reason: Q.850;cause=16, SIP;cause=480;text=\"Returning call round ended\"\r\n",
        )
        .await;
        assert_eq!(json["reason"], "cancelled");
        assert_eq!(json["cancel_reason"], "round_ended");
    }

    #[tokio::test]
    async fn a_cancel_with_no_reason_reports_none() {
        let json = status_after_cancel("").await;
        assert_eq!(json["reason"], "cancelled");
        assert!(json.get("cancel_reason").is_none());
        let json = status_after_cancel("Reason: Q.850;cause=16\r\n").await;
        assert!(json.get("cancel_reason").is_none());
    }

    #[tokio::test]
    async fn blind_transfer_of_an_outgoing_call_refers_its_uac_dialog() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, token) = outgoing_call_for(&app, "bob").await;
        let request = {
            let router = app.router.clone();
            let req = post_as(
                "bob",
                &format!("/v1/calls/{token}/transfer"),
                &serde_json::json!({ "target": "1002" }),
            );
            tokio::spawn(async move { router.oneshot(req).await.unwrap().status() })
        };
        let refer = recv_text(&pbx).await;
        // In-dialog on the call the gateway placed: our From/To, the PBX's
        // Contact as Request-URI.
        assert!(
            refer.starts_with("REFER sip:2000@127.0.0.1:5060 SIP/2.0\r\n"),
            "{refer}"
        );
        assert_eq!(h(&refer, "Call-ID"), "out-call-1");
        assert_eq!(h(&refer, "From"), "<sip:1001@pbx.example.com>;tag=gwtag");
        assert_eq!(h(&refer, "To"), "<sip:2000@pbx.example.com>;tag=pbxtag");
        assert_eq!(h(&refer, "Refer-To"), "<sip:1002@pbx.example.com>");
        app.handoff
            .handle_refer_response(&pbx_reply(&refer, "202 Accepted", "", ""))
            .await;
        assert_eq!(request.await.unwrap(), StatusCode::ACCEPTED);
        let (_, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}/status"), "bob")
            .await;
        assert_eq!(body, r#"{"status":"active","transfer":"pending"}"#);
    }

    #[tokio::test]
    async fn concurrent_transfer_answers_409() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, token) = outgoing_call_for(&app, "bob").await;
        let first = {
            let handoff = app.handoff.clone();
            let token = token.clone();
            tokio::spawn(async move { handoff.transfer_call(&token, "1002").await })
        };
        let refer = recv_text(&pbx).await;
        assert!(refer.starts_with("REFER "));

        let (status, _) = app
            .call(Method::POST, &format!("/v1/calls/{token}/transfer"), "bob")
            .await;
        assert_eq!(status, StatusCode::CONFLICT);

        first.abort();
    }

    // ── Device registration ─────────────────────────────────────────────────

    async fn register_as(
        app: &TestApp,
        user: &str,
        sip_username: &str,
        push_token: &str,
        pbx: &tokio::net::UdpSocket,
    ) -> String {
        let id = post_device(app, user, sip_username, push_token, pbx).await;
        assert!(recv_text(pbx).await.starts_with("REGISTER "));
        id
    }

    /// `POST /v1/devices` without reading what the PBX receives.
    async fn post_device(
        app: &TestApp,
        user: &str,
        sip_username: &str,
        push_token: &str,
        pbx: &tokio::net::UdpSocket,
    ) -> String {
        let jwt = auth::create_token(user, JWT_SECRET, 3600).unwrap();
        let body = serde_json::json!({
            "platform": "android",
            "push_token": push_token,
            "sip_username": sip_username,
            "sip_password": "pw",
            "sip_domain": "pbx.example.com",
            "sip_registrar": "127.0.0.1",
            "sip_port": pbx.local_addr().unwrap().port(),
        });
        let (status, resp) = app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/devices")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        let json: serde_json::Value = serde_json::from_str(&resp).unwrap();
        json["device_id"].as_str().unwrap().to_string()
    }

    /// `POST /v1/devices` with `extra` merged into the body, and the
    /// REGISTER the PBX then receives.
    async fn register_with(
        app: &TestApp,
        user: &str,
        push_token: &str,
        extra: serde_json::Value,
        pbx: &tokio::net::UdpSocket,
    ) -> String {
        let jwt = auth::create_token(user, JWT_SECRET, 3600).unwrap();
        let mut body = serde_json::json!({
            "platform": "android",
            "push_token": push_token,
            "sip_username": "1001",
            "sip_password": "pw",
            "sip_domain": "pbx.example.com",
            "sip_registrar": "127.0.0.1",
            "sip_port": pbx.local_addr().unwrap().port(),
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, resp) = app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/devices")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        let register = recv_text(pbx).await;
        assert!(register.starts_with("REGISTER "), "{register}");
        register
    }

    fn user_agent_of(register: &str) -> String {
        crate::sip::message::extract_header(register, "User-Agent").unwrap()
    }

    /// Like `register_with`, then the next REGISTER that is not the earlier
    /// session's `Expires: 0` (a device registering again retires it first).
    async fn register_live(
        app: &TestApp,
        user: &str,
        push_token: &str,
        extra: serde_json::Value,
        pbx: &tokio::net::UdpSocket,
    ) -> String {
        let mut register = register_with(app, user, push_token, extra, pbx).await;
        while crate::sip::message::extract_header(&register, "Expires").as_deref() == Some("0") {
            register = recv_text(pbx).await;
        }
        register
    }

    /// `POST /v1/devices` with `extra` merged into a valid android body.
    async fn post_with(
        app: &TestApp,
        push_token: &str,
        extra: serde_json::Value,
        pbx: &tokio::net::UdpSocket,
    ) -> (StatusCode, String) {
        let jwt = auth::create_token("bob", JWT_SECRET, 3600).unwrap();
        let mut body = serde_json::json!({
            "platform": "android",
            "push_token": push_token,
            "sip_username": "1001",
            "sip_password": "pw",
            "sip_domain": "pbx.example.com",
            "sip_registrar": "127.0.0.1",
            "sip_port": pbx.local_addr().unwrap().port(),
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        app.send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/devices")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    #[tokio::test]
    async fn the_register_user_agent_names_the_model_and_app_the_app_reported() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Older app: platform only.
        let r = register_live(&app, "bob", "tok-a", serde_json::json!({}), &pbx).await;
        assert_eq!(user_agent_of(&r), "Aria-Gateway/0.1.0 (android)");

        // Both, trimmed.
        let both = serde_json::json!({"device_model": "  Pixel 8 Pro ", "app_version": "1.4.2"});
        let r = register_live(&app, "bob", "tok-a", both, &pbx).await;
        assert_eq!(
            user_agent_of(&r),
            "Aria-Gateway/0.1.0 (android; Pixel 8 Pro; app 1.4.2)"
        );

        // Omitted (and null, and blank) leave the stored values unchanged.
        for extra in [
            serde_json::json!({}),
            serde_json::json!({"device_model": null, "app_version": null}),
            serde_json::json!({"device_model": "  ", "app_version": ""}),
        ] {
            let r = register_live(&app, "bob", "tok-a", extra, &pbx).await;
            assert_eq!(
                user_agent_of(&r),
                "Aria-Gateway/0.1.0 (android; Pixel 8 Pro; app 1.4.2)"
            );
        }
        let stored = app.db.list_active_devices_for_user("bob").await.unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].device_model.as_deref(), Some("Pixel 8 Pro"));
        assert_eq!(stored[0].app_version.as_deref(), Some("1.4.2"));

        // One value updated, the other kept.
        let r = register_live(
            &app,
            "bob",
            "tok-a",
            serde_json::json!({"app_version": "1.5.0"}),
            &pbx,
        )
        .await;
        assert_eq!(
            user_agent_of(&r),
            "Aria-Gateway/0.1.0 (android; Pixel 8 Pro; app 1.5.0)"
        );

        // Only the model, and only the app, on devices of their own.
        let r = register_live(
            &app,
            "carol",
            "tok-b",
            serde_json::json!({"device_model": "Galaxy S24"}),
            &pbx,
        )
        .await;
        assert_eq!(
            user_agent_of(&r),
            "Aria-Gateway/0.1.0 (android; Galaxy S24)"
        );
        let r = register_live(
            &app,
            "dave",
            "tok-c",
            serde_json::json!({"app_version": "2.0"}),
            &pbx,
        )
        .await;
        assert_eq!(user_agent_of(&r), "Aria-Gateway/0.1.0 (android; app 2.0)");
    }

    #[tokio::test]
    async fn a_device_model_or_app_version_that_is_unsafe_for_a_header_is_a_400_naming_the_field() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let too_long = "a".repeat(65);
        let bad_values: [&str; 14] = [
            "Pixel (8)",
            "Pixel 8)",
            "1.4.2\\",
            "Pixel\\8",
            "Pixel \"8\"",
            "a;b",
            "a,b",
            "Pixel\r\nX-Evil: 1",
            "Pixel\n8",
            "Pixel\t8",
            "Pixel\u{0}8",
            "Pixel \u{e9}",
            "\u{1f4f1}",
            &too_long,
        ];
        for field in ["device_model", "app_version"] {
            for bad in bad_values {
                let (status, body) =
                    post_with(&app, "tok", serde_json::json!({ field: bad }), &pbx).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{field}={bad:?}");
                assert_eq!(
                    body,
                    format!(r#"{{"error":"invalid_field","field":"{field}"}}"#),
                    "{field}={bad:?}"
                );
            }
            // A non-string is refused too.
            let (status, _) = post_with(&app, "tok", serde_json::json!({ field: 7 }), &pbx).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}=7");
            // 64 characters after trimming is the limit.
            let limit = format!("  {}  ", "a".repeat(64));
            let (status, body) =
                post_with(&app, "tok", serde_json::json!({ field: limit }), &pbx).await;
            assert_eq!(status, StatusCode::OK, "{field}: {body}");
            assert!(recv_text(&pbx).await.starts_with("REGISTER "));
        }
        // Nothing was stored for a refused registration.
        assert!(app.db.list_active_devices().await.unwrap().len() <= 1);
    }

    #[tokio::test]
    async fn the_register_contact_carries_aria_refer_only_for_an_app_that_declares_originate() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let contact =
            |register: &str| crate::sip::message::extract_header(register, "Contact").unwrap();

        // An older build sends nothing: unmarked.
        let old = register_with(&app, "bob", "tok-old", serde_json::json!({}), &pbx).await;
        assert!(!contact(&old).contains("aria-refer"), "{old}");
        let explicit_false = register_with(
            &app,
            "carol",
            "tok-no",
            serde_json::json!({"originate": false}),
            &pbx,
        )
        .await;
        assert!(!contact(&explicit_false).contains("aria-refer"));

        let new = register_with(
            &app,
            "dave",
            "tok-new",
            serde_json::json!({"originate": true}),
            &pbx,
        )
        .await;
        assert!(contact(&new).ends_with(";+aria-refer"), "{new}");
        assert!(contact(&new).contains("+sip.instance="));

        // The flag is stored, so a refresh (and a restart) keeps it.
        let stored = app.db.list_active_devices_for_user("dave").await.unwrap();
        assert!(stored[0].originate && stored[0].sip_config().originate);
        let stored = app.db.list_active_devices_for_user("bob").await.unwrap();
        assert!(!stored[0].originate);

        // A non-boolean is a bad request.
        let jwt = auth::create_token("erin", JWT_SECRET, 3600).unwrap();
        let (status, _) = app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/devices")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "platform": "android", "push_token": "t", "sip_username": "1001",
                            "sip_password": "pw", "sip_domain": "pbx.example.com",
                            "originate": "yes"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert!(status.is_client_error());
    }

    #[tokio::test]
    async fn the_call_offer_carries_the_originate_marker_over_http() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let id = "0b9f3a52-6c1e-4d57-8f0a-3f6f1c2d9e41";
        let invite = INVITE.replace(
            "Content-Length",
            &format!("Subject: Click to call\r\nX-Aria-Originate: {id};to=+15551234567\r\nContent-Length"),
        );
        let (_pbx, token) = pending_call_with(&app, "bob-dev", &invite).await;
        let (status, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}"), "bob")
            .await;
        assert_eq!(status, StatusCode::OK);
        let offer: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            offer["x_aria_originate"],
            serde_json::json!({"id": id, "to": "+15551234567"})
        );

        let (_pbx2, plain_token) = pending_call_for(&app, "bob-dev").await;
        let (_, body) = app
            .call(Method::GET, &format!("/v1/calls/{plain_token}"), "bob")
            .await;
        let plain: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(plain.get("x_aria_originate").is_none());
    }

    #[tokio::test]
    async fn the_alert_opt_out_belongs_to_the_line_and_survives_a_reload() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (user, extra) in [
            ("alice", serde_json::json!({})),
            ("bob", serde_json::json!({"alert_token": ""})),
        ] {
            register_with(&app, user, "shared-token", extra, &pbx).await;
        }
        for (user, expected) in [("alice", None), ("bob", Some(""))] {
            let stored = app.db.list_active_devices_for_user(user).await.unwrap();
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].push_token, "shared-token");
            assert_eq!(stored[0].alert_token.as_deref(), expected);
        }
    }

    #[tokio::test]
    async fn registering_never_deactivates_another_users_devices() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Alice's device shares bob's SIP username and push token.
        app.add_device_with("alice-dev", "alice", "1001", "shared-token", true)
            .await;

        let new_dev = register_as(&app, "bob", "1001", "shared-token", &pbx).await;

        assert!(
            app.device_active("alice-dev").await,
            "alice's device must survive"
        );
        assert!(app.device_active(&new_dev).await);
    }

    /// Two apps on one extension ring side by side: neither app's phone
    /// retires the other's, while a second phone of the same app still does.
    #[tokio::test]
    async fn a_listed_app_and_the_main_app_do_not_replace_each_other() {
        const OTHER: &str = "com.example.other";
        let app = test_app_pushing(
            Some(ISSUER_KEY),
            SipProxyManager::new(),
            PushManager::new_noop().with_listed_app(OTHER),
        )
        .await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let jwt = auth::create_token("bob", JWT_SECRET, 3600).unwrap();
        let register = |token: &'static str, bundle: Option<&'static str>| {
            let body = serde_json::json!({
                "platform": "android",
                "push_token": token,
                "bundle_id": bundle,
                "sip_username": "1001",
                "sip_password": "pw",
                "sip_domain": "pbx.example.com",
                "sip_registrar": "127.0.0.1",
                "sip_port": pbx.local_addr().unwrap().port(),
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri("/v1/devices")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let app = &app;
            async move {
                let (status, resp) = app.send(req).await;
                assert_eq!(status, StatusCode::OK, "{resp}");
                let json: serde_json::Value = serde_json::from_str(&resp).unwrap();
                json["device_id"].as_str().unwrap().to_string()
            }
        };
        let main = register("main-1", None).await;
        let other = register("other-1", Some(OTHER)).await;
        assert!(app.device_active(&main).await && app.device_active(&other).await);

        let main_2 = register("main-2", Some("com.solutions5060.aria")).await;
        assert!(!app.device_active(&main).await);
        assert!(app.device_active(&other).await && app.device_active(&main_2).await);

        let other_2 = register("other-2", Some(OTHER)).await;
        assert!(!app.device_active(&other).await);
        assert!(app.device_active(&other_2).await && app.device_active(&main_2).await);

        let path = format!("/v1/push/apps/{OTHER}");
        let (status, body) = app.call(Method::GET, &path, "bob").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, r#"{"ios":false,"android":false}"#);
        let (status, _) = app
            .call(Method::GET, "/v1/push/apps/com.example.none", "bob")
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_watch_registers_next_to_the_phone_and_neither_replaces_the_other() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let phone = register_as(&app, "bob", "1001", "phone-token", &pbx).await;

        let jwt = auth::create_token("bob", JWT_SECRET, 3600).unwrap();
        for (platform, bundle) in [
            ("watchos", "com.solutions5060.aria.ios.watchkitapp"),
            ("wearos", "com.solutions5060.aria"),
        ] {
            let body = serde_json::json!({
                "platform": platform,
                "push_token": format!("{platform}-token"),
                "bundle_id": bundle,
                "originate": true,
                "sip_username": "1001",
                "sip_password": "pw",
                "sip_domain": "pbx.example.com",
                "sip_registrar": "127.0.0.1",
                "sip_display_name": "Apple Watch (Aria)",
                "sip_port": pbx.local_addr().unwrap().port(),
            });
            let (status, resp) = app
                .send(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/devices")
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{platform}: {resp}");
            // The REGISTERs of devices this one replaced (none, here) come first.
            let want = format!("User-Agent: Aria-Gateway/0.1.0 ({platform})");
            let mut seen = Vec::new();
            loop {
                let register = recv_text(&pbx).await;
                if register.contains(&want) {
                    break;
                }
                seen.push(register);
                assert!(seen.len() < 4, "no REGISTER with {want}: {seen:?}");
            }
            let json: serde_json::Value = serde_json::from_str(&resp).unwrap();
            let watch = json["device_id"].as_str().unwrap().to_string();
            assert!(
                app.device_active(&phone).await,
                "{platform} retired the phone"
            );
            assert!(app.device_active(&watch).await);
            // The phone registering again leaves the watch alone.
            let again = post_device(&app, "bob", "1001", "phone-token", &pbx).await;
            assert_eq!(again, phone);
            assert!(
                app.device_active(&watch).await,
                "the phone retired the {platform}"
            );
        }
    }

    /// POST /v1/devices with `extra` merged into a watch-shaped body.
    async fn post_raw_device(
        app: &TestApp,
        platform: &str,
        extra: serde_json::Value,
        pbx: &tokio::net::UdpSocket,
    ) -> (StatusCode, String) {
        let jwt = auth::create_token("bob", JWT_SECRET, 3600).unwrap();
        let mut body = serde_json::json!({
            "platform": platform,
            "sip_username": "1001",
            "sip_password": "pw",
            "sip_domain": "pbx.example.com",
            "sip_registrar": "127.0.0.1",
            "sip_port": pbx.local_addr().unwrap().port(),
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        app.send(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/devices")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    #[tokio::test]
    async fn a_watch_may_register_without_a_push_token_and_a_phone_may_not() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let phone = register_as(&app, "bob", "1001", "phone-token", &pbx).await;

        // A phone with no token, absent or empty, is refused.
        for platform in ["ios", "android"] {
            for extra in [serde_json::json!({}), serde_json::json!({"push_token": ""})] {
                let (s, _) = post_raw_device(&app, platform, extra.clone(), &pbx).await;
                assert_eq!(s, StatusCode::BAD_REQUEST, "{platform} {extra}");
            }
        }
        assert!(app.device_active(&phone).await);

        // A watch registers with an empty token, and with none.
        let mut ids = Vec::new();
        for (platform, extra) in [
            ("watchos", serde_json::json!({"push_token": ""})),
            ("watchos", serde_json::json!({})),
            ("wearos", serde_json::json!({})),
        ] {
            let (s, resp) = post_raw_device(&app, platform, extra, &pbx).await;
            assert_eq!(s, StatusCode::OK, "{platform}: {resp}");
            let json: serde_json::Value = serde_json::from_str(&resp).unwrap();
            let id = json["device_id"].as_str().unwrap().to_string();
            let stored = app.db.get_device(&id).await.unwrap().unwrap();
            assert_eq!(stored.push_token, "");
            assert!(
                app.device_active(&phone).await,
                "a tokenless {platform} retired the phone"
            );
            ids.push(id);
        }
        // Without a token a registration is never matched to an earlier one: each
        // is a device of its own (a new id), and the next watch replaces the last.
        assert_eq!(
            ids.iter().collect::<std::collections::HashSet<_>>().len(),
            ids.len()
        );
        assert!(!app.device_active(&ids[0]).await);
        assert!(!app.device_active(&ids[1]).await);
        assert!(app.device_active(&ids[2]).await);
    }

    async fn delete_devices(
        app: &TestApp,
        user: &str,
        body: serde_json::Value,
    ) -> (StatusCode, String) {
        let jwt = auth::create_token(user, JWT_SECRET, 3600).unwrap();
        app.send(
            Request::builder()
                .method(Method::DELETE)
                .uri("/v1/devices")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    #[tokio::test]
    async fn the_pbx_removes_a_watch_or_a_phone_by_platform_and_token() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let phone = register_as(&app, "bob", "1001", "phone-token", &pbx).await;
        let (s, resp) = post_raw_device(&app, "watchos", serde_json::json!({}), &pbx).await;
        assert_eq!(s, StatusCode::OK, "{resp}");
        let watch = serde_json::from_str::<serde_json::Value>(&resp).unwrap()["device_id"]
            .as_str()
            .unwrap()
            .to_string();
        // Another user's phone with the same token, and her watch.
        app.add_device_full(
            "alice-phone",
            "alice",
            "2001",
            "phone-token",
            "android",
            true,
        )
        .await;
        app.add_device_full("alice-watch", "alice", "2001", "", "watchos", true)
            .await;

        // A phone needs its token; a watch needs none.
        for body in [
            serde_json::json!({"platform": "ios"}),
            serde_json::json!({"platform": "ios", "push_token": ""}),
            serde_json::json!({"platform": "laptop"}),
        ] {
            let (s, _) = delete_devices(&app, "bob", body.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        }
        let (s, _) = delete_devices(
            &app,
            "bob",
            serde_json::json!({"platform": "ios", "push_token": "other"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            app.device_active(&phone).await,
            "another token matches nothing"
        );

        let (s, resp) =
            delete_devices(&app, "bob", serde_json::json!({"platform": "watchos"})).await;
        assert_eq!(s, StatusCode::OK, "{resp}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&resp).unwrap(),
            serde_json::json!({"removed": [watch]})
        );
        assert!(!app.device_active(&watch).await);
        assert!(app.device_active(&phone).await, "the phone stays");
        assert!(
            app.device_active("alice-watch").await,
            "another user's watch stays"
        );
        // Gone for good: a repeat removes nothing.
        let (_, resp) =
            delete_devices(&app, "bob", serde_json::json!({"platform": "watchos"})).await;
        assert_eq!(resp, r#"{"removed":[]}"#);

        let (s, resp) = delete_devices(
            &app,
            "bob",
            serde_json::json!({"platform": "android", "push_token": "phone-token"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{resp}");
        assert!(!app.device_active(&phone).await);
        assert!(
            app.device_active("alice-phone").await,
            "the same token is another user's"
        );
    }

    #[tokio::test]
    async fn a_device_with_no_push_token_is_skipped_not_failed() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device_full("w1", "u", "1001", "", "watchos", true)
            .await;
        let (s, resp) = app
            .post_json("/v1/notify", notify_body(ISSUER_KEY, "u"))
            .await;
        assert_eq!(s, StatusCode::OK, "{resp}");
        let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(v, serde_json::json!({"sent": 0, "failed": 0, "skipped": 1}));
    }

    #[tokio::test]
    async fn a_watchos_registration_with_a_push_token_must_name_its_bundle() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // The phone app's topic is not the watch app's: no bundle, no fallback.
        for extra in [
            serde_json::json!({"push_token": "tok"}),
            serde_json::json!({"push_token": "tok", "bundle_id": ""}),
        ] {
            let (s, _) = post_raw_device(&app, "watchos", extra.clone(), &pbx).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{extra}");
        }
        // With its bundle, or with no token at all, it registers.
        let (s, resp) = post_raw_device(
            &app,
            "watchos",
            serde_json::json!({
                "push_token": "tok",
                "bundle_id": "com.solutions5060.aria.ios.watchkitapp",
            }),
            &pbx,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{resp}");
        let (s, _) = post_raw_device(&app, "watchos", serde_json::json!({}), &pbx).await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_second_watch_replaces_the_first_but_not_the_phone() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let phone = register_as(&app, "bob", "1001", "phone-token", &pbx).await;
        app.add_device_platform("old-watch", "bob", "1001", "old-watch-token", "watchos")
            .await;
        let jwt = auth::create_token("bob", JWT_SECRET, 3600).unwrap();
        let body = serde_json::json!({
            "platform": "watchos", "push_token": "new-watch-token",
            "bundle_id": "com.solutions5060.aria.ios.watchkitapp",
            "sip_username": "1001", "sip_password": "pw", "sip_domain": "pbx.example.com",
            "sip_registrar": "127.0.0.1", "sip_port": pbx.local_addr().unwrap().port(),
        });
        let (status, _) = app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/devices")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!app.device_active("old-watch").await);
        assert!(app.device_active(&phone).await);
    }

    #[tokio::test]
    async fn registering_replaces_the_callers_own_stale_devices() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        app.add_device_with("bob-same-sip", "bob", "1001", "old-token", true)
            .await;
        app.add_device_with("bob-same-phone", "bob", "1002", "phone-token", true)
            .await;
        app.add_device_with("bob-other", "bob", "1003", "other-token", true)
            .await;

        let new_dev = register_as(&app, "bob", "1001", "phone-token", &pbx).await;

        assert!(!app.device_active("bob-same-sip").await);
        // The same phone keeps its device id (so its +sip.instance).
        assert_eq!(new_dev, "bob-same-phone");
        assert!(app.device_active("bob-other").await);
        assert!(app.device_active(&new_dev).await);
    }

    #[tokio::test]
    async fn re_registering_never_removes_the_devices_binding() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // The phone registers, then registers again (the same device id, e.g.
        // after the app restarts).
        let first = register_as(&app, "bob", "1001", "phone-token", &pbx).await;
        let mut buf = vec![0u8; 65535];
        let second = post_device(&app, "bob", "1001", "phone-token", &pbx).await;
        assert_eq!(first, second);
        // Both have one binding at the PBX, by the instance: an Expires: 0
        // from the old registration could arrive last and remove it.
        let mut registers = 0;
        while let Ok(Ok(n)) =
            tokio::time::timeout(std::time::Duration::from_millis(500), pbx.recv(&mut buf)).await
        {
            let m = String::from_utf8_lossy(&buf[..n]).to_string();
            if m.starts_with("REGISTER ") {
                registers += 1;
                assert_eq!(
                    crate::sip::message::extract_header(&m, "Expires").as_deref(),
                    Some("3600")
                );
            }
        }
        assert!(registers > 0, "the new registration was not sent");
        assert!(app.device_active(&second).await);
    }

    #[tokio::test]
    async fn media_route_is_owner_only_and_maps_errors() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, token) = outgoing_call_for(&app, "alice").await;
        let path = format!("/v1/calls/{token}/media");
        let (status, _) = app.call(Method::POST, &path, "mallory").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // `{}` carries no SDP: 400.
        let (status, _) = app.call(Method::POST, &path, "alice").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // A usable offer is re-INVITEd and the PBX's answer returned.
        let jwt = auth::create_token("alice", JWT_SECRET, 3600).unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri(&path)
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({"sdp": "v=0\r\no=p 1 1 IN IP4 192.0.2.5\r\nc=IN IP4 192.0.2.5\r\nm=audio 4000 RTP/AVP 0\r\n"})
                    .to_string(),
            ))
            .unwrap();
        let router = app.router.clone();
        let task = tokio::spawn(async move { router.oneshot(req).await.unwrap() });
        let invite = recv_text(&pbx).await;
        assert!(invite.starts_with("INVITE "), "{invite}");
        assert!(invite.contains("c=IN IP4 192.0.2.5"));
        let answer = "v=0\r\nc=IN IP4 203.0.113.1\r\nm=audio 30000 RTP/AVP 0\r\n";
        let ok = format!(
            "SIP/2.0 200 OK\r\nVia: {}\r\nCall-ID: {}\r\nCSeq: {}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{answer}",
            crate::sip::message::extract_header(&invite, "Via").unwrap(),
            crate::sip::message::extract_header(&invite, "Call-ID").unwrap(),
            crate::sip::message::extract_header(&invite, "CSeq").unwrap(),
            answer.len()
        );
        app.handoff.handle_refer_response(&ok).await;
        let resp = task.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["sdp_answer"], answer);
    }

    // ── Outgoing calls ──────────────────────────────────────────────────────

    /// A device for SIP account `1001@pbx.example.com` whose registrar is
    /// the fake PBX on `pbx_port`, with stored password `stored-pw`.
    async fn add_sip_device(app: &TestApp, id: &str, user_id: &str, pbx_port: u16, active: bool) {
        let now = chrono::Utc::now();
        app.db
            .upsert_device(&DeviceRecord {
                id: id.into(),
                user_id: user_id.into(),
                platform: "android".into(),
                push_token: format!("push-{id}"),
                bundle_id: None,
                alert_token: None,
                originate: false,
                device_model: None,
                app_version: None,
                sip_username: "1001".into(),
                sip_password: "stored-pw".into(),
                sip_domain: "pbx.example.com".into(),
                sip_registrar: Some("127.0.0.1".into()),
                sip_transport: "udp".into(),
                sip_port: pbx_port as i64,
                sip_auth_username: None,
                sip_display_name: "Bob".into(),
                active,
                created_at: now,
                updated_at: now,
                last_register_at: None,
                quiet_until_ms: None,
            })
            .await
            .unwrap();
    }

    /// The body today's mobile clients send, credentials included.
    fn make_call_body(extra: serde_json::Value) -> serde_json::Value {
        let mut body = serde_json::json!({
            "destination_uri": "sip:2000@pbx.example.com",
            "sdp_offer": "v=0\r\n",
            "sip_username": "1001",
            "sip_password": "whatever-the-client-sent",
            "sip_domain": "PBX.example.com",
            "sip_registrar": "203.0.113.9",
            "sip_transport": "udp",
            "sip_port": 5999,
            "sip_auth_username": "someone-else",
            "sip_display_name": "Bob",
        });
        if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
            b.extend(e.clone());
        }
        body
    }

    fn post_as(user: &str, path: &str, body: &serde_json::Value) -> Request<Body> {
        let jwt = auth::create_token(user, JWT_SECRET, 3600).unwrap();
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    /// A response to `req` from the fake PBX.
    fn pbx_reply(req: &str, status: &str, extra: &str, body: &str) -> String {
        let h = |n: &str| crate::sip::message::extract_header(req, n).unwrap_or_default();
        format!(
            "SIP/2.0 {status}\r\nVia: {}\r\nFrom: {}\r\nTo: {};tag=pbxtag\r\n\
             Call-ID: {}\r\nCSeq: {}\r\nContact: <sip:2000@127.0.0.1>\r\n{extra}\
             Content-Length: {}\r\n\r\n{body}",
            h("Via"),
            h("From"),
            h("To"),
            h("Call-ID"),
            h("CSeq"),
            body.len()
        )
    }

    async fn recv_from(sock: &tokio::net::UdpSocket) -> (String, std::net::SocketAddr) {
        let mut buf = vec![0u8; 65535];
        let (len, from) =
            tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("timed out waiting for SIP message")
                .unwrap();
        (String::from_utf8(buf[..len].to_vec()).unwrap(), from)
    }

    async fn progress_call() -> (
        tokio::net::UdpSocket,
        std::net::SocketAddr,
        String,
        axum::body::BodyDataStream,
    ) {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        add_sip_device(
            &app,
            "bob-dev",
            "bob",
            pbx.local_addr().unwrap().port(),
            true,
        )
        .await;
        let mut req = post_as(
            "bob",
            "/v1/calls",
            &make_call_body(serde_json::json!({"client_ref":"progress"})),
        );
        req.headers_mut().insert(
            header::ACCEPT,
            "application/x-ndjson, application/json".parse().unwrap(),
        );
        let response = app.router.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/x-ndjson"
        );
        assert!(response.headers()[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("no-store"));
        let (invite, gw) = recv_from(&pbx).await;
        assert!(invite.starts_with("INVITE "));
        (pbx, gw, invite, response.into_body().into_data_stream())
    }

    async fn next_line(stream: &mut axum::body::BodyDataStream) -> serde_json::Value {
        use tokio_stream::StreamExt;
        let line = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
            .await
            .expect("progress stalled")
            .unwrap()
            .unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        serde_json::from_slice(&line).unwrap()
    }

    #[tokio::test]
    async fn progress_stream_tracks_real_invite_and_deduplicates_retransmissions() {
        use tokio_stream::StreamExt;
        let (pbx, gw, invite, mut stream) = progress_call().await;
        let wrong = invite.replace(
            &crate::sip::message::extract_header(&invite, "Call-ID").unwrap(),
            "another-dialog",
        );
        for (request, code) in [
            (&invite, "100 Trying"),
            (&wrong, "183 Session Progress"),
            (&invite, "180 Ringing"),
            (&invite, "180 Ringing"),
        ] {
            pbx.send_to(pbx_reply(request, code, "", "").as_bytes(), gw)
                .await
                .unwrap();
        }
        assert_eq!(
            next_line(&mut stream).await,
            serde_json::json!({"event":"progress","sip_status":180,"sdp":null})
        );
        let sdp = "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 41000 RTP/AVP 0\r\n";
        for (code, status) in [("183 Session Progress", 183), ("180 Ringing", 180)] {
            pbx.send_to(
                pbx_reply(&invite, code, "Content-Type: application/sdp\r\n", sdp).as_bytes(),
                gw,
            )
            .await
            .unwrap();
            assert_eq!(
                next_line(&mut stream).await,
                serde_json::json!({"event":"progress","sip_status":status,"sdp":sdp})
            );
        }
        pbx.send_to(
            pbx_reply(&invite, "200 OK", "Content-Type: application/sdp\r\n", sdp).as_bytes(),
            gw,
        )
        .await
        .unwrap();
        let answer = next_line(&mut stream).await;
        assert_eq!(answer["event"], "answered");
        assert_eq!(answer["sdp_answer"], sdp);
        assert!(!answer["call_token"].as_str().unwrap().is_empty());
        assert!(recv_from(&pbx).await.0.starts_with("ACK "));
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn progress_stream_carries_refusals_without_a_false_ring() {
        let (pbx, gw, invite, mut stream) = progress_call().await;
        pbx.send_to(
            pbx_reply(&invite, "488 Not Acceptable Here", "", "").as_bytes(),
            gw,
        )
        .await
        .unwrap();
        assert_eq!(
            next_line(&mut stream).await,
            serde_json::json!({
                "event":"failed","http_status":502,"error":"media_not_acceptable","sip_status":488
            })
        );
        assert!(recv_from(&pbx).await.0.starts_with("ACK "));
    }

    #[tokio::test]
    async fn dropping_progress_http_cancels_the_pending_invite() {
        let (pbx, gw, invite, mut stream) = progress_call().await;
        pbx.send_to(
            pbx_reply(&invite, "183 Session Progress", "", "").as_bytes(),
            gw,
        )
        .await
        .unwrap();
        assert_eq!(next_line(&mut stream).await["sip_status"], 183);
        drop(stream);
        let (cancel, _) = recv_from(&pbx).await;
        assert!(cancel.starts_with("CANCEL "));
        pbx.send_to(pbx_reply(&cancel, "200 OK", "", "").as_bytes(), gw)
            .await
            .unwrap();
        pbx.send_to(
            pbx_reply(&invite, "487 Request Terminated", "", "").as_bytes(),
            gw,
        )
        .await
        .unwrap();
        assert!(recv_from(&pbx).await.0.starts_with("ACK "));
    }

    #[tokio::test]
    async fn outgoing_call_uses_the_callers_stored_device_credentials() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        add_sip_device(
            &app,
            "bob-dev",
            "bob",
            pbx.local_addr().unwrap().port(),
            true,
        )
        .await;

        let req = post_as("bob", "/v1/calls", &make_call_body(serde_json::json!({})));
        let http = {
            let router = app.router.clone();
            tokio::spawn(async move { router.oneshot(req).await.unwrap() })
        };

        // The INVITE reaches the device's registrar, not the body's.
        let (invite, gw) = recv_from(&pbx).await;
        assert!(invite.starts_with("INVITE sip:2000@pbx.example.com SIP/2.0"));
        assert!(invite.contains("<sip:1001@pbx.example.com>"));
        let challenge = "WWW-Authenticate: Digest realm=\"pbx.example.com\", nonce=\"n1\"\r\n";
        pbx.send_to(
            pbx_reply(&invite, "401 Unauthorized", challenge, "").as_bytes(),
            gw,
        )
        .await
        .unwrap();
        let (ack, _) = recv_from(&pbx).await;
        assert!(ack.starts_with("ACK "));

        // The retry authenticates with the stored password and auth user.
        let (invite2, _) = recv_from(&pbx).await;
        let authz = crate::sip::message::extract_header(&invite2, "Authorization").unwrap();
        let expected = crate::sip::digest::DigestAuth::from_challenge(
            "Digest realm=\"pbx.example.com\", nonce=\"n1\"",
            "1001",
            "stored-pw",
            "sip:2000@pbx.example.com",
            "INVITE",
        )
        .unwrap();
        assert_eq!(authz, expected.to_header());

        pbx.send_to(
            pbx_reply(
                &invite2,
                "200 OK",
                "Content-Type: application/sdp\r\n",
                "v=0\r\n",
            )
            .as_bytes(),
            gw,
        )
        .await
        .unwrap();
        let resp = http.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["sdp_answer"], "v=0\r\n");
        let token = json["call_token"].as_str().unwrap();
        assert_eq!(
            app.handoff.call_owner(token).await,
            Some(CallOwner::User("bob".into()))
        );
    }

    #[tokio::test]
    async fn outgoing_call_needs_an_active_device_of_the_caller() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = pbx.local_addr().unwrap().port();
        add_sip_device(&app, "alice-dev", "alice", port, true).await;
        add_sip_device(&app, "carol-old", "carol", port, false).await;

        for user in ["bob", "carol"] {
            let (status, _) = app
                .send(post_as(
                    user,
                    "/v1/calls",
                    &make_call_body(serde_json::json!({})),
                ))
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{user}");
        }
        // Alice's own account works only with its own username.
        let (status, _) = app
            .send(post_as(
                "alice",
                "/v1/calls",
                &make_call_body(serde_json::json!({"sip_username": "1002"})),
            ))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let mut buf = [0u8; 2048];
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), pbx.recv(&mut buf))
                .await
                .is_err(),
            "no INVITE may be sent"
        );
    }

    // ── Cancelling a ringing outgoing call ──────────────────────────────────

    struct RingingCall {
        pbx: tokio::net::UdpSocket,
        gw: std::net::SocketAddr,
        invite: String,
        http: tokio::task::JoinHandle<axum::response::Response>,
    }

    /// Bob places a call with `client_ref`; the fake PBX answers 180.
    async fn ringing_call(app: &TestApp, client_ref: &str) -> RingingCall {
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        add_sip_device(
            app,
            "bob-dev",
            "bob",
            pbx.local_addr().unwrap().port(),
            true,
        )
        .await;
        let req = post_as(
            "bob",
            "/v1/calls",
            &make_call_body(serde_json::json!({ "client_ref": client_ref })),
        );
        let http = {
            let router = app.router.clone();
            tokio::spawn(async move { router.oneshot(req).await.unwrap() })
        };
        let (invite, gw) = recv_from(&pbx).await;
        assert!(invite.starts_with("INVITE "));
        pbx.send_to(pbx_reply(&invite, "180 Ringing", "", "").as_bytes(), gw)
            .await
            .unwrap();
        RingingCall {
            pbx,
            gw,
            invite,
            http,
        }
    }

    async fn cancel_as(app: &TestApp, user: &str, client_ref: &str) -> StatusCode {
        app.send(post_as(
            user,
            "/v1/calls/cancel",
            &serde_json::json!({ "client_ref": client_ref }),
        ))
        .await
        .0
    }

    async fn http_result(
        http: tokio::task::JoinHandle<axum::response::Response>,
    ) -> (StatusCode, String) {
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), http)
            .await
            .expect("POST /v1/calls should have returned")
            .unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    fn h(msg: &str, name: &str) -> String {
        crate::sip::message::extract_header(msg, name).unwrap_or_default()
    }

    #[tokio::test]
    async fn ringing_call_can_be_cancelled() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        add_sip_device(
            &app,
            "bob-dev",
            "bob",
            pbx.local_addr().unwrap().port(),
            true,
        )
        .await;
        let req = post_as(
            "bob",
            "/v1/calls",
            &make_call_body(serde_json::json!({ "client_ref": "ref-1" })),
        );
        let http = {
            let router = app.router.clone();
            tokio::spawn(async move { router.oneshot(req).await.unwrap() })
        };

        // Challenge the first INVITE so the CANCEL must match the second.
        let (invite1, gw) = recv_from(&pbx).await;
        let challenge = "WWW-Authenticate: Digest realm=\"pbx.example.com\", nonce=\"n1\"\r\n";
        pbx.send_to(
            pbx_reply(&invite1, "401 Unauthorized", challenge, "").as_bytes(),
            gw,
        )
        .await
        .unwrap();
        let (ack1, _) = recv_from(&pbx).await;
        assert!(ack1.starts_with("ACK "));
        assert_eq!(
            h(&ack1, "Via"),
            h(&invite1, "Via"),
            "non-2xx ACK reuses the branch"
        );
        let (invite, _) = recv_from(&pbx).await;
        assert_eq!(h(&invite, "CSeq"), "2 INVITE");
        pbx.send_to(pbx_reply(&invite, "180 Ringing", "", "").as_bytes(), gw)
            .await
            .unwrap();

        assert_eq!(cancel_as(&app, "bob", "ref-1").await, StatusCode::ACCEPTED);

        let (cancel, _) = recv_from(&pbx).await;
        assert_eq!(
            cancel.lines().next().unwrap(),
            "CANCEL sip:2000@pbx.example.com SIP/2.0"
        );
        assert_eq!(h(&cancel, "Via"), h(&invite, "Via"));
        assert_eq!(h(&cancel, "Call-ID"), h(&invite, "Call-ID"));
        assert_eq!(h(&cancel, "From"), h(&invite, "From"));
        assert_eq!(h(&cancel, "To"), h(&invite, "To"));
        assert_eq!(h(&cancel, "CSeq"), "2 CANCEL");

        pbx.send_to(pbx_reply(&cancel, "200 OK", "", "").as_bytes(), gw)
            .await
            .unwrap();
        pbx.send_to(
            pbx_reply(&invite, "487 Request Terminated", "", "").as_bytes(),
            gw,
        )
        .await
        .unwrap();
        let (ack, _) = recv_from(&pbx).await;
        assert!(ack.starts_with("ACK "));
        assert_eq!(h(&ack, "CSeq"), "2 ACK");
        assert_eq!(h(&ack, "Via"), h(&invite, "Via"));

        let (status, body) = http_result(http).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, r#"{"error":"cancelled"}"#);

        // The pending entry is gone.
        assert_eq!(cancel_as(&app, "bob", "ref-1").await, StatusCode::NOT_FOUND);
        assert!(!app.handoff.is_call_active(&h(&invite, "Call-ID")).await);
    }

    #[tokio::test]
    async fn answer_crossing_the_cancel_is_hung_up() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let RingingCall {
            pbx,
            gw,
            invite,
            http,
        } = ringing_call(&app, "ref-x").await;

        assert_eq!(cancel_as(&app, "bob", "ref-x").await, StatusCode::ACCEPTED);
        let (cancel, _) = recv_from(&pbx).await;
        assert!(cancel.starts_with("CANCEL "));

        // The PBX had already answered: 200 OK to the INVITE, and the
        // CANCEL finds no pending transaction.
        pbx.send_to(
            pbx_reply(
                &invite,
                "200 OK",
                "Content-Type: application/sdp\r\n",
                "v=0\r\n",
            )
            .as_bytes(),
            gw,
        )
        .await
        .unwrap();
        pbx.send_to(
            pbx_reply(&cancel, "481 Call/Transaction Does Not Exist", "", "").as_bytes(),
            gw,
        )
        .await
        .unwrap();

        // ACK then BYE in the dialog the 200 OK created.
        let mut ack = None;
        let bye = loop {
            let (msg, _) = recv_from(&pbx).await;
            if msg.starts_with("ACK ") {
                ack = Some(msg);
            } else if msg.starts_with("BYE ") {
                break msg;
            }
        };
        assert!(ack.is_some(), "the 200 OK must be ACKed before the BYE");
        assert_eq!(h(&bye, "Call-ID"), h(&invite, "Call-ID"));
        assert_eq!(h(&bye, "CSeq"), "2 BYE");
        assert!(h(&bye, "To").contains("tag=pbxtag"));
        pbx.send_to(pbx_reply(&bye, "200 OK", "", "").as_bytes(), gw)
            .await
            .unwrap();

        let (status, body) = http_result(http).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, r#"{"error":"cancelled"}"#);
        assert!(!app.handoff.is_call_active(&h(&invite, "Call-ID")).await);
        assert_eq!(cancel_as(&app, "bob", "ref-x").await, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn another_users_ref_cannot_cancel_the_call() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let RingingCall {
            pbx,
            gw,
            invite,
            http,
        } = ringing_call(&app, "shared-ref").await;

        assert_eq!(
            cancel_as(&app, "alice", "shared-ref").await,
            StatusCode::NOT_FOUND
        );
        // The same ref can't be reused for a second pending call.
        let (status, body) = app
            .send(post_as(
                "bob",
                "/v1/calls",
                &make_call_body(serde_json::json!({ "client_ref": "shared-ref" })),
            ))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, r#"{"error":"client_ref_in_use"}"#);

        // No CANCEL went out; the call connects normally.
        pbx.send_to(
            pbx_reply(
                &invite,
                "200 OK",
                "Content-Type: application/sdp\r\n",
                "v=0\r\n",
            )
            .as_bytes(),
            gw,
        )
        .await
        .unwrap();
        let (ack, _) = recv_from(&pbx).await;
        assert!(ack.starts_with("ACK "), "{ack}");
        let (status, body) = http_result(http).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(app.handoff.is_call_active(&h(&invite, "Call-ID")).await);

        // Once answered, the ref can no longer cancel anything.
        assert_eq!(
            cancel_as(&app, "bob", "shared-ref").await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn unknown_or_invalid_refs() {
        let app = test_app(Some(ISSUER_KEY)).await;
        assert_eq!(
            cancel_as(&app, "bob", "never-used").await,
            StatusCode::NOT_FOUND
        );

        let too_long = "a".repeat(65);
        for bad in ["", "has space", "semi;colon", "ünï", too_long.as_str()] {
            assert_eq!(
                cancel_as(&app, "bob", bad).await,
                StatusCode::BAD_REQUEST,
                "{bad:?}"
            );
            let (status, _) = app
                .send(post_as(
                    "bob",
                    "/v1/calls",
                    &make_call_body(serde_json::json!({ "client_ref": bad })),
                ))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
        }
        let (status, _) = app
            .send(post_as("bob", "/v1/calls/cancel", &serde_json::json!({})))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(is_valid_client_ref(&"a".repeat(64)));
        assert!(is_valid_client_ref("Abc_09-x"));

        // Unauthenticated cancel is refused outright.
        let (status, _) = app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/calls/cancel")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"client_ref":"x"}"#))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // ── Outgoing INVITE transaction ─────────────────────────────────────────

    /// Bob places a call (no response yet); returns the PBX, gateway
    /// address, first INVITE and the pending HTTP request.
    async fn place_call(
        app: &TestApp,
        extra: serde_json::Value,
    ) -> (
        tokio::net::UdpSocket,
        std::net::SocketAddr,
        String,
        tokio::task::JoinHandle<axum::response::Response>,
    ) {
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        add_sip_device(
            app,
            "bob-dev",
            "bob",
            pbx.local_addr().unwrap().port(),
            true,
        )
        .await;
        let req = post_as("bob", "/v1/calls", &make_call_body(extra));
        let http = {
            let router = app.router.clone();
            tokio::spawn(async move { router.oneshot(req).await.unwrap() })
        };
        let (invite, gw) = recv_from(&pbx).await;
        assert!(invite.starts_with("INVITE "));
        (pbx, gw, invite, http)
    }

    async fn quiet_for(sock: &tokio::net::UdpSocket, ms: u64) {
        let mut buf = vec![0u8; 65535];
        if let Ok(Ok(len)) =
            tokio::time::timeout(std::time::Duration::from_millis(ms), sock.recv(&mut buf)).await
        {
            panic!(
                "unexpected message: {}",
                String::from_utf8_lossy(&buf[..len])
            );
        }
    }

    #[tokio::test]
    async fn invite_is_retransmitted_until_answered_and_finals_are_acked() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, gw, invite, http) = place_call(&app, serde_json::json!({})).await;
        let (again, _) = recv_from(&pbx).await;
        assert_eq!(again, invite, "Timer A retransmission");

        pbx.send_to(pbx_reply(&invite, "180 Ringing", "", "").as_bytes(), gw)
            .await
            .unwrap();
        quiet_for(&pbx, 1200).await;

        let busy = pbx_reply(&invite, "486 Busy Here", "", "");
        pbx.send_to(busy.as_bytes(), gw).await.unwrap();
        let (ack, _) = recv_from(&pbx).await;
        assert!(ack.starts_with("ACK sip:2000@pbx.example.com SIP/2.0"));
        assert_eq!(h(&ack, "Via"), h(&invite, "Via"));
        assert_eq!(h(&ack, "From"), h(&invite, "From"));
        assert_eq!(h(&ack, "To"), h(&busy, "To"));
        assert_eq!(h(&ack, "CSeq"), "1 ACK");
        let (status, body) = http_result(http).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(body, r#"{"error":"call_failed","sip_status":486}"#);

        // Timer D: a retransmitted final is ACKed again.
        pbx.send_to(busy.as_bytes(), gw).await.unwrap();
        let (ack2, _) = recv_from(&pbx).await;
        assert_eq!(ack2, ack);
    }

    #[tokio::test]
    async fn cancel_waits_for_a_provisional_response() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, gw, invite, http) =
            place_call(&app, serde_json::json!({ "client_ref": "early" })).await;
        assert_eq!(cancel_as(&app, "bob", "early").await, StatusCode::ACCEPTED);

        // No CANCEL before a 1xx: only INVITE retransmissions.
        let mut buf = vec![0u8; 65535];
        let until = tokio::time::Instant::now() + std::time::Duration::from_millis(1200);
        while let Ok(Ok(len)) = tokio::time::timeout_at(until, pbx.recv(&mut buf)).await {
            let msg = String::from_utf8_lossy(&buf[..len]).to_string();
            assert!(msg.starts_with("INVITE "), "{msg}");
        }

        pbx.send_to(pbx_reply(&invite, "180 Ringing", "", "").as_bytes(), gw)
            .await
            .unwrap();
        let (cancel, _) = recv_from(&pbx).await;
        assert!(cancel.starts_with("CANCEL "), "{cancel}");
        assert_eq!(h(&cancel, "Via"), h(&invite, "Via"));
        pbx.send_to(pbx_reply(&cancel, "200 OK", "", "").as_bytes(), gw)
            .await
            .unwrap();
        pbx.send_to(
            pbx_reply(&invite, "487 Request Terminated", "", "").as_bytes(),
            gw,
        )
        .await
        .unwrap();
        let (ack, _) = recv_from(&pbx).await;
        assert!(ack.starts_with("ACK "));
        let (status, body) = http_result(http).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, r#"{"error":"cancelled"}"#);
    }

    #[tokio::test]
    async fn dropped_request_cancels_the_ringing_call() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, gw, invite, http) = place_call(&app, serde_json::json!({})).await;
        pbx.send_to(pbx_reply(&invite, "180 Ringing", "", "").as_bytes(), gw)
            .await
            .unwrap();
        http.abort();
        let _ = http.await;

        let (cancel, _) = recv_from(&pbx).await;
        assert!(cancel.starts_with("CANCEL "), "{cancel}");
        assert_eq!(h(&cancel, "CSeq"), "1 CANCEL");
        // Unanswered, the CANCEL is retransmitted.
        assert_eq!(recv_from(&pbx).await.0, cancel);
        pbx.send_to(pbx_reply(&cancel, "200 OK", "", "").as_bytes(), gw)
            .await
            .unwrap();
        pbx.send_to(
            pbx_reply(&invite, "487 Request Terminated", "", "").as_bytes(),
            gw,
        )
        .await
        .unwrap();
        let (ack, _) = recv_from(&pbx).await;
        assert!(ack.starts_with("ACK "));
    }

    #[tokio::test]
    async fn ring_timeout_cancels_and_hangs_up_a_late_answer() {
        let app = test_app_with(
            Some(ISSUER_KEY),
            SipProxyManager::new().with_ring_timeout(std::time::Duration::from_millis(300)),
        )
        .await;
        let (pbx, gw, invite, http) = place_call(&app, serde_json::json!({})).await;
        pbx.send_to(pbx_reply(&invite, "180 Ringing", "", "").as_bytes(), gw)
            .await
            .unwrap();
        let (status, _) = http_result(http).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        let (cancel, _) = recv_from(&pbx).await;
        assert!(cancel.starts_with("CANCEL "), "{cancel}");

        // The callee answered anyway: ACK, then BYE straight away.
        let ok = pbx_reply(
            &invite,
            "200 OK",
            "Content-Type: application/sdp\r\n",
            "v=0\r\n",
        );
        pbx.send_to(ok.as_bytes(), gw).await.unwrap();
        let bye = loop {
            let (msg, _) = recv_from(&pbx).await;
            if msg.starts_with("BYE ") {
                break msg;
            }
            assert!(
                msg.starts_with("ACK ") || msg.starts_with("CANCEL "),
                "{msg}"
            );
        };
        assert_eq!(h(&bye, "CSeq"), "2 BYE");
        pbx.send_to(pbx_reply(&bye, "200 OK", "", "").as_bytes(), gw)
            .await
            .unwrap();
        assert!(!app.handoff.is_call_active(&h(&invite, "Call-ID")).await);
    }

    #[tokio::test]
    async fn ack_for_a_2xx_follows_the_dialog_and_is_repeated() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, gw, invite, http) = place_call(&app, serde_json::json!({})).await;
        let rr = "Record-Route: <sip:edge.example.com;lr>\r\n\
                  Record-Route: <sip:core.example.com;lr>\r\n\
                  Content-Type: application/sdp\r\n";
        let ok = pbx_reply(&invite, "200 OK", rr, "v=0\r\n").replace(
            "Contact: <sip:2000@127.0.0.1>",
            "Contact: <sip:2000@10.20.30.40:5070>",
        );
        pbx.send_to(ok.as_bytes(), gw).await.unwrap();

        let (ack, _) = recv_from(&pbx).await;
        let lines: Vec<&str> = ack.split("\r\n").collect();
        assert_eq!(lines[0], "ACK sip:2000@10.20.30.40:5070 SIP/2.0");
        let routes: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| l.starts_with("Route:"))
            .collect();
        assert_eq!(
            routes,
            vec![
                "Route: <sip:core.example.com;lr>",
                "Route: <sip:edge.example.com;lr>"
            ]
        );
        assert_eq!(h(&ack, "From"), h(&invite, "From"));
        assert!(h(&ack, "To").contains("tag=pbxtag"));
        assert_eq!(h(&ack, "CSeq"), "1 ACK");
        assert_ne!(
            h(&ack, "Via"),
            h(&invite, "Via"),
            "2xx ACK is a new transaction"
        );

        let (status, _) = http_result(http).await;
        assert_eq!(status, StatusCode::OK);

        // The PBX didn't see it and repeats the 200: ACK again.
        pbx.send_to(ok.as_bytes(), gw).await.unwrap();
        let (ack2, _) = recv_from(&pbx).await;
        assert!(ack2.starts_with("ACK sip:2000@10.20.30.40:5070 SIP/2.0"));
    }

    // ── Header injection ────────────────────────────────────────────────────

    #[tokio::test]
    async fn registration_rejects_fields_unsafe_for_sip() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let base = serde_json::json!({
            "platform": "android",
            "push_token": "t",
            "sip_username": "1001",
            "sip_password": "pw",
            "sip_domain": "pbx.example.com",
        });
        for (field, value) in [
            ("sip_username", "1001\r\nX-Evil: 1"),
            ("sip_username", "10 01"),
            ("sip_username", "1001>"),
            ("sip_domain", "pbx.example.com\r\nX: y"),
            ("sip_domain", "pbx.example.com;transport=tcp"),
            ("sip_registrar", "evil.example.com>"),
            ("sip_transport", "udp\r\nX: y"),
            ("sip_transport", "sctp"),
            ("sip_auth_username", "a\"b"),
            ("sip_display_name", "Bob\r\nX-Evil: 1"),
            ("sip_password", "pw\r\n"),
            ("platform", "windows"),
            ("platform", "watch"),
        ] {
            let mut body = base.clone();
            body[field] = serde_json::json!(value);
            let (status, _) = app.send(post_as("bob", "/v1/devices", &body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}={value:?}");
        }
        // Malformed JSON is a 400 too.
        let (status, _) = app
            .send(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/devices")
                    .header(
                        header::AUTHORIZATION,
                        format!(
                            "Bearer {}",
                            auth::create_token("bob", JWT_SECRET, 60).unwrap()
                        ),
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{not json"))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn outgoing_call_rejects_an_unsafe_destination() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        add_sip_device(
            &app,
            "bob-dev",
            "bob",
            pbx.local_addr().unwrap().port(),
            true,
        )
        .await;
        for dest in [
            "sip:2000@pbx.example.com\r\nX-Evil: 1",
            "sip:2000@pbx.example.com>",
            "2000\r\n",
            "sip:2000@pbx.example.com?Subject=x",
        ] {
            let (status, body) = app
                .send(post_as(
                    "bob",
                    "/v1/calls",
                    &make_call_body(serde_json::json!({ "destination_uri": dest })),
                ))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{dest:?}");
            assert_eq!(body, r#"{"error":"invalid_destination"}"#);
        }
        quiet_for(&pbx, 200).await;
    }

    #[tokio::test]
    async fn a_pull_is_sent_to_the_pbx_as_x_aria_pull() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (_pbx, _gw, invite, http) = place_call(
            &app,
            serde_json::json!({ "destination_uri": "*11", "pull": "call-42.a:b_C" }),
        )
        .await;
        assert_eq!(h(&invite, "X-Aria-Pull"), "call-42.a:b_C", "{invite}");
        http.abort();

        // Without one, or with an empty or null one, no header.
        for extra in [
            serde_json::json!({}),
            serde_json::json!({ "pull": "" }),
            serde_json::json!({ "pull": null }),
        ] {
            let app = test_app(Some(ISSUER_KEY)).await;
            let (_pbx, _gw, invite, http) = place_call(&app, extra.clone()).await;
            assert!(!invite.contains("X-Aria-Pull"), "{extra}: {invite}");
            http.abort();
        }
    }

    /// The PBX's pull refusals reach the app with their SIP status: a 404
    /// ("No Call To Pull", the call may be on another node) is the app's
    /// signal to fall back to the move API, a 491 to try again.
    #[tokio::test]
    async fn a_refused_pull_reports_its_sip_status() {
        for (line, code) in [("404 No Call To Pull", 404), ("491 Request Pending", 491)] {
            let app = test_app(Some(ISSUER_KEY)).await;
            let (pbx, gw, invite, http) = place_call(
                &app,
                serde_json::json!({ "destination_uri": "*11", "pull": "call-42" }),
            )
            .await;
            let refusal = pbx_reply(&invite, line, "", "");
            pbx.send_to(refusal.as_bytes(), gw).await.unwrap();
            let (ack, _) = recv_from(&pbx).await;
            assert!(ack.starts_with("ACK "), "{ack}");
            let (status, body) = http_result(http).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{line}");
            assert_eq!(
                body,
                format!(r#"{{"error":"call_failed","sip_status":{code}}}"#),
                "{line}"
            );
        }
    }

    #[tokio::test]
    async fn an_invalid_pull_is_refused_before_any_invite() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        add_sip_device(
            &app,
            "bob-dev",
            "bob",
            pbx.local_addr().unwrap().port(),
            true,
        )
        .await;
        for pull in [
            "x".repeat(129),
            "call\r\nX-Evil: 1".into(),
            "call id".into(),
            "call;x=1".into(),
            "<call>".into(),
        ] {
            let (status, body) = app
                .send(post_as(
                    "bob",
                    "/v1/calls",
                    &make_call_body(serde_json::json!({ "destination_uri": "*11", "pull": pull })),
                ))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{pull:?}");
            assert_eq!(body, r#"{"error":"invalid_pull"}"#);
        }
        quiet_for(&pbx, 200).await;
    }

    #[tokio::test]
    async fn display_name_is_escaped_in_the_invite() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let pbx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        add_sip_device(
            &app,
            "bob-dev",
            "bob",
            pbx.local_addr().unwrap().port(),
            true,
        )
        .await;
        let mut device = app.db.get_device("bob-dev").await.unwrap().unwrap();
        device.sip_display_name = "Bob \"Q\" \\ Jr".into();
        app.db.upsert_device(&device).await.unwrap();
        let req = post_as(
            "bob",
            "/v1/calls",
            &make_call_body(serde_json::json!({ "destination_uri": "2000" })),
        );
        let router = app.router.clone();
        let http = tokio::spawn(async move { router.oneshot(req).await.unwrap() });
        let (invite, _) = recv_from(&pbx).await;
        assert!(invite.starts_with("INVITE sip:2000@pbx.example.com SIP/2.0\r\n"));
        assert!(
            invite.contains("From: \"Bob \\\"Q\\\" \\\\ Jr\" <sip:1001@pbx.example.com>;tag="),
            "{invite}"
        );
        http.abort();
    }

    // ── Body errors ─────────────────────────────────────────────────────────

    fn raw_post(user: &str, path: &str, content_type: Option<&str>, body: &str) -> Request<Body> {
        let jwt = auth::create_token(user, JWT_SECRET, 3600).unwrap();
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"));
        if let Some(ct) = content_type {
            req = req.header(header::CONTENT_TYPE, ct);
        }
        req.body(Body::from(body.to_string())).unwrap()
    }

    #[tokio::test]
    async fn malformed_bodies_are_400_on_every_route() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (_pbx, token) = pending_call_for(&app, "bob-dev").await;
        for path in [
            "/v1/auth/token".to_string(),
            "/v1/devices".to_string(),
            "/v1/calls".to_string(),
            "/v1/calls/cancel".to_string(),
            format!("/v1/calls/{token}/accept"),
            format!("/v1/calls/{token}/transfer"),
        ] {
            for (ct, body) in [
                (Some("application/json"), "{not json"),
                (Some("application/json"), r#"{"unexpected": 1}"#),
                (Some("text/plain"), "{}"),
                (None, "{}"),
            ] {
                let (status, _) = app.send(raw_post("bob", &path, ct, body)).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {ct:?} {body}");
            }
        }
    }

    #[tokio::test]
    async fn ownership_is_checked_before_the_body() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (_pbx, token) = pending_call_for(&app, "bob-dev").await;
        for path in [
            format!("/v1/calls/{token}/accept"),
            format!("/v1/calls/{token}/transfer"),
            "/v1/calls/no-such-token/accept".to_string(),
        ] {
            let (status, _) = app
                .send(raw_post(
                    "alice",
                    &path,
                    Some("application/json"),
                    "{not json",
                ))
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        }
    }

    // ── Attended transfer ───────────────────────────────────────────────────

    /// Register an answered outgoing call of `user` under `token`.
    async fn another_outgoing_call(
        app: &TestApp,
        user: &str,
        token: &str,
        call_id: &str,
    ) -> tokio::net::UdpSocket {
        let (pbx, reg) = fake_pbx(&app.handoff).await;
        app.handoff
            .register_active_call(
                token.into(),
                call_id.into(),
                CallOwner::User(user.into()),
                OK_200.replace("out-call-1", call_id),
                pbx.local_addr().unwrap(),
                reg,
                None,
                "v=0\r\n".into(),
                "sip:gw@127.0.0.1".into(),
            )
            .await;
        pbx
    }

    async fn attended(
        app: &TestApp,
        user: &str,
        token: &str,
        replaces: &str,
    ) -> (StatusCode, String) {
        app.send(post_as(
            user,
            &format!("/v1/calls/{token}/transfer"),
            &serde_json::json!({ "replaces": replaces }),
        ))
        .await
    }

    #[tokio::test]
    async fn attended_transfer_refers_the_call_in_the_path_with_replaces() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("dev-1", "bob", true).await;
        let (pbx_in, in_token) = pending_call_for(&app, "dev-1").await;
        app.handoff
            .accept_call(&in_token, "v=0\r\n".into())
            .await
            .unwrap();
        let (_pbx_out, out_token) = outgoing_call_for(&app, "bob").await;

        // The incoming call's token in the path: the REFER goes on it,
        // replacing the outgoing one.
        let request = {
            let router = app.router.clone();
            let req = post_as(
                "bob",
                &format!("/v1/calls/{in_token}/transfer"),
                &serde_json::json!({ "replaces": out_token }),
            );
            tokio::spawn(async move { router.oneshot(req).await.unwrap().status() })
        };
        let refer = loop {
            let msg = recv_text(&pbx_in).await;
            if msg.starts_with("REFER ") {
                break msg;
            }
            assert!(msg.starts_with("SIP/2.0 200 OK"), "{msg}");
        };
        assert_eq!(h(&refer, "Call-ID"), "in-call-1");
        assert_eq!(
            h(&refer, "Refer-To"),
            "<sip:2000@pbx.example.com?Replaces=out-call-1%3Bto-tag%3Dpbxtag%3Bfrom-tag%3Dgwtag>"
        );
        app.handoff
            .handle_refer_response(&pbx_reply(&refer, "202 Accepted", "", ""))
            .await;
        assert_eq!(request.await.unwrap(), StatusCode::ACCEPTED);

        for token in [&in_token, &out_token] {
            let (_, body) = app
                .call(Method::GET, &format!("/v1/calls/{token}/status"), "bob")
                .await;
            assert_eq!(body, r#"{"status":"active","transfer":"pending"}"#);
        }
    }

    #[tokio::test]
    async fn attended_transfer_of_another_users_call_is_404() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("dev-1", "bob", true).await;
        let (_pbx_in, in_token) = pending_call_for(&app, "dev-1").await;
        app.handoff
            .accept_call(&in_token, "v=0\r\n".into())
            .await
            .unwrap();
        let (_pbx_out, out_token) = outgoing_call_for(&app, "alice").await;

        let (status, _) = attended(&app, "bob", &in_token, &out_token).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = attended(&app, "alice", &out_token, &in_token).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = attended(&app, "bob", &in_token, "no-such-token").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn attended_transfer_between_two_outgoing_calls_refers_the_first() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx1, first) = outgoing_call_for(&app, "bob").await;
        let _pbx2 = another_outgoing_call(&app, "bob", "out-tok-2", "out-call-2").await;

        let request = {
            let router = app.router.clone();
            let req = post_as(
                "bob",
                &format!("/v1/calls/{first}/transfer"),
                &serde_json::json!({ "replaces": "out-tok-2" }),
            );
            tokio::spawn(async move { router.oneshot(req).await.unwrap().status() })
        };
        let refer = recv_text(&pbx1).await;
        assert!(refer.starts_with("REFER "), "{refer}");
        assert_eq!(h(&refer, "Call-ID"), "out-call-1");
        // Tags as the PBX sees the replaced dialog: to-tag is its own.
        assert_eq!(
            h(&refer, "Refer-To"),
            "<sip:2000@pbx.example.com?Replaces=out-call-2%3Bto-tag%3Dpbxtag%3Bfrom-tag%3Dgwtag>"
        );
        app.handoff
            .handle_refer_response(&pbx_reply(&refer, "202 Accepted", "", ""))
            .await;
        assert_eq!(request.await.unwrap(), StatusCode::ACCEPTED);
        for token in [first.as_str(), "out-tok-2"] {
            let (_, body) = app
                .call(Method::GET, &format!("/v1/calls/{token}/status"), "bob")
                .await;
            assert_eq!(body, r#"{"status":"active","transfer":"pending"}"#);
        }
    }

    #[tokio::test]
    async fn attended_transfer_of_a_ringing_call_is_409() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("dev-1", "bob", true).await;
        let (_pbx_in, ringing) = pending_call_for(&app, "dev-1").await;
        let (_pbx_out, out_token) = outgoing_call_for(&app, "bob").await;
        let (status, body) = attended(&app, "bob", &out_token, &ringing).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, r#"{"error":"call_not_established"}"#);
    }

    // ── SDES-SRTP pass-through ──────────────────────────────────────────────
    //
    // The phone offers/answers `RTP/SAVP` with SDES `a=crypto:` keys; the
    // gateway must carry that SDP between the app and the PBX untouched
    // (only the media address/port when it relays RTP), so SRTP runs end to
    // end phone <-> PBX.

    /// The phone's SRTP offer/answer: two suites, key params (lifetime, MKI)
    /// on one, a session param, rtcp-mux.
    const PHONE_SAVP: &str = "v=0\r\n\
o=aria 1700000000 1 IN IP4 198.51.100.7\r\n\
s=Aria\r\n\
c=IN IP4 198.51.100.7\r\n\
t=0 0\r\n\
m=audio 40000 RTP/SAVP 0 8 101\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:4 UNENCRYPTED_SRTCP\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:NzB4d1BINUAvLEw6UzF3WSJ+PSdFcGdUJShpX1Zj\r\n\
a=rtcp-mux\r\n\
a=sendrecv\r\n";

    /// The PBX's SRTP offer/answer.
    const PBX_SAVP: &str = "v=0\r\n\
o=pbx 9 2 IN IP4 203.0.113.9\r\n\
s=PBX\r\n\
c=IN IP4 203.0.113.9\r\n\
t=0 0\r\n\
m=audio 30000 RTP/SAVP 0 101\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj|2^31\r\n\
a=rtcp-mux\r\n";

    fn crypto_lines(sdp: &str) -> Vec<&str> {
        sdp.split("\r\n")
            .filter(|l| l.starts_with("a=crypto:"))
            .collect()
    }

    fn sip_body(msg: &str) -> &str {
        let body = msg.split_once("\r\n\r\n").unwrap().1;
        assert_eq!(h(msg, "Content-Length"), body.len().to_string());
        body
    }

    /// A PBX INVITE to device 1001 carrying `sdp`.
    fn invite_with_sdp(sdp: &str) -> String {
        let head = INVITE.split_once("Content-Length:").unwrap().0;
        format!("{head}Content-Length: {}\r\n\r\n{sdp}", sdp.len())
    }

    async fn post_sdp(
        app: &TestApp,
        user: &str,
        path: &str,
        body: serde_json::Value,
    ) -> tokio::task::JoinHandle<axum::response::Response> {
        let req = post_as(user, path, &body);
        let router = app.router.clone();
        tokio::spawn(async move { router.oneshot(req).await.unwrap() })
    }

    #[tokio::test]
    async fn savp_offer_from_the_pbx_and_the_apps_answer_pass_unchanged() {
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (pbx, reg) = fake_pbx(&app.handoff).await;
        // As the SIP proxy creates incoming calls: no RTP relay.
        let token = app
            .handoff
            .create_pending_call(
                "bob-dev".into(),
                "in-call-1".into(),
                invite_with_sdp(PBX_SAVP),
                pbx.local_addr().unwrap(),
                reg,
                None,
                String::new(),
                0,
                0,
            )
            .await;

        // The offer the phone fetches is the PBX's SDP, byte for byte.
        let (status, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}"), "bob")
            .await;
        assert_eq!(status, StatusCode::OK);
        let offer: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(offer["sdp_offer"], PBX_SAVP);

        // The phone's SRTP answer goes into the 200 OK, byte for byte.
        let http = post_sdp(
            &app,
            "bob",
            &format!("/v1/calls/{token}/accept"),
            serde_json::json!({ "sdp_answer": PHONE_SAVP }),
        )
        .await;
        let ok = recv_text(&pbx).await;
        assert!(ok.starts_with("SIP/2.0 200 OK\r\n"), "{ok}");
        assert_eq!(h(&ok, "Content-Type"), "application/sdp");
        assert_eq!(sip_body(&ok), PHONE_SAVP);
        assert_eq!(http.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn relayed_savp_sdp_only_changes_the_media_address() {
        use crate::sip::rtp_relay::RtpRelay;
        let app = test_app(Some(ISSUER_KEY)).await;
        app.add_device("bob-dev", "bob", true).await;
        let (pbx, reg) = fake_pbx(&app.handoff).await;
        let (relay, phone_port, pbx_port) = RtpRelay::allocate().await.unwrap();
        let token = app
            .handoff
            .create_pending_call(
                "bob-dev".into(),
                "in-call-1".into(),
                invite_with_sdp(PBX_SAVP),
                pbx.local_addr().unwrap(),
                reg,
                Some(Arc::new(relay)),
                "192.0.2.10".into(),
                phone_port,
                pbx_port,
            )
            .await;
        let readdress = |sdp: &str, from_ip: &str, from_port: u16, port: u16| {
            sdp.replace(&format!("IN IP4 {from_ip}\r\n"), "IN IP4 192.0.2.10\r\n")
                .replace(
                    &format!("m=audio {from_port} "),
                    &format!("m=audio {port} "),
                )
        };

        let (_, body) = app
            .call(Method::GET, &format!("/v1/calls/{token}"), "bob")
            .await;
        let offer: serde_json::Value = serde_json::from_str(&body).unwrap();
        let offer = offer["sdp_offer"].as_str().unwrap();
        assert_eq!(offer, readdress(PBX_SAVP, "203.0.113.9", 30000, phone_port));
        assert!(offer.contains(&format!("m=audio {phone_port} RTP/SAVP 0 101\r\n")));
        assert_eq!(crypto_lines(offer), crypto_lines(PBX_SAVP));

        let http = post_sdp(
            &app,
            "bob",
            &format!("/v1/calls/{token}/accept"),
            serde_json::json!({ "sdp_answer": PHONE_SAVP }),
        )
        .await;
        let ok = recv_text(&pbx).await;
        let answer = sip_body(&ok);
        assert_eq!(
            answer,
            readdress(PHONE_SAVP, "198.51.100.7", 40000, pbx_port)
        );
        assert!(answer.contains(&format!("m=audio {pbx_port} RTP/SAVP 0 8 101\r\n")));
        assert_eq!(crypto_lines(answer), crypto_lines(PHONE_SAVP));
        assert_eq!(crypto_lines(answer).len(), 2);
        assert_eq!(http.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn savp_outgoing_offer_and_the_pbx_answer_pass_unchanged() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, gw, invite, http) =
            place_call(&app, serde_json::json!({ "sdp_offer": PHONE_SAVP })).await;
        assert_eq!(h(&invite, "Content-Type"), "application/sdp");
        assert_eq!(sip_body(&invite), PHONE_SAVP);

        pbx.send_to(
            pbx_reply(
                &invite,
                "200 OK",
                "Content-Type: application/sdp\r\n",
                PBX_SAVP,
            )
            .as_bytes(),
            gw,
        )
        .await
        .unwrap();
        let (status, body) = http_result(http).await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["sdp_answer"], PBX_SAVP);
        let (ack, _) = recv_from(&pbx).await;
        assert!(ack.starts_with("ACK "), "{ack}");
    }

    #[tokio::test]
    async fn savp_refused_with_488_reports_media_not_acceptable() {
        for (sip, want) in [
            (
                "488 Not Acceptable Here",
                r#"{"error":"media_not_acceptable","sip_status":488}"#,
            ),
            (
                "606 Not Acceptable",
                r#"{"error":"media_not_acceptable","sip_status":606}"#,
            ),
            (
                "403 Forbidden",
                r#"{"error":"call_failed","sip_status":403}"#,
            ),
        ] {
            let app = test_app(Some(ISSUER_KEY)).await;
            let (pbx, gw, invite, http) =
                place_call(&app, serde_json::json!({ "sdp_offer": PHONE_SAVP })).await;
            pbx.send_to(pbx_reply(&invite, sip, "", "").as_bytes(), gw)
                .await
                .unwrap();
            let (ack, _) = recv_from(&pbx).await;
            assert!(ack.starts_with("ACK "), "{ack}");
            let (status, body) = http_result(http).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{sip}");
            assert_eq!(body, want, "{sip}");
        }
    }

    /// Send `sdp` as a media update of `token`, answer its re-INVITE with
    /// `status`/`answer`, and return the INVITE and the HTTP result.
    async fn media_update_answered(
        app: &TestApp,
        pbx: &tokio::net::UdpSocket,
        token: &str,
        sdp: &str,
        status: &str,
        answer: &str,
    ) -> (String, StatusCode, String) {
        let http = post_sdp(
            app,
            "alice",
            &format!("/v1/calls/{token}/media"),
            serde_json::json!({ "sdp": sdp }),
        )
        .await;
        let invite = recv_text(pbx).await;
        assert!(invite.starts_with("INVITE "), "{invite}");
        let extra = if answer.is_empty() {
            ""
        } else {
            "Content-Type: application/sdp\r\n"
        };
        app.handoff
            .handle_refer_response(&pbx_reply(&invite, status, extra, answer))
            .await;
        let (code, body) = http_result(http).await;
        let _ack = recv_text(pbx).await;
        (invite, code, body)
    }

    #[tokio::test]
    async fn savp_media_update_offer_and_answer_pass_unchanged() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, token) = outgoing_call_for(&app, "alice").await;
        let (invite, status, body) =
            media_update_answered(&app, &pbx, &token, PHONE_SAVP, "200 OK", PBX_SAVP).await;
        // The call's SDP had no o= line, so the phone's is kept: the offer
        // is the phone's SDP byte for byte.
        assert_eq!(sip_body(&invite), PHONE_SAVP);
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["sdp_answer"], PBX_SAVP);

        // A second update keeps the dialog's origin (version bumped) and
        // changes nothing else, crypto lines included.
        let moved = PHONE_SAVP
            .replace("IN IP4 198.51.100.7", "IN IP4 192.0.2.44")
            .replace("m=audio 40000 ", "m=audio 41000 ");
        let (invite, status, _) =
            media_update_answered(&app, &pbx, &token, &moved, "200 OK", PBX_SAVP).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            sip_body(&invite),
            moved.replace(
                "o=aria 1700000000 1 IN IP4 192.0.2.44",
                "o=aria 1700000000 2 IN IP4 198.51.100.7"
            )
        );
        assert_eq!(crypto_lines(sip_body(&invite)), crypto_lines(PHONE_SAVP));
    }

    #[tokio::test]
    async fn media_update_refused_with_488_reports_media_not_acceptable() {
        let app = test_app(Some(ISSUER_KEY)).await;
        let (pbx, token) = outgoing_call_for(&app, "alice").await;
        let (_, status, body) = media_update_answered(
            &app,
            &pbx,
            &token,
            PHONE_SAVP,
            "488 Not Acceptable Here",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(body, r#"{"error":"media_not_acceptable","sip_status":488}"#);

        // The call is still up; another refusal carries its own status.
        let (_, status, body) =
            media_update_answered(&app, &pbx, &token, PHONE_SAVP, "403 Forbidden", "").await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            body,
            r#"{"error":"media_update_rejected","sip_status":403}"#
        );
    }
}
