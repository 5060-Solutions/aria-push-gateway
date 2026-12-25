//! When a device leaves the gateway, so that one phone stays one device at the
//! PBX.
//!
//! A phone registers on one instance at a time and does not tell the one it
//! could not reach that it left. So the instance it moves to tells its peers
//! ([`Lifecycle::announce`]), and each of them retires its own copy
//! ([`Lifecycle::apply_notice`]) unless the phone has been back since. A push
//! token the provider says is gone for good removes its device too. Neither
//! ever removes a device that has a call: that waits until the call is over.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, Notify, OwnedMutexGuard, Semaphore};
use tokio::task::{AbortHandle, JoinSet};

use crate::db::{Database, DeviceRecord, PeerNotice, PendingRetirement};
use crate::handoff::HandoffManager;
use crate::peers::{Notice, Peer, WireNotice};
use crate::push::{DeadToken, PushManager};
use crate::sip::SipProxyManager;

/// A notice not delivered for this long is given up.
const NOTICE_LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// Longest wait between two attempts to deliver a notice.
const MAX_BACKOFF_SECS: i64 = 300;
/// How often each Android push token is checked.
const TOKEN_CHECK_PERIOD: Duration = Duration::from_secs(24 * 3600);
/// How often the checks that have come due are run.
const TOKEN_CHECK_TICK: Duration = Duration::from_secs(300);
/// Token checks in flight at once.
const TOKEN_CHECKS_AT_ONCE: usize = 4;

pub struct Timing {
    /// A device heard from this shortly before the time a notice speaks of,
    /// or later, is kept. It covers the notice's time in transit.
    pub margin: Duration,
    /// How often queued notices and waiting removals are looked at.
    pub tick: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            margin: crate::peers::REQUEST_TIMEOUT,
            tick: Duration::from_secs(1),
        }
    }
}

pub struct Lifecycle {
    pub db: Database,
    pub sip_proxy: Arc<SipProxyManager>,
    pub push_manager: Arc<PushManager>,
    pub handoff: Arc<HandoffManager>,
    peers: Vec<Peer>,
    jwt_secret: String,
    timing: Timing,
    /// One lock per user: registrations, heartbeats, sign-outs and removals
    /// of a user's devices happen one at a time.
    users: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// A notice was queued.
    queued: Notify,
    dead_tokens: Mutex<Option<mpsc::UnboundedReceiver<DeadToken>>>,
    tasks: Mutex<Vec<AbortHandle>>,
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Lifecycle {
    pub fn new(
        db: Database,
        sip_proxy: Arc<SipProxyManager>,
        push_manager: Arc<PushManager>,
        handoff: Arc<HandoffManager>,
        peers: Vec<Peer>,
        jwt_secret: String,
        timing: Timing,
    ) -> Arc<Self> {
        let (dead_tx, dead_rx) = mpsc::unbounded_channel();
        push_manager.report_dead_tokens_to(dead_tx);
        Arc::new(Self {
            db,
            sip_proxy,
            push_manager,
            handoff,
            peers,
            jwt_secret,
            timing,
            users: Mutex::default(),
            queued: Notify::new(),
            dead_tokens: Mutex::new(Some(dead_rx)),
            tasks: Mutex::default(),
        })
    }

    /// Start delivering notices, finishing waiting removals and checking
    /// tokens. Called once, after the saved calls are back.
    pub fn spawn(self: &Arc<Self>) {
        let mut tasks = Vec::new();

        let this = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            loop {
                this.deliver_notices().await;
                tokio::select! {
                    () = this.queued.notified() => {}
                    () = tokio::time::sleep(this.timing.tick) => {}
                }
            }
        }));

        let dead_tokens = locked(&self.dead_tokens).take();
        let this = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let Some(mut dead_tokens) = dead_tokens else {
                return;
            };
            let mut tick = tokio::time::interval(this.timing.tick);
            loop {
                tokio::select! {
                    Some(dead) = dead_tokens.recv() => this.token_is_dead(&dead).await,
                    _ = tick.tick() => this.finish_retirements().await,
                }
            }
        }));

        let this = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            loop {
                this.check_tokens().await;
                tokio::time::sleep(TOKEN_CHECK_TICK).await;
            }
        }));

        locked(&self.tasks).extend(tasks.iter().map(tokio::task::JoinHandle::abort_handle));
    }

    /// Stop the background tasks (tests: a gateway that is gone).
    #[cfg(test)]
    pub fn stop(&self) {
        for task in locked(&self.tasks).drain(..) {
            task.abort();
        }
    }

    /// Hold while changing `user_id`'s devices.
    pub async fn lock_user(&self, user_id: &str) -> OwnedMutexGuard<()> {
        let lock = {
            let mut users = locked(&self.users);
            users.retain(|_, lock| Arc::strong_count(lock) > 1);
            Arc::clone(users.entry(user_id.to_string()).or_default())
        };
        lock.lock_owned().await
    }

    /// End a device now: its SIP registration, its push entry and its row.
    pub async fn retire(&self, device_id: &str, reason: &str) -> anyhow::Result<()> {
        if let Err(e) = self.sip_proxy.unregister_device(device_id).await {
            tracing::warn!(device_id = %device_id, "Failed to unregister: {e}");
        }
        self.push_manager.unregister_device(device_id).await;
        self.db.deactivate_device(device_id).await?;
        tracing::info!(device_id = %device_id, reason, "Device removed");
        Ok(())
    }

    /// Whether a waiting removal still applies to the device as it is now.
    async fn still_applies(
        &self,
        device: &DeviceRecord,
        pending: &PendingRetirement,
    ) -> anyhow::Result<bool> {
        if let Some(token) = &pending.dead_token {
            return Ok(device.push_token == *token);
        }
        let Some(effective) = pending.effective_ms else {
            return Ok(false);
        };
        // Unknown means keep.
        Ok(self
            .db
            .last_contact_ms(&device.id)
            .await?
            .is_some_and(|contact| contact.saturating_add(millis(self.timing.margin)) < effective))
    }

    /// Remove `pending`'s device if it still applies and has no call;
    /// otherwise keep the removal for later, or drop it. The user's lock is
    /// held by the caller.
    async fn retire_when_idle(&self, pending: PendingRetirement) -> anyhow::Result<()> {
        let device = self.db.get_device(&pending.device_id).await?;
        let Some(device) = device.filter(|d| d.active) else {
            return self.db.drop_retirement(&pending).await;
        };
        if !self.still_applies(&device, &pending).await? {
            tracing::debug!(device_id = %device.id, "Device is in use again; kept");
            return self.db.drop_retirement(&pending).await;
        }
        if self.handoff.has_call(&device).await {
            return self.db.defer_retirement(&pending).await;
        }
        let reason = if pending.dead_token.is_some() {
            "push token is no longer registered"
        } else {
            "phone moved to another gateway or signed out"
        };
        self.retire(&device.id, reason).await?;
        self.db.drop_retirement(&pending).await
    }

    async fn finish_retirements(&self) {
        let pending = match self.db.pending_retirements().await {
            Ok(pending) => pending,
            Err(e) => {
                tracing::error!("Failed to read waiting removals: {e}");
                return;
            }
        };
        for pending in pending {
            let result = async {
                let user = self
                    .db
                    .get_device(&pending.device_id)
                    .await?
                    .map(|d| d.user_id);
                let _guard = match &user {
                    Some(user) => Some(self.lock_user(user).await),
                    None => None,
                };
                self.retire_when_idle(pending.clone()).await
            };
            if let Err(e) = result.await {
                tracing::error!(device_id = %pending.device_id, "Failed to remove a device: {e}");
            }
        }
    }

    async fn token_is_dead(&self, dead: &DeadToken) {
        let result = async {
            let Some(device) = self.db.get_device(&dead.device_id).await? else {
                return Ok(());
            };
            let _guard = self.lock_user(&device.user_id).await;
            self.retire_when_idle(PendingRetirement {
                device_id: dead.device_id.clone(),
                effective_ms: None,
                dead_token: Some(dead.token.clone()),
            })
            .await
        };
        let result: anyhow::Result<()> = result.await;
        if let Err(e) = result {
            tracing::error!(device_id = %dead.device_id, "Failed to remove a device: {e}");
        }
    }

    /// Queue, for every peer, what happened to `user_id`'s phone here at
    /// `effective_ms`. Delivery is in the background.
    pub async fn announce(&self, user_id: &str, notice: &Notice, effective_ms: i64) {
        let body = match serde_json::to_string(notice) {
            Ok(body) => body,
            Err(e) => {
                tracing::error!(user = %user_id, "Failed to encode a peer notice: {e}");
                return;
            }
        };
        for peer in &self.peers {
            if let Err(e) = self
                .db
                .queue_peer_notice(
                    &peer.url,
                    user_id,
                    &notice.device_key(),
                    &body,
                    effective_ms,
                )
                .await
            {
                tracing::error!(user = %user_id, peer = %peer.url, "Failed to queue a peer notice: {e}");
            }
        }
        self.queued.notify_one();
    }

    /// A peer says `user_id`'s phone registered or signed out there: retire
    /// the copies this instance's own rules would replace, unless the phone
    /// has been here since. Nothing is passed on.
    pub async fn apply_notice(&self, user_id: &str, wire: WireNotice) -> anyhow::Result<()> {
        // Fixed on arrival: waiting for the lock must not make it younger.
        let effective = now_ms().saturating_sub(i64::try_from(wire.age_ms).unwrap_or(i64::MAX));
        let notice = wire.notice;
        let _guard = self.lock_user(user_id).await;
        // What we still had to tell the peers is older than what one of them
        // knows.
        self.db
            .cancel_peer_notices(user_id, &notice.device_key(), effective)
            .await?;

        let token = Some(notice.push_token.as_str()).filter(|t| !t.is_empty());
        let mut ids = match &notice.sip_username {
            Some(sip_username) => {
                let mut ids = self
                    .db
                    .user_devices_for_sip_user(
                        user_id,
                        sip_username,
                        matches!(notice.platform.as_str(), "watchos" | "wearos"),
                        notice.bundle_id.as_deref(),
                        &self.push_manager.app_ids(),
                    )
                    .await?;
                ids.extend(
                    self.db
                        .user_devices_for_token(user_id, &notice.push_token)
                        .await?,
                );
                ids
            }
            None => {
                self.db
                    .active_devices_matching(user_id, &notice.platform, token)
                    .await?
            }
        };
        ids.sort();
        ids.dedup();
        for device_id in ids {
            self.retire_when_idle(PendingRetirement {
                device_id,
                effective_ms: Some(effective),
                dead_token: None,
            })
            .await?;
        }
        Ok(())
    }

    /// Try every notice that is due.
    async fn deliver_notices(&self) {
        let now = now_ms();
        let due = match self.db.due_peer_notices(now).await {
            Ok(due) => due,
            Err(e) => {
                tracing::error!("Failed to read queued peer notices: {e}");
                return;
            }
        };
        let mut deliveries = JoinSet::new();
        for row in due {
            let peer = self.peers.iter().find(|p| p.url == row.peer).cloned();
            let secret = self.jwt_secret.clone();
            let db = self.db.clone();
            deliveries.spawn(async move { deliver(db, peer, &secret, row).await });
        }
        while deliveries.join_next().await.is_some() {}
    }

    /// Ask FCM, without delivering anything, about each Android token whose
    /// daily check is due. A dead one is reported like a refused push.
    pub async fn check_tokens(&self) {
        let now = now_ms();
        let period = millis(TOKEN_CHECK_PERIOD);
        let due = async {
            self.db.schedule_token_checks(now, period).await?;
            let due = self.db.devices_due_for_token_check(now).await?;
            for device in &due {
                self.db
                    .set_token_check_due(&device.id, now.saturating_add(period))
                    .await?;
            }
            anyhow::Ok(due)
        };
        let due = match due.await {
            Ok(due) => due,
            Err(e) => {
                tracing::error!("Failed to schedule push token checks: {e}");
                return;
            }
        };
        let permits = Arc::new(Semaphore::new(TOKEN_CHECKS_AT_ONCE));
        let mut checks = JoinSet::new();
        for device in due {
            let push = Arc::clone(&self.push_manager);
            let permits = Arc::clone(&permits);
            checks.spawn(async move {
                // Never closed.
                let _permit = permits.acquire().await;
                if let Err(e) = push.validate_token(&device).await {
                    tracing::debug!(device_id = %device.id, "Push token check failed: {e}");
                }
            });
        }
        while checks.join_next().await.is_some() {}
    }
}

/// One attempt at `row`; on failure it is put back with a longer wait.
async fn deliver(db: Database, peer: Option<Peer>, jwt_secret: &str, row: PeerNotice) {
    let age = now_ms().saturating_sub(row.created_ms);
    let result = async {
        let Some(peer) = peer else {
            tracing::info!(peer = %row.peer, "Dropping a notice for a peer no longer configured");
            return db.delete_peer_notice(&row.id).await;
        };
        if age > millis(NOTICE_LIFETIME) {
            tracing::warn!(user = %row.user_id, peer = %row.peer, "Giving up on a peer notice");
            return db.delete_peer_notice(&row.id).await;
        }
        let wire = WireNotice {
            age_ms: u64::try_from(now_ms().saturating_sub(row.effective_ms)).unwrap_or(0),
            notice: serde_json::from_str(&row.notice)?,
        };
        match peer.deliver(&row.user_id, jwt_secret, &wire).await {
            Ok(()) => db.delete_peer_notice(&row.id).await,
            Err(e) => {
                let wait = (1_i64 << row.attempts.clamp(0, 30)).min(MAX_BACKOFF_SECS);
                // Once when it starts failing, not on every retry.
                if row.attempts == 0 {
                    tracing::warn!(user = %row.user_id, peer = %row.peer, "Peer not told yet: {e}");
                }
                db.retry_peer_notice(&row.id, now_ms().saturating_add(wait * 1000))
                    .await
            }
        }
    };
    if let Err(e) = result.await {
        tracing::error!(peer = %row.peer, "Failed to handle a peer notice: {e}");
    }
}
