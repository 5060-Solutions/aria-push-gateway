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
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Notify, OwnedMutexGuard, Semaphore};
use tokio::task::{AbortHandle, JoinSet};

use crate::db::{Database, DeviceRecord, PeerNotice, PendingRetirement};
use crate::handoff::HandoffManager;
use crate::peers::{Kind, Notice, Peer, WireNotice};
use crate::push::{DeadToken, PushManager};
use crate::sip::SipProxyManager;

/// A notice not delivered for this long is given up, and an older age than
/// this is not believed.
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
    /// One lock per user: changes to a user's devices happen one at a time.
    /// Held for database work only, never across the network.
    users: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Where the monotonic readings below count from.
    started: Instant,
    /// When each device's phone was last heard from by this process, so that
    /// a step of the clock cannot make a contact look old.
    contacts: Mutex<HashMap<String, i64>>,
    /// The monotonic time of each waiting removal's notice, by device and
    /// its wall clock time.
    noticed: Mutex<HashMap<(String, i64), i64>>,
    /// The monotonic reading for each notice this process queued, by user
    /// and its wall clock time.
    queued_at: Mutex<HashMap<(String, i64), i64>>,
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
            started: Instant::now(),
            contacts: Mutex::default(),
            noticed: Mutex::default(),
            queued_at: Mutex::default(),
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

    /// Forget the contacts seen by this process (tests: a restart).
    #[cfg(test)]
    pub fn forget_contacts(&self) {
        locked(&self.contacts).clear();
    }

    /// Milliseconds since this process started, which no clock change moves.
    fn monotonic_ms(&self) -> i64 {
        millis(self.started.elapsed())
    }

    /// The phone of `device_id` has just registered or sent a heartbeat.
    pub fn seen(&self, device_id: &str) {
        let now = self.monotonic_ms();
        locked(&self.contacts).insert(device_id.to_string(), now);
    }

    /// Whether `device_id`'s phone was heard from after the time `pending`
    /// speaks of, `slack` allowing for that time being read late. Unknown
    /// means it was.
    async fn heard_since(
        &self,
        device_id: &str,
        effective_ms: i64,
        slack: Duration,
    ) -> anyhow::Result<bool> {
        let contact = locked(&self.contacts).get(device_id).copied();
        if let Some(contact) = contact {
            let noticed = locked(&self.noticed)
                .get(&(device_id.to_string(), effective_ms))
                .copied();
            // A notice from before this process is older than anything it
            // has heard.
            return Ok(noticed.is_none_or(|at| contact.saturating_add(millis(slack)) >= at));
        }
        Ok(self
            .db
            .last_contact_ms(device_id)
            .await?
            .is_none_or(|contact| contact.saturating_add(millis(slack)) >= effective_ms))
    }

    /// How late a notice's time may be read when it is judged a second time.
    fn second_slack(&self) -> Duration {
        self.timing.margin / 3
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
        self.sip_proxy.unregister_device(device_id).await;
        self.push_manager.unregister_device(device_id).await;
        self.db.deactivate_device(device_id).await?;
        locked(&self.contacts).remove(device_id);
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
        let slack = if pending.second_look_ms.is_some() {
            self.second_slack()
        } else {
            self.timing.margin
        };
        Ok(!self.heard_since(&device.id, effective, slack).await?)
    }

    async fn drop_pending(&self, pending: &PendingRetirement) -> anyhow::Result<()> {
        if let Some(effective) = pending.effective_ms {
            locked(&self.noticed).remove(&(pending.device_id.clone(), effective));
        }
        self.db.drop_retirement(pending).await
    }

    /// Remove `pending`'s device if it still applies and has no call;
    /// otherwise keep the removal for later, or drop it. The user's lock is
    /// held by the caller.
    async fn retire_when_idle(&self, pending: PendingRetirement) -> anyhow::Result<()> {
        if pending.second_look_ms.is_some_and(|at| now_ms() < at) {
            return self.db.defer_retirement(&pending).await;
        }
        let device = self.db.get_device(&pending.device_id).await?;
        let Some(device) = device.filter(|d| d.active) else {
            return self.drop_pending(&pending).await;
        };
        if !self.still_applies(&device, &pending).await? {
            tracing::debug!(device_id = %device.id, "Device is in use again; kept");
            return self.drop_pending(&pending).await;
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
        self.drop_pending(&pending).await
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
                second_look_ms: None,
            })
            .await
        };
        let result: anyhow::Result<()> = result.await;
        if let Err(e) = result {
            tracing::error!(device_id = %dead.device_id, "Failed to remove a device: {e}");
        }
    }

    /// Queue, for every peer, what happened to `user_id`'s phone here at
    /// `effective_ms`. Delivery is in the background. A "moved here" notice
    /// names the device it is about.
    pub async fn announce(
        &self,
        user_id: &str,
        notice: &Notice,
        effective_ms: i64,
        device_id: Option<&str>,
    ) {
        {
            let now = self.monotonic_ms();
            let mut queued = locked(&self.queued_at);
            queued.retain(|_, at| now.saturating_sub(*at) <= millis(NOTICE_LIFETIME));
            let age = now_ms().saturating_sub(effective_ms).max(0);
            queued.insert((user_id.to_string(), effective_ms), now.saturating_sub(age));
        }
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
                    &notice.key(notice.kind),
                    &body,
                    effective_ms,
                    device_id,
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
        let (arrived, arrived_monotonic) = (now_ms(), self.monotonic_ms());
        let Some(age) = i64::try_from(wire.age_ms)
            .ok()
            .filter(|age| *age <= millis(NOTICE_LIFETIME))
        else {
            tracing::warn!(user = %user_id, "Ignoring a peer notice of implausible age");
            return Ok(());
        };
        let effective = arrived.saturating_sub(age);
        let notice = wire.notice;
        let _guard = self.lock_user(user_id).await;
        // What we still had to tell the peers about this phone being here is
        // older than what one of them knows.
        self.db
            .cancel_peer_notices(user_id, &notice.key(Kind::Moved), effective)
            .await?;

        for device_id in self.replaced_by(user_id, &notice).await? {
            locked(&self.noticed).insert(
                (device_id.clone(), effective),
                arrived_monotonic.saturating_sub(age),
            );
            let mut pending = PendingRetirement {
                device_id,
                effective_ms: Some(effective),
                dead_token: None,
                second_look_ms: None,
            };
            if self
                .heard_since(&pending.device_id, effective, self.timing.margin)
                .await?
            {
                // Within the margin the order is unsure: look once more when
                // it has passed, and act if nothing was heard since.
                if self
                    .heard_since(&pending.device_id, effective, self.second_slack())
                    .await?
                {
                    self.drop_pending(&pending).await?;
                    continue;
                }
                pending.second_look_ms = Some(now_ms().saturating_add(millis(self.timing.margin)));
            }
            self.retire_when_idle(pending).await?;
        }
        Ok(())
    }

    /// `user_id`'s devices here that `notice` speaks of.
    async fn replaced_by(&self, user_id: &str, notice: &Notice) -> anyhow::Result<Vec<String>> {
        let token = Some(notice.push_token.as_str()).filter(|t| !t.is_empty());
        let mut ids = match notice.kind {
            // A removal names a push token; only a watch without one is named
            // by its platform.
            Kind::Removed => match token {
                Some(token) => self.db.user_devices_for_token(user_id, token).await?,
                None => {
                    self.db
                        .active_devices_matching(user_id, &notice.platform, None)
                        .await?
                }
            },
            Kind::Moved => {
                let mut ids = self
                    .db
                    .user_devices_for_token(user_id, &notice.push_token)
                    .await?;
                let apps = self.push_manager.app_ids();
                let app = Some(notice.app.as_str()).filter(|a| !a.is_empty());
                // By SIP user only within the sender's app class, and only if
                // the device's bundle falls in that class by the rule here:
                // an app one of the two does not list has no class to share.
                let here = Some(notice.bundle_id.as_str()).filter(|b| apps.iter().any(|a| a == b));
                let known = app == here;
                if let Some(sip_username) = notice.sip_username.as_deref().filter(|_| known) {
                    ids.extend(
                        self.db
                            .user_devices_for_sip_user(
                                user_id,
                                sip_username,
                                matches!(notice.platform.as_str(), "watchos" | "wearos"),
                                app,
                                &apps,
                            )
                            .await?,
                    );
                }
                ids
            }
        };
        ids.sort();
        ids.dedup();
        Ok(ids)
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
            // How long this process has had the notice says how old it is at
            // least, should the clock have gone back since.
            let held = locked(&self.queued_at)
                .get(&(row.user_id.clone(), row.effective_ms))
                .map(|at| self.monotonic_ms().saturating_sub(*at));
            deliveries.spawn(async move { deliver(db, peer, &secret, row, held).await });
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

/// Whether this instance still holds the device a "moved here" notice is
/// about. A removal is about none.
async fn still_holds(db: &Database, row: &PeerNotice, notice: &Notice) -> anyhow::Result<bool> {
    let Some(device_id) = &row.device_id else {
        return Ok(notice.kind == Kind::Removed);
    };
    Ok(db
        .get_device(device_id)
        .await?
        .is_some_and(|d| d.active && d.user_id == row.user_id && d.push_token == notice.push_token))
}

/// One attempt at `row`; on failure it is put back with a longer wait.
async fn deliver(
    db: Database,
    peer: Option<Peer>,
    jwt_secret: &str,
    row: PeerNotice,
    held: Option<i64>,
) {
    let result = async {
        let Some(peer) = peer else {
            tracing::info!(peer = %row.peer, "Dropping a notice for a peer no longer configured");
            return db.delete_peer_notice(&row.id).await;
        };
        // A negative age (the clock went back) says nothing about when.
        let age = now_ms().saturating_sub(row.effective_ms);
        let Some(age_ms) = u64::try_from(age)
            .ok()
            .map(|wall| wall.max(held.and_then(|h| u64::try_from(h).ok()).unwrap_or(0)))
            .filter(|_| age <= millis(NOTICE_LIFETIME))
        else {
            tracing::warn!(user = %row.user_id, peer = %row.peer, "Giving up on a peer notice");
            return db.delete_peer_notice(&row.id).await;
        };
        let notice: Notice = serde_json::from_str(&row.notice)?;
        if !still_holds(&db, &row, &notice).await? {
            tracing::debug!(user = %row.user_id, peer = %row.peer, "Notice no longer true; dropped");
            return db.delete_peer_notice(&row.id).await;
        }
        let wire = WireNotice { age_ms, notice };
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
