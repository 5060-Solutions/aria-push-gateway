//! Putting the gateway back together after a restart: its device
//! registrations, and the calls that were up when it stopped.
//!
//! Media goes directly between the app and the PBX, so a call outlives the
//! gateway; only the SIP dialog has to be picked up again. The PBX sends that
//! dialog's requests to the address we gave it, so each saved UDP port is
//! bound again before anything else can take it. A device's registration gets
//! its incoming call's socket, so its Contact does not change either; any
//! other call gets a socket and receive loop of its own.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::RwLock;

use super::{trustable, CallRegistration, ProxyRegistration, SipAccountConfig, SipProxyManager};
use crate::call_store::{SavedCall, SavedEnded, ENDED_RETENTION_SECS};
use crate::db::{Database, DeviceRecord};
use crate::handoff::{CallOwner, HandoffManager};
use crate::push::PushManager;
use crate::sip::message;
use crate::sip::resolver::RegistrarTarget;
use crate::sip::transport::{tls_server_name, SipSocket, Transport};
use crate::sip::trust::SourcePolicy;

/// A call saved longer ago than this is not brought back.
const MAX_CALL_AGE_HOURS: i64 = 24;

/// A saved call and the account it belongs to.
struct Restorable {
    call: SavedCall,
    account: SipAccountConfig,
}

/// The UDP socket a device's registration takes over, with the calls on it.
pub(super) struct Restoring {
    pub(super) socket: Arc<SipSocket>,
    calls: Vec<Restorable>,
}

/// A call that is active again and still to be checked against the PBX.
pub(super) struct Installed {
    call_id: String,
    relayed: bool,
    /// Its device's registration, which the first check waits for.
    device_id: Option<String>,
}

/// What [`SipProxyManager::start_registration`] does differently at startup:
/// it takes over saved calls, and connects and registers in the background.
pub(super) struct DeviceRestore {
    pub(super) restoring: Option<Restoring>,
    pub(super) installed: Vec<Installed>,
    /// The registrar, resolved for all devices at once.
    pub(super) target: Option<anyhow::Result<RegistrarTarget>>,
}

/// How long a restored call's first check waits for its device to register.
const REGISTRATION_WAIT: Duration = Duration::from_secs(5);

/// Registrars resolved, by registrar, port and transport.
type Targets = HashMap<(String, u16, String), Result<RegistrarTarget, String>>;

/// The sockets for the saved UDP ports, by saved port.
type Sockets = HashMap<u16, Arc<SipSocket>>;

impl Restoring {
    /// Make the calls active on `reg`, before its receive loop starts.
    pub(super) async fn install(
        self,
        handoff: &HandoffManager,
        reg: &Arc<RwLock<ProxyRegistration>>,
        installed: &mut Vec<Installed>,
    ) {
        let device_id = reg.read().await.device_id.clone();
        for Restorable { call, .. } in self.calls {
            installed.push(Installed {
                call_id: call.call_id.clone(),
                relayed: call.relayed,
                device_id: Some(device_id.clone()),
            });
            handoff.restore_call(call, reg.clone(), None).await;
        }
    }
}

impl SipProxyManager {
    /// Register `devices` and bring back the calls saved in `db`. Returns
    /// once every call is active again, without waiting for the PBX:
    /// connections, REGISTERs and the checks of the calls go on in the
    /// background.
    pub async fn restore(
        &self,
        db: &Database,
        devices: Vec<DeviceRecord>,
        push_manager: Arc<PushManager>,
        handoff: Arc<HandoffManager>,
    ) {
        restore_ended(db, &handoff).await;
        let (mut calls, owed) = load_calls(db).await;
        // Reserved before any registration binds a port of its own.
        let sockets = reserve_sockets(&calls).await;
        let accounts = owed.iter().filter_map(|(_, account)| account.clone());
        let targets = self.resolve_all(&devices, &calls, accounts).await;
        let mut installed = Vec::new();
        self.send_owed(owed, &targets, &handoff).await;

        for device in devices {
            // Register push token so incoming calls can send notifications
            push_manager.register_device(device.clone()).await;

            let config = device.sip_config();
            let mut restore = DeviceRestore {
                restoring: claim(&device.id, &mut calls, &sockets),
                installed: Vec::new(),
                target: target_of(&targets, &config),
            };
            let registered = self
                .start_registration(
                    device.id.clone(),
                    config,
                    push_manager.clone(),
                    handoff.clone(),
                    Some(&mut restore),
                )
                .await;
            if let Err(e) = registered {
                tracing::warn!("Failed to restore registration for {}: {}", device.id, e);
            }
            installed.append(&mut restore.installed);
            // Not taken over by the registration: restored on their own.
            if let Some(left) = restore.restoring {
                calls.extend(left.calls);
            }
        }

        self.restore_alone(calls, &sockets, &targets, &handoff, &mut installed)
            .await;

        tracing::info!("Restored {} active calls", installed.len());
        for call in installed {
            let registration = match &call.device_id {
                Some(id) => self.registrations.read().await.get(id).cloned(),
                None => None,
            };
            let handoff = handoff.clone();
            tokio::spawn(async move {
                if let Some(registration) = registration {
                    registered(&registration).await;
                }
                handoff.check_restored(call.call_id, call.relayed).await;
            });
        }
    }

    /// Resolve every registrar the devices and calls need, all at once, so a
    /// slow lookup holds startup back once and not once per device.
    async fn resolve_all(
        &self,
        devices: &[DeviceRecord],
        calls: &[Restorable],
        others: impl Iterator<Item = SipAccountConfig>,
    ) -> Targets {
        let mut lookups = tokio::task::JoinSet::new();
        let mut asked = std::collections::HashSet::new();
        let accounts = devices
            .iter()
            .map(DeviceRecord::sip_config)
            .chain(calls.iter().map(|r| r.account.clone()))
            .chain(others);
        for account in accounts {
            let key = target_key(&account);
            if !asked.insert(key.clone()) {
                continue;
            }
            let resolver = self.resolver.clone();
            lookups.spawn(async move {
                let wanted = super::super::resolver::Wanted::parse(&key.2);
                let target = resolver
                    .resolve_registrar(&key.0, key.1, wanted)
                    .await
                    .map_err(|e| e.to_string());
                (key, target)
            });
        }
        lookups.join_all().await.into_iter().collect()
    }

    /// Send the BYEs still owed for calls that are over. Such a call is never
    /// made active again.
    async fn send_owed(&self, owed: Vec<Owed>, targets: &Targets, handoff: &Arc<HandoffManager>) {
        for (call, account) in owed {
            let Some(cseq) = call.owed_bye else {
                continue;
            };
            let name = match &account {
                Some(account) => self.call_peers(account, call.pbx_addr, targets).1,
                None => tls_server_name(&call.sip_domain, &call.sip_domain),
            };
            let Some(transport) = Transport::parse(&call.transport) else {
                tracing::warn!(call_id = %call.call_id, "Saved call has an unknown transport");
                continue;
            };
            let socket = match self.new_socket(transport).await {
                Ok(socket) => socket,
                Err(e) => {
                    tracing::error!(call_id = %call.call_id, "No socket for an owed BYE: {e}");
                    continue;
                }
            };
            let mut local_addr = call.local_addr;
            if let Some(flow) = socket.flow() {
                flow.set_home(call.pbx_addr, name.clone());
            } else if let Ok(port) = socket.local_addr().map(|a| a.port()) {
                if let Some(ip) = Self::local_ip_towards(call.pbx_addr).await {
                    local_addr = SocketAddr::new(ip, port);
                }
            }
            let handoff = handoff.clone();
            tokio::spawn(async move {
                let reader = handoff.read_responses(socket.clone());
                handoff
                    .deliver_bye(call, cseq, socket, local_addr, name)
                    .await;
                reader.abort();
            });
        }
    }

    /// Restore calls that no registration's socket carries, with one receive
    /// loop per socket.
    async fn restore_alone(
        &self,
        calls: Vec<Restorable>,
        sockets: &Sockets,
        targets: &Targets,
        handoff: &Arc<HandoffManager>,
        installed: &mut Vec<Installed>,
    ) {
        struct Served {
            socket: Arc<SipSocket>,
            sources: SourcePolicy,
            ips: Vec<std::net::IpAddr>,
            ended: Vec<tokio::sync::oneshot::Receiver<()>>,
            call_id: String,
        }
        let mut served: Vec<Served> = Vec::new();

        for Restorable { call, account } in calls {
            let (ips, host) = self.call_peers(&account, call.pbx_addr, targets);
            let udp = call.transport == Transport::Udp.param();
            let (socket, local_addr) = if udp {
                let Some(socket) = sockets.get(&call.local_addr.port()) else {
                    tracing::error!(call_id = %call.call_id, "No socket for a saved call");
                    continue;
                };
                let Ok(port) = socket.local_addr().map(|a| a.port()) else {
                    continue;
                };
                let ip = Self::local_ip_towards(call.pbx_addr)
                    .await
                    .unwrap_or_else(|| call.local_addr.ip());
                (socket.clone(), SocketAddr::new(ip, port))
            } else {
                // The old connection ended with the old process. Each call
                // gets one of its own to its node: the registration's may be
                // to another, and moves when the registrar does.
                let Some(transport) = Transport::parse(&call.transport) else {
                    tracing::warn!(call_id = %call.call_id, "Saved call has an unknown transport");
                    continue;
                };
                let socket = match self.new_socket(transport).await {
                    Ok(socket) => socket,
                    Err(e) => {
                        tracing::error!(call_id = %call.call_id, "No socket for a saved call: {e}");
                        continue;
                    }
                };
                if let Some(flow) = socket.flow() {
                    flow.set_home(call.pbx_addr, host.clone());
                }
                // Replaced once the flow connects.
                (socket, call.local_addr)
            };

            let owner_device = match &call.owner {
                CallOwner::Device(id) => Some(id.clone()),
                CallOwner::User(_) => None,
            };
            let device_id = match &call.owner {
                CallOwner::Device(id) => id.clone(),
                CallOwner::User(_) => {
                    format!("outgoing-{}", call.token.get(..8).unwrap_or("call"))
                }
            };
            let reg = Arc::new(RwLock::new(ProxyRegistration::for_call(CallRegistration {
                device_id,
                config: account,
                registrar_host: host,
                socket: socket.clone(),
                server_addr: call.pbx_addr,
                local_addr,
                peers: SourcePolicy::new(ips.clone(), self.trusted.clone()),
                call_id: call.call_id.clone(),
                from_tag: message::header_param(&call.dialog.local, "tag").unwrap_or_default(),
                handoff: handoff.clone(),
            })));
            installed.push(Installed {
                call_id: call.call_id.clone(),
                relayed: call.relayed,
                device_id: owner_device.clone(),
            });
            let call_id = call.call_id.clone();
            let follows = owner_device.filter(|_| !udp);
            let ended = handoff.restore_call(call, reg, follows).await;

            let index = served.iter().position(|s| Arc::ptr_eq(&s.socket, &socket));
            match index.and_then(|i| served.get_mut(i)) {
                Some(entry) => {
                    entry.ips.extend(ips);
                    entry.sources = SourcePolicy::new(entry.ips.clone(), self.trusted.clone());
                    entry.ended.push(ended);
                }
                None => served.push(Served {
                    socket,
                    sources: SourcePolicy::new(ips.clone(), self.trusted.clone()),
                    ips,
                    ended: vec![ended],
                    call_id,
                }),
            }
        }

        for entry in served {
            let (all_ended, ended) = tokio::sync::oneshot::channel();
            let calls = entry.ended;
            tokio::spawn(async move {
                for call in calls {
                    // Completes (with an error) when the call is dropped.
                    let _ = call.await;
                }
                let _ = all_ended.send(());
            });
            Self::spawn_outgoing_call_loop(
                entry.socket,
                entry.sources,
                handoff.clone(),
                entry.call_id,
                ended,
                None,
            );
        }
    }

    /// Who may speak on a restored call's own socket, and the name its PBX's
    /// TLS certificate is checked against.
    fn call_peers(
        &self,
        account: &SipAccountConfig,
        pbx_addr: SocketAddr,
        targets: &Targets,
    ) -> (Vec<std::net::IpAddr>, String) {
        let registrar = account.effective_registrar();
        let mut ips = vec![pbx_addr.ip()];
        let mut name = tls_server_name(registrar, registrar);
        match targets.get(&target_key(account)) {
            Some(Ok(target)) => {
                let servers = &target.resolution.servers;
                if let Some(server) = servers.iter().find(|s| s.addr == pbx_addr) {
                    name = tls_server_name(&target.host, &server.host);
                }
                ips.extend(trustable(
                    &self.resolver,
                    servers.iter().map(|s| s.addr.ip()),
                    self.allow_local_targets,
                ));
            }
            Some(Err(e)) => {
                tracing::warn!(%registrar, "Cannot resolve the registrar of a saved call: {e}")
            }
            None => {}
        }
        (ips, name)
    }
}

fn target_key(account: &SipAccountConfig) -> (String, u16, String) {
    (
        account.effective_registrar().to_string(),
        account.port,
        account.transport.clone(),
    )
}

fn target_of(
    targets: &Targets,
    account: &SipAccountConfig,
) -> Option<anyhow::Result<RegistrarTarget>> {
    targets
        .get(&target_key(account))
        .map(|t| t.clone().map_err(|e| anyhow::anyhow!(e)))
}

/// Wait, a while, for a registration to be accepted.
async fn registered(registration: &Arc<RwLock<ProxyRegistration>>) {
    let deadline = tokio::time::Instant::now() + REGISTRATION_WAIT;
    while !registration.read().await.is_registered() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The calls a device's registration takes over: the UDP ones on the port of
/// its most recent incoming call, if that port could be bound again.
fn claim(device_id: &str, calls: &mut Vec<Restorable>, sockets: &Sockets) -> Option<Restoring> {
    let port = calls
        .iter()
        .filter(|r| {
            r.call.transport == Transport::Udp.param()
                && matches!(&r.call.owner, CallOwner::Device(id) if id == device_id)
        })
        .max_by_key(|r| r.call.created_at)?
        .call
        .local_addr
        .port();
    let socket = sockets.get(&port)?;
    if socket.local_addr().ok()?.port() != port {
        return None;
    }
    let (mine, others) = std::mem::take(calls).into_iter().partition(|r| {
        r.call.transport == Transport::Udp.param() && r.call.local_addr.port() == port
    });
    *calls = others;
    Some(Restoring {
        socket: socket.clone(),
        calls: mine,
    })
}

/// Bind every saved UDP port again; a port that is taken gets a new socket.
async fn reserve_sockets(calls: &[Restorable]) -> Sockets {
    let mut sockets = Sockets::new();
    let mut taken = Vec::new();
    for r in calls {
        let port = r.call.local_addr.port();
        if r.call.transport != Transport::Udp.param() || sockets.contains_key(&port) {
            continue;
        }
        match UdpSocket::bind(("0.0.0.0", port)).await {
            Ok(socket) => {
                sockets.insert(port, Arc::new(SipSocket::from(socket)));
            }
            Err(e) => {
                tracing::warn!(port, "Cannot bind a saved call's port again: {e}");
                taken.push(port);
            }
        }
    }
    for port in taken {
        match UdpSocket::bind("0.0.0.0:0").await {
            Ok(socket) => {
                sockets.insert(port, Arc::new(SipSocket::from(socket)));
            }
            Err(e) => tracing::error!(port, "Cannot bind a socket for a saved call: {e}"),
        }
    }
    sockets
}

async fn restore_ended(db: &Database, handoff: &HandoffManager) {
    let cutoff = chrono::Utc::now().timestamp() - ENDED_RETENTION_SECS;
    let rows = match db.list_ended_calls(cutoff).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!("Cannot read ended calls: {e}");
            return;
        }
    };
    for (token, data) in rows {
        match serde_json::from_str::<SavedEnded>(&data) {
            Ok(ended) => handoff.restore_ended(token, ended).await,
            Err(_) => tracing::error!("Unreadable record of an ended call"),
        }
    }
}

/// A call that is over and owed a BYE, with its account if that still exists.
type Owed = (SavedCall, Option<SipAccountConfig>);

/// The saved calls worth bringing back, and the BYEs still owed. The other
/// rows are deleted.
async fn load_calls(db: &Database) -> (Vec<Restorable>, Vec<Owed>) {
    let mut calls = Vec::new();
    let mut owed = Vec::new();
    let rows = match db.list_calls().await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!("Cannot read saved calls: {e}");
            return (calls, owed);
        }
    };
    let oldest = chrono::Utc::now() - chrono::TimeDelta::hours(MAX_CALL_AGE_HOURS);
    for (call_id, data) in rows {
        // The parse error is not logged: it can quote the session keys.
        let dropped = match serde_json::from_str::<SavedCall>(&data) {
            Err(_) => "its record is unreadable",
            // A BYE is owed however old the call was: it may have been a long
            // one.
            Ok(call) if call.owed_bye.is_none() && call.created_at < oldest => "it is too old",
            Ok(call) => match account_of(db, &call).await {
                Ok(account) if call.owed_bye.is_some() => {
                    owed.push((call, account));
                    continue;
                }
                Ok(Some(account)) => {
                    calls.push(Restorable { call, account });
                    continue;
                }
                Ok(None) => "its device is gone",
                Err(e) => {
                    tracing::error!(call_id = %call_id, "Cannot read a saved call's device: {e}");
                    continue;
                }
            },
        };
        tracing::warn!(call_id = %call_id, "Dropping a saved call: {dropped}");
        if let Err(e) = db.end_call(Some(&call_id), &[], 0).await {
            tracing::error!(call_id = %call_id, "Cannot delete a saved call: {e}");
        }
    }
    (calls, owed)
}

/// The SIP account of a saved call: its device's, or the one the same user
/// has since registered for that account.
async fn account_of(db: &Database, call: &SavedCall) -> anyhow::Result<Option<SipAccountConfig>> {
    let user_id = match &call.owner {
        CallOwner::User(user_id) => user_id.clone(),
        CallOwner::Device(id) => match db.get_device(id).await? {
            None => return Ok(None),
            Some(device) if device.active => return Ok(Some(device.sip_config())),
            Some(device) => device.user_id,
        },
    };
    Ok(db
        .find_active_device_for_account(&user_id, &call.sip_username, &call.sip_domain)
        .await?
        .map(|device| device.sip_config()))
}
