//! DNS SRV resolver for SIP upstream discovery.
//!
//! Resolves `_sips._tcp.<domain>`, `_sip._tcp.<domain>` or `_sip._udp.<domain>`
//! (or walks all three for `auto`, never stepping down from a published TLS
//! service) to an ordered list of server addresses, with priority/weight-based
//! ordering and TTL-aware caching. Falls back to A/AAAA record lookup when no
//! SRV records exist. A device registrar that does not exist in DNS at all
//! can be answered with a configured fallback registrar's servers (see
//! [`SrvResolver::resolve_registrar`]).

use std::collections::HashMap;
#[cfg(test)]
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use hickory_resolver::config::{ResolverConfig, GOOGLE};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::TokioResolver;
use tokio::sync::RwLock;

use super::transport::Transport;

/// A resolved SIP server endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedServer {
    pub addr: SocketAddr,
    pub priority: u16,
    pub weight: u16,
    /// The SRV target (or the domain itself for an A/AAAA answer): what a
    /// TLS certificate is checked against (see
    /// [`super::transport::tls_server_name`]).
    pub host: String,
}

/// The full ordered target list of a lookup and how long it may be used.
#[derive(Debug, Clone)]
pub struct Resolution {
    pub servers: Vec<ResolvedServer>,
    pub ttl: Duration,
    /// The transport every server in the list is reached over.
    pub transport: Transport,
}

/// Order targets per RFC 2782: ascending priority, and within one priority a
/// weighted random order (each pick is drawn in proportion to the remaining
/// weights; weight 0 targets come after the weighted ones, as the RFC asks
/// for them to be unlikely). `rand` yields uniform values in `[0, 1)`.
pub fn order_targets(
    mut servers: Vec<ResolvedServer>,
    mut rand: impl FnMut() -> f64,
) -> Vec<ResolvedServer> {
    servers.sort_by_key(|s| s.priority);
    let mut ordered = Vec::with_capacity(servers.len());
    while !servers.is_empty() {
        let priority = servers[0].priority;
        let n = servers
            .iter()
            .take_while(|s| s.priority == priority)
            .count();
        let mut group: Vec<ResolvedServer> = servers.drain(..n).collect();
        // Zero weights last, so they are only chosen when nothing else is.
        group.sort_by_key(|s| s.weight == 0);
        while !group.is_empty() {
            let total: u32 = group.iter().map(|s| u32::from(s.weight)).sum();
            let idx = if total == 0 {
                0
            } else {
                let pick = (rand().clamp(0.0, 0.999_999_9) * f64::from(total)) as u32;
                let mut acc = 0;
                group
                    .iter()
                    .position(|s| {
                        acc += u32::from(s.weight);
                        pick < acc
                    })
                    .unwrap_or(0)
            };
            ordered.push(group.remove(idx));
        }
    }
    ordered
}

/// The transport a registration asks for: one transport, or `auto`, which
/// walks `_sips._tcp`, `_sip._tcp`, `_sip._udp` (RFC 3263 §4.1) and uses the
/// first one the domain publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Wanted {
    One(Transport),
    Auto,
}

impl Wanted {
    /// From a configured transport name (`udp`, `tcp`, `tls`, `auto`).
    /// Anything unknown is UDP, as it always was.
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("auto") {
            Self::Auto
        } else {
            Self::One(Transport::parse(s).unwrap_or(Transport::Udp))
        }
    }

    /// The SRV names to ask, in order, with the transport each is for.
    pub fn srv_names(self, domain: &str) -> Vec<(String, Transport)> {
        let tls = (format!("_sips._tcp.{domain}"), Transport::Tls);
        let tcp = (format!("_sip._tcp.{domain}"), Transport::Tcp);
        let udp = (format!("_sip._udp.{domain}"), Transport::Udp);
        match self {
            Self::One(Transport::Tls) => vec![tls],
            Self::One(Transport::Tcp) => vec![tcp],
            Self::One(Transport::Udp) => vec![udp],
            Self::Auto => vec![tls, tcp, udp],
        }
    }

    /// The transport of an A/AAAA fallback (RFC 3263 §4.1: UDP for `auto`).
    fn fallback(self) -> Transport {
        match self {
            Self::One(t) => t,
            Self::Auto => Transport::Udp,
        }
    }
}

/// One SRV record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

/// A name that DNS says does not exist or has no records of the kind asked
/// (NXDOMAIN, or NOERROR with an empty answer). A server failure (SERVFAIL,
/// REFUSED) or a timeout is not this: it says nothing about the name.
#[derive(Debug)]
pub struct NoSuchName {
    pub name: String,
    detail: String,
}

impl std::fmt::Display for NoSuchName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} has no SIP records in DNS: {}",
            self.name, self.detail
        )
    }
}

impl std::error::Error for NoSuchName {}

/// Whether `e` is a definite "no such records" answer (see [`NoSuchName`]).
fn is_no_such_name(e: &NetError) -> bool {
    matches!(e, NetError::Dns(DnsError::NoRecordsFound(empty))
        if matches!(empty.response_code, ResponseCode::NXDomain | ResponseCode::NoError))
}

/// What an SRV lookup found.
struct SrvAnswer {
    records: Vec<SrvRecord>,
    ttl: Duration,
    /// No records because the name (or this record type) does not exist,
    /// not because a server failed.
    nonexistent: bool,
}

/// Answers from a table instead of DNS (tests).
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub struct StaticDns {
    pub srv: HashMap<String, Vec<SrvRecord>>,
    pub hosts: HashMap<String, Vec<IpAddr>>,
    /// Names whose lookups fail as a server failure would (SERVFAIL for
    /// SRV, a timeout for A/AAAA).
    pub failing: HashSet<String>,
}

enum Backend {
    Dns(Box<TokioResolver>),
    #[cfg(test)]
    Static(StaticDns),
}

impl Backend {
    /// SRV records and their TTL; no records (including a server failure
    /// answered as such, e.g. SERVFAIL) is an empty answer.
    async fn srv(&self, name: &str) -> anyhow::Result<SrvAnswer> {
        match self {
            #[cfg(test)]
            Self::Static(t) => Ok(SrvAnswer {
                records: t.srv.get(name).cloned().unwrap_or_default(),
                ttl: Duration::from_secs(60),
                nonexistent: !t.failing.contains(name),
            }),
            Self::Dns(r) => {
                let lookup = match r.srv_lookup(name).await {
                    Ok(l) => l,
                    Err(e) if e.is_no_records_found() => {
                        return Ok(SrvAnswer {
                            records: Vec::new(),
                            ttl: Duration::from_secs(30),
                            nonexistent: is_no_such_name(&e),
                        })
                    }
                    Err(e) => return Err(e.into()),
                };
                let ttl = lookup
                    .valid_until()
                    .saturating_duration_since(Instant::now());
                let records = lookup
                    .answers()
                    .iter()
                    .filter_map(|answer| match &answer.data {
                        RData::SRV(r) => Some(SrvRecord {
                            priority: r.priority,
                            weight: r.weight,
                            port: r.port,
                            target: r.target.to_string().trim_end_matches('.').to_string(),
                        }),
                        _ => None,
                    })
                    .collect();
                Ok(SrvAnswer {
                    records,
                    ttl,
                    nonexistent: false,
                })
            }
        }
    }

    /// A/AAAA of `host`; a name without any is a [`NoSuchName`] error.
    async fn ips(&self, host: &str) -> anyhow::Result<(Vec<IpAddr>, Duration)> {
        match self {
            #[cfg(test)]
            Self::Static(t) => {
                anyhow::ensure!(!t.failing.contains(host), "lookup of {host} timed out");
                t.hosts
                    .get(host)
                    .cloned()
                    .map(|ips| (ips, Duration::from_secs(60)))
                    .ok_or_else(|| {
                        NoSuchName {
                            name: host.to_string(),
                            detail: "NXDOMAIN".into(),
                        }
                        .into()
                    })
            }
            Self::Dns(r) => {
                let ips = match r.lookup_ip(host).await {
                    Ok(ips) => ips,
                    Err(e) if is_no_such_name(&e) => {
                        return Err(NoSuchName {
                            name: host.to_string(),
                            detail: e.to_string(),
                        }
                        .into())
                    }
                    Err(e) => return Err(e.into()),
                };
                let ttl = ips.valid_until().saturating_duration_since(Instant::now());
                Ok((ips.iter().collect(), ttl))
            }
        }
    }
}

/// Where to actually send SIP, in place of what DNS says (the PBX's private
/// link, say, instead of its public addresses).
///
/// Each entry maps either a resolved hostname (an SRV target, or the domain of
/// an A/AAAA answer) or a resolved IP to the IP to use. It is applied to the
/// answer after SRV/A resolution, so priority, weight, ports, the cache TTL
/// and failover across targets are untouched, and [`ResolvedServer::host`]
/// keeps the DNS name (what a TLS certificate is checked against). A hostname
/// entry wins over an IP entry. The addresses it maps to are the operator's
/// own and are trusted as senders even when private (see
/// [`Self::is_override_target`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AddressOverrides {
    hosts: HashMap<String, IpAddr>,
    ips: HashMap<IpAddr, IpAddr>,
}

impl AddressOverrides {
    /// Parse `from -> to` pairs. `from` is an IP or a hostname (case and a
    /// trailing dot do not matter), `to` must be an IP; anything else, or two
    /// keys that name the same thing, is an error (refuse to start).
    pub fn parse<'a>(
        entries: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> anyhow::Result<Self> {
        let mut out = Self::default();
        for (from, to) in entries {
            let to: IpAddr =
                to.trim().trim_matches(['[', ']']).parse().map_err(|_| {
                    anyhow::anyhow!("address override {from:?}: {to:?} is not an IP")
                })?;
            let key = from.trim().trim_matches(['[', ']']);
            let dup = if let Ok(ip) = key.parse::<IpAddr>() {
                out.ips
                    .insert(ip.to_canonical(), to.to_canonical())
                    .is_some()
            } else {
                let host = key.trim_end_matches('.').to_ascii_lowercase();
                anyhow::ensure!(
                    !host.is_empty(),
                    "address override with an empty name or address"
                );
                out.hosts.insert(host, to.to_canonical()).is_some()
            };
            anyhow::ensure!(!dup, "address override {from:?} is listed twice");
        }
        Ok(out)
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.ips.is_empty()
    }

    /// The address to use for a server DNS gave as `host` at `ip`.
    pub fn map(&self, host: &str, ip: IpAddr) -> IpAddr {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.hosts
            .get(&host)
            .or_else(|| self.ips.get(&ip.to_canonical()))
            .copied()
            .unwrap_or(ip)
    }

    /// Whether `ip` is an address an override sends to.
    pub fn is_override_target(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.hosts
            .values()
            .chain(self.ips.values())
            .any(|t| *t == ip)
    }

    fn apply(&self, resolution: &mut Resolution) {
        if self.is_empty() {
            return;
        }
        for s in &mut resolution.servers {
            let to = self.map(&s.host, s.addr.ip());
            if to != s.addr.ip() {
                tracing::info!(host = %s.host, from = %s.addr.ip(), %to, "Using overridden SIP address");
                s.addr.set_ip(to);
            }
        }
    }
}

/// The outcome of walking the SRV names.
enum Srv {
    Found(Resolution),
    /// None of the names has usable records. `nonexistent`: every lookup
    /// said the name has no records at all (no server failure, no records
    /// whose targets were missing).
    NotPublished {
        nonexistent: bool,
    },
}

/// Cached SRV resolution result.
struct CachedResolution {
    resolution: Resolution,
    resolved_at: Instant,
}

/// DNS SRV resolver with TTL-aware caching.
pub struct SrvResolver {
    backend: Backend,
    cache: RwLock<HashMap<(String, Wanted), CachedResolution>>,
    overrides: AddressOverrides,
    /// Resolved in place of a device registrar that does not exist in DNS
    /// (see [`Self::resolve_registrar`]).
    fallback_registrar: Option<String>,
}

/// Where a device's registrar is reached: see
/// [`SrvResolver::resolve_registrar`].
#[derive(Debug, Clone)]
pub struct RegistrarTarget {
    /// The name that was resolved: the device's registrar, or the fallback.
    /// TLS certificates are checked relative to it (see
    /// [`super::transport::tls_server_name`]), and re-resolution asks it.
    pub host: String,
    /// `host` is the configured fallback, not the device's registrar.
    pub fell_back: bool,
    pub resolution: Resolution,
}

impl SrvResolver {
    /// Keep the public UDP and TCP servers used by Hickory 0.24's default configuration.
    pub fn new() -> anyhow::Result<Self> {
        let resolver = TokioResolver::builder_with_config(
            ResolverConfig::udp_and_tcp(&GOOGLE),
            TokioRuntimeProvider::default(),
        )
        .build()?;
        Ok(Self {
            backend: Backend::Dns(Box::new(resolver)),
            cache: RwLock::new(HashMap::new()),
            overrides: AddressOverrides::default(),
            fallback_registrar: None,
        })
    }

    /// A resolver answering from `table` only.
    #[cfg(test)]
    pub fn with_static(table: StaticDns) -> Self {
        Self {
            backend: Backend::Static(table),
            cache: RwLock::new(HashMap::new()),
            overrides: AddressOverrides::default(),
            fallback_registrar: None,
        }
    }

    /// The table a static resolver answers from (tests).
    #[cfg(test)]
    pub fn static_dns(&mut self) -> &mut StaticDns {
        match &mut self.backend {
            Backend::Static(t) => t,
            Backend::Dns(_) => panic!("not a static resolver"),
        }
    }

    /// See [`Self::set_fallback_registrar`].
    #[cfg(test)]
    pub fn with_fallback_registrar(mut self, fallback: Option<String>) -> Self {
        self.set_fallback_registrar(fallback);
        self
    }

    /// Send to other addresses than DNS gives (see [`AddressOverrides`]).
    #[cfg(test)]
    pub fn with_overrides(mut self, overrides: AddressOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    /// [`Self::with_overrides`] on a resolver already in place.
    pub fn set_overrides(&mut self, overrides: AddressOverrides) {
        self.overrides = overrides;
    }

    /// Resolve this registrar (e.g. `sip.example.com`) when a device's own
    /// does not exist in DNS. `None` turns the fallback off.
    pub fn set_fallback_registrar(&mut self, fallback: Option<String>) {
        self.fallback_registrar = fallback;
    }

    /// Whether `ip` is an address an override sends to: trusted as a sender
    /// even though it is private.
    pub fn is_override_target(&self, ip: IpAddr) -> bool {
        self.overrides.is_override_target(ip)
    }

    /// Resolve a SIP domain to an ordered list of server addresses.
    ///
    /// `transport` is `udp`, `tcp`, `tls` or `auto` (see [`Wanted`]). SRV
    /// first; with none published, A/AAAA of the domain at `port`.
    ///
    /// TLS is never given up for a cleartext transport: `tls` only asks
    /// `_sips._tcp`, and `auto` stops at `_sips._tcp` once the domain
    /// publishes it, even if none of its targets resolve (an error).
    /// (Tests; the gateway resolves registrars with
    /// [`Self::resolve_registrar`].)
    #[cfg(test)]
    pub async fn resolve(
        &self,
        domain: &str,
        port: u16,
        transport: &str,
    ) -> anyhow::Result<Resolution> {
        self.resolve_wanted(domain, port, Wanted::parse(transport))
            .await
    }

    /// Resolve a device's registrar, or the configured fallback registrar
    /// in its place when DNS says the registrar has no SIP records at all:
    /// no SRV for `wanted` and no A/AAAA (NXDOMAIN or empty answers).
    ///
    /// Anything else is returned as it is: a registrar that resolves, a
    /// transient failure (timeout, SERVFAIL), or a registrar that publishes
    /// SRV records whose targets do not resolve. Without a fallback this is
    /// [`Self::resolve_wanted`].
    pub async fn resolve_registrar(
        &self,
        registrar: &str,
        port: u16,
        wanted: Wanted,
    ) -> anyhow::Result<RegistrarTarget> {
        let err = match self.resolve_wanted(registrar, port, wanted).await {
            Ok(resolution) => {
                return Ok(RegistrarTarget {
                    host: registrar.to_string(),
                    fell_back: false,
                    resolution,
                })
            }
            Err(e) => e,
        };
        let fallback = match &self.fallback_registrar {
            Some(f) if err.is::<NoSuchName>() && !f.eq_ignore_ascii_case(registrar) => f,
            _ => return Err(err),
        };
        let resolution = self
            .resolve_wanted(fallback, port, wanted)
            .await
            .map_err(|e| {
                anyhow::anyhow!("{err}; fallback registrar {fallback} did not resolve either: {e}")
            })?;
        Ok(RegistrarTarget {
            host: fallback.clone(),
            fell_back: true,
            resolution,
        })
    }

    /// [`Self::resolve`] for a parsed transport.
    pub async fn resolve_wanted(
        &self,
        domain: &str,
        port: u16,
        wanted: Wanted,
    ) -> anyhow::Result<Resolution> {
        // An IP literal names the server directly; there is nothing to look up.
        if let Ok(ip) = domain.trim_matches(['[', ']']).parse::<IpAddr>() {
            let t = wanted.fallback();
            let mut resolution = Resolution {
                servers: vec![ResolvedServer {
                    addr: SocketAddr::new(ip, port),
                    priority: 0,
                    weight: 0,
                    host: domain.to_string(),
                }],
                ttl: Duration::from_secs(300),
                transport: t,
            };
            self.overrides.apply(&mut resolution);
            return Ok(resolution);
        }

        let key = (domain.to_ascii_lowercase(), wanted);
        {
            let cache = self.cache.read().await;
            if let Some(entry) = cache.get(&key) {
                if let Some(left) = entry
                    .resolution
                    .ttl
                    .checked_sub(entry.resolved_at.elapsed())
                {
                    let mut r = entry.resolution.clone();
                    r.ttl = left;
                    return Ok(r);
                }
            }
        }

        let mut resolution = match self.resolve_srv(domain, wanted).await? {
            Srv::Found(r) => r,
            Srv::NotPublished { nonexistent } => {
                match self.resolve_a_record(domain, port, wanted.fallback()).await {
                    Ok(r) => r,
                    // Only a name whose SRV lookups said "no such records"
                    // too is unknown; after a failed SRV lookup it may not be.
                    Err(e) if !nonexistent && e.is::<NoSuchName>() => anyhow::bail!("{e}"),
                    Err(e) => return Err(e),
                }
            }
        };
        self.overrides.apply(&mut resolution);
        self.cache.write().await.insert(
            key,
            CachedResolution {
                resolution: resolution.clone(),
                resolved_at: Instant::now(),
            },
        );
        Ok(resolution)
    }

    /// Walk the SRV names for `wanted`. [`Srv::NotPublished`] when the domain
    /// publishes none of them (fall back to A/AAAA).
    async fn resolve_srv(&self, domain: &str, wanted: Wanted) -> anyhow::Result<Srv> {
        let mut nonexistent = true;
        for (name, transport) in wanted.srv_names(domain) {
            let SrvAnswer {
                mut records,
                ttl: srv_ttl,
                nonexistent: none_here,
            } = match self.backend.srv(&name).await {
                Ok(r) => r,
                Err(e) => {
                    nonexistent = false;
                    tracing::debug!(srv = %name, "SRV lookup failed: {e}");
                    if transport == Transport::Tls && wanted == Wanted::Auto {
                        // Not knowing whether TLS is published is no reason
                        // to choose cleartext.
                        anyhow::bail!("SRV lookup of {name} failed; not falling back to an unencrypted transport: {e}");
                    }
                    continue;
                }
            };
            // Records (even a "." target) mean the name exists.
            nonexistent &= none_here && records.is_empty();
            // A target of "." means the service is decidedly not available.
            records.retain(|r| !r.target.is_empty() && r.target != ".");
            if records.is_empty() {
                continue;
            }
            let mut ttl = srv_ttl.clamp(Duration::from_secs(30), Duration::from_secs(300));
            let mut servers = Vec::new();
            for r in &records {
                match self.backend.ips(&r.target).await {
                    Ok((ips, ip_ttl)) => {
                        ttl = ttl.min(ip_ttl.max(Duration::from_secs(30)));
                        for ip in ips {
                            servers.push(ResolvedServer {
                                addr: SocketAddr::new(ip, r.port),
                                priority: r.priority,
                                weight: r.weight,
                                host: r.target.clone(),
                            });
                        }
                    }
                    Err(e) => {
                        tracing::warn!(target = %r.target, "Failed to resolve SRV target: {e}")
                    }
                }
            }
            if servers.is_empty() {
                if transport == Transport::Tls {
                    anyhow::bail!(
                        "{domain} publishes {name} but none of its targets resolve; not falling back to an unencrypted transport"
                    );
                }
                continue;
            }
            // Cached and returned by priority only: each registration does
            // its own RFC 2782 weighted shuffle (`failover::Rng`), so a shared
            // cache does not send every user to the same target.
            servers.sort_by_key(|s| s.priority);
            tracing::info!(domain = %domain, srv = %name, count = servers.len(), "SRV resolution successful");
            return Ok(Srv::Found(Resolution {
                servers,
                ttl,
                transport,
            }));
        }
        Ok(Srv::NotPublished { nonexistent })
    }

    /// Fallback: resolve domain as A/AAAA record with the given port.
    async fn resolve_a_record(
        &self,
        domain: &str,
        port: u16,
        transport: Transport,
    ) -> anyhow::Result<Resolution> {
        let (ips, ttl) = self.backend.ips(domain).await?;
        let servers: Vec<ResolvedServer> = ips
            .into_iter()
            .map(|ip| ResolvedServer {
                addr: SocketAddr::new(ip, port),
                priority: 0,
                weight: 0,
                host: domain.to_string(),
            })
            .collect();
        if servers.is_empty() {
            return Err(NoSuchName {
                name: domain.to_string(),
                detail: "no A/AAAA records".into(),
            }
            .into());
        }
        tracing::info!(domain = %domain, count = servers.len(), "A record fallback resolution");
        Ok(Resolution {
            servers,
            ttl: ttl.max(Duration::from_secs(30)),
            transport,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_definitive_missing_answers_allow_registrar_fallback() {
        use hickory_resolver::net::NoRecords;
        use hickory_resolver::proto::op::Query;

        for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
            let missing = NetError::from(NoRecords::new(Query::default(), code));
            assert!(is_no_such_name(&missing));
        }
        for code in [ResponseCode::ServFail, ResponseCode::Refused] {
            let transient = NetError::Dns(DnsError::ResponseCode(code));
            assert!(!is_no_such_name(&transient));
            let empty = NetError::from(NoRecords::new(Query::default(), code));
            assert!(!is_no_such_name(&empty));
        }
    }

    #[tokio::test]
    async fn ip_literals_resolve_without_dns() {
        let resolver = SrvResolver::new().unwrap();
        for (host, expected) in [("127.0.0.1", "127.0.0.1:5070"), ("::1", "[::1]:5070")] {
            let servers = tokio::time::timeout(
                Duration::from_millis(100),
                resolver.resolve(host, 5070, "udp"),
            )
            .await
            .expect("an IP literal must not wait on DNS")
            .unwrap();
            assert_eq!(servers.servers.len(), 1);
            assert_eq!(servers.servers[0].addr.to_string(), expected);
        }
    }

    fn srv(addr: &str, priority: u16, weight: u16) -> ResolvedServer {
        ResolvedServer {
            addr: addr.parse().unwrap(),
            priority,
            weight,
            host: "pbx.example.com".into(),
        }
    }

    fn addrs(v: &[ResolvedServer]) -> Vec<String> {
        v.iter().map(|s| s.addr.to_string()).collect()
    }

    #[test]
    fn targets_are_ordered_by_priority_first() {
        let list = vec![
            srv("10.0.0.3:5060", 20, 100),
            srv("10.0.0.1:5060", 10, 1),
            srv("10.0.0.2:5060", 10, 1),
        ];
        let out = order_targets(list, || 0.0);
        assert_eq!(out[2].addr.to_string(), "10.0.0.3:5060");
        assert_eq!(out[0].priority, 10);
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn weights_pick_in_proportion_and_zero_weights_come_last() {
        let list = || {
            vec![
                srv("10.0.0.1:5060", 10, 0),
                srv("10.0.0.2:5060", 10, 30),
                srv("10.0.0.3:5060", 10, 70),
            ]
        };
        // Pick below 30/100 chooses the first weighted target, above it the second.
        let low = order_targets(list(), || 0.1);
        assert_eq!(
            addrs(&low),
            ["10.0.0.2:5060", "10.0.0.3:5060", "10.0.0.1:5060"]
        );
        let high = order_targets(list(), || 0.5);
        assert_eq!(
            addrs(&high),
            ["10.0.0.3:5060", "10.0.0.2:5060", "10.0.0.1:5060"]
        );
    }

    #[test]
    fn weighted_order_follows_the_weights_statistically() {
        let mut first_heavy = 0;
        let mut seed = 0u32;
        for _ in 0..1000 {
            let out = order_targets(
                vec![srv("10.0.0.1:5060", 1, 90), srv("10.0.0.2:5060", 1, 10)],
                || {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    f64::from(seed >> 8) / f64::from(1u32 << 24)
                },
            );
            if out[0].addr.to_string() == "10.0.0.1:5060" {
                first_heavy += 1;
            }
        }
        assert!((850..950).contains(&first_heavy), "{first_heavy}");
    }

    /// (priority, port, target) of one SRV record.
    type Rec<'a> = (u16, u16, &'a str);

    fn table(srv: &[(&str, &[Rec<'_>])], hosts: &[(&str, &str)]) -> SrvResolver {
        let mut t = StaticDns::default();
        for (name, recs) in srv {
            t.srv.insert(
                name.to_string(),
                recs.iter()
                    .map(|(prio, port, target)| SrvRecord {
                        priority: *prio,
                        weight: 50,
                        port: *port,
                        target: target.to_string(),
                    })
                    .collect(),
            );
        }
        for (h, ip) in hosts {
            t.hosts.insert(h.to_string(), vec![ip.parse().unwrap()]);
        }
        SrvResolver::with_static(t)
    }

    #[tokio::test]
    async fn auto_prefers_sips_and_keeps_the_target_names() {
        let r = table(
            &[
                (
                    "_sips._tcp.sip.test",
                    &[(10, 5061, "node1.sip.test"), (10, 5061, "node2.sip.test")],
                ),
                ("_sip._udp.sip.test", &[(10, 5060, "node1.sip.test")]),
            ],
            &[
                ("node1.sip.test", "10.0.0.1"),
                ("node2.sip.test", "10.0.0.2"),
            ],
        );
        let res = r.resolve("sip.test", 5060, "auto").await.unwrap();
        assert_eq!(res.transport, Transport::Tls);
        assert_eq!(res.servers.len(), 2);
        assert!(res.servers.iter().all(|s| s.addr.port() == 5061));
        let hosts: Vec<_> = res.servers.iter().map(|s| s.host.as_str()).collect();
        assert!(hosts.contains(&"node1.sip.test") && hosts.contains(&"node2.sip.test"));
    }

    #[tokio::test]
    async fn auto_walks_tls_then_tcp_then_udp() {
        let r = table(
            &[
                ("_sip._tcp.a.test", &[(10, 5060, "n.a.test")]),
                ("_sip._udp.a.test", &[(10, 5060, "n.a.test")]),
            ],
            &[("n.a.test", "10.0.0.1")],
        );
        assert_eq!(
            r.resolve("a.test", 5060, "auto").await.unwrap().transport,
            Transport::Tcp
        );
        let r = table(
            &[("_sip._udp.b.test", &[(10, 5060, "n.b.test")])],
            &[("n.b.test", "10.0.0.1")],
        );
        assert_eq!(
            r.resolve("b.test", 5060, "auto").await.unwrap().transport,
            Transport::Udp
        );
    }

    #[tokio::test]
    async fn a_published_tls_service_is_never_traded_for_cleartext() {
        // _sips is published but its target does not resolve: an error, not UDP.
        let r = table(
            &[
                ("_sips._tcp.c.test", &[(10, 5061, "gone.c.test")]),
                ("_sip._udp.c.test", &[(10, 5060, "n.c.test")]),
            ],
            &[("n.c.test", "10.0.0.1"), ("c.test", "10.0.0.9")],
        );
        assert!(r.resolve("c.test", 5060, "auto").await.is_err());
        assert!(r.resolve("c.test", 5061, "tls").await.is_err());
        // Explicit UDP still works for a device configured for it.
        assert_eq!(
            r.resolve("c.test", 5060, "udp").await.unwrap().transport,
            Transport::Udp
        );
    }

    #[tokio::test]
    async fn tls_without_srv_uses_the_domain_at_the_given_port() {
        let r = table(&[], &[("d.test", "10.0.0.4")]);
        let res = r.resolve("d.test", 5061, "tls").await.unwrap();
        assert_eq!(res.transport, Transport::Tls);
        assert_eq!(res.servers[0].addr.to_string(), "10.0.0.4:5061");
        assert_eq!(res.servers[0].host, "d.test");
        // auto with nothing published is UDP (RFC 3263 §4.1).
        assert_eq!(
            r.resolve("d.test", 5060, "auto").await.unwrap().transport,
            Transport::Udp
        );
    }

    fn overrides(pairs: &[(&str, &str)]) -> AddressOverrides {
        AddressOverrides::parse(pairs.iter().copied()).unwrap()
    }

    fn cluster(o: AddressOverrides) -> SrvResolver {
        table(
            &[(
                "_sip._udp.sip.example.com",
                &[
                    (10, 5060, "node1.sip.example.com"),
                    (20, 5060, "node2.sip.example.com"),
                ],
            )],
            &[
                ("node1.sip.example.com", "203.0.113.1"),
                ("node2.sip.example.com", "203.0.113.2"),
            ],
        )
        .with_overrides(o)
    }

    #[tokio::test]
    async fn a_host_override_replaces_the_address_and_keeps_order_and_names() {
        let r = cluster(overrides(&[
            ("node1.sip.example.com", "10.8.0.1"),
            ("node2.SIP.example.com.", "10.8.0.2"),
        ]));
        let got = r.resolve("sip.example.com", 5060, "udp").await.unwrap();
        assert_eq!(addrs(&got.servers), ["10.8.0.1:5060", "10.8.0.2:5060"]);
        assert_eq!(
            got.servers.iter().map(|s| s.priority).collect::<Vec<_>>(),
            [10, 20]
        );
        // The DNS name stays, for TLS certificate checks.
        assert_eq!(got.servers[0].host, "node1.sip.example.com");
        assert_eq!(got.transport, Transport::Udp);
        // A cached answer is the overridden one too.
        let again = r.resolve("sip.example.com", 5060, "udp").await.unwrap();
        assert_eq!(addrs(&again.servers), ["10.8.0.1:5060", "10.8.0.2:5060"]);
    }

    #[tokio::test]
    async fn an_ip_override_maps_the_public_address_and_leaves_others_alone() {
        let r = cluster(overrides(&[("203.0.113.2", "10.8.0.2")]));
        let got = r.resolve("sip.example.com", 5060, "udp").await.unwrap();
        assert_eq!(addrs(&got.servers), ["203.0.113.1:5060", "10.8.0.2:5060"]);
    }

    #[tokio::test]
    async fn a_host_override_beats_an_ip_override() {
        let r = cluster(overrides(&[
            ("203.0.113.1", "10.9.9.9"),
            ("node1.sip.example.com", "10.8.0.1"),
        ]));
        let got = r.resolve("sip.example.com", 5060, "udp").await.unwrap();
        assert_eq!(got.servers[0].addr.to_string(), "10.8.0.1:5060");
    }

    #[tokio::test]
    async fn overrides_apply_to_a_records_and_ip_literals() {
        let r = table(&[], &[("pbx.example.com", "203.0.113.5")]).with_overrides(overrides(&[
            ("pbx.example.com", "10.8.0.5"),
            ("192.0.2.1", "10.8.0.6"),
        ]));
        let a = r.resolve("pbx.example.com", 5070, "udp").await.unwrap();
        assert_eq!(addrs(&a.servers), ["10.8.0.5:5070"]);
        let lit = r.resolve("192.0.2.1", 5060, "udp").await.unwrap();
        assert_eq!(addrs(&lit.servers), ["10.8.0.6:5060"]);
    }

    #[tokio::test]
    async fn without_overrides_nothing_changes() {
        let r = cluster(AddressOverrides::default());
        let got = r.resolve("sip.example.com", 5060, "udp").await.unwrap();
        assert_eq!(
            addrs(&got.servers),
            ["203.0.113.1:5060", "203.0.113.2:5060"]
        );
    }

    #[test]
    fn override_parsing_refuses_bad_entries() {
        assert!(AddressOverrides::parse([("a.example.com", "not-an-ip")]).is_err());
        assert!(AddressOverrides::parse([("a.example.com", "node.example.com")]).is_err());
        assert!(AddressOverrides::parse([("", "10.0.0.1")]).is_err());
        assert!(AddressOverrides::parse([
            ("A.example.com", "10.0.0.1"),
            ("a.example.com.", "10.0.0.2")
        ])
        .is_err());
        assert!(
            AddressOverrides::parse([("1.2.3.4", "10.0.0.1"), ("1.2.3.4", "10.0.0.2")]).is_err()
        );
        assert!(AddressOverrides::parse([]).unwrap().is_empty());
    }

    #[test]
    fn override_targets_are_the_addresses_mapped_to() {
        let o = overrides(&[("n1.example.com", "10.8.0.1"), ("203.0.113.2", "10.8.0.2")]);
        assert!(o.is_override_target("10.8.0.1".parse().unwrap()));
        assert!(o.is_override_target("10.8.0.2".parse().unwrap()));
        assert!(!o.is_override_target("203.0.113.2".parse().unwrap()));
        assert!(!o.is_override_target("10.8.0.3".parse().unwrap()));
    }

    /// The production layout: only `sip.example.com` publishes SIP, the
    /// tenant domains publish nothing at all.
    fn cluster_with_fallback(fallback: Option<&str>) -> SrvResolver {
        let r = table(
            &[(
                "_sips._tcp.sip.example.com",
                &[
                    (10, 5061, "node1.sip.example.com"),
                    (20, 5061, "node2.sip.example.com"),
                ],
            )],
            &[
                ("node1.sip.example.com", "203.0.113.1"),
                ("node2.sip.example.com", "203.0.113.2"),
                ("own.example.com", "203.0.113.7"),
            ],
        );
        r.with_fallback_registrar(fallback.map(str::to_string))
    }

    #[tokio::test]
    async fn an_unknown_registrar_resolves_the_fallback_instead() {
        let r = cluster_with_fallback(Some("sip.example.com"));
        let got = r
            .resolve_registrar("tenant.example.com", 5061, Wanted::parse("tls"))
            .await
            .unwrap();
        assert_eq!(got.host, "sip.example.com");
        assert!(got.fell_back);
        assert_eq!(got.resolution.transport, Transport::Tls);
        assert_eq!(
            addrs(&got.resolution.servers),
            ["203.0.113.1:5061", "203.0.113.2:5061"]
        );
        // The SRV targets stay, for the certificate check.
        assert_eq!(got.resolution.servers[0].host, "node1.sip.example.com");
    }

    #[tokio::test]
    async fn the_fallback_goes_through_the_address_overrides() {
        let r = cluster_with_fallback(Some("sip.example.com")).with_overrides(overrides(&[
            ("node1.sip.example.com", "10.8.0.1"),
            ("node2.sip.example.com", "10.8.0.2"),
        ]));
        let got = r
            .resolve_registrar("tenant.example.com", 5061, Wanted::parse("tls"))
            .await
            .unwrap();
        assert_eq!(
            addrs(&got.resolution.servers),
            ["10.8.0.1:5061", "10.8.0.2:5061"]
        );
        assert_eq!(got.resolution.servers[1].host, "node2.sip.example.com");
    }

    #[tokio::test]
    async fn a_registrar_that_resolves_is_used_even_with_a_fallback() {
        let r = cluster_with_fallback(Some("sip.example.com"));
        let got = r
            .resolve_registrar("own.example.com", 5061, Wanted::parse("tls"))
            .await
            .unwrap();
        assert_eq!(got.host, "own.example.com");
        assert!(!got.fell_back);
        assert_eq!(addrs(&got.resolution.servers), ["203.0.113.7:5061"]);
    }

    #[tokio::test]
    async fn without_a_fallback_an_unknown_registrar_is_an_error_as_before() {
        let r = cluster_with_fallback(None);
        let err = r
            .resolve_registrar("tenant.example.com", 5061, Wanted::parse("tls"))
            .await
            .unwrap_err();
        assert!(err.is::<NoSuchName>(), "{err:#}");
        assert!(r.resolve("tenant.example.com", 5061, "tls").await.is_err());
    }

    #[tokio::test]
    async fn a_transient_failure_is_not_answered_with_the_fallback() {
        // The A/AAAA lookup fails (a timeout, say).
        let mut r = cluster_with_fallback(Some("sip.example.com"));
        r.static_dns().failing.insert("tenant.example.com".into());
        let err = r
            .resolve_registrar("tenant.example.com", 5061, Wanted::parse("tls"))
            .await
            .unwrap_err();
        assert!(!err.is::<NoSuchName>(), "{err:#}");

        // The SRV lookup fails (SERVFAIL) and the name has no A/AAAA: still
        // not known not to exist.
        let mut r = cluster_with_fallback(Some("sip.example.com"));
        r.static_dns()
            .failing
            .insert("_sips._tcp.tenant.example.com".into());
        let err = r
            .resolve_registrar("tenant.example.com", 5061, Wanted::parse("tls"))
            .await
            .unwrap_err();
        assert!(!err.is::<NoSuchName>(), "{err:#}");
    }

    #[tokio::test]
    async fn published_srv_whose_targets_are_gone_is_not_an_unknown_name() {
        let mut r = cluster_with_fallback(Some("sip.example.com"));
        r.static_dns().srv.insert(
            "_sip._udp.tenant.example.com".into(),
            vec![SrvRecord {
                priority: 10,
                weight: 50,
                port: 5060,
                target: "gone.example.com".into(),
            }],
        );
        let err = r
            .resolve_registrar("tenant.example.com", 5060, Wanted::parse("udp"))
            .await
            .unwrap_err();
        assert!(!err.is::<NoSuchName>(), "{err:#}");
    }

    #[tokio::test]
    async fn a_name_with_an_empty_address_answer_falls_back_too() {
        let mut r = cluster_with_fallback(Some("sip.example.com"));
        r.static_dns()
            .hosts
            .insert("tenant.example.com".into(), Vec::new());
        let got = r
            .resolve_registrar("tenant.example.com", 5061, Wanted::parse("tls"))
            .await
            .unwrap();
        assert_eq!(got.host, "sip.example.com");
    }
}
