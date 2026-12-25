//! The other gateway instances, and what one tells another about a user's
//! devices.
//!
//! Instances share nothing but the JWT secret, so a notice is sent with a
//! short-lived token of the user it is about, and the receiver acts on that
//! user's own devices only.

use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::PeerConfig;

/// Where a peer takes notices.
pub const NOTICE_PATH: &str = "/v1/peer/retire";
/// Longest one delivery may take. The receiver allows this much for transit
/// when it compares the notice's age with its own records.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
/// Lifetime of the user token a delivery carries.
const TOKEN_LIFETIME_SECS: u64 = 60;

/// Which of a user's devices a phone's registration or sign-out replaces, in
/// the terms this instance's own rules match on. Holds the push token: never
/// log it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Notice {
    pub kind: Kind,
    pub platform: String,
    #[serde(default)]
    pub push_token: String,
    /// The sender's app class for a moved device: the listed bundle id, or
    /// empty for the main app.
    #[serde(default)]
    pub app: String,
    /// The moved device's bundle id, for the receiver to class by its own
    /// rule.
    #[serde(default)]
    pub bundle_id: String,
    /// The moved device's SIP user; a removal has none.
    #[serde(default)]
    pub sip_username: Option<String>,
}

/// What happened at the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The phone registered there.
    Moved,
    /// The PBX removed it, by platform and push token.
    Removed,
}

impl Notice {
    /// What makes a later notice of `kind` about the same device replace an
    /// earlier one.
    pub fn key(&self, kind: Kind) -> String {
        let kind = match kind {
            Kind::Moved => "moved",
            Kind::Removed => "removed",
        };
        if self.push_token.is_empty() {
            let sip_user = self.sip_username.as_deref().unwrap_or_default();
            format!("{kind}:{}:{sip_user}", self.platform)
        } else {
            format!("{kind}:{}", self.push_token)
        }
    }
}

/// A notice as sent. The time it speaks of travels as an age, so the two
/// instances' clocks need not agree.
#[derive(Serialize, Deserialize)]
pub struct WireNotice {
    pub age_ms: u64,
    #[serde(flatten)]
    pub notice: Notice,
}

/// One configured peer.
#[derive(Clone)]
pub struct Peer {
    /// The configured URL, which also names the peer in the database.
    pub url: String,
    http: reqwest::Client,
}

impl Peer {
    /// Validate one `[[peers]]` entry and build its client.
    pub fn open(config: &PeerConfig) -> anyhow::Result<Self> {
        let raw = config.url.trim();
        let url = reqwest::Url::parse(raw)
            .map_err(|e| anyhow::anyhow!("url {raw:?} is not a URL: {e}"))?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https"),
            "url {raw:?} must be http or https"
        );
        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("url {raw:?} has no host"))?
            .to_string();
        anyhow::ensure!(
            url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none()
                && url.username().is_empty()
                && url.password().is_none(),
            "url {raw:?} must be a base URL: no path, query or credentials"
        );
        let port = url
            .port_or_known_default()
            .ok_or_else(|| anyhow::anyhow!("url {raw:?} has no port"))?;
        let literal: Option<std::net::IpAddr> = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .ok();

        let address = config
            .address
            .as_deref()
            .map(|a| {
                a.trim()
                    .parse::<SocketAddr>()
                    .map_err(|e| anyhow::anyhow!("address {a:?} is not IP:port: {e}"))
            })
            .transpose()?;
        if let Some(address) = address {
            anyhow::ensure!(
                literal.is_none(),
                "address is set, but url {raw:?} already names an IP"
            );
            anyhow::ensure!(
                address.port() == port,
                "address {address} must use the url's port {port}"
            );
        }
        // A notice carries a bearer token and a push token.
        let loopback = address
            .map(|a| a.ip())
            .or(literal)
            .map_or(host == "localhost", |ip| ip.is_loopback());
        anyhow::ensure!(
            url.scheme() == "https" || loopback,
            "url {raw:?} must be https (http is for loopback only)"
        );

        crate::sip::transport::install_default_crypto_provider();
        let mut http = reqwest::Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT);
        if let Some(address) = address {
            http = http.resolve(&host, address);
        }
        Ok(Self {
            url: url.as_str().trim_end_matches('/').to_string(),
            http: http.build()?,
        })
    }

    /// Send `notice` about `user_id`'s device; `Err` says why it must be
    /// tried again.
    pub async fn deliver(
        &self,
        user_id: &str,
        jwt_secret: &str,
        notice: &WireNotice,
    ) -> Result<(), String> {
        let token = crate::auth::create_token(user_id, jwt_secret, TOKEN_LIFETIME_SECS)
            .map_err(|e| e.to_string())?;
        let response = self
            .http
            .post(format!("{}{NOTICE_PATH}", self.url))
            .bearer_auth(token)
            .json(notice)
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(format!("HTTP {}", response.status().as_u16()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(url: &str, address: Option<&str>) -> anyhow::Result<Peer> {
        Peer::open(&PeerConfig {
            url: url.into(),
            address: address.map(str::to_string),
        })
    }

    #[test]
    fn a_peer_is_a_base_url_with_an_optional_pinned_address() {
        assert!(open("https://push.example.com", None).is_ok());
        assert!(open("https://push.example.com/", Some("10.8.0.2:443")).is_ok());
        assert!(open("https://push.example.com:8443", Some("[fd00::2]:8443")).is_ok());
        assert!(open("http://127.0.0.1:8080", None).is_ok());
        assert!(open("http://gateway.test:8080", Some("127.0.0.1:8080")).is_ok());
    }

    #[test]
    fn a_malformed_peer_is_refused() {
        for (url, address) in [
            ("", None),
            ("push.example.com", None),
            ("ftp://push.example.com", None),
            ("https://push.example.com/v1", None),
            ("https://push.example.com?x=1", None),
            ("https://user:pw@push.example.com", None),
            ("http://push.example.com", None),
            ("http://push.example.com", Some("10.8.0.2:80")),
            ("https://push.example.com", Some("10.8.0.2")),
            ("https://push.example.com", Some("node2:443")),
            ("https://push.example.com", Some("10.8.0.2:8443")),
            ("https://10.8.0.1", Some("10.8.0.2:443")),
        ] {
            assert!(open(url, address).is_err(), "{url} {address:?}");
        }
    }
}
