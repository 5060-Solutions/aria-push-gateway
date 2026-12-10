//! SIP Digest Authentication — re-exports from `aria-sip-core`.

pub use rsip::sip_auth::DigestAuth;

/// How many `stale=true` challenges one request may be answered again for
/// before the gateway gives up. A stale challenge (RFC 7616 §3.3) means the
/// credentials were right and only the nonce expired, so it does not count
/// against the wrong-credentials limit; the bound keeps a misbehaving server
/// from looping the gateway.
pub const MAX_STALE_RETRIES: u32 = 2;

/// Whether the 401/407 `response` carries a `stale=true` challenge.
pub fn challenge_is_stale(response: &str, status: u16) -> bool {
    let header = if status == 401 {
        "WWW-Authenticate"
    } else {
        "Proxy-Authenticate"
    };
    super::message::extract_header(response, header)
        .is_some_and(|challenge| rsip::sip_auth::is_stale(&challenge))
}
