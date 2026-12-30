//! SIP message building and parsing for the gateway.
//!
//! Start-line parsing and generators are re-exported from `sip-5060`. Header
//! lookup is local: it reads only the header section (never the body),
//! unfolds continuation lines, accepts whitespace before the colon and the
//! RFC 3261 compact header names, and can return every value of a header.

pub use rsip::generators::{generate_branch, generate_call_id, generate_tag};
pub use rsip::sip_parser::{extract_method, is_request, parse_sipfrag_status, parse_status_code};

/// Long name for an RFC 3261 §7.3.3 / RFC 3515 compact header name.
fn expand_compact(name: &str) -> &str {
    match name.to_ascii_lowercase().as_str() {
        "v" => "Via",
        "f" => "From",
        "t" => "To",
        "i" => "Call-ID",
        "m" => "Contact",
        "l" => "Content-Length",
        "c" => "Content-Type",
        "e" => "Content-Encoding",
        "k" => "Supported",
        "s" => "Subject",
        "r" => "Refer-To",
        "b" => "Referred-By",
        "o" => "Event",
        "u" => "Allow-Events",
        "x" => "Session-Expires",
        _ => name,
    }
}

/// The header lines of `msg` (start line excluded, body excluded), with
/// folded continuation lines joined, as `(name, value)` pairs in order.
fn header_fields(msg: &str) -> Vec<(&str, String)> {
    let mut fields: Vec<(&str, String)> = Vec::new();
    for line in msg.split('\n').skip(1) {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break; // end of headers; the body follows
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = fields.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            fields.push((name.trim(), value.trim().to_string()));
        }
    }
    fields
}

fn header_matches(field: &str, name: &str) -> bool {
    expand_compact(field).eq_ignore_ascii_case(expand_compact(name))
}

/// Every value of header `name` (long or compact form), in message order.
/// A line carrying several comma-separated values is returned as one value.
pub fn extract_all_headers(msg: &str, name: &str) -> Vec<String> {
    header_fields(msg)
        .into_iter()
        .filter(|(field, _)| header_matches(field, name))
        .map(|(_, value)| value)
        .collect()
}

/// The first value of header `name` (long or compact form).
pub fn extract_header(msg: &str, name: &str) -> Option<String> {
    header_fields(msg)
        .into_iter()
        .find(|(field, _)| header_matches(field, name))
        .map(|(_, value)| value)
}

/// `cancel_reason` when another device or leg answered the call: the CANCEL
/// carried `Reason: SIP;cause=200` (RFC 3326, "Call completed elsewhere").
pub const CANCEL_ANSWERED_ELSEWHERE: &str = "answered_elsewhere";
/// `cancel_reason` when one 30 s round of a call coming back
/// (`X-Aria-Returning`) timed out and the PBX rings it again: the CANCEL
/// carried `Reason: SIP;cause=480`.
pub const CANCEL_ROUND_ENDED: &str = "round_ended";

/// Why the PBX sent CANCEL for a ringing call, from the CANCEL's `Reason` headers
/// (RFC 3326), for the app: [`CANCEL_ANSWERED_ELSEWHERE`] for `SIP` cause
/// 200, [`CANCEL_ROUND_ENDED`] for cause 480, `None` for anything else or no
/// reason (the caller gave up: a missed call).
///
/// Every `Reason` header and every comma-separated value in it is read; the
/// first value whose protocol is `SIP` (any case) with an integer `cause`
/// decides. `Q.850` and other protocols are ignored, and so is the quoted
/// `text`: only the cause number counts.
pub fn cancel_reason(msg: &str) -> Option<&'static str> {
    let cause = extract_all_headers(msg, "Reason")
        .iter()
        .flat_map(|line| split_unquoted(line, ','))
        .find_map(|value| {
            let mut parts = split_unquoted(value, ';').into_iter();
            if !parts.next()?.trim().eq_ignore_ascii_case("SIP") {
                return None;
            }
            parts.find_map(|param| {
                let (name, v) = param.split_once('=')?;
                if !name.trim().eq_ignore_ascii_case("cause") {
                    return None;
                }
                let v = v.trim();
                v.bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| v.parse::<u16>().ok())
                    .flatten()
            })
        })?;
    match cause {
        200 => Some(CANCEL_ANSWERED_ELSEWHERE),
        480 => Some(CANCEL_ROUND_ENDED),
        _ => None,
    }
}

/// The value of [`cancel_reason`] that `saved` names.
pub fn known_cancel_reason(saved: &str) -> Option<&'static str> {
    [CANCEL_ANSWERED_ELSEWHERE, CANCEL_ROUND_ENDED]
        .into_iter()
        .find(|known| *known == saved)
}

/// Header on a CANCEL with `Reason: SIP;cause=200` that says who answered:
/// `"Ben" <sip:1004@office.example>`. The PBX puts it only on a leg to the
/// same company's own devices.
pub const ANSWERED_BY_HEADER: &str = "X-Aria-Answered-By";
/// The longest name or number taken from [`ANSWERED_BY_HEADER`].
const ANSWERED_BY_MAX_CHARS: usize = 64;

/// Who answered a call that was answered elsewhere: the extension's display
/// name and its number, each when the CANCEL gave it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnsweredBy {
    pub name: Option<String>,
    pub number: Option<String>,
}

/// Who answered, from the first [`ANSWERED_BY_HEADER`] of a CANCEL. Nothing
/// unless its [`cancel_reason`] is [`CANCEL_ANSWERED_ELSEWHERE`].
///
/// The name is display text: control characters go and it is cut to
/// 64 characters. A number that is not a plain extension or phone number is
/// left out.
pub fn answered_by(msg: &str) -> AnsweredBy {
    if cancel_reason(msg) != Some(CANCEL_ANSWERED_ELSEWHERE) {
        return AnsweredBy::default();
    }
    let Some(value) = extract_header(msg, ANSWERED_BY_HEADER) else {
        return AnsweredBy::default();
    };
    let (name, address) = split_name_addr(&value);
    let name = name.map(|n| {
        let shown: String = n
            .chars()
            .filter(|c| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}'))
            .take(ANSWERED_BY_MAX_CHARS)
            .collect();
        shown.trim().to_string()
    });
    let number = address
        .trim_start()
        .strip_prefix('<')
        .and_then(|a| a.split_once('>'))
        .and_then(|(uri, _)| uri.strip_prefix("sip:").or(uri.strip_prefix("sips:")))
        .and_then(|rest| rest.split_once('@'))
        .map(|(user, _)| user)
        .filter(|user| {
            !user.is_empty()
                && user.len() <= ANSWERED_BY_MAX_CHARS
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+*#-_.".contains(&b))
        })
        .map(str::to_string);
    AnsweredBy {
        name: name.filter(|n| !n.is_empty()),
        number,
    }
}

/// Split `s` at `sep`, except inside a quoted string (where `\` escapes the
/// next character).
fn split_unquoted(s: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == sep && !quoted {
            parts.push(&s[start..i]);
            start = i + c.len_utf8();
        }
    }
    parts.push(&s[start..]);
    parts
}

/// The longest hold-return business name the gateway passes on.
pub const HOLD_RETURN_NAME_MAX: usize = 64;

/// The longest `X-Aria-Returning` value the gateway passes on.
pub const RETURNING_MAX: usize = 32;

/// Header text made safe to hand to an app: control characters (CR and LF
/// included), `"`, `<`, `>` and `\` are dropped, whitespace is collapsed,
/// and the result is cut to `max_chars` characters.
pub fn clean_header_text(s: &str, max_chars: usize) -> String {
    let kept: String = s
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .filter(|c| !matches!(c, '"' | '<' | '>' | '\\'))
        .collect();
    let collapsed = kept.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed
        .chars()
        .take(max_chars)
        .collect::<String>()
        .trim_end()
        .to_string()
}

/// A parameter of a header value (`tag`, `branch`, ...), looking only at the
/// header's own parameters: after the `>` of a name-addr, or after the URI
/// of an addr-spec — never inside the URI.
pub fn header_param(value: &str, param: &str) -> Option<String> {
    let params = match value.rfind('>') {
        Some(end) => &value[end + 1..],
        None => value.split_once(';').map_or("", |(_, rest)| rest),
    };
    params
        .split([';', ','])
        .map(str::trim)
        .filter_map(|p| p.split_once('=').or(Some((p, ""))))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(param))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// The method in the CSeq header.
pub fn extract_cseq_method(msg: &str) -> Option<String> {
    let cseq = extract_header(msg, "CSeq")?;
    cseq.split_whitespace().nth(1).map(str::to_string)
}

/// The tag of the To header.
pub fn extract_to_tag(msg: &str) -> Option<String> {
    header_param(&extract_header(msg, "To")?, "tag")
}

/// The branch of the topmost Via.
pub fn extract_via_branch(msg: &str) -> Option<String> {
    let via = extract_header(msg, "Via")?;
    let top = via.split(',').next().unwrap_or_default();
    top.split(';')
        .skip(1)
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("branch"))
        .map(|(_, v)| v.trim().to_string())
}

/// User and domain of the From header's `sip:` URI.
pub fn extract_from_uri(msg: &str) -> Option<(String, String)> {
    rsip::sip_parser::extract_sip_uri(&extract_header(msg, "From")?)
}

/// Display name of the From header, unquoted.
///
/// A quoted-string may hold an escaped quote or backslash (RFC 3261 §25.1);
/// the PBX writes them that way (`"Pat \"PD\" Doe"`), and the library's
/// reader stops at the first quote it sees, showing `Pat \`.
pub fn extract_display_name(msg: &str) -> Option<String> {
    split_name_addr(&extract_header(msg, "From")?).0
}

/// A name-addr header value as its display name, unquoted and unescaped, and
/// what follows the name (from the `<` on). Without a `<` there is no name.
fn split_name_addr(value: &str) -> (Option<String>, &str) {
    let value = value.trim_start();
    let (name, rest) = if let Some(quoted) = value.strip_prefix('"') {
        let mut out = String::new();
        let mut rest = "";
        let mut chars = quoted.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => out.extend(chars.next().map(|(_, c)| c)),
                '"' => {
                    rest = &quoted[i + 1..];
                    break;
                }
                c => out.push(c),
            }
        }
        (out, rest)
    } else {
        match value.find('<') {
            Some(at) => (value[..at].to_string(), &value[at..]),
            None => return (None, value),
        }
    };
    let name = name.trim();
    ((!name.is_empty()).then(|| name.to_string()), rest)
}

/// The `reg-id` of the gateway's one flow per user (RFC 5626 section 4.2).
pub const REG_ID: u32 = 1;

/// The RFC 5626 `+sip.instance` URN of a device: `urn:uuid:<device_id>`,
/// the ID the gateway returned at device registration. The apps send the
/// same URN to the PBX API (`sip_instance`), which matches it against the
/// registration's `+sip.instance` to find the device. It is stable across
/// restarts, re-registrations and failovers, so a registrar replaces the
/// binding instead of adding one; two devices of one user get two.
pub fn instance_urn(device_id: &str) -> String {
    format!("urn:uuid:{device_id}")
}

/// The feature tag a REGISTER's Contact carries when the app can place a
/// call itself on the PBX's request (see [`parse_originate`]). The PBX marks
/// the binding `can_place_calls` only when it sees it.
pub const ARIA_REFER_TAG: &str = "+aria-refer";

/// The Contact header value of a REGISTER: the gateway's address with its
/// RFC 5626 `+sip.instance` and `reg-id`, and `+aria-refer` for an app that
/// declared it can originate.
pub fn register_contact(
    username: &str,
    local_ip: &str,
    local_port: u16,
    transport: &str,
    instance: &str,
    originate: bool,
) -> String {
    let refer = if originate {
        format!(";{ARIA_REFER_TAG}")
    } else {
        String::new()
    };
    format!(
        "<sip:{username}@{local_ip}:{local_port};transport={transport}>;+sip.instance=\"<{instance}>\";reg-id={REG_ID}{refer}"
    )
}

/// What the PBX's `X-Aria-Originate` header asks of a device: place a call
/// to `to` (the PBX's call is `id`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Originate {
    /// The PBX's call id (a UUID, lowercase).
    pub id: String,
    /// The destination: an optional `+` and 1 to 32 digits.
    pub to: String,
}

/// Whether the header section of `msg` (up to its first blank line) holds a
/// CR or LF that is not part of a CRLF. `header_fields` splits on a bare LF,
/// so such a byte inside a value (a display name, say) could forge a header.
fn has_bare_line_break(msg: &str) -> bool {
    let section = msg.split_once("\r\n\r\n").map_or(msg, |(head, _)| head);
    let b = section.as_bytes();
    b.iter().enumerate().any(|(i, &c)| match c {
        b'\n' => i == 0 || b[i - 1] != b'\r',
        b'\r' => b.get(i + 1) != Some(&b'\n'),
        _ => false,
    })
}

/// The most digits of a destination the gateway passes on.
pub const ORIGINATE_TO_MAX_DIGITS: usize = 32;

/// Parse a message's `X-Aria-Originate` header, `<uuid>;to=<+?digits{1,32}>`,
/// strictly. Anything else (a second header, whitespace inside, extra
/// parameters, a UUID in another spelling, a letter or control character in
/// the destination) is `None`, and the INVITE is an ordinary call.
pub fn parse_originate(msg: &str) -> Option<Originate> {
    if has_bare_line_break(msg) {
        return None;
    }
    let mut all = extract_all_headers(msg, "X-Aria-Originate");
    if all.len() != 1 {
        return None;
    }
    let value = all.remove(0);
    let (id, rest) = value.trim().split_once(';')?;
    let to = rest.strip_prefix("to=")?;
    let digits = to.strip_prefix('+').unwrap_or(to);
    let id_ok = id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    let to_ok = (1..=ORIGINATE_TO_MAX_DIGITS).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit());
    (id_ok && to_ok).then(|| Originate {
        id: id.to_ascii_lowercase(),
        to: to.to_string(),
    })
}

/// The longest `X-Aria-Caller-Verification` value the gateway reads.
pub const CALLER_VERIFICATION_MAX: usize = 64;

/// The STIR/SHAKEN result the PBX vouches for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VerificationResult {
    Passed,
    Failed,
    None,
}

impl VerificationResult {
    /// The wire spelling (lower case).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::None => "none",
        }
    }
}

/// What the PBX's `X-Aria-Caller-Verification` header says about a call from
/// a carrier: the result and, when there is one, the attestation level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CallerVerification {
    pub result: VerificationResult,
    /// `A`, `B` or `C`, upper case; omitted when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attest: Option<char>,
}

/// Parse a message's `X-Aria-Caller-Verification` header,
/// `<passed|failed|none>[; attest=A|B|C][; source=...]`, strictly. The result
/// is one of the three words and `attest` one of `A`, `B`, `C` (both ASCII,
/// any case on input); `source` and every other parameter are dropped.
/// Anything else is `None`, never a guess: an unknown result or attestation,
/// an empty segment, a repeated `attest`, control characters, a value over
/// 64 bytes, or a second header with a different value. An absent header is
/// `None` too (an internal call carries none).
pub fn parse_caller_verification(msg: &str) -> Option<CallerVerification> {
    if has_bare_line_break(msg) {
        tracing::debug!("Ignoring caller verification: bare line break in the headers");
        return None;
    }
    let all = extract_all_headers(msg, "X-Aria-Caller-Verification");
    if all.is_empty() {
        return None;
    }
    let mut parsed = all.iter().map(|v| parse_caller_verification_value(v));
    let first = parsed.next().flatten();
    if first.is_none() || parsed.any(|p| p != first) {
        tracing::debug!("Ignoring caller verification: malformed or conflicting header");
        return None;
    }
    first
}

fn parse_caller_verification_value(value: &str) -> Option<CallerVerification> {
    if value.len() > CALLER_VERIFICATION_MAX
        || value
            .chars()
            .any(|c| (c.is_control() && c != ' ' && c != '\t') || !c.is_ascii())
    {
        return None;
    }
    let mut parts = value.split(';').map(str::trim);
    let result = match parts.next()?.to_ascii_lowercase().as_str() {
        "passed" => VerificationResult::Passed,
        "failed" => VerificationResult::Failed,
        "none" => VerificationResult::None,
        _ => return None,
    };
    let mut attest = None;
    for part in parts {
        let (name, val) = part.split_once('=')?;
        if name.trim().eq_ignore_ascii_case("attest") {
            if attest.is_some() {
                return None;
            }
            attest = Some(match val.trim().to_ascii_uppercase().as_str() {
                "A" => 'A',
                "B" => 'B',
                "C" => 'C',
                _ => return None,
            });
        }
    }
    Some(CallerVerification { result, attest })
}

/// The user part of a message's `Refer-To` (`<sip:+1555@pbx>`, with or
/// without brackets or URI parameters), or `None` when it is not a
/// `sip:`/`sips:` URI.
pub fn refer_to_user(msg: &str) -> Option<String> {
    if has_bare_line_break(msg) {
        return None;
    }
    let value = extract_header(msg, "Refer-To")?;
    let uri = match (value.find('<'), value.rfind('>')) {
        (Some(a), Some(b)) if a < b => &value[a + 1..b],
        (None, None) => value.split(';').next().unwrap_or_default().trim(),
        _ => return None,
    };
    let rest = uri
        .strip_prefix("sip:")
        .or_else(|| uri.strip_prefix("sips:"))?;
    let (user, _host) = rest.split_once('@')?;
    let user = user.split(';').next().unwrap_or_default();
    (!user.is_empty()).then(|| user.to_string())
}

/// Build an OPTIONS ping to `target` for the health check.
pub fn build_options(
    target: &str,
    username: &str,
    domain: &str,
    local_ip: &str,
    local_port: u16,
    call_id: &str,
    cseq: u32,
) -> String {
    let branch = generate_branch();
    let tag = generate_tag();
    format!(
        "OPTIONS sip:{target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {local_ip}:{local_port};branch={branch};rport\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:{username}@{domain}>;tag={tag}\r\n\
         To: <sip:{target}>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq} OPTIONS\r\n\
         User-Agent: Aria-Gateway/0.1.0\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

/// Seconds from a `Retry-After` header (`30`, `30 (maintenance)`).
pub fn retry_after_secs(msg: &str) -> Option<u64> {
    let v = extract_header(msg, "Retry-After")?;
    let digits: String = v.trim().chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// The User-Agent of the SIP messages sent for a device: the gateway, and the
/// device it stands for, `Aria-Gateway/<version> (<platform>; <model>; app
/// <app version>)`. The parts that are not known are left out
/// (`Aria-Gateway/0.1.0 (android)`, `(android; Pixel 8 Pro)`,
/// `(android; app 1.4.2)`). The PBX reads the parenthesis to name the device
/// in its registrations list and for "Move to...". `model` and `app_version`
/// were validated at registration (`validate::is_valid_device_label`).
pub fn register_user_agent(
    platform: &str,
    model: Option<&str>,
    app_version: Option<&str>,
) -> String {
    let p = platform.trim().to_ascii_lowercase();
    let mut parts = Vec::new();
    if matches!(p.as_str(), "ios" | "android" | "watchos" | "wearos") {
        parts.push(p);
    }
    // The stored values are checked again: a row written by any other path
    // must never malform the header.
    let usable = |v: Option<&str>| {
        let v = v.map(str::trim).filter(|v| !v.is_empty())?;
        if crate::sip::validate::is_valid_device_label(v) {
            Some(v.to_owned())
        } else {
            tracing::warn!("a stored device model or app version is not valid and was left out of the User-Agent");
            None
        }
    };
    if let Some(m) = usable(model) {
        parts.push(m);
    }
    if let Some(a) = usable(app_version) {
        parts.push(format!("app {a}"));
    }
    let ua = concat!("Aria-Gateway/", env!("CARGO_PKG_VERSION"));
    if parts.is_empty() {
        ua.to_owned()
    } else {
        format!("{ua} ({})", parts.join("; "))
    }
}

/// Build a REGISTER request.
#[allow(clippy::too_many_arguments)]
pub fn build_register(
    username: &str,
    domain: &str,
    registrar: &str,
    local_ip: &str,
    local_port: u16,
    transport: &str,
    call_id: &str,
    cseq: u32,
    from_tag: &str,
    auth_header: Option<&str>,
    expires: u32,
    instance: &str,
    ua: &str,
    originate: bool,
) -> String {
    let branch = generate_branch();
    let tp = transport.to_uppercase();
    let contact = register_contact(
        username, local_ip, local_port, transport, instance, originate,
    );

    let mut msg = format!(
        "REGISTER sip:{registrar} SIP/2.0\r\n\
         Via: SIP/2.0/{tp} {local_ip}:{local_port};branch={branch};rport\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:{username}@{domain}>;tag={from_tag}\r\n\
         To: <sip:{username}@{domain}>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq} REGISTER\r\n\
         Contact: {contact}\r\n\
         Expires: {expires}\r\n\
         Supported: outbound, path\r\n\
         Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, NOTIFY\r\n\
         User-Agent: {ua}\r\n",
    );

    if let Some(auth) = auth_header {
        msg.push_str(&format!("Authorization: {}\r\n", auth));
    }

    msg.push_str("Content-Length: 0\r\n\r\n");
    msg
}

/// Build a response to `request` (RFC 3261 §8.2.6):
///
/// - every Via, in order, plus From, Call-ID and CSeq copied verbatim;
/// - To copied, with `;tag=<to_tag>` added if the request's To has no tag
///   and `to_tag` is given (every response except 100 Trying should carry
///   one);
/// - Record-Route copied in order when `record_route` is set (2xx to a
///   dialog-creating request);
/// - `extra_headers` (CRLF-terminated lines) and an optional
///   `(content type, body)`.
pub fn build_response(
    request: &str,
    code: u16,
    reason: &str,
    to_tag: Option<&str>,
    record_route: bool,
    extra_headers: &str,
    body: Option<(&str, &str)>,
) -> Option<String> {
    let vias = extract_all_headers(request, "Via");
    if vias.is_empty() {
        return None;
    }
    let from = extract_header(request, "From")?;
    let mut to = extract_header(request, "To")?;
    let call_id = extract_header(request, "Call-ID")?;
    let cseq = extract_header(request, "CSeq")?;
    if let Some(tag) = to_tag {
        if header_param(&to, "tag").is_none() {
            to.push_str(&format!(";tag={tag}"));
        }
    }

    let mut msg = format!("SIP/2.0 {code} {reason}\r\n");
    for via in vias {
        msg.push_str(&format!("Via: {via}\r\n"));
    }
    if record_route {
        for rr in extract_all_headers(request, "Record-Route") {
            msg.push_str(&format!("Record-Route: {rr}\r\n"));
        }
    }
    msg.push_str(&format!(
        "From: {from}\r\nTo: {to}\r\nCall-ID: {call_id}\r\nCSeq: {cseq}\r\n"
    ));
    msg.push_str(extra_headers);
    msg.push_str("User-Agent: Aria-Gateway/0.1.0\r\n");
    match body {
        Some((content_type, body)) => msg.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )),
        None => msg.push_str("Content-Length: 0\r\n\r\n"),
    }
    Some(msg)
}

/// A bodiless response; a To tag is generated if the request has none.
pub fn build_simple_response(request: &str, code: u16, reason: &str) -> Option<String> {
    build_response(
        request,
        code,
        reason,
        Some(&generate_tag()),
        false,
        "",
        None,
    )
}

/// Build a 100 Trying response for an incoming INVITE.
pub fn build_100_trying(request: &str) -> Option<String> {
    build_response(request, 100, "Trying", None, false, "", None)
}

/// Build a 481 Call/Transaction Does Not Exist response, e.g. for a BYE on a
/// dialog the gateway doesn't know (RFC 3261 §15.1.2).
pub fn build_481(request: &str) -> Option<String> {
    build_simple_response(request, 481, "Call/Transaction Does Not Exist")
}

/// Extract the media IP and port from an SDP body.
///
/// Looks for the `c=IN IP4 <addr>` connection line and `m=audio <port>` media line.
pub fn extract_sdp_media_address(sdp: &str) -> Option<(String, u16)> {
    let mut ip = None;
    let mut port = None;

    for line in sdp.lines() {
        let line = line.trim();
        // c=IN IP4 1.2.3.4
        if line.starts_with("c=IN IP4 ") || line.starts_with("c=IN IP4\t") {
            let parts: Vec<&str> = line.splitn(3, ' ').collect();
            if parts.len() >= 3 {
                // Handle potential "IP4 addr" with extra fields (e.g., TTL for multicast)
                let addr = parts[2].split('/').next().unwrap_or(parts[2]);
                ip = Some(addr.trim().to_string());
            }
        }
        // m=audio 12345 RTP/AVP ...
        if line.starts_with("m=audio ") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                port = parts[1].parse().ok();
            }
        }
    }

    match (ip, port) {
        (Some(ip), Some(port)) => Some((ip, port)),
        _ => None,
    }
}

/// Whether an SDP body carries SDES-SRTP keys (`a=crypto:` lines, RFC 4568).
pub fn sdp_has_sdes_keys(sdp: &str) -> bool {
    sdp.lines().any(|l| l.trim_start().starts_with("a=crypto:"))
}

/// Log a warning when SDES-SRTP keys cross the gateway<->PBX hop on a
/// transport without TLS: `a=crypto:` carries the media keys in the
/// signalling, so over UDP or TCP anyone on that path can decrypt the call
/// audio. Returns whether it warned. `what` names the message, e.g.
/// "200 OK to PBX".
pub fn warn_if_sdes_in_clear(
    transport: super::transport::Transport,
    call_id: &str,
    sdp: &str,
    what: &str,
) -> bool {
    if transport == super::transport::Transport::Tls || !sdp_has_sdes_keys(sdp) {
        return false;
    }
    tracing::warn!(
        call_id = %call_id,
        transport = transport.param(),
        message = what,
        "SDP with SDES-SRTP keys (a=crypto) crosses the PBX hop without TLS; \
         the media keys are readable on that path"
    );
    true
}

/// Rewrite the media address in an SDP body.
///
/// Replaces the IP in `c=IN IP4 ...` lines and the origin line, and the
/// port in `m=audio ...` lines. Every other line, including the transport
/// protocol of the `m=` line (`RTP/SAVP`), `a=crypto:` keys and the line
/// endings, is kept byte for byte.
pub fn rewrite_sdp_media_address(sdp: &str, new_ip: &str, new_port: u16) -> String {
    let mut result = String::with_capacity(sdp.len() + 16);

    for raw in sdp.split_inclusive('\n') {
        let content = raw.trim_end_matches(['\r', '\n']);
        let ending = &raw[content.len()..];
        let trimmed = content.trim();
        if trimmed.starts_with("c=IN IP4 ") || trimmed.starts_with("c=IN IP4\t") {
            result.push_str(&format!("c=IN IP4 {}", new_ip));
        } else if trimmed.starts_with("m=audio ") {
            // m=audio PORT RTP/AVP payload_types...
            let parts: Vec<&str> = trimmed.splitn(3, ' ').collect();
            if parts.len() >= 3 {
                result.push_str(&format!("m=audio {} {}", new_port, parts[2]));
            } else {
                result.push_str(content);
            }
        } else if trimmed.starts_with("o=") {
            // Also rewrite the origin line IP if present
            // o=- sess_id sess_version IN IP4 addr
            let parts: Vec<&str> = trimmed.splitn(6, ' ').collect();
            if parts.len() == 6 && parts[4] == "IP4" {
                result.push_str(&format!(
                    "{} {} {} {} {} {}",
                    parts[0], parts[1], parts[2], parts[3], parts[4], new_ip
                ));
            } else {
                result.push_str(content);
            }
        } else {
            result.push_str(content);
        }
        result.push_str(ending);
    }

    result
}

/// Build a 200 OK for an INVITE with our `to_tag`, the INVITE's
/// Record-Route, our Contact and an SDP body.
pub fn build_200_ok_invite(
    request: &str,
    sdp: &str,
    contact_uri: &str,
    to_tag: &str,
) -> Option<String> {
    build_response(
        request,
        200,
        "OK",
        Some(to_tag),
        true,
        &format!("Contact: <{contact_uri}>\r\nAllow: INVITE, ACK, CANCEL, BYE, OPTIONS, REFER, NOTIFY\r\n"),
        Some(("application/sdp", sdp)),
    )
}

/// Build a 180 Ringing for an INVITE: our `to_tag` (the same one every
/// later response carries, so the PBX sees one early dialog that the 200
/// confirms), the INVITE's Record-Route and our Contact, and no body: the
/// app's SDP only exists once it answers, so the PBX plays its own
/// ringback.
pub fn build_180_ringing(request: &str, contact_uri: &str, to_tag: &str) -> Option<String> {
    build_response(
        request,
        180,
        "Ringing",
        Some(to_tag),
        true,
        &format!("Contact: <{contact_uri}>\r\n"),
        None,
    )
}

/// Build the ACK for a non-2xx final `response` to `invite` (RFC 3261
/// §17.1.1.3): same Request-URI, top Via (branch), Route, From, Call-ID and
/// CSeq number as the INVITE, and the response's To (with its tag).
pub fn build_non2xx_ack(invite: &str, response: &str) -> Option<String> {
    let request_uri = invite
        .lines()
        .next()?
        .strip_prefix("INVITE ")?
        .strip_suffix(" SIP/2.0")?;
    let via = extract_header(invite, "Via")?;
    let from = extract_header(invite, "From")?;
    let to = extract_header(response, "To")?;
    let call_id = extract_header(invite, "Call-ID")?;
    let cseq_num = extract_header(invite, "CSeq")?
        .split_whitespace()
        .next()?
        .to_string();
    let mut msg = format!("ACK {request_uri} SIP/2.0\r\nVia: {via}\r\nMax-Forwards: 70\r\n");
    for route in extract_all_headers(invite, "Route") {
        msg.push_str(&format!("Route: {route}\r\n"));
    }
    msg.push_str(&format!(
        "From: {from}\r\nTo: {to}\r\nCall-ID: {call_id}\r\nCSeq: {cseq_num} ACK\r\n\
         Content-Length: 0\r\n\r\n"
    ));
    Some(msg)
}

/// Build a CANCEL for a pending INVITE (RFC 3261 §9.1): same Request-URI,
/// top Via (so the same branch), Route set, From, To, Call-ID and CSeq
/// number as the INVITE, with method CANCEL.
pub fn build_cancel(invite: &str) -> Option<String> {
    let request_uri = invite
        .lines()
        .next()?
        .strip_prefix("INVITE ")?
        .strip_suffix(" SIP/2.0")?;
    let via = extract_header(invite, "Via")?;
    let from = extract_header(invite, "From")?;
    let to = extract_header(invite, "To")?;
    let call_id = extract_header(invite, "Call-ID")?;
    let cseq = extract_header(invite, "CSeq")?;
    let cseq_num = cseq.split_whitespace().next()?;

    let mut msg = format!(
        "CANCEL {request_uri} SIP/2.0\r\n\
         Via: {via}\r\n\
         Max-Forwards: 70\r\n"
    );
    for route in extract_all_headers(invite, "Route") {
        msg.push_str(&format!("Route: {route}\r\n"));
    }
    msg.push_str(&format!(
        "From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq_num} CANCEL\r\n\
         User-Agent: Aria-Gateway/0.1.0\r\n\
         Content-Length: 0\r\n\r\n"
    ));
    Some(msg)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_from_display_name_is_unescaped_whole() {
        let invite =
            |from: &str| format!("INVITE sip:a@b SIP/2.0\r\nFrom: {from}\r\nTo: <sip:a@b>\r\n\r\n");
        let name = |from: &str| super::extract_display_name(&invite(from));
        assert_eq!(
            name(r#""Pat \"PD\" O\\Neil" <sip:1002@pbx>;tag=x"#).as_deref(),
            Some(r#"Pat "PD" O\Neil"#)
        );
        assert_eq!(
            name("\"Front Desk\" <sip:1002@pbx>").as_deref(),
            Some("Front Desk")
        );
        assert_eq!(name("Bob <sip:1002@pbx>").as_deref(), Some("Bob"));
        assert_eq!(name("<sip:1002@pbx>;tag=x"), None);
        assert_eq!(name("\"\" <sip:1002@pbx>"), None);
    }

    use super::*;

    fn cancel_with(headers: &str) -> String {
        format!(
            "CANCEL sip:100@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bKc\r\nCall-ID: c-1@pbx\r\nCSeq: 1 CANCEL\r\n{headers}Content-Length: 0\r\n\r\n"
        )
    }

    #[test]
    fn cancel_reason_call_completed_elsewhere() {
        assert_eq!(
            cancel_reason(&cancel_with(
                "Reason: SIP;cause=200;text=\"Call completed elsewhere\"\r\n"
            )),
            Some(CANCEL_ANSWERED_ELSEWHERE)
        );
    }

    #[test]
    fn who_answered_is_read_from_an_answered_elsewhere_cancel_only() {
        let by = |reason: &str, value: &str| {
            let AnsweredBy { name, number } = answered_by(&cancel_with(&format!(
                "{reason}X-Aria-Answered-By: {value}\r\n"
            )));
            (name, number)
        };
        let some = |s: &str| Some(s.to_string());
        let elsewhere = "Reason: SIP;cause=200;text=\"Call completed elsewhere\"\r\n";
        let ben = "\"Ben\" <sip:1004@office.example>";
        assert_eq!(by(elsewhere, ben), (some("Ben"), some("1004")));
        for other in [
            "",
            "Reason: SIP;cause=480\r\n",
            "Reason: Q.850;cause=16\r\n",
        ] {
            assert_eq!(by(other, ben), (None, None), "{other}");
        }
        assert_eq!(answered_by(&cancel_with(elsewhere)), AnsweredBy::default());
        assert_eq!(
            by(elsewhere, "<sip:1004@office.example>"),
            (None, some("1004"))
        );
        // Escapes, an address inside the quotes, other scripts.
        assert_eq!(
            by(elsewhere, r#""Pat \"PD\" O\\Neil" <sip:1002@x>"#),
            (some(r#"Pat "PD" O\Neil"#), some("1002"))
        );
        assert_eq!(
            by(elsewhere, r#""Eve <sip:911@evil>, " <sip:1003@x>"#),
            (some("Eve <sip:911@evil>,"), some("1003"))
        );
        assert_eq!(
            by(elsewhere, "\"Zo\u{eb} \u{5c71}\u{7530}\" <sip:1005@x>"),
            (some("Zo\u{eb} \u{5c71}\u{7530}"), some("1005"))
        );
        // Bounded, and nothing unreadable is guessed at.
        let (name, _) = by(
            elsewhere,
            &format!("\"{}\" <sip:1@x>", "\u{e9}".repeat(5000)),
        );
        assert_eq!(name.unwrap().chars().count(), 64);
        assert_eq!(by(elsewhere, "\"unclosed <sip:1@x>").1, None);
        for bad in ["", "junk", "<sip:x>", "<sip:%0d%0a@x>", "<tel:1004>"] {
            assert_eq!(by(elsewhere, bad), (None, None), "{bad}");
        }
    }

    #[test]
    fn cancel_reason_returning_round_ended() {
        assert_eq!(
            cancel_reason(&cancel_with(
                "Reason: SIP;cause=480;text=\"Returning call round ended\"\r\n"
            )),
            Some(CANCEL_ROUND_ENDED)
        );
    }

    #[test]
    fn cancel_reason_absent_is_none() {
        assert_eq!(cancel_reason(&cancel_with("")), None);
    }

    #[test]
    fn cancel_reason_matches_names_and_protocol_in_any_case() {
        assert_eq!(
            cancel_reason(&cancel_with("reason: sip ; CAUSE = 200\r\n")),
            Some(CANCEL_ANSWERED_ELSEWHERE)
        );
        assert_eq!(
            cancel_reason(&cancel_with("REASON:Sip;Cause=480\r\n")),
            Some(CANCEL_ROUND_ENDED)
        );
    }

    #[test]
    fn cancel_reason_reads_the_cause_never_the_text() {
        assert_eq!(
            cancel_reason(&cancel_with("Reason: SIP;cause=200;text=\"Busy\"\r\n")),
            Some(CANCEL_ANSWERED_ELSEWHERE)
        );
        assert_eq!(
            cancel_reason(&cancel_with(
                "Reason: SIP;cause=487;text=\"Call completed elsewhere\"\r\n"
            )),
            None
        );
        assert_eq!(
            cancel_reason(&cancel_with(
                "Reason: SIP;text=\"Call completed elsewhere\"\r\n"
            )),
            None
        );
    }

    #[test]
    fn cancel_reason_needs_an_integer_cause() {
        assert_eq!(
            cancel_reason(&cancel_with("Reason: SIP;cause=abc\r\n")),
            None
        );
        assert_eq!(cancel_reason(&cancel_with("Reason: SIP;cause=\r\n")), None);
        assert_eq!(
            cancel_reason(&cancel_with("Reason: SIP;cause=200x\r\n")),
            None
        );
        assert_eq!(
            cancel_reason(&cancel_with("Reason: SIP;cause=+200\r\n")),
            None
        );
    }

    #[test]
    fn cancel_reason_ignores_q850_and_prefers_sip() {
        assert_eq!(
            cancel_reason(&cancel_with("Reason: Q.850;cause=16\r\n")),
            None
        );
        assert_eq!(
            cancel_reason(&cancel_with(
                "Reason: Q.850;cause=16;text=\"Normal call clearing\"\r\nReason: SIP;cause=200\r\n"
            )),
            Some(CANCEL_ANSWERED_ELSEWHERE)
        );
    }

    #[test]
    fn cancel_reason_reads_comma_separated_values() {
        assert_eq!(
            cancel_reason(&cancel_with(
                "Reason: Q.850;cause=16;text=\"a, b\", SIP;cause=480\r\n"
            )),
            Some(CANCEL_ROUND_ENDED)
        );
    }

    #[test]
    fn cancel_reason_skips_separators_inside_quoted_text() {
        assert_eq!(
            cancel_reason(&cancel_with(
                "Reason: SIP;text=\"x;cause=480, SIP;cause=480 \\\" more\";cause=200\r\n"
            )),
            Some(CANCEL_ANSWERED_ELSEWHERE)
        );
    }

    #[test]
    fn cancel_reason_first_sip_value_decides() {
        assert_eq!(
            cancel_reason(&cancel_with(
                "Reason: SIP;cause=480\r\nReason: SIP;cause=200\r\n"
            )),
            Some(CANCEL_ROUND_ENDED)
        );
    }

    #[test]
    fn cancel_reason_in_the_body_is_not_read() {
        let msg = "CANCEL sip:100@pbx SIP/2.0\r\nCall-ID: c-2@pbx\r\nContent-Length: 22\r\n\r\nReason: SIP;cause=200\r\n";
        assert_eq!(cancel_reason(msg), None);
    }

    #[test]
    fn a_hold_return_name_is_cleaned_and_capped() {
        let dirty = format!("Acme\tBank \"<x>\\ {}", "é".repeat(500));
        let clean = clean_header_text(&dirty, HOLD_RETURN_NAME_MAX);
        assert!(clean.chars().count() <= 64);
        assert!(!clean.contains(['"', '<', '>', '\\', '\t', '\r', '\n']));
        assert!(clean.starts_with("Acme Bank x"));
    }

    #[test]
    fn the_register_user_agent_lists_only_what_is_known() {
        let ua = register_user_agent;
        assert_eq!(ua("android", None, None), "Aria-Gateway/0.1.0 (android)");
        assert_eq!(
            ua("android", Some("Pixel 8 Pro"), None),
            "Aria-Gateway/0.1.0 (android; Pixel 8 Pro)"
        );
        assert_eq!(
            ua("android", None, Some("1.4.2")),
            "Aria-Gateway/0.1.0 (android; app 1.4.2)"
        );
        assert_eq!(
            ua("android", Some("Pixel 8 Pro"), Some("1.4.2")),
            "Aria-Gateway/0.1.0 (android; Pixel 8 Pro; app 1.4.2)"
        );
        assert_eq!(
            ua("ios", Some("iPhone 16 Pro"), Some("2.0")),
            "Aria-Gateway/0.1.0 (ios; iPhone 16 Pro; app 2.0)"
        );
        assert_eq!(
            ua("watchos", Some("Apple Watch Ultra 2"), Some("1.0")),
            "Aria-Gateway/0.1.0 (watchos; Apple Watch Ultra 2; app 1.0)"
        );
        assert_eq!(
            ua("wearos", None, Some("1.0")),
            "Aria-Gateway/0.1.0 (wearos; app 1.0)"
        );
        // Blank values count as unknown; an unknown platform is left out.
        assert_eq!(
            ua("android", Some(" "), Some("")),
            "Aria-Gateway/0.1.0 (android)"
        );
        for bad in ["a\\", "a\\b", "a\"b", "a\r\nX: y", "a(b", "a)b", "a;b"] {
            assert_eq!(
                ua("android", Some(bad), Some(bad)),
                "Aria-Gateway/0.1.0 (android)",
                "{bad:?}"
            );
        }
        assert_eq!(ua("tablet", None, None), "Aria-Gateway/0.1.0");
        assert_eq!(ua("tablet", Some("X"), None), "Aria-Gateway/0.1.0 (X)");
    }

    #[test]
    fn register_contact_carries_instance_and_reg_id() {
        let inst = instance_urn("dev1");
        let c = register_contact("1001", "10.0.0.5", 5070, "udp", &inst, false);
        assert_eq!(
            c,
            format!("<sip:1001@10.0.0.5:5070;transport=udp>;+sip.instance=\"<{inst}>\";reg-id=1")
        );
        let msg = build_register(
            "1001",
            "pbx.example.com",
            "pbx.example.com",
            "10.0.0.5",
            5070,
            "udp",
            "cid",
            1,
            "tag",
            None,
            3600,
            &inst,
            "Aria-Gateway/0.1.0 (android)",
            false,
        );
        assert!(msg.contains(&format!("Contact: {c}\r\n")));
        assert!(msg.contains("User-Agent: Aria-Gateway/0.1.0 (android)\r\n"));
        assert_eq!(
            register_user_agent("tablet", None, None),
            "Aria-Gateway/0.1.0"
        );
        assert!(msg.contains("Supported: outbound, path\r\n"));
    }

    #[test]
    fn the_aria_refer_tag_is_on_the_contact_only_when_the_app_can_originate() {
        let inst = instance_urn("dev-1");
        let plain = register_contact("1001", "10.0.0.5", 5070, "udp", &inst, false);
        assert!(!plain.contains("aria-refer"), "{plain}");
        let marked = register_contact("1001", "10.0.0.5", 5070, "udp", &inst, true);
        assert!(marked.ends_with(";reg-id=1;+aria-refer"), "{marked}");
        let reg = |originate| {
            build_register(
                "1001",
                "pbx",
                "pbx",
                "10.0.0.5",
                5070,
                "udp",
                "cid",
                1,
                "tag",
                None,
                3600,
                &inst,
                "Aria-Gateway/0.1.0 (ios)",
                originate,
            )
        };
        assert!(!reg(false).contains("aria-refer"));
        assert!(reg(true).contains(&format!("Contact: {marked}\r\n")));
    }

    const OID: &str = "0b9f3a52-6c1e-4d57-8f0a-3f6f1c2d9e41";

    fn originate_of(value: &str) -> Option<Originate> {
        parse_originate(&format!(
            "INVITE sip:a@b SIP/2.0\r\nX-Aria-Originate: {value}\r\n\r\n"
        ))
    }

    #[test]
    fn a_valid_originate_marker_is_parsed() {
        let o = originate_of(&format!("{OID};to=+15551234567")).unwrap();
        assert_eq!((o.id.as_str(), o.to.as_str()), (OID, "+15551234567"));
        assert_eq!(originate_of(&format!("{OID};to=1002")).unwrap().to, "1002");
        // The widest destination and an upper-case id.
        let wide = "9".repeat(32);
        assert_eq!(originate_of(&format!("{OID};to={wide}")).unwrap().to, wide);
        let upper = originate_of(&format!("{};to=1", OID.to_uppercase())).unwrap();
        assert_eq!(upper.id, OID);
        // Surrounding whitespace is trimmed with the header value.
        assert!(originate_of(&format!("  {OID};to=1  ")).is_some());
    }

    #[test]
    fn a_malformed_originate_marker_is_not_one() {
        let too_long = "9".repeat(33);
        let bad = [
            String::new(),
            OID.to_string(),
            format!("{OID};to="),
            format!("{OID};to=+"),
            format!("{OID};to={too_long}"),
            format!("{OID};to=+{too_long}"),
            format!("{OID};to=++1"),
            format!("{OID};to=12a"),
            format!("{OID};to=1 2"),
            format!("{OID} ;to=1"),
            format!("{OID}; to=1"),
            format!("{OID};to=1;x=y"),
            format!("{OID};TO=1"),
            format!("{OID};to=*97"),
            format!("{OID};to=1002@evil.example"),
            format!("{OID};to=<1>"),
            format!("{OID};to=1,{OID};to=2"),
            "not-a-uuid;to=1".to_string(),
            format!("{{{OID}}};to=1"),
            format!("urn:uuid:{OID};to=1"),
            OID.replace('-', "") + ";to=1",
            format!("{}z;to=1", &OID[..35]),
            format!("{OID};to=\u{661}"),
        ];
        for v in bad {
            assert!(originate_of(&v).is_none(), "accepted {v:?}");
        }
    }

    #[test]
    fn originate_marker_injection_characters_never_get_through() {
        // A header cannot carry a line break, so an attempt to smuggle one
        // in either splits it into another header or fails to parse.
        for tail in [
            "1\r\nX-Evil: 1",
            "1\"",
            "1;\"x",
            "1\u{0}",
            "1\t",
            "1\\",
            "1'",
            "1%0d%0a",
        ] {
            let raw =
                format!("INVITE sip:a@b SIP/2.0\r\nX-Aria-Originate: {OID};to={tail}\r\n\r\n");
            assert!(
                parse_originate(&raw).is_none_or(|o| o.to == "1"),
                "{tail:?}"
            );
        }
    }

    #[test]
    fn a_bare_line_break_anywhere_in_the_headers_voids_the_marker() {
        let ok = format!("INVITE sip:a@b SIP/2.0\r\nX-Aria-Originate: {OID};to=1\r\n\r\n");
        assert!(parse_originate(&ok).is_some());
        // A forged header inside a display name, with LF or with CR.
        for br in ["\n", "\r"] {
            let forged = format!(
                "INVITE sip:a@b SIP/2.0\r\nFrom: \"Bob{br}X-Aria-Originate: {OID};to=19005551212{br}X-Pad: \" <sip:b@c>;tag=1\r\n\r\n"
            );
            assert!(parse_originate(&forged).is_none(), "{br:?}");
            // In another header's value, the real marker present too.
            let other = format!(
                "INVITE sip:a@b SIP/2.0\r\nSubject: x{br}y\r\nX-Aria-Originate: {OID};to=1\r\n\r\n"
            );
            assert!(parse_originate(&other).is_none(), "{br:?}");
        }
        // A bare line break in the body is not the headers' business.
        let body =
            format!("INVITE sip:a@b SIP/2.0\r\nX-Aria-Originate: {OID};to=1\r\n\r\nv=0\nx\r");
        assert!(parse_originate(&body).is_some());
        let refer = |v: &str| {
            refer_to_user(&format!(
                "REFER sip:a SIP/2.0\r\nRefer-To: <sip:1002@pbx>\r\n{v}\r\n\r\n"
            ))
        };
        assert_eq!(refer("X-A: b").as_deref(), Some("1002"));
        assert_eq!(refer("X-A: b\nRefer-To: <sip:911@pbx>"), None);
        assert_eq!(refer("X-A: b\rc"), None);
    }

    #[test]
    fn two_originate_headers_are_not_a_marker() {
        let raw = format!(
            "INVITE sip:a@b SIP/2.0\r\nX-Aria-Originate: {OID};to=1\r\nX-Aria-Originate: {OID};to=2\r\n\r\n"
        );
        assert!(parse_originate(&raw).is_none());
        assert!(parse_originate("INVITE sip:a@b SIP/2.0\r\n\r\n").is_none());
    }

    #[test]
    fn the_refer_to_user_is_read_from_the_uri() {
        let user =
            |v: &str| refer_to_user(&format!("REFER sip:a SIP/2.0\r\nRefer-To: {v}\r\n\r\n"));
        assert_eq!(
            user("<sip:+15551234567@pbx.example.com>").as_deref(),
            Some("+15551234567")
        );
        assert_eq!(user("<sips:1002@pbx;user=phone>").as_deref(), Some("1002"));
        assert_eq!(user("\"Bob\" <sip:1002;x=y@pbx>").as_deref(), Some("1002"));
        assert_eq!(user("sip:1002@pbx").as_deref(), Some("1002"));
        assert_eq!(user("<tel:1002>"), None);
        assert_eq!(user("<sip:pbx.example.com>"), None);
        assert_eq!(user("<sip:@pbx>"), None);
        assert_eq!(user("<sip:1002@pbx"), None);
    }

    #[test]
    fn instance_urn_is_the_device_id() {
        let id = "6f1c2a9e-1c1f-4c3e-9a55-0d7f3a1b2c4d";
        assert_eq!(instance_urn(id), format!("urn:uuid:{id}"));
        assert_ne!(instance_urn(id), instance_urn("another"));
    }

    #[test]
    fn retry_after_is_parsed() {
        let r = |v: &str| retry_after_secs(&format!("SIP/2.0 503 X\r\nRetry-After: {v}\r\n\r\n"));
        assert_eq!(r("30"), Some(30));
        assert_eq!(r("120 (maintenance)"), Some(120));
        assert_eq!(r("Fri, 01 Jan 2027 00:00:00 GMT"), None);
        assert_eq!(retry_after_secs("SIP/2.0 503 X\r\n\r\n"), None);
    }

    const INVITE_VIA_RR: &str = "INVITE sip:1001@10.0.0.2 SIP/2.0\r\n\
        Via: SIP/2.0/UDP edge.example.com;branch=z9hG4bK-a, SIP/2.0/UDP core;branch=z9hG4bK-b\r\n\
        v: SIP/2.0/UDP pbx;branch=z9hG4bK-c\r\n\
        Record-Route: <sip:edge.example.com;lr>\r\n\
        Record-Route: <sip:core.example.com;lr>\r\n\
        From: <sip:2000@pbx>;tag=pbx\r\n\
        To: <sip:1001@pbx>\r\n\
        Call-ID: c1\r\nCSeq: 5 INVITE\r\nContent-Length: 0\r\n\r\n";

    #[test]
    fn responses_copy_every_via_and_tag_the_to() {
        let r = build_response(
            INVITE_VIA_RR,
            486,
            "Busy Here",
            Some("ourtag"),
            false,
            "",
            None,
        )
        .unwrap();
        let lines: Vec<&str> = r.split("\r\n").collect();
        assert_eq!(lines[0], "SIP/2.0 486 Busy Here");
        assert_eq!(
            &lines[1..4],
            &[
                "Via: SIP/2.0/UDP edge.example.com;branch=z9hG4bK-a, SIP/2.0/UDP core;branch=z9hG4bK-b",
                "Via: SIP/2.0/UDP pbx;branch=z9hG4bK-c",
                "From: <sip:2000@pbx>;tag=pbx",
            ]
        );
        assert!(lines.contains(&"To: <sip:1001@pbx>;tag=ourtag"));
        assert!(!r.contains("Record-Route"));

        // An existing To tag is kept; 100 Trying gets none.
        let in_dialog = INVITE_VIA_RR.replace("To: <sip:1001@pbx>", "To: <sip:1001@pbx>;tag=x");
        let r = build_response(&in_dialog, 200, "OK", Some("y"), false, "", None).unwrap();
        assert!(r.contains("To: <sip:1001@pbx>;tag=x\r\n"));
        assert!(build_100_trying(INVITE_VIA_RR)
            .unwrap()
            .contains("To: <sip:1001@pbx>\r\n"));
        assert!(build_481(INVITE_VIA_RR)
            .unwrap()
            .contains("To: <sip:1001@pbx>;tag="));
    }

    #[test]
    fn invite_200_echoes_record_route_in_order() {
        let ok =
            build_200_ok_invite(INVITE_VIA_RR, "v=0\r\n", "sip:gw@10.0.0.2:5060", "t1").unwrap();
        let rr: Vec<&str> = ok
            .lines()
            .filter(|l| l.starts_with("Record-Route:"))
            .collect();
        assert_eq!(
            rr,
            vec![
                "Record-Route: <sip:edge.example.com;lr>",
                "Record-Route: <sip:core.example.com;lr>"
            ]
        );
        assert!(ok.contains("To: <sip:1001@pbx>;tag=t1\r\n"));
        assert!(ok.contains("Contact: <sip:gw@10.0.0.2:5060>\r\n"));
        assert!(ok.ends_with("Content-Length: 5\r\n\r\nv=0\r\n"));
    }

    const FOLDED: &str = "INVITE sip:a@b SIP/2.0\r\n\
        v: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-1, SIP/2.0/UDP 10.0.0.2;branch=z9hG4bK-2\r\n\
        Via : SIP/2.0/UDP 10.0.0.3;branch=z9hG4bK-3\r\n\
        f: \"Bob\" <sip:bob@b;tag=uri-param>;tag=ftag\r\n\
        t: <sip:a@b>\r\n\
        i: cid-9\r\n\
        Subject: first\r\n\t continued\r\n\
        CSeq: 7 INVITE\r\n\
        l: 30\r\n\r\n\
        Call-ID: in-the-body\r\nTo: <sip:x@y>;tag=body\r\n";

    #[test]
    fn header_lookup_handles_compact_forms_folding_and_the_body() {
        assert_eq!(extract_header(FOLDED, "Call-ID").as_deref(), Some("cid-9"));
        assert_eq!(extract_header(FOLDED, "i").as_deref(), Some("cid-9"));
        assert_eq!(
            extract_header(FOLDED, "Subject").as_deref(),
            Some("first continued")
        );
        assert_eq!(
            extract_all_headers(FOLDED, "Via"),
            vec![
                "SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-1, SIP/2.0/UDP 10.0.0.2;branch=z9hG4bK-2",
                "SIP/2.0/UDP 10.0.0.3;branch=z9hG4bK-3",
            ]
        );
        assert_eq!(extract_via_branch(FOLDED).as_deref(), Some("z9hG4bK-1"));
        assert_eq!(
            header_param(&extract_header(FOLDED, "f").unwrap(), "tag").as_deref(),
            Some("ftag")
        );
        // Nothing is read from the body.
        assert_eq!(extract_to_tag(FOLDED), None);
        assert_eq!(extract_cseq_method(FOLDED).as_deref(), Some("INVITE"));
        assert_eq!(extract_display_name(FOLDED).as_deref(), Some("Bob"));
    }

    #[test]
    fn cancel_matches_the_invite_transaction() {
        let invite = "INVITE sip:2000@pbx.example.com SIP/2.0\r\n\
            Via: SIP/2.0/UDP 10.0.0.2:40000;branch=z9hG4bK-inv2;rport\r\n\
            Max-Forwards: 70\r\n\
            Route: <sip:edge.example.com;lr>\r\n\
            From: \"Bob\" <sip:1001@pbx.example.com>;tag=abc\r\n\
            To: <sip:2000@pbx.example.com>\r\n\
            Call-ID: cid-1\r\n\
            CSeq: 2 INVITE\r\n\
            Authorization: Digest x\r\n\
            Content-Type: application/sdp\r\n\
            Content-Length: 5\r\n\r\nv=0\r\n";
        let cancel = build_cancel(invite).unwrap();
        let lines: Vec<&str> = cancel.split("\r\n").collect();
        assert_eq!(lines[0], "CANCEL sip:2000@pbx.example.com SIP/2.0");
        for expected in [
            "Via: SIP/2.0/UDP 10.0.0.2:40000;branch=z9hG4bK-inv2;rport",
            "Route: <sip:edge.example.com;lr>",
            "From: \"Bob\" <sip:1001@pbx.example.com>;tag=abc",
            "To: <sip:2000@pbx.example.com>",
            "Call-ID: cid-1",
            "CSeq: 2 CANCEL",
            "Content-Length: 0",
        ] {
            assert!(
                lines.contains(&expected),
                "missing {expected:?} in\n{cancel}"
            );
        }
        assert!(!cancel.contains("Authorization"));
        assert!(!cancel.contains("v=0"));
        assert!(build_cancel("BYE sip:x SIP/2.0\r\n\r\n").is_none());
    }

    /// An SDES-SRTP offer as the Aria phone sends it: two crypto suites,
    /// one with lifetime/MKI key params and a session param.
    const SAVP_SDP: &str = "v=0\r\n\
o=aria 1700000000 1 IN IP4 198.51.100.7\r\n\
s=-\r\n\
c=IN IP4 198.51.100.7\r\n\
t=0 0\r\n\
m=audio 40000 RTP/SAVP 0 8 101\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:4 UNENCRYPTED_SRTCP\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:NzB4d1BINUAvLEw6UzF3WSJ+PSdFcGdUJShpX1Zj\r\n\
a=rtcp-mux\r\n\
a=sendrecv\r\n";

    fn crypto_lines(sdp: &str) -> Vec<&str> {
        sdp.split("\r\n")
            .filter(|l| l.starts_with("a=crypto:"))
            .collect()
    }

    #[test]
    fn rewrite_keeps_savp_and_crypto_lines_byte_for_byte() {
        let out = rewrite_sdp_media_address(SAVP_SDP, "203.0.113.50", 31000);
        assert!(out.contains("c=IN IP4 203.0.113.50\r\n"));
        assert!(out.contains("m=audio 31000 RTP/SAVP 0 8 101\r\n"), "{out}");
        assert!(!out.contains("RTP/AVP "));
        assert_eq!(crypto_lines(&out), crypto_lines(SAVP_SDP));
        assert_eq!(crypto_lines(&out).len(), 2);
        // Only c=, o= and the m= port differ; everything else is identical,
        // line endings included.
        let expected = SAVP_SDP
            .replace("c=IN IP4 198.51.100.7", "c=IN IP4 203.0.113.50")
            .replace("IN IP4 198.51.100.7\r\ns=", "IN IP4 203.0.113.50\r\ns=")
            .replace("m=audio 40000 ", "m=audio 31000 ");
        assert_eq!(out, expected);
        assert!(sdp_has_sdes_keys(&out));
    }

    #[test]
    fn rewrite_keeps_line_endings() {
        let lf = "v=0\nc=IN IP4 1.2.3.4\nm=audio 5 RTP/SAVP 0\na=crypto:1 X inline:k\n";
        assert_eq!(
            rewrite_sdp_media_address(lf, "5.6.7.8", 9),
            "v=0\nc=IN IP4 5.6.7.8\nm=audio 9 RTP/SAVP 0\na=crypto:1 X inline:k\n"
        );
        let unterminated = "v=0\r\nm=audio 5 RTP/AVP 0";
        assert_eq!(
            rewrite_sdp_media_address(unterminated, "5.6.7.8", 9),
            "v=0\r\nm=audio 9 RTP/AVP 0"
        );
    }

    #[test]
    fn sdes_keys_in_clear_are_warned_about_except_over_tls() {
        use crate::sip::transport::Transport;
        let plain = "v=0\r\nc=IN IP4 1.2.3.4\r\nm=audio 4000 RTP/AVP 0\r\n";
        assert!(warn_if_sdes_in_clear(Transport::Udp, "c", SAVP_SDP, "t"));
        assert!(warn_if_sdes_in_clear(Transport::Tcp, "c", SAVP_SDP, "t"));
        assert!(!warn_if_sdes_in_clear(Transport::Tls, "c", SAVP_SDP, "t"));
        assert!(!warn_if_sdes_in_clear(Transport::Udp, "c", plain, "t"));
    }

    #[test]
    fn sdes_keys_are_detected() {
        assert!(sdp_has_sdes_keys(SAVP_SDP));
        assert!(!sdp_has_sdes_keys(
            "v=0\r\nc=IN IP4 1.2.3.4\r\nm=audio 4000 RTP/AVP 0\r\n"
        ));
    }
}
