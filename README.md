# Aria Push Gateway

SIP push gateway for Aria mobile clients. Maintains SIP registrations on behalf of mobile devices, intercepts incoming calls, and delivers VoIP push notifications via APNs (iOS) and FCM (Android).

## Architecture

```mermaid
graph TB
    subgraph "PBX / SIP Server"
        PBX[SIP Server<br/>e.g. FreeSwitch / Asterisk]
    end

    subgraph "Aria Push Gateway"
        PROXY[SIP Proxy Manager]
        PUSH[Push Notification Manager]
        HANDOFF[Call Handoff Manager]
        API[REST API<br/>Axum HTTP Server]
        DB[(SQLite<br/>Devices and calls)]
    end

    subgraph "Mobile Devices"
        IOS[iOS App<br/>APNs VoIP Push]
        ANDROID[Android App<br/>FCM High-Priority]
    end

    subgraph "Push Services"
        APNS[Apple APNs]
        FCM[Google FCM]
    end

    PBX -- "REGISTER ↔ 200 OK" --> PROXY
    PBX -- "INVITE" --> PROXY
    PROXY -- "Incoming call" --> PUSH
    PUSH -- "VoIP push" --> APNS
    PUSH -- "Data message" --> FCM
    APNS --> IOS
    FCM --> ANDROID
    IOS -- "Wake up → GET /v1/calls/:token" --> API
    IOS -- "POST /v1/calls/:token/accept" --> API
    API --> HANDOFF
    HANDOFF -- "200 OK with SDP" --> PBX
    API --> DB
```

## Call Flow

```mermaid
sequenceDiagram
    participant PBX as SIP Server
    participant GW as Push Gateway
    participant Push as APNs / FCM
    participant App as Mobile App

    Note over GW: Maintains REGISTER<br/>on behalf of device

    PBX->>GW: INVITE sip:user@domain
    GW->>PBX: 100 Trying

    GW->>Push: VoIP push notification
    Push-->>GW: accepted
    GW->>PBX: 180 Ringing (caller hears ringback)
    Push->>App: Wake up (call_token, caller info)

    App->>GW: GET /v1/calls/{token}
    GW->>App: SDP offer + caller info

    App->>GW: POST /v1/calls/{token}/accept<br/>{sdp_answer}
    GW->>PBX: 200 OK (with app's SDP)

    Note over PBX,App: RTP flows directly<br/>between PBX and App
```

### Several accounts on one phone

When two extensions share a push token, the token identifies the handset.
The gateway includes `lineId` in APNs and FCM calls and alerts for iOS and
Android. Its value is the extension UUID from the authenticated device
registration. An INVITE or alert sender cannot set it. Each app uses it to
route an incoming call to the right account independently of the line the
user picked for outgoing calls.

Watches and registrations without an extension UUID keep the previous
payload format. An app can use a call without `lineId` when the phone has
just its original account.

### One phone, one device

A phone registers on one instance at a time. When it moves to another because
one could not be reached, nobody tells the instance it left, which would go on
ringing its copy once it is back. List the other instances so each tells the
rest:

```toml
[[peers]]
url = "https://gateway.example.com"   # base URL; https unless loopback
address = "10.8.0.2:443"              # optional: connect here, check TLS for the URL's host
```

All instances must share `auth.secret`. A malformed entry stops the gateway at
startup; with none, instances share nothing.

- **After a registration** the instance tells each peer the phone moved to it,
  with `POST /v1/peer/retire` and a 60 s token of that user. The peer removes
  that user's devices with the same push token, and those with the same SIP
  user in the same app class (the main app, or one listed app, as both
  instances see it; watches apart from phones). It sends this, and retries it,
  only while it still holds that device itself, and not before the PBX has
  accepted its registration: until then the peer's copy may be the only one
  that rings.
- **After `DELETE /v1/devices`** (the PBX, by platform and push token) it tells
  each peer to remove the same push token, or a watch registered without one.
  Nothing is matched by SIP user.
- **`DELETE /v1/devices/{id}` tells nobody.** Apps also use it to remove the
  registration they have just moved away from.
- **What is kept.** A device whose phone registered or sent a heartbeat there
  after the reported time, or up to 3 s before it, stays. A notice older than 24 h is ignored. A notice is never
  passed on.
- **Calls.** A device with a ringing or live call is removed after it ends.
- **A peer that is down.** Notices wait in the database and are retried, backing
  off to every 5 minutes, for 24 hours. A newer notice about the same phone
  replaces the older, and a peer's cancels our older one.
- **Clocks.** Keep the instances within about a minute of each other (run NTP):
  the peer's token lives 60 s, with 60 s of leeway. The time of a move travels
  as an age, so smaller differences do not matter.

### Dead push tokens

A device is removed when its call token is refused for good: FCM 404 with
`UNREGISTERED`, or APNs 410 `Unregistered`. Nothing else removes it (not a
timeout, a 5xx, an authentication error or `BadDeviceToken`), and a refused
iOS alert token alone does not. Once a day, spread over the day, each Android
token is checked with a `validate_only` send, which delivers nothing. There is
no such check for APNs.

### Incoming call responses

The PBX's INVITE is answered without waiting on anything slow:

- **100 Trying** at once, before any lookup.
- **180 Ringing** as soon as APNs/FCM accept the push, so the caller hears
  ringback while the app wakes, not silence. It has no SDP (the app's answer
  doesn't exist yet), so the PBX plays its own ringback.
- **200 OK** with the app's SDP when the app accepts.

The 180 and every final response (200, 480, 487, 603) carry the same To tag,
so the PBX sees a single early dialog that the 200 confirms.

If the push can't be delivered, the INVITE gets **480 Temporarily
Unavailable** immediately, with a `Reason: SIP;cause=480;text="..."` header
saying why: `No push device registered`, `Push provider not configured`,
`Unsupported device platform`, `Push credentials unavailable`,
`Push rejected by provider` or `Push provider unreachable`. A push request
that takes longer than 5 s counts as unreachable. An app that doesn't
answer within 30 s gets `App did not answer the push`. There is no
fallback: the call fails.

The push runs alongside the SIP receive loop, so INVITE retransmissions and
CANCEL are answered while it is in flight. A retransmission (same Call-ID,
top Via branch and source address as the INVITE being handled) gets the
latest response again (100, 180, 200 or the final) and doesn't push the
device a second time. The same branch from another address gets 482.

Provider connections stay open between pushes (HTTP/2 keep-alive), and the
APNs JWT and FCM access token are renewed in the background well before
they expire. A push doesn't normally pay for a new connection or a round
trip to Google's token endpoint; the first push after startup still opens
the connection.

## Quick Start

### 1. Build

```bash
cargo build --release
```

The binary is at `target/release/aria-gateway`.

### 2. Configure

```bash
cp gateway.example.toml gateway.toml
# Edit gateway.toml — set auth.secret, push provider credentials, etc.
```

`auth.secret` (the JWT signing secret) must be at least 32 characters and not
a `CHANGE-ME...` placeholder. Otherwise the gateway refuses to start. A missing
`gateway.toml` falls back to a placeholder secret, so it refuses too. For
local development only, `--insecure-dev-secret` or
`ARIA_GATEWAY_INSECURE_DEV_SECRET=1` lets it start anyway with a loud warning.

Set the token-issuer key, either as `auth.token_issuer_key` in `gateway.toml`
or in the environment (the environment wins):

```bash
export TOKEN_ISSUER_KEY="$(openssl rand -hex 32)"
```

A blank `TOKEN_ISSUER_KEY` doesn't override the config value. The gateway
refuses to start if the issuer key equals `auth.secret`.
Without it the gateway still starts, logs a warning, and refuses every token
request, so no client can obtain a token. Give the same value to the Aria PBX
API as `PUSH_GATEWAY_ISSUER_KEY`.

### 3. Run

```bash
./target/release/aria-gateway --config gateway.toml
```

The gateway starts on `0.0.0.0:8080` by default. Override with `--listen`:

```bash
./target/release/aria-gateway --listen 0.0.0.0:443
```

## Transport to the PBX

A device's `sip_transport` decides how the gateway reaches its registrar:

| `sip_transport` | SRV names asked | Fallback without SRV |
|---|---|---|
| `udp` | `_sip._udp.<domain>` | A/AAAA of the domain at `sip_port`, UDP |
| `tcp` | `_sip._tcp.<domain>` | A/AAAA at `sip_port`, TCP |
| `tls` | `_sips._tcp.<domain>` | A/AAAA at `sip_port`, TLS |
| `auto` | `_sips._tcp`, then `_sip._tcp`, then `_sip._udp`; the first one published wins | A/AAAA at `sip_port`, UDP |

TLS is never traded for cleartext. `tls` only asks `_sips._tcp`. `auto` stops at
`_sips._tcp` once the domain publishes it, even when none of its targets resolve
(an error, not a fallback). A lookup failure on `_sips._tcp` is an error too.
The transport is fixed when the registration starts. A later re-resolution asks
for the same transport, and a TLS handshake failure fails over to the next TLS
target, never to UDP.

**Certificates.** TLS uses the web PKI roots (webpki-roots). An extra PEM CA
bundle can be added with `SIP_TLS_CA_FILE`; verification is never disabled. The
certificate is checked against the SRV target's host name when it is the SIP
domain or a name under it (`node1.sip.ariaroute.com` for `sip.ariaroute.com`).
Otherwise it is checked against the domain itself (RFC 5922), so an
unauthenticated SRV answer cannot point at a host that merely has some valid
certificate. A registration that went through `[sip] fallback_registrar` (see
[Self-Hosting](#self-hosting)) is checked the same way against the fallback
registrar, not the device's.

**Flows (TCP/TLS).** Each registration holds one connection to the registrar
it is on, and outgoing calls open their own. Messages are framed by
`Content-Length`. RFC 3261 retransmission timers (A/E/G, and the 2xx
retransmission until ACK) run on UDP only. On a stream a request or response is
written once, and the transaction timeouts stay the same. Each REGISTER carries
`+sip.instance`, `reg-id` and `Supported: outbound` (RFC 5626). The instance
is `urn:uuid:<device_id>`, the `device_id` that `POST /v1/devices` returned (it
was a hash of user and domain before, so two phones of one user shared it).
The apps pass the same URN as `sip_instance` to the PBX API, which matches it
against the registration, so call move can find the device. The gateway
sends a double-CRLF keep-alive every 80-100 % of the registrar's `Flow-Timer`,
or every 25 s when there is none. If no CRLF pong arrives within 10 s, the flow
has failed. A flow failure (the connection closed or reset, or a missing pong)
re-registers at once on a new connection to the same node. If that node refuses
the connection, or drops it before answering the REGISTER, the registration
fails over.

**Failover and failback** (unchanged rules, now on every transport). A
registration moves to the next SRV target on a connect failure, an unanswered
REGISTER (8 s), 408/5xx (503 `Retry-After` honored, 5 s–5 min), or two missed
OPTIONS health checks. From a lower-priority target it probes better ones with
OPTIONS every ~30 s (on a separate connection for TCP/TLS) and moves back to the
first one that answers. Targets of *equal* priority are load-shared by weight
and there is no failback between them. Every timer is jittered by up to 25 %.
Each device's registration moves on its own, so a node outage moves every
registration it held without unregistering any device.

**PBX settings** for TLS from the gateway (aria-cloud-pbx `aria-sip-proxy`):
the gateway opens one stream per device plus one per outgoing call, all from
the gateway's IP. Raise `SIP_STREAM_MAX_PER_IP` (default 32) above the
number of devices plus concurrent calls. List the gateway's public IP in
`PUSH_GATEWAY_SIP_SOURCES` on every node.

## Incoming caller ID

Aria keeps the full SIP address in `callerUri` for call matching and callbacks.
Incoming alerts show a name or the caller's number or extension. A PBX that
sends `1002@office.example` as the name produces **1002**. Apple pushes also
use that number as the fallback `callerName` so installed apps can look up a
contact. Android can still receive a name later in the call offer.

## Call move

When the PBX moves a call to a device it INVITEs it with `X-Aria-Move:
<move_id>`. The gateway passes the value on, and only then:

- VoIP push (APNs body, FCM `data`): `moveId` and `moveFrom` (the caller's
  display name, else its number or extension), beside `callToken`, `callerUri`, `callerName`.
- `GET /v1/calls/{token}` (the call offer): `x_aria_move`, omitted otherwise.

When the PBX ends the old device's leg of a moved or pulled call, its BYE
carries `X-Aria-Ended: moved`. Call status (`GET /v1/calls/{token}/status`)
then reports `{"status": "ended", "reason": "moved"}`, so the app can say the
call moved to another device rather than that the far end hung up. If the new
device sends no RTP within about 4 s of answering a move or pull, the PBX hangs
that call up with `X-Aria-Ended: no_media` (case-insensitive) and status reports
`{"status": "ended", "reason": "no_media"}`; the call goes back to the old device, or rings the person's devices again if the old one is gone.
Hold for me (`X-Aria-Hold-Wait`) still takes precedence over both. Any other
`X-Aria-Ended` value is ignored.

## Canceled calls: answered elsewhere

The PBX rings a call on every device that should ring and CANCELs the rest
once one answers. Its CANCEL says why, in an RFC 3326 `Reason` header, and the
gateway passes the cause on in call status (`GET /v1/calls/{token}/status`) as
`cancel_reason`, beside `"reason": "cancelled"`:

| CANCEL carries | `cancel_reason` | The app |
|---|---|---|
| `Reason: SIP;cause=200` ("Call completed elsewhere") | `answered_elsewhere` | Another device or person answered: not a missed call |
| `Reason: SIP;cause=480` ("Returning call round ended") | `round_ended` | A 30 s round of a call coming back (`X-Aria-Returning`) timed out; it rings again |
| No `Reason`, or another cause | omitted | The caller gave up: a missed call, as before |

With `answered_elsewhere`, a PBX that knows who answered adds
`X-Aria-Answered-By: "Ben" <sip:1004@office.example>`, and the status carries
`answered_by_name` (`"Ben"`, at most 64 characters) and `answered_by_number`
(`"1004"`):

```json
{"status": "ended", "reason": "cancelled", "ended_at": "...",
 "cancel_reason": "answered_elsewhere",
 "answered_by_name": "Ben", "answered_by_number": "1004"}
```

Each is omitted when the PBX did not say, and always with any other
`cancel_reason`. The number may be the person's own extension: another of their
devices answered. The gateway sends no push for a CANCEL; the app reads the
status.

Only the cause number of the first `SIP` value counts (the protocol in any
case, every `Reason` header and comma-separated value read, `Q.850` ignored);
the quoted text never does. The field is additive: older apps ignore it.
Once the call is canceled, `GET /v1/calls/{token}` answers `404`; the reason
is only in `/status`. If the app's answer crosses a `cause=200` CANCEL, the
answer wins and the PBX's BYE then reads `bye_from_remote`.

To pull a call to this device, the app places a call (`POST /v1/calls`) with
`"pull": "<call id>"`; see [Pull a call](#pull-a-call).

The gateway's source IP is all the PBX sees for a mobile device; apps report
nearness through the PBX API (`/me/devices/current/proximity`), so the gateway
does nothing for it.

## Place a call from the app (originate)

When a person asks the PBX (`POST /api/v1/me/calls`) to place a call from one
of their devices, the PBX INVITEs that device's registration with inactive
media, `Subject: Click to call` and

```
X-Aria-Originate: <call_id>;to=<destination>
```

then, once the app has answered, sends an in-dialog REFER to the destination
and a BYE. The app then places an ordinary outgoing call itself
(`POST /v1/calls`). Only a device that registered with `"originate": true`
(Contact `;+aria-refer`) is sent one.

**Marker.** `call_id` is a UUID (hyphenated, any case, passed on lowercase);
`destination` is an optional `+` and 1 to 32 ASCII digits. The match is strict:
a second header, whitespace inside, other parameters, a letter or a longer
destination make the INVITE an ordinary call, without any originate field. The
marker is read only from a message that passed the source check every SIP
message from the PBX goes through (only the registrar's resolved addresses and
the operator allowlist are accepted; anything else is dropped before parsing),
so a marker from another source never takes effect.

- VoIP push (APNs body, FCM `data`): `originateId` and `originateTo`, beside
  `callToken`, `callerUri`, `callerName`. Omitted for an ordinary call.
- `GET /v1/calls/{token}` (the call offer): `"x_aria_originate": {"id":
  "<uuid>", "to": "<destination>"}`, omitted otherwise.

**REFER.** The app speaks no SIP itself: the gateway is the SIP endpoint and
answers the PBX. An in-dialog REFER is accepted only when the dialog was
started by a marked INVITE the app accepted, the REFER arrives on that dialog
from the PBX, and the user part of its `Refer-To` equals the marker's `to`
exactly. The gateway answers `202 Accepted` and sends two `refer` NOTIFYs
(RFC 3515) with `Event: refer;id=<REFER CSeq>` and a `message/sipfrag` body:
`SIP/2.0 100 Trying` (`Subscription-State: active;expires=60`), then `SIP/2.0
200 OK` (`terminated;reason=noresource`). The final status means the gateway
handed the target to the app; it does not wait for the app's call. Only one
REFER per dialog is accepted. Every other REFER (unmarked dialog, other target,
a repeat, another dialog) gets no answer, as before.

The app learns the target by polling `GET /v1/calls/{token}/status` (the
gateway has no event channel):

```json
{"status": "active", "originate_refer": {"id": "<uuid>", "to": "<destination>"}}
```

The PBX hangs up right after the REFER, so the same field is on the ended
status (`{"status": "ended", "reason": "bye_from_remote", "ended_at": "...",
"originate_refer": {...}}`) for the usual two minutes. The app places the call
to `to` once it sees `originate_refer`. Dial only on `originate_refer` from
`/status`, never on `x_aria_originate` or the push alone.

The gateway honors the marker only for a device registered with
`"originate": true`; for any other device an INVITE carrying it is an ordinary
call, and a bare CR or LF anywhere in the INVITE's or REFER's header section
voids the marker (and the REFER's `Refer-To`).

## Hold for me

When a held call's far party is back, the PBX INVITEs the user's devices with
`X-Aria-Hold-Return: <hold_wait_id>` and `X-Aria-Hold-Return-Name: <business
name>`. The gateway passes each value on only when its header is present and
not empty:

- VoIP push (APNs body, FCM `data`): `holdReturnId` and `holdReturnName`,
  beside `moveId`/`moveFrom`.
- `GET /v1/calls/{token}` (the call offer): `x_aria_hold_return` and
  `x_aria_hold_return_name`, omitted otherwise.

The name is cleaned before it leaves the gateway: control characters, `"`,
`<`, `>` and `\` are removed, whitespace is collapsed, and it is cut to 64
characters. The APNs alert body stays "{name} is calling"; the app decides the
wording it shows.

Call status (`GET /v1/calls/{token}/status`) reports `"reason": "held_for_you"`
for a call ended by a BYE carrying `X-Aria-Hold-Wait`.

The PBX sends `"category": "HOLD_WAIT"` on hold-wait alerts (see
`/v1/notify`); the gateway puts it in `aps.category` on iOS and leaves FCM
unchanged.

## A call coming back

When a call move fails and the old device is already gone, the PBX rings the
call back to all of the user's devices with a new INVITE carrying
`X-Aria-Returning: move`. The caller on that INVITE is the far party. An
emergency call is rung again every 30 seconds until it is answered (each round
rings for 20 seconds, so there are about 10 seconds of quiet between rounds),
so a device can see several returning INVITEs for the same call, each with a
new Call-ID. The gateway passes
the value on (cleaned, cut to 32 characters) only when the header is present
and not empty:

- VoIP push (APNs body, FCM `data`): `returning`.
- `GET /v1/calls/{token}` (the call offer): `x_aria_returning`, omitted
  otherwise.

Apps should treat any non-empty value as a call coming back (`move` is the
only value today; compare it without regard to case). Apps that do not know
the field ignore it and ring the call as usual.

## Calls over a restart

Media goes directly between the app and the PBX, so a call outlives the
gateway process. The gateway saves each answered call's SIP dialog in its
database and picks it up again at startup, before the HTTP API answers, so a
deploy or a crash does not end calls. Calls still ringing are not saved.
Recently ended calls are saved too, so `/status` keeps reporting `ended` and
its `reason` for two minutes. A database error is logged and never fails or
delays a call.

- **UDP:** the call's local port is bound again, and the device's registration
  takes it back, so the Contact the PBX has stays good. The gateway must keep
  its address as well (in Docker, use host networking). If the port or address
  changed, the PBX may still send its requests to the old one.
- **TCP and TLS:** the old connection is gone. Each restored call gets a
  connection of its own to the PBX node it was on, whichever node its device
  registers with. The PBX moves a dialog's signaling to a new connection when
  an in-dialog request arrives on it and the old one has closed, so the check
  below also shows it where to send its own requests. A PBX that does not do
  that sends an incoming call's requests to the device's registration, which
  the gateway accepts.
- **The check:** an in-dialog `OPTIONS` with the current Contact, sent once the
  call's connection is up (and its device has registered, for at most 5 s),
  again when that connection is replaced, and every 90 seconds. Attempts that
  get no answer back off, up to that interval. aria-cloud-pbx answers with `X-Aria-Dialog: known` or `unknown`. Only two `unknown` (or
  `481`) answers, the second asked at least 5 seconds after the first, end the
  call (`bye_from_remote`): a dialog changing form at the PBX can be missing for
  a moment. Any other answer between them starts the count over; silence and a
  lost connection leave it. Nothing else ends the call, and no BYE is sent.
  The next CSeq jumps ahead by 100, in case the last writes were lost.
- **Hanging up:** when the gateway ends a call, the app is answered at once and
  the BYE is sent in the background, over a new connection if the old one
  failed. A BYE that went out waits 32 seconds for its answer. One that no
  connection took in 32 seconds is tried about once a minute until 10 minutes
  after the hang-up. Meanwhile the call's row says only that a BYE is owed (no
  session, no keys), so a gateway stopped in that time sends it after the
  restart and never restores the call.
- **TLS:** every later connection of a call (restore, check, BYE) checks the
  certificate against the name checked on the connection the call was set up
  on, which is saved with the call.
- **A media update in flight:** the offer is saved before it is sent. After a
  crash before the answer, the offer is the session restored: the phone has
  moved to it, and the PBX may have accepted it.
- **Startup:** the HTTP API answers without waiting for connections or
  REGISTERs. One gateway may use a database at a time (`<database>.lock`); a
  second one refuses to start.
- A call the gateway was relaying media for cannot come back with its audio
  and is ended (`no_media`). A call saved more than 24 hours ago, or whose
  device is gone, is dropped.

The database holds SIP passwords and, while a call is up, its session
description with the SRTP keys. The gateway makes the file readable by its
owner only, drops a call's session from its row when the call ends, deletes the
row once any BYE is done with, and overwrites deleted data. Treat backups of it
as secrets.

On `SIGTERM` or `SIGINT` the gateway writes what is queued and exits; it does
not wait for calls or for unanswered BYEs.

## Deploying

Production is deployed from a workstation; GitHub Actions does not run on merges
(`publish.yml` is `workflow_dispatch` only). On each node, in order node-1 then node-2:

```bash
docker buildx build --platform linux/amd64 --load -t aria-push-gateway:<sha> .
docker tag aria-push-gateway:<sha> ghcr.io/5060-solutions/aria-push-gateway:<sha>
docker save aria-push-gateway:<sha> ghcr.io/5060-solutions/aria-push-gateway:<sha> \
  | gzip | ssh root@<node> docker load
ssh root@<node> '
  docker tag ghcr.io/5060-solutions/aria-push-gateway:latest ghcr.io/5060-solutions/aria-push-gateway:previous
  docker tag ghcr.io/5060-solutions/aria-push-gateway:<sha> ghcr.io/5060-solutions/aria-push-gateway:latest
  cd /opt/aria-pbx && docker compose up -d --no-deps push-gateway'
```

`/opt/aria-pbx/.env` on each node selects the compose files and profiles; check the running
container's compose labels before `up -d`. Config is `/opt/aria-gateway/gateway.toml`
(back it up before editing). Roll back by retagging `:previous` as `:latest` and running
`up -d` again. Recreating the container discards its logs; save `docker logs` first if you
need them. Coordinate with whoever deploys the PBX so `sip-proxy` is not restarted mid-check.

## Docker

Build from the `5060/` parent directory (the gateway depends on the sibling `aria-sip-core` crate):

```bash
cd /path/to/5060
docker build -f push-gateway/Dockerfile -t aria-gateway .
```

Run:

```bash
docker run -d \
  -p 8080:8080 \
  -v /path/to/data:/data \
  --name aria-gateway \
  aria-gateway
```

Mount your `gateway.toml`, APNs `.p8` key, and FCM service account JSON into `/data`.

## API Reference

Every endpoint except `/v1/auth/token` and `/health` requires
`Authorization: Bearer <token>`; a missing, malformed, expired or wrongly
signed token gets `401`.

A request body that is not valid JSON, has the wrong content type, or is
missing required fields gets `400` on every route. On call routes the
ownership check runs first, so another user's token is `404` whatever the
body says.

### Ownership

A token's subject (`sub`, the `user_id` it was minted for) owns:

- the devices it registered (`POST /v1/devices` stores the subject as the
  device's `user_id`);
- incoming calls delivered to those devices;
- outgoing calls it placed with `POST /v1/calls`.

Device and call routes act only on resources the caller owns. A device or call
that belongs to someone else is answered exactly like one that doesn't exist —
`404` — so IDs and call tokens can't be probed. The one exception is
`GET /v1/calls/{token}/status`, which never answers `404`: clients treat
`{"status": "unknown"}` as "the call is gone", so another user's call reports
`unknown`, the same as an unknown token.

### Auth

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/auth/token` | Mint a JWT for a user (trusted backend only) |

Only the Aria PBX API calls this endpoint; mobile apps get their token from
the PBX API, never from the gateway directly.

**Body:** `{"user_id": "<extension id>", "api_key": "<TOKEN_ISSUER_KEY>"}`

**Response:** `{"token": "<jwt>", "expires_in": 2592000}` — an HS256 JWT with
`sub` = `user_id`, valid for `auth.token_expiry_secs`.

| Status | Meaning |
|--------|---------|
| `200` | Token issued |
| `400` | Malformed JSON, or `user_id` missing or blank |
| `401` | `api_key` missing, empty, `"auto"`, or not equal to `TOKEN_ISSUER_KEY` (compared in constant time) |
| `503` | No `TOKEN_ISSUER_KEY` configured: token minting is disabled |

The JWT signing secret (`auth.secret`) is never accepted as `api_key`.

### Devices

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/devices` | Register a device for push |
| `GET` | `/v1/devices/{id}` | Get device + SIP registration status |
| `DELETE` | `/v1/devices/{id}` | Unregister device |
| `DELETE` | `/v1/devices` | Unregister the caller's devices by `platform` (and `push_token`) |
| `POST` | `/v1/devices/{id}/heartbeat` | Force a fresh SIP REGISTER after a network change |
| `PUT` | `/v1/devices/{id}/quiet` | Do not disturb on this device alone: `{"on", "until_ms"?}` |
| `GET` | `/v1/push/apps/{bundle_id}` | Whether calls can be pushed to another app: `{"ios", "android"}`, 404 if not listed |

Fields that end up in SIP messages are validated, and anything else gets
`400`:
- `sip_username`: URI user characters only;
- `sip_domain` and `sip_registrar`: hostname or IP, no port or parameters;
- `sip_auth_username`: a user, optionally `user@host`;
- `sip_transport`: `udp`, `tcp`, `tls` or `auto` (see [Transport to the PBX](#transport-to-the-pbx));
- `sip_display_name` and `sip_password`: no control characters;
- `platform`: `ios`, `android`, `watchos` or `wearos`. A watch is a device of its own next to the same extension's phone: `watchos` pushes go through APNs and `wearos` through FCM (the same project and package as the phone app), each to the device's own `push_token`, and a watch's `bundle_id` (`com.solutions5060.aria.ios.watchkitapp`) names the APNs topic (`<bundle_id>.voip` for call pushes); a `watchos` registration that carries a `push_token` must send its `bundle_id` (400 without), since the phone app's topic is not the watch app's. Registering a watch replaces only the caller's earlier watch devices for the same SIP username, never the phone, and registering a phone never replaces a watch. `push_token` is required for a phone (400 without) and optional for a watch: absent or empty stores no token, no push is ever attempted to such a device (a call push answers the PBX 480 `No push token`, `POST /v1/notify` counts it as `skipped`), and since no token identifies it, each registration is a device of its own with a new id (the one returned is its `+sip.instance`) and replaces the caller's earlier watch.

The display name is always sent as an escaped quoted string.

`PUT /v1/devices/{id}/quiet` with `{"on": true, "until_ms": <Unix ms>}` keeps
calls off one device until then, or until `{"on": false}` when `until_ms` is left
out. A call for it is not pushed and its binding answers `480` with
`Reason: ...;text="Do not disturb"` at once, so the extension's other devices
ring as usual. The binding and calls the device places are untouched, text
alerts still arrive, and registering again keeps the setting. It answers `204`,
`404` for a device that isn't the caller's, or `410` for an inactive one.

Registering a device deactivates the caller's own earlier devices with the
same `sip_username` or the same `push_token`, and ends their SIP registrations
(an `Expires: 0` REGISTER) and push entries. The PBX therefore never holds two
bindings for one phone, which it would fork incoming calls to. That happens, for
example, when a phone re-registers after failing back from another gateway
instance. It never touches another user's
devices: if another user has an active device with the same push token, both
registrations are kept and a warning is logged.

#### Other apps

The gateway rings more than one app when `[push.apps."<bundle id>"]` lists them
(see `gateway.example.toml`). A listed app has its own Firebase project (`fcm`),
and reaches APNs with the main key (`use_main_apns = true`, same Apple team and
environment) or its own (`apns`); it never falls back to the main app's
credentials. Devices of a listed app and of the main app (every other
`bundle_id`, or none) do not replace each other, so one extension can have both
apps, each with its own SIP binding. Such an app asks
`GET /v1/push/apps/{bundle_id}` first and registers only when its platform
is `true`: a gateway that does not list it, or an older one, answers 404.

`DELETE /v1/devices` takes `{"platform", "push_token"}` and removes the caller's own active devices of that platform (with that token; `push_token` is required for `ios`/`android`, optional for a watch, which matches by platform alone): SIP registration ended, pushes stopped, `200 {"removed": [ids]}` (`[]` when nothing matched, `400` for a bad platform or a phone with no token). The PBX calls it with a token it issued for the extension when an app unregisters a device. `GET`, `DELETE` and `heartbeat` answer `404` for a device that doesn't exist
or isn't the caller's. `DELETE` answers `204` on success; `heartbeat` answers
`204`, `410` for an unregistered (inactive) device, or `502` if the SIP
re-registration fails.

**Register body:**
```json
{
  "platform": "ios",
  "push_token": "<apns-device-token>",
  "bundle_id": "com.example.aria",
  "alert_token": "<regular-apns-device-token>",
  "sip_username": "alice",
  "sip_password": "secret",
  "sip_domain": "sip.example.com",
  "sip_registrar": "pbx.example.com",
  "sip_transport": "udp",
  "sip_port": 5060,
  "sip_display_name": "Alice",
  "originate": true,
  "device_model": "Pixel 8 Pro",
  "app_version": "1.4.2"
}
```

`device_model` and `app_version` are optional strings that name the real
device in the PBX's list of registrations. The gateway registers on the
phone's behalf, so its REGISTER (and its outgoing INVITEs) carry
`User-Agent: Aria-Gateway/<gateway version> (<platform>; <model>; app <app
version>)`, with the parts it does not know left out: `(android)`,
`(android; Pixel 8 Pro)`, `(android; app 1.4.2)`,
`(android; Pixel 8 Pro; app 1.4.2)`. Both values go into a SIP header, so each
is trimmed, then must be 1 to 64 printable ASCII characters (space through `~`)
and none of `(`, `)`, `;`, `,`, `\` or `"`; anything else (a control character such as CR
or LF, a non-ASCII character, 65 or more characters, a value that is not a
string) is `400 {"error":"invalid_field","field":"device_model"}` (or
`"app_version"`), never silently cleaned. `null`, absent, and an empty or blank
string all mean "not sent": a device that registers again without them keeps
the values stored for it, and one that sends them replaces them. Both apply to
every platform, watches included. Other messages the gateway sends for the
device (responses, in-dialog requests, OPTIONS) still carry the plain
`Aria-Gateway/<version>`.

`originate` is optional (boolean, default `false`): set it only when the app
handles a PBX request to place a call (see [Place a call from the
app](#place-a-call-from-the-app-originate)). It is stored with the device. Only
then does the gateway add the Contact feature tag `;+aria-refer` to that
device's REGISTER, which is how the PBX learns the device can do it; an older
build that omits the field stays unmarked. A value that is not a boolean is
`400`.

`alert_token` controls ordinary notifications such as text messages.
On iOS, send the regular APNs device token to receive alerts. Omit it
on a line used only for calls. On Android, omitting the field or sending
`null` lets FCM use `push_token` for both calls and alerts. Set
`"alert_token": ""` to receive calls only. Each registration has its own
preference even when several accounts share a phone.

### Notifications

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/notify` | Send an alert to every active device of a user (trusted backend only) |

Like `/v1/auth/token`, it takes `api_key` (the `TOKEN_ISSUER_KEY`) in the
body and needs no bearer token.

**Body:** `{"api_key", "user_id", "kind": "message", "title", "body"?, "thread_id"?, "category"?, "data"?: {string: string}, "skip_device_ids"?: [string]}`

The alert is an ordinary notification (APNs `alert`, FCM notification message),
never a VoIP push. `data` is delivered beside it (at most 20 entries; `aps` is
reserved). `body` is optional so a backend can leave message text out of
Apple's and Google's systems. `category` is optional, 1 to 64 characters of
`[A-Z_]`; the gateway puts it in `aps.category` on iOS and leaves FCM
unchanged. `skip_device_ids` (at most 32) names devices of that user that get no
alert, by the id registration returned (the `+sip.instance` their REGISTER
carries); the PBX uses it to withhold a watch while the person's phone is
nearby. They count as `skipped`; an id that is not the user's device is ignored.

**Response:** `{"sent", "failed", "skipped"}`: devices the provider accepted,
devices it refused or could not be reached for, and devices that cannot take an
alert (including accounts set up for calls only). `200` whatever the counts.

### Call Signaling

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/calls` | Initiate outgoing call (gateway sends INVITE) |
| `POST` | `/v1/calls/cancel` | Cancel a still-ringing outgoing call by its `client_ref` |
| `GET` | `/v1/calls/{token}` | Get incoming call offer (SDP + caller info) |
| `POST` | `/v1/calls/{token}/accept` | Accept call with SDP answer (`502` if the 200 OK can't be sent, `409` if a call with the same Call-ID is already active) |
| `POST` | `/v1/calls/{token}/reject` | Reject call (sends 603 to PBX) |
| `POST` | `/v1/calls/{token}/hangup` | Hang up active call (sends BYE to PBX) |
| `POST` | `/v1/calls/{token}/transfer` | Blind- or attended-transfer an active call (sends REFER to PBX) |
| `POST` | `/v1/calls/{token}/media` | Move an answered call's media to the phone's new address (re-INVITE; see below) |
| `GET` | `/v1/calls/{token}/status` | Poll call state: `pending`, `active`, `ended` (with `reason`, e.g. `bye_from_remote`, `transferred`, `held_for_you`, `moved`, `no_media`, `cancelled`; a canceled call may add `cancel_reason`, `answered_by_name` and `answered_by_number`, see [Canceled calls](#canceled-calls-answered-elsewhere)) or `unknown` |

Offer, accept, reject, hangup and transfer answer `404` when the token is
unknown, has expired, or belongs to another user's call. `/status` answers
`200 {"status": "unknown"}` in those cases (see [Ownership](#ownership)).

**Outgoing call body:**
```json
{
  "destination_uri": "sip:bob@example.com",
  "sdp_offer": "<SDP>",
  "sip_username": "alice",
  "sip_domain": "sip.example.com"
}
```

`destination_uri` may be a number or extension (dialled in the account's
domain), `user@host`, or a `sip:`/`sips:` URI. It is validated like a
transfer target, so CR/LF, `<>"`, whitespace, `?` headers and `method=` are
rejected with `400 {"error":"invalid_destination"}`.

`sip_username` + `sip_domain` (domain case-insensitive) select the SIP
account. It must belong to an **active device the caller registered**,
otherwise `404`. The call is placed with that device's stored credentials,
registrar, port and display name. Older clients also send `sip_password`,
`sip_registrar`, `sip_transport`, `sip_port`, `sip_auth_username` and
`sip_display_name`. Those fields are still accepted but ignored.

By default, `POST /v1/calls` blocks until the call is answered or fails. To be able to
cancel it while it rings, include an optional `"client_ref"` (1–64 characters
of `A-Z a-z 0-9 _ -`). The gateway tracks the pending INVITE under the caller
and that ref until a final response arrives.

#### Follow an outgoing call before answer

To receive provisional SIP responses on the same authenticated request, send `Accept: application/x-ndjson, application/json`. Check the response type first. A gateway that returns `application/json` keeps the original final-answer contract. Never send a second INVITE to obtain progress.

A streamed response uses `application/x-ndjson`. Read one JSON object per newline across arbitrary HTTP chunk boundaries. Validate the request, credentials and destination as usual. Those failures still use ordinary HTTP error responses. Once streaming starts, the HTTP status means the stream opened. Only an `answered` event connects the call.

| Event | Meaning |
| --- | --- |
| `{"event":"progress","sip_status":180,"sdp":null}` | The far end is ringing. A 183 without SDP also permits local ringback. |
| `{"event":"progress","sip_status":183,"sdp":"…"}` | An SDP body on 180 or 183 can start receive-only early media. Keep the microphone off. |
| `{"event":"answered","call_token":"…","sdp_answer":"…"}` | Final answer. Retarget if the selected branch changed. |
| `{"event":"failed","http_status":502,"error":"call_failed","sip_status":486}` | Final refusal. Error fields follow the JSON endpoint. Missing SIP information is null. |

100 Trying is silent. The gateway suppresses duplicate provisional responses. A dropped stream cancels a pending INVITE. The existing `client_ref` cancellation endpoint also works. A truncated response gives no permission to retry a possibly delivered call. Keep response buffering off in reverse proxies. Keep the stream private and out of logs and caches because SDP can carry media keys.

#### Pull a call

To pull one of the user's calls to this device, include `"pull": "<call id>"`
(1–128 characters of `A-Z a-z 0-9 _ . : -`; the same call id the apps use with
the PBX's `POST /me/calls/{id}/move`; an empty or `null` `pull` is the same
as none). The gateway adds
`X-Aria-Pull: <call id>` to the INVITE. aria-cloud-pbx pulls the call when the
INVITE goes to `*11` with that header: it answers this leg at once, swaps the
legs and ends the old device's leg (whose status then reads
`"reason": "moved"`). The PBX decides whether the caller may pull the call;
the gateway only validates the format.

| Status | Meaning |
|--------|---------|
| `200` | Answered: `{"call_token", "sdp_answer"}` |
| `400` | Malformed body, `{"error":"invalid_client_ref"}`, or `{"error":"invalid_pull"}` |
| `404` | The caller has no active device for `sip_username` + `sip_domain` |
| `409` | `{"error":"cancelled"}`: cancelled via `/v1/calls/cancel` |
| `409` | `{"error":"client_ref_in_use"}`: the caller already has a pending call with this `client_ref` |
| `502` | `{"error":"media_not_acceptable","sip_status":488}`: the PBX answered `488` or `606` (it will not take the offered media, e.g. an `RTP/SAVP` offer to a PBX without SRTP; the app may retry with `RTP/AVP`) |
| `502` | `{"error":"call_failed","sip_status":N}`: any other final non-2xx `N` from the PBX (e.g. `486`, `403`) |
| `502` | No body: the INVITE timed out (30 s), the PBX was unreachable, or the INVITE could not be sent |

**Cancel body:** `{"client_ref": "<ref>"}`

| Status | Meaning |
|--------|---------|
| `202` | The caller's pending INVITE with this ref is being cancelled. Repeating the request while that call is still pending also returns `202`. |
| `400` | Malformed body or invalid `client_ref` |
| `404` | No such pending call: unknown ref, another user's ref, or the call was already answered or ended |

On cancel the gateway sends a CANCEL matching the pending INVITE (same
Request-URI, Via branch, Route, From, To, Call-ID and CSeq number) and
retransmits it until the PBX answers. It ACKs the INVITE's final response
(normally `487`). If a `200 OK` crosses the CANCEL, the gateway ACKs it and
immediately sends BYE, so a cancelled call never stays up. Either way the
blocked `POST /v1/calls` returns `409 {"error":"cancelled"}`. The ref is
released on every outcome and can be reused.

**Response:** `{"call_token": "<token>", "sdp_answer": "<SDP>"}`

**Accept body:** `{"sdp_answer": "<SDP>"}`

**Transfer body:** `{"target": "1002"}` or `{"target": "sip:1002@pbx.example.com"}`

Any active call can be transferred, whether the PBX sent it to the phone or
the phone placed it: the REFER goes in-dialog on the call's PBX dialog, as the
UAS or the UAC of that dialog. (The PBX must support REFER from either side of
a call; older Aria PBX releases act only on REFER from the answering side.)

A bare number/extension (letters, digits and `+ * # . - _`) is sent as
`Refer-To: <sip:<target>@<account SIP domain>>`; a `sip:`/`sips:` URI is sent
as-is. Targets containing whitespace, control characters, `<`, `>`, `"`, `,`,
`?`, a `method=` parameter or unsafe percent-escapes are rejected.

| Status | Meaning |
|--------|---------|
| `202` | PBX accepted the REFER. The call then ends through the normal flow: when the PBX reports the transfer succeeded (NOTIFY with `SIP/2.0 200`) the gateway sends BYE, or the PBX sends BYE itself. `/status` then reports `{"status": "ended", "reason": "transferred"}`. |
| `400` | Missing, empty or invalid `target`, or a malformed JSON body |
| `401` | Missing or invalid bearer token |
| `404` | Unknown token, another user's call, or the call is not active (e.g. still ringing) |
| `409` | A transfer of this call is already in progress (REFER outstanding, or accepted and not yet resolved) |
| `502` | PBX rejected the REFER (non-2xx final response, including a second auth challenge) or it could not be sent |
| `504` | No final response from the PBX within 8 seconds. The PBX may still have acted on the REFER, so the call stays claimed (`409` for another transfer) and `/status` reports `"transfer":"pending"` until a NOTIFY or BYE settles it, or `failed`/`408` after 30 s. |

After a `202` (or a `504`, or a request dropped after the REFER went out),
`GET /v1/calls/{token}/status` on the still-active call reports
the outcome:

| Body | Meaning |
|------|---------|
| `{"status":"active","transfer":"pending"}` | REFER accepted, outcome not known yet |
| `{"status":"active","transfer":"failed","transfer_code":486}` | Transfer failed. The code is the NOTIFY's sipfrag status, or `408` if the refer subscription ended without a final status or no NOTIFY arrived within 30 s. The call stays up and can be transferred again. |
| `{"status":"ended","reason":"transferred"}` | Transfer succeeded |

`transfer` and `transfer_code` are omitted when no transfer has been accepted
on the call. A new accepted transfer resets the state to `pending`.

If the PBX challenges the REFER (`401`/`407`), the gateway resends it once
with digest credentials from the SIP account that carried the call. After a
failed transfer (`502`, or `"transfer":"failed"` in `/status`) the call stays
up and can be transferred again.

**Attended (consultative) transfer body:** `{"replaces": "<other call token>"}`

Joins the far ends of two of the caller's active calls and drops the phone
from both: typically the call being transferred and a consultation call the
user placed to the target. `target` is ignored when `replaces` is present.

Each call may be one the phone received or one it placed, in any
combination. The gateway sends the REFER on the dialog of the call in the
path (the transferred call), with a `Replaces` naming the dialog of the call
in `replaces` (the consultation call):

```
Refer-To: <sip:<consultation remote URI>?Replaces=<consultation Call-ID>%3Bto-tag%3D<PBX tag>%3Bfrom-tag%3D<gateway tag>>
```

Per RFC 3891 the tags are given as the recipient of the `INVITE` with
`Replaces` (the PBX) sees the consultation dialog: `to-tag` is the PBX's own
tag on it and `from-tag` the gateway's, whichever side sent that dialog's
INVITE. Both calls must be on the same PBX node and reach it from the same
gateway source address. The Call-ID and tags are percent-encoded (everything except
`A-Z a-z 0-9 - . _ ~`). `Referred-By`, digest retry and the 30 s NOTIFY
watchdog work as for blind transfer.

| Status | Meaning |
|--------|---------|
| `202` | PBX accepted the REFER. Both calls report `"transfer":"pending"` in `/status` |
| `400` | Malformed body, or `{"error":"same_call"}`: both tokens name the same call |
| `404` | Either token is unknown or belongs to another user's call |
| `409` | `{"error":"call_not_established"}`: either call is still ringing or already ended |
| `409` | (no body) A transfer of either call is already in progress. Both calls are claimed until the transfer resolves |
| `502` / `504` | As for blind transfer. On `502` both calls stay up and are released; `/status` is unchanged |

Outcome, reported on **both** calls' `/status`:

- **Success.** On the NOTIFY `SIP/2.0 200` the gateway sends BYE on both
  legs. If the PBX's own BYEs arrive first, they are answered instead. Either
  way both calls report `{"status":"ended","reason":"transferred"}`.
- **Failure.** A failure NOTIFY (code `N`), a subscription terminated without
  success, or no NOTIFY within 30 s (`408`) leaves both calls up. Both report
  `{"status":"active","transfer":"failed","transfer_code":N}`, and both can be
  transferred again.
- **Abandoned.** If the app hangs up the transferred call while the transfer is
  pending, the consultation call is released with `"transfer":"failed"`,
  `"transfer_code":487`.

### Media update (network change)

`POST /v1/calls/{token}/media` with `{"sdp": "<the phone's new SDP offer>"}`
moves an answered call's media to a new address, for example after the phone
switched from Wi-Fi to cellular. The gateway sends the PBX an in-dialog
re-INVITE carrying the SDP. The `o=` line is the call's previous one with the
session version incremented (RFC 3264). The answer is
`200 {"sdp_answer": "<PBX's SDP>"}`.

One re-INVITE runs at a time per call: an update that arrives while one is
in flight waits for it and is sent next. Only one update waits: a newer one
supersedes it, and the superseded request is answered at once with
`409 {"error":"superseded"}` (only the newest offer is sent, so an answer
always answers the request's own offer). A request waits at most 11 s in
all, under the 12 s aria-mobile-core allows an attempt, then gets `504`. The
re-INVITE runs to completion even if its HTTP request goes away.

| Status | Meaning |
|--------|---------|
| `200` | The PBX accepted. The call's media is now on the new address |
| `400` | Missing body, or an SDP that is not `v=0` with a `c=` address and an `m=audio` port, contains control characters, or is over 8 KB |
| `404` | Unknown token, another user's call, a call that is not answered, or a call that ended while the update waited |
| `409` | No body: the gateway relays this call's media itself (no re-INVITE needed). `{"error":"superseded"}`: a newer update of the call arrived while this one waited, and only the newer one is sent |
| `502` | The PBX refused (the refusal is ACKed). The call stays up on its previous media. Body `{"error":"media_not_acceptable","sip_status":488}` for `488`/`606`, otherwise `{"error":"media_update_rejected","sip_status":N}` (e.g. `491`) |
| `502` | No body: the re-INVITE could not be sent |
| `504` | No final response within 8 s, or the update waited 11 s in all. The outcome is unknown: the re-INVITE may still succeed afterwards, so the client resends its current offer (once) rather than treating it as failed. `409 superseded` is final: do not retry |

The 2xx is ACKed, and the ACK is sent again if the PBX repeats the 2xx. Over UDP
the INVITE is retransmitted until a final response. The PBX's media relay must
honor the new address: aria-cloud-pbx re-points the relay leg on such a
re-INVITE only from the release that implements it (see the release notes).

### SRTP (SDES)

The gateway carries SDP between the app and the PBX unchanged, so an
`RTP/SAVP` offer or answer with SDES `a=crypto:` lines (RFC 4568) reaches the
other side byte for byte and SRTP runs end to end between the phone and the
PBX. Media goes directly between the phone and the PBX's media address; the
optional gateway RTP relay (not enabled for calls today) rewrites only the
`c=`/`o=` address and the `m=audio` port, and forwards datagrams (SRTP, and
SRTCP when `a=rtcp-mux` is used) without parsing them. It has no RTP+1 RTCP
port, so without `rtcp-mux` RTCP is not relayed.

The SDES keys travel in the SIP signalling. When an SDP with `a=crypto:` is
sent to or received from the PBX over UDP or TCP the gateway logs a warning,
since the keys are then readable on that hop: use `sip_transport: "tls"` to
keep them confidential.

### Peers

`POST /v1/peer/retire` is for other gateway instances (see
[One phone, one device](#one-phone-one-device)):
`{"age_ms", "kind": "moved" | "removed", "platform", "push_token", "app", "bundle_id", "sip_username"}`, answered
`204`. It acts only on the token's own user.

### Health

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Health check (returns `ok`) |

## Self-Hosting

The gateway is designed to be self-hosted. Requirements:

- **Network:** The gateway needs UDP, TCP or TLS connectivity to your SIP server for REGISTER/INVITE traffic (see [Transport to the PBX](#transport-to-the-pbx)). It also needs outbound HTTPS to APNs/FCM.
- **SIP sources:** A registration accepts SIP only from the IPs its registrar resolves to, and an outgoing call only from the IPs of the server it dialled, on any source port. Anything else is dropped and logged. Spoofed in-dialog requests from an accepted IP are still refused: they must match the dialog's Call-ID and both tags and arrive on the socket that owns the dialog.
  - **Floating IPs and multi-node PBXs:** a PBX bound to `0.0.0.0` behind a floating/reserved IP (e.g. a DigitalOcean reserved IP) sends from the droplet's own address, not the resolved one. A host with several addresses, or several proxy nodes (NOTIFY/MESSAGE from another node), behaves the same way. List those source addresses in `TRUSTED_SIP_SOURCES` (env) or `[sip] trusted_sources` (gateway.toml) as comma-separated IPs/CIDRs, e.g. `TRUSTED_SIP_SOURCES="10.10.0.0/16,203.0.113.7"`. A blank env value falls back to the config, and an invalid entry stops startup. Without this, those deployments drop every incoming call.
  - **Private link to the PBX:** `[sip.address_overrides]` maps a resolved hostname (SRV target) or IP to the address to actually send to, e.g. `"node1.sip.example.com" = "10.8.0.1"`. It is applied after SRV resolution, so priority, weight and failover across nodes are kept. The gateway's Via/Contact then carry its local address on that route, the PBX registers that as the device's address, and the PBX's requests come back the same way. Mapped addresses are trusted as senders even when private; the public addresses they replace are not. An invalid entry stops startup.
- **Registrars without DNS:** `[sip] fallback_registrar = "sip.example.com"` registers a device whose `sip_registrar` (or `sip_domain`) has no SIP records in DNS at all through that registrar instead. That is the case for a phone set up by hand with a tenant domain as its server. "No records" means the SRV names for its transport and its A/AAAA all answer NXDOMAIN or empty. A timeout or SERVFAIL is not enough, and neither are SRV records whose targets do not resolve. A device whose own registrar resolves never uses the fallback. Only the network target changes: the REGISTER and INVITE keep the device's registrar and domain in the request URI, To and From, while TLS is checked against the fallback's SRV targets (`node1.sip.example.com`) and `[sip.address_overrides]` still applies to them. It covers new registrations, the restore at startup and outgoing calls. The gateway logs a warning the first time each device falls back, naming both hosts. Unset, such devices fail to register as before.
- **Database:** Uses SQLite (no external database needed). The file is created automatically.
- **Push credentials:** You need an APNs auth key (`.p8` file) for iOS and/or a Firebase service account JSON for Android.
- **Token issuer key:** Set `TOKEN_ISSUER_KEY` (or `auth.token_issuer_key`) and share it only with the Aria PBX API. Keep it distinct from `auth.secret`.
- **TLS:** Put the gateway behind a reverse proxy (nginx, Caddy, Traefik) for HTTPS termination. The mobile app connects over HTTPS.
- **DNS:** Point a subdomain (e.g., `gateway.example.com`) at your server.

### Minimum system requirements

- 1 vCPU, 256 MB RAM (handles hundreds of concurrent registrations)
- ~10 MB disk for the binary + database
- Linux, macOS, or any platform Rust targets

## Shared Code

This gateway uses `aria-sip-core` for SIP digest authentication and message parsing — the same crate used by the Aria desktop softphone. This ensures protocol compatibility across all Aria clients.

## License

Proprietary — 5060 Solutions
