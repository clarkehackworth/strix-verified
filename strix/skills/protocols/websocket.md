---
name: websocket
description: WebSocket security testing — message tampering, cross-site WebSocket hijacking (CSWSH), handshake trust flaws, and input injection over WS
---

# WebSockets

Security testing for `ws://`/`wss://` connections. Treat every WebSocket message as untrusted input in **both** directions, and treat the handshake as the one authorization boundary — most WS bugs are either message-injection or a handshake that trusts only ambient cookies.

## Attack Surface

- Handshake: `Origin` header, `Cookie`/token auth, custom app headers, `Sec-WebSocket-*`
- Messages: JSON/text/binary frames rendered into HTML, SQL, XML, or forwarded to other services
- Session context carried from the handshake across the whole connection

## Reconnaissance

- Intercept with Burp (WebSockets history), edit frames in-place, and replay via Repeater (either direction, reconnect/clone the handshake with the pencil icon to reach handshake-gated surface).
- Capture a full handshake:
  ```
  GET /chat HTTP/1.1
  Host: vulnerable.com
  Upgrade: websocket
  Connection: keep-alive, Upgrade
  Sec-WebSocket-Key: <base64>
  Sec-WebSocket-Version: 13
  Origin: https://vulnerable.com
  Cookie: session=<victim>
  ```

## Key Vulnerabilities

### Cross-Site WebSocket Hijacking (CSWSH)

CSRF on the handshake: if the handshake authenticates with **cookies only** and has no CSRF/anti-forgery token, an attacker page opens a cross-origin socket carrying the victim's cookies, then reads server messages and issues privileged actions.
- Check: is there any unpredictable token in the handshake, or only the cookie?
- Check: alter or drop the `Origin` header — if the server still upgrades, origin validation is missing.
- PoC: from an attacker origin, `new WebSocket('wss://vulnerable.com/chat')`, capture `onmessage` data, exfiltrate.

### Message Injection

Input flaws surface by tampering with message contents. Chat example:
```
client: {"message":"<img src=1 onerror=alert(1)>"}
server renders: <td><img src=1 onerror=alert(1)></td>   // stored/reflected XSS
```
Test the same frames for SQLi, XXE, path traversal, and blind bugs (use OAST for out-of-band).

### Handshake Trust Flaws

- Server trusts `X-Forwarded-For`/custom headers for auth or ACLs — spoof them in the handshake.
- Session fixation / context confusion: the message session follows the handshake session.

### Handshake Authentication and Middleware Parity

- Find the ASGI/Channels/Socket.IO routing (`asgi.py`, `routing.py`,
  `ProtocolTypeRouter`, gateway configs): WebSocket routes are not in the HTTP
  URL map and are easy to miss in a route inventory.
- Connect with **no credentials**. A consumer that accepts the connection and
  executes operations for an anonymous user is a finding even if the
  resolvers later scope data, because:
- GraphQL over WebSocket (`graphql-ws`, `channels_graphql_ws`, subscriptions)
  often runs the schema without the HTTP middleware stack. Compare the
  middleware list on each transport: introspection blocking, rate limits,
  paywall/entitlement checks and auth decorators applied as middleware do not
  run on the socket unless configured there too. Send a query, a mutation and a
  subscription over the socket and compare with HTTP.

## Validation

1. **CSWSH:** from an attacker-controlled page, open the socket with the victim's ambient cookies, prove you receive authenticated data or trigger an action; show the handshake lacks a CSRF token and that `Origin` is not enforced.
2. **Injection:** show the payload frame producing execution/error in the sink, with the exact message.

## False Positives

- Handshake requires a non-cookie token the attacker can't supply, or enforces `Origin` → CSWSH not exploitable.
- Messages are escaped/parameterized at every sink.

## Remediation to Report

- `wss://` (TLS), CSRF protection on the handshake, strict `Origin` check, hard-coded endpoint URL (no user input), sanitize WS data server- and client-side.
