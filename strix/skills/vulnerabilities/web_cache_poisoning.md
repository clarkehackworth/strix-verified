---
name: web_cache_poisoning
description: Web cache poisoning via unkeyed inputs — injecting a harmful response that the cache stores and serves to other users
---

# Web Cache Poisoning

Two phases: elicit a harmful response from the back-end via an **unkeyed** input, then get that response cached so it is served to every victim sharing the cache key. The bug lives in the gap between what the cache keys on (typically request line + `Host`) and what the server actually processes.

## Attack Surface

- Reverse proxies / CDNs (Cloudflare, Fastly, Akamai, Varnish) in front of the origin
- Unkeyed request headers: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Host`, `X-Original-URL`, `X-Forwarded-For`
- Unkeyed query params, unkeyed port, cookies the server reflects
- Fat GET (a `GET` carrying a body the cache ignores but the server reads)

## Reconnaissance

Always add a **cache buster** (unique query param per request) while probing a live site so poisoned responses are only ever served back to you.

- Add random headers/params and diff responses (reflection, redirect, different body). Param Miner "Guess headers" automates header discovery.
- Read cache-status headers: `X-Cache: hit/miss`, `Age`, `Cache-Control`, `Vary`. A `hit` on a second request without your input proves it was cached on shared components.
- Identify what makes a response cacheable: file extension, content type, route, status code, response headers.

## Key Techniques

- **Unkeyed header reflection** — `X-Forwarded-Host: evil.com` reflected into an absolute resource URL, redirect, or script src → cached XSS / malicious import / open redirect.
- **Unkeyed query string / port** — components the cache strips but the server reads.
- **Cache parameter cloaking** — smuggle a param the cache does not key on (e.g. via a delimiter the cache ignores).
- **Normalization / delimiter discrepancies** — cache normalizes the key differently than the server parses the request.
- **Fat GET** — move a parameter into a `GET` body; server honors it, cache keys only the line.
- **Cache key injection** and **poisoning internal caches** further back in the chain.

## Impact / Chaining

A poisoned cache is a distribution mechanism, not a standalone bug: it scales XSS, JS injection, open redirect, or DoS to every user served the entry. Attacks can re-poison on a loop, so short TTLs do not bound impact.

## Validation

1. Inject candidate unkeyed input **plus** a cache buster; confirm the response effect (reflection/redirect/different body).
2. Confirm the response is cacheable (cache-status headers, repeat timing).
3. Remove your injected header and resend — if the poisoned response still returns, it was cached and keyed only on shared components. That second request is the proof.

## False Positives

- Response varies per your injected header but `Vary`/cache key includes it → not shared, not poisoning.
- Reflection present but response is `no-store`/`private` and never cached.

*Param Miner is a third-party BApp — respect its license.*
