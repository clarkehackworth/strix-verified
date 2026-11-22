---
name: web_cache_deception
description: Web cache deception — tricking a cache into storing another user's private dynamic response via URL-parsing discrepancies
---

# Web Cache Deception

Trick the cache into storing a victim's sensitive, dynamic response, then fetch the cached copy yourself. Opposite of poisoning: poisoning manipulates the cache **key** to inject content; deception exploits cache **rules** to store private content. Root cause is a discrepancy between how the cache and the origin parse the same URL.

## Attack Surface

- CDN/proxy with static-extension, static-directory, or exact-filename cache rules
- Dynamic endpoints returning per-user data over `GET`/`HEAD`/`OPTIONS` (profile, account, orders, API keys)

## Workflow

1. Find a dynamic endpoint with sensitive data.
2. Find a URL-parsing discrepancy (mapping, delimiter, or normalization) that makes the cache treat it as static.
3. Craft a URL the victim visits → cache stores the response → refetch the cached response **in Burp**, not a browser (a browser may redirect or invalidate the session).

## Detecting Cacheable Responses

- `X-Cache: hit` (served from cache), `miss` (fetched then usually cached — resend to confirm); `Cache-Control: public, max-age>0`; faster repeat timing.
- Use a per-request cache buster while probing so you don't read a stale entry.

## Key Techniques

- **Static extension** — default CDN caches `.css .js .ico .exe`. `/<dynamic>/profile/wcd.css`: origin ignores `wcd.css` and returns the profile; cache sees `.css` and stores it. Detect origin abstraction: `/api/orders/123/foo` returns same data; detect cache rule: `/api/orders/123/foo.js` gets cached.
- **Delimiter discrepancy** — origin truncates at a delimiter the cache keeps. Spring `/profile;foo.css`, Rails `/profile.ico` (format formatter), encoded `/profile%00foo.js`. Baseline `/list` → `/listaaa` → `/list;aaa`; match on base = `;` is a delimiter, then append a static extension.
- **Delimiter decoding discrepancy** — only one side decodes the delimiter. `/profile%23wcd.css` (origin decodes `%23`→`#` and truncates; cache keeps literal + caches `.css`). Try `%23 %3f %00 %0A %09`.
- **Static directory** — prefix rules like `/static /assets`. Exploit with path traversal: `/assets/..%2fprofile` (origin normalizes to `/profile`, cache keeps literal under `/assets`). Reverse case (cache normalizes, origin doesn't): add an origin-only delimiter, `/profile;%2f%2e%2e%2fstatic`.
- **Exact filename** — `robots.txt`, `favicon.ico`, `index.html`. Only the cache-normalizes/origin-doesn't case works: `/profile%2f%2e%2e%2findex.html`.

## Validation

1. Visit the crafted URL as the victim account; confirm the response carries that victim's private data.
2. From a separate/unauthenticated context, fetch the **same** URL and confirm the cache returns the victim's data (`X-Cache: hit`).
3. Show the two-identity proof: data belonging to account A retrieved by account B / anon.

## False Positives

- Dynamic response marked `no-store`/`private` and never cached.
- The "static" URL returns a generic/static asset, not the victim's data (no origin discrepancy).

*Ref: "Gotta Cache 'em all", Black Hat USA 2024.*
