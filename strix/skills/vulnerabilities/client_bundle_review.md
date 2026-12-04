---
name: client-bundle-review
description: Sweeping everything the app ships to the browser — JavaScript bundles, source maps, inline scripts, and reachable static assets — for leaked credentials, API keys, and hidden files the server never meant to expose
---

# Client Bundle Review

Everything the front end runs is public. The browser downloads every byte of the JavaScript bundle, and a `.map` file (or an un-minified build) hands back the original source, comments, and any value a developer inlined. "It's only in the client" is not a mitigation — a secret, key, or hidden path shipped to the browser is already disclosed to everyone who loads the page. This is a *static* sweep of shipped assets, distinct from `client_side_controls` (which exercises client-side *logic* at runtime) and narrower than `information_disclosure` (which covers the whole server surface); cross-reference both.

Load this whenever the target serves a JavaScript front end or any static asset directory. It is a cheap, high-yield pass: no auth, no state change, just reading what is already handed out.

## What to sweep

- **Bundles and chunks.** Every `.js` the page loads — main bundle, lazy-loaded chunks, vendor bundles, service worker. Fetch each one directly, not just what runs.
- **Source maps.** For each bundle look for a `//# sourceMappingURL=` comment and for a sibling `<name>.js.map`. A reachable map reconstructs the original tree with `source-map`/`webpack` tooling — read the recovered sources, not the minified output.
- **Inline and templated values.** Scripts in the HTML, `window.__ENV`, `__NEXT_DATA__`, `__NUXT__`, Angular `environment.*`, embedded JSON config, `<meta>` tags. Frameworks routinely bake build-time env into the client.
- **Referenced-but-unlinked assets.** Grep the recovered sources for string paths: `/assets/…`, `/static/…`, `/public/…`, `/downloads/…`, download links, image/pdf/zip references, hard-coded hostnames and bucket URLs. These name files the nav never links — fetch them directly.
- **Static directories.** Where a referenced path lives in a folder, request the folder itself: a directory listing (autoindex) exposes siblings — backups, internal documents, design or specification files, archives — that were never meant to be enumerable.

## What to grep for

Run the pattern set over every recovered source and every inline script, not just the minified blob:

- **Credentials and keys.** `password`, `passwd`, `secret`, `apikey`/`api_key`, `token`, `authorization`, `Bearer `, `PRIVATE KEY`, connection strings (`mongodb://`, `postgres://`, `redis://` with userinfo), basic-auth in URLs (`https://user:pass@`).
- **Provider key shapes.** AWS `AKIA[0-9A-Z]{16}`, Google `AIza[0-9A-Za-z\-_]{35}`, Stripe `sk_live_`/`pk_live_`, GitHub `ghp_`/`gho_`, Slack `xox[baprs]-`, JWTs (`eyJ…`), Firebase configs, generic 32/40/64-hex blobs assigned to key-like names.
- **Internal tells.** Internal hostnames, private IPs, staging/admin URLs, commented-out endpoints, developer emails, feature-flag names, un-shipped route tables.
- **Hidden asset paths.** Any string that looks like a file under a servable root (extensions: `.md`, `.pdf`, `.bak`, `.zip`, `.tar.gz`, `.yml`, `.env`, `.sql`, `.key`, `.pem`).

Treat a hit as a lead, not a finding, until you confirm the file actually fetches, or, for a credential, that it is genuine (see the safety rule below on how far to go).

## Method

1. Load the app; capture every asset URL from the network panel (`agent_browser`), then fetch each `.js`, its `.map`, and the HTML inline scripts directly.
2. Recover sources from maps / un-minify; run the grep set over the recovered tree and every inline value.
3. For each credential or key hit, decide what it is. An account for the target application itself: try it once through the application's own login. A key or token for a third-party provider (cloud, payments, messaging, source hosting, analytics): make no call to the provider; record where it was found, its format, which service and scope it appears to belong to, and whether it is public by design (a publishable or anonymous key is not a finding). A placeholder is not a finding either.
4. For each referenced path, fetch it; for each path's parent folder, request a listing. Record what returns content the app never linked.
5. File each confirmed hit under its sharpest class — a working secret or exposed key is **information disclosure / sensitive data exposure**; a listable directory is **information disclosure**; a reconstructable source tree aids every other class. Cross-reference here and keep the recovery steps in the evidence.

## Safety

Read-only by default. Fetch assets, reconstruct sources, and grep locally — none of that touches server state. Use a discovered credential at most once, through the target application's own login, to show it works; stop at proof of access and never pivot, exfiltrate or run bulk or destructive operations with it. Never present a third-party provider key to that provider's API: the exposure is the finding, and testing it would be access nobody authorized.

## Ruling it out

`not_applicable` fits when the target ships no client bundle or static assets to review (a bare JSON API with no front end and no servable asset root). Say so with the reason; a minified bundle you did not actually fetch and grep is not grounds to rule it out.
