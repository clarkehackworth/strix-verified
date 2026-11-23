---
name: denial_of_service
description: Application-layer denial of service — resource-amplification and algorithmic-complexity attacks that make one cheap request cost the server disproportionate work (GraphQL batching/alias/depth, zip/decompression bombs, regex catastrophic backtracking, unbounded loops/sleeps)
---

# Denial of Service (application-layer)

Gated class for any network-reachable application. Hunts requests where a
small, cheap input forces disproportionate server work — CPU, memory, event-loop,
or connection starvation — with no authentication and no rate limit in front.
This is about **amplification and algorithmic complexity**, not volumetric
flooding (that is a network control, out of scope here).

## Safe-probe discipline (read first)

DoS testing can take a shared target down. Never confirm with an outage.

- **Measure, don't break.** Establish a baseline latency, then send a *bounded*
  probe (small multiplier) and show the response time / memory climbs
  super-linearly with input size. A 3–5x slowdown on a bounded input proves the
  class; you do not need to wedge the server.
- **Never trigger a permanent/unrecoverable primitive.** Self-connection
  deadlocks, event-loop wedges that require a restart, and fork bombs are
  reported from code reading plus one *brief* confirmation — not by actually
  leaving the service down. If a probe risks not recovering, stop and file from
  static evidence.
- **Bound every probe.** Cap aliases/depth/batch size to the smallest number
  that demonstrates the trend; stop the instant degradation is visible.
- Prefer source review to find the missing limit, then a minimal live probe.

## Attack Surface

- **No cost/complexity/rate control** on an endpoint that fans out work.
- **Batch/array execution** accepting many operations per request.
- **Algorithmic complexity**: nested loops over attacker-sized input, regex
  catastrophic backtracking (ReDoS), hash-collision flooding, quadratic parsers.
- **Decompression / expansion**: zip bombs, gzip/brotli bombs, billion-laughs
  XML (coordinate with `xxe`), deeply nested JSON.
- **Blocking calls on an async/event-loop server** (a `sleep`, a synchronous
  `os.popen`/subprocess, a blocking network read) that freezes all concurrent
  requests, not just the caller's.
- **Unbounded allocation**: pagination/`limit` honored without a ceiling,
  reflected-size responses, image/PDF/report generation sized by input.

## GraphQL complexity (when a GraphQL endpoint exists)

Default-mode GraphQL engines frequently ship with **no** depth/cost/batch limit.
Disposition each; a working vector is a finding here (cross-credit the engine as
`information_disclosure` only when it also leaks schema):

- **Batch array**: `[{"query":"..."},{"query":"..."}, …]` — many operations in
  one HTTP request. Confirm a short array multiplies work ~linearly.
- **Alias amplification**: one query with K aliases of an expensive field
  (`a1:f a2:f … aK:f`). Aliases are *not* merged, so cost scales with K. This is
  usually the real amplifier.
- **Field duplication (non-aliased)**: `{ obj { id id id … } }`. Verify whether
  the engine **merges** duplicate non-aliased fields (graphql-core does) — if it
  merges, duplication alone is *not* amplification; rule it out with that reason
  and use aliases instead.
- **Deep nesting via a circular type relationship**
  (`a { b { a { b … }}}`): no depth limit → quadratic/exponential resolver work.
- **Circular fragments** (`fragment A … ...B`, `fragment B … ...A`): confirm
  whether the engine's `NoFragmentCycles` validation rejects them *before*
  execution (spec-compliant engines do) — if so, rule out with that reason.

## Other high-value checks

- **ReDoS**: user input reaching a regex with nested quantifiers / overlapping
  alternation. Probe with a short evil string and show super-linear time.
- **Decompression bomb**: an upload/import path that inflates attacker bytes;
  prove expansion ratio on a small, bounded sample.
- **Blocking-on-event-loop**: any resolver/handler that calls a blocking sink on
  an async server — one request stalls *all* others. Prove with a single
  concurrent timing probe; do not stack to extend an outage.

## Not applicable when

A fronting proxy/CDN/API-gateway enforces request size, timeout, and rate
limits that bound every surface above, or the target is a static site with no
server-side fan-out — record one
`record_coverage(outcome="not_applicable", reason="…")` row stating the control.

## Validation

- Baseline vs. bounded-probe timing/memory showing super-linear growth.
- The missing control named in source (no `max_aliases` / `depth_limit` /
  `cost` / `limit` ceiling / streaming decompression guard).
- For unrecoverable primitives: the code path plus a single brief confirmation —
  never a sustained outage of a shared target.
