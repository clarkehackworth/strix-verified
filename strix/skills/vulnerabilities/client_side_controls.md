---
name: client-side-controls
description: Testing the browser-side half of a web app — client-only validation, guessable SPA routes, cookie/localStorage feature flags, and UI-gated actions that an API-only pass never exercises
---

# Client-Side Controls

An API-only assessment treats the app as a set of HTTP endpoints and never renders the front end. Whole classes of real bug live only in the browser: a guard enforced in JavaScript and nowhere on the server, a privileged view reachable by guessing a route, a feature unlocked by a cookie the client itself sets, an action that exists only as a button. These are not "low severity because client-side" — a client-only authorization check *is* the authorization check when the server trusts it. Drive the rendered application, not just its API.

Use the browser tool (`agent_browser`). Load this skill whenever the target serves a JavaScript single-page app (Angular, React, Vue) — in standard and deep scans a hunter must own this surface or record `not_applicable` with a reason (a server-rendered app with no client logic).

## What to exercise

- **Client-only validation.** Find every constraint enforced in the browser — required fields, length/format, min/max, repeat-password match, file size/type, star ranges — and replay the request without it (or with the field emptied, negative, duplicated, over-length). A rule that holds in the UI but not at the API is the finding. Confirm by sending the raw request, not just by editing the DOM.
- **Guessable / hidden routes.** SPA routers ship every route to the client. Read the bundle for the route table and visit admin, debug, score-board, and feature routes directly rather than only the links the nav exposes. A view that renders (or an API it calls that returns data) without the role it implies is broken access control.
- **Client-set state: cookies, localStorage, sessionStorage.** Enumerate what the app reads back from client storage to make a decision — a role or tier cookie, a feature-flag or "debug"/"tool-calls" flag, a continue-token. Set or flip each and observe whether the client unlocks behavior or the server honors the tampered value.
- **UI-only actions.** Some operations exist only as a control (close-all, delete-from-table, a bulk action). Perform them through the rendered UI; they often reach an endpoint the API map never surfaced.
- **Content rendered from client-controlled or untrusted sources.** Broken images, encoding tells, and metadata the page exposes are leads to forgotten content and misconfiguration.

## Method

1. Render the app in the browser; capture the route table and the client-storage keys it reads.
2. For each client-side guard, reproduce the action with the guard removed at the HTTP layer — the browser proves *where* the check lives; the replayed request proves it is missing server-side.
3. For each guessable route and each client-set flag, test direct access / tampering and record whether the server actually enforces the boundary.
4. File server-trust failures under their real class (broken access control, IDOR, input validation, mass assignment) and cross-reference here; keep purely cosmetic client issues out of the findings.

## Safety

Non-destructive by default: use a synthetic account and the target allowlist, prove a bypass with the smallest benign request, and never drive bulk or destructive UI actions against shared state without a reason recorded. Restore any client state you changed.

## Ruling it out

`not_applicable` is a legitimate disposition when the target has no client-side logic to subvert (a pure JSON API with a server-rendered or absent front end). Say so with the reason; do not leave the surface silently untested.
