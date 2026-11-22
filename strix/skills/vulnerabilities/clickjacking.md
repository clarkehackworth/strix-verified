---
name: clickjacking
description: Clickjacking / UI redress — framing a target page under a decoy so victim clicks trigger authenticated actions; defeats CSRF tokens
---

# Clickjacking

Overlay the target site as a near-invisible iframe above a decoy so the victim's clicks land on real, authenticated controls. Because the action runs on the genuine site with the victim's session, a **CSRF token does not stop it** — the request is same-origin and uses authentic content. Requires an actual user click (unlike CSRF).

## Attack Surface

- State-changing actions confirmable in one or few clicks (delete account, change email, transfer, grant access, OAuth consent)
- Pages missing `X-Frame-Options` / CSP `frame-ancestors`
- Forms that prefill inputs from GET params (lets the attacker set values, victim only clicks submit)

## Reconnaissance

1. Check response headers for `X-Frame-Options` (`deny`/`sameorigin`) or `Content-Security-Policy: frame-ancestors`.
2. If both absent, the page is framable — load it in a test iframe to confirm it renders (no JS frame-buster redirect).

## Key Techniques

- **Transparent overlay:**
  ```html
  <style>
    #target { position:relative; width:128px; height:128px; opacity:0.0001; z-index:2; }
    #decoy  { position:absolute; width:300px; height:400px; z-index:1; }
  </style>
  <div id="decoy">Click to win a prize</div>
  <iframe id="target" src="https://vulnerable.com/account/delete"></iframe>
  ```
  Tune `opacity` to stay under browser transparency-detection thresholds; align the hidden control over the decoy button.
- **Prefilled input** — if inputs accept GET params, point the iframe at `.../change-email?email=attacker@evil.com` and overlay submit.
- **Frame-buster bypass** — neutralize JS busters with the sandbox attribute, granting `allow-forms`/`allow-scripts` but **not** `allow-top-navigation`:
  ```html
  <iframe src="https://vulnerable.com" sandbox="allow-forms"></iframe>
  ```
- **Chaining** — embed a DOM-XSS payload in the framed URL so the click fires it; multistep overlays chain several actions (precise positioning required).

## Validation

1. Serve the overlay PoC (Burp Clickbandit generates one quickly); confirm a click on the decoy triggers the target action under a logged-in victim.
2. Show before/after account state for the victim.

## False Positives / Not Exploitable

- `X-Frame-Options: deny/sameorigin` or CSP `frame-ancestors 'self'`/`'none'` enforced → not framable.
- Action requires data the attacker can't preset and that isn't a single click.
- Only idempotent/non-sensitive actions reachable.

## Defenses to Report

- `X-Frame-Options: deny` (or `sameorigin`) **and** CSP `frame-ancestors 'self'` (recommended, layered). SameSite cookies reduce but don't fully prevent in-frame authenticated actions.
