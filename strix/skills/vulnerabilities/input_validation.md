---
name: input-validation
description: Constraint-probing of write endpoints — the boundary, type, range, and uniqueness checks an application forgets, and how to turn each into a demonstrated flaw
---

# Improper Input Validation

Most input-validation bugs are not injection. They are the application
accepting a value it should have rejected — a negative quantity, an empty
required field, a duplicate the UI says is unique, a file past the size cap,
a type the parser was not meant to see. Each is cheap to test and routinely
missed, because the happy-path request looks fine and nobody sends the
boundary value.

This skill is a sweep: for every state-changing endpoint, drive it past its
intended constraints and see which the server actually enforces versus which
live only in the client.

## The Constraint Grid

For each write endpoint and each field, try the value the UI would never
send:

- **Range / sign:** negative numbers (quantity, price, amount, age), zero
  where a positive is required, values above the stated maximum, off-by-one
  on an inclusive bound. *Negative or zero quantity/price is the classic
  "pay nothing / get paid" business-logic entry.*
- **Emptiness / presence:** empty string, whitespace-only, `null`, missing
  field entirely, empty array/object. Required-field checks are often only
  in the frontend.
- **Length / size:** zero-length, one over the max, far over the max;
  oversized uploads past the documented cap; very long strings that the DB
  column or a downstream parser cannot hold.
- **Uniqueness / replay:** submit the "once per user / once only" action
  twice, concurrently, or after a trivial mutation (trailing space, case
  change) that defeats a naive duplicate check. (See also
  `race_conditions` for the concurrent variant.)
- **Type / format:** a string where a number is expected and vice versa, an
  array where a scalar is expected (`?id[]=`), a wrong content-type, a
  malformed-but-parseable date, a number as `"1e3"` / `0x10` / `" 1 "`.
- **Enum / allow-list:** a value outside the intended set — a status the
  workflow should not allow, a currency that does not exist, a file
  extension or MIME type the allow-list was meant to exclude.
- **Encoding:** values that pass a validator in one encoding and reach the
  sink in another (double-encoding, unicode normalization, a null byte that
  truncates an extension check). (See also `semantic_confusion`.)

## High-Value Targets

- **Orders / carts / payments:** quantity, price, discount, total — any
  field that touches money. Negative and zero are the first two tests.
- **Registration / profile:** empty email/password, duplicate registration,
  a `role`/`isAdmin`/entitlement field the client should not set (overlaps
  `mass_assignment`).
- **Uploads:** size cap, extension/MIME allow-list, a disallowed type
  renamed to an allowed extension, a polyglot (overlaps
  `insecure_file_uploads`).
- **Ratings / feedback / votes:** values outside the intended range (zero
  or six stars on a one-to-five scale), the same vote cast repeatedly.
- **Coupons / vouchers / credits:** expired code accepted, stacking, reuse
  past the per-user limit, redemption of a value the server should compute
  (overlaps `business_logic`).

## Method

1. Enumerate every write endpoint and the fields each accepts — include
   fields the UI hides or disables, and fields present in the model but not
   the form.
2. Establish the intended constraint for each field (from the UI, the
   schema, the docs, or the source if available).
3. Send the boundary/invalid value directly to the API, bypassing the
   client. One altered field per request so the cause is unambiguous.
4. Confirm the server **persisted or acted on** the bad value — not merely
   returned 200. Read it back, or observe the downstream effect (balance
   changed, order placed, duplicate stored).
5. Tie it to impact: money moved, a uniqueness/quota invariant broken, a
   required field defeated, a parser fed a type it mishandles.

## What Counts

A reportable finding is a server that accepted and acted on a value its own
rules forbid, with the effect demonstrated. A client-side-only check that
the server also enforces is not a finding — prove the server is the one that
fails. A rejected value (correct 4xx, nothing persisted) is a `ruled_out`
with the boundary you tested named in evidence, not a silent drop.

## Severity

Usually Medium, and High when the broken constraint has direct impact: money
created or stolen, a paid entitlement obtained for free, a quota or
uniqueness guarantee that other security controls depend on. A purely
cosmetic violation (zero-star rating with no downstream effect) is Low or
Informational — report the boundary, rate it honestly.

## Form Parity and Stored Fields

- For every registration, login, profile and checkout form, list each client-side rule (required, repeat-password match, minimum length, pattern, maximum length) and send the request the form would block: empty and whitespace-only fields, a mismatched repeat, a duplicate email differing only in case, over-length values, fields omitted entirely. A server that accepts it is a finding even when the data is only the caller's own.
- Values saved at registration or profile edit (email, username, address, display name) are rendered elsewhere: admin lists, feedback authors, exports, order pages. Store a harmless marker with HTML metacharacters and look at every place it renders; this is how persisted XSS through a field nobody thought of is found.
- Re-POST a registration for an already-registered account directly to the API — the exact email, then a case variant, a trailing space, and a differently-encoded form of it. A uniqueness check enforced only on the signup form lets a second account through or silently overwrites the first; confirm the server rejects every variant, not just the one the UI blocks.
- Names, URLs and paths containing `#`, `?`, `%`, spaces or emoji: request them back and compare. A mismatch between what is stored and what is served reaches the wrong file or truncates the name.
