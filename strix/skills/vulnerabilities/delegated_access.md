---
name: delegated_access
description: Delegated, staff and insider access — what support impersonators, advisors/sponsors, access-grant holders and least-privilege admin roles can do beyond their mandate (privilege persistence, MFA and billing changes while acting as a user, admin endpoints missing their permission or audit gate)
---

# Delegated Access and Insider Authorization

Gated class: every product with staff tools, impersonation ("act as"),
shared/advisor access, or admin roles. The attacker is a legitimate but
limited principal: a support agent, an advisor acting for a client, a holder
of a time-boxed grant, an admin with a narrow role, or anyone who has stolen
one of those sessions. These paths are rarely reachable with ordinary test
accounts, so **review them from source even when you cannot exercise them
live**, and record that the review was static.

## Personas to model

For each delegate role the code defines, write down what it is meant to do and
then test what it can do:

- **Impersonator / support**: acting as a customer with their consent.
- **Advisor / sponsor / shared access**: standing access to another account.
- **Grant holder**: access that should expire or be revocable.
- **Least-privilege admin**: an internal user with one narrow permission.

## Checklist

1. **Actions while impersonating.** Every mutation and REST action reachable
   with an impersonated session. Anything that changes who can get in or who
   pays must refuse it: creating access grants, inviting or removing members,
   deleting the account or tenant, changing email/password/MFA, reading
   recovery codes, revoking connected apps, changing payment methods or
   cancelling subscriptions, wiping data. Find the guard
   (a deny-while-impersonating decorator or middleware) and list every
   sensitive operation that lacks it.
2. **Privilege persistence.** Can a delegate turn temporary access into
   standing access: grant themselves or a second account access, extend their
   own window, keep access after the relationship ends (ended sponsorship id
   still accepted, deactivated staff whose sessions still work)?
3. **Admin API authorization.** For each admin resolver or view: is the
   permission decorator present, and does the per-customer gate (an access-request
   record, support-access consent, sensitive-data permission) run on every
   path? Gates keyed on a tenant or user argument are commonly skipped when
   the caller passes object IDs, bulk ID lists, or uses a list/search query
   whose nested fields resolve customer data without a check.
4. **Staff-only mutations on the customer API.** Employee-only operations
   exposed on the public schema with a weaker check.
5. **Audit.** Delegate actions that are not attributed to the delegate in the
   audit trail.

## Validation

From source: name the role, the operation, the guard that should apply and
the line where it is absent, and the attacker's precondition (an approved
support session, a sponsorship). Where a delegate role can be set up in the
test environment, prove it live. When it cannot, file at reduced confidence
with reachability `not_demonstrated` and the missing setup as the gap. Never
treat "requires staff access" as out of scope: insiders and stolen staff
sessions are the threat this class exists for.
