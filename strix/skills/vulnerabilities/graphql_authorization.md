---
name: graphql_authorization
description: GraphQL authorization and schema-exposure testing — introspection, unauthenticated field access, IDOR, and mutation privilege escalation on any GraphQL endpoint
---

# GraphQL Authorization & Schema Exposure

Gated class for any target exposing a GraphQL endpoint. Hunts the common
"naked GraphQL" chain: introspection enabled → schema maps sensitive types →
unauthenticated queries dump records → a mutation flips a privileged field.

Load `protocols/graphql` for the full playbook (endpoint discovery, schema
acquisition, introspection-defense bypass, batching/alias abuse, federation,
subscriptions). This skill names what the gate requires an owner for.

## Must disposition

- **Endpoint discovery** — probe `/graphql`, `/api/graphql`, `/gql`, and
  API-version prefixes (`/api/v1/graphql`, `/api/v2/graphql`, `/v2/graphql`),
  plus any `/graphql` path harvested from crawling or JS bundles.
- **Introspection exposure** — `{__schema{types{name}}}`; a returned schema is a
  configuration finding (also credit `information_disclosure`).
- **Field suggestions & error verbosity** — even with introspection off, a
  near-miss field name (`{ pastez }`) returns `Did you mean "pastes"?`, and an
  induced error may return server paths/stack in `extensions`. Both are
  information disclosure (credit `information_disclosure`).
- **GraphiQL / Playground exposure** — request the IDE path (`/graphiql`,
  `/playground`); if it renders unauthenticated (render path often bypasses any
  cookie/header gate), that is a finding (credit `information_disclosure`).
- **Query complexity / batching** — default mode usually has no depth/cost/batch
  limit. Disposition batch-array, alias, and deep-nesting amplification under
  `denial_of_service`, following that skill's bounded safe-probe discipline.
- **Unauthenticated / cross-tenant data dump** — run sensitive queries
  (`{users{id email phone isAdmin}}`) with an unauth and a foreign principal;
  records returned without authorization are IDOR/BOLA (also credit `idor`).
- **Mutation privilege escalation** — probe mutations that set privileged
  fields (`updateUser(id, isAdmin:true)`); a 200 that sticks is mass
  assignment / broken function-level authz (also credit `mass_assignment`).

## Not applicable when

No GraphQL endpoint exists after discovery — record one
`record_coverage(outcome="not_applicable", reason="no GraphQL endpoint")` row.

## Validation

- Paired requests (unauth/owner vs foreign) proving unauthorized read.
- Before/after proof for any privilege-escalating mutation (re-query the
  mutated object; effects are often visible even if the mutation response is
  filtered).
