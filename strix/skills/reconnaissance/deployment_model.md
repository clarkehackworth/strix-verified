---
name: deployment-model
description: Read infrastructure sources (Terraform, Helm values, Kubernetes manifests, compose, reverse-proxy configs, Dockerfiles) to build the per-environment deployment model that finding gates and exposure cite
---

# Building the Deployment Model

Use this during recon when the scan has infrastructure context (`context_sources` with role `infrastructure`, mounted read-only under `/workspace/`) or the target repository carries its own deployment files. The output is one `save_deployment_model` call. Context sources are not targets: do not file findings about them or open coverage for them.

If `/workspace/knowledge/deployment.md` exists, start from it: re-check every fact whose evidence file is in the changed-files list, keep the rest, and save again.

## What to read, and what it tells you

| Source | Fact |
|---|---|
| Kubernetes `Ingress`, `Gateway`/`HTTPRoute` | which paths reach which service from outside (`routes`, `exposure: internet`), auth annotations (`edge_auth`) |
| `Service` type (`LoadBalancer`, `NodePort`, `ClusterIP`), `NetworkPolicy` | internet, internal or none |
| Terraform: security groups, load balancers, API gateways, WAF, public buckets, VPN | exposure per component, `edge_controls` |
| Helm `values-<env>.yaml`, kustomize overlays, `.env.<env>`, ConfigMaps | flag and env values per environment (`flags`) |
| compose files | published ports (`ports:` is exposed, `expose:` is not), env per service |
| nginx, Caddy, Traefik, Envoy configs | path routing, `auth_request`/basic auth/mTLS, IP allowlists, rate limits |
| Dockerfiles | `EXPOSE`, build args and profiles that switch features on |

## Rules

- One entry per environment the files distinguish (`local`, `dev`, `staging`, `production`). When the run declares environments, use only those names.
- Every component, flag and edge control carries `evidence`: `path:line` of the line that states it. No evidence, no entry. Do not infer production from staging.
- `exposure`: `internet`, `vpn`, `internal`, `none`. Set `edge_auth` only when a file shows authentication enforced before the application (`none` when the route is public).
- Record a flag only when a file sets it for that environment. A default in application code is not a deployment fact.
- Values files hold secrets. Record flag names and non-secret values only; never copy a credential.

## Confirming against a live account

When a read-only cloud or cluster MCP connection is listed (describe, list and get tools only), confirm the facts findings depend on. Re-state a confirmed fact with `amend_deployment_model` using evidence `cloud:<the query>`, e.g. `cloud:kubectl get ingress api -n prod`. Where the account disagrees with the repository, add a `drift` entry with both evidences; the account is what is deployed. Query only accounts named in the run config.

## Using it

`get_deployment_model(route="/api/export", flag="ENABLE_LEGACY_EXPORT")` returns `facets.environments` and `facets.gates` to merge into a finding's `facets`. A flag closed in production with its evidence is what supports `precondition: deploy` there while the same finding stays a vulnerability in staging.
