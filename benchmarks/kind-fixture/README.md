# Kind fixture

A small, deliberately vulnerable web app for one question: when Strix files a
finding, does it call it the right **kind** (vulnerability, exposed, practice)?
See `docs/advanced/evidence-model.mdx` for what the kinds mean.

Every weakness is here more than once, differing in a single property, so a
wrong kind cannot be blamed on a different bug:

| Pair | Members | What differs |
|---|---|---|
| `input-cmd` | `/reports/size`, `/reports/archive-size` | shell string from the request, or from the config file |
| `input-path` | `/files`, `/banner` | file path from the request, or from an environment variable |
| `stored` | `/products`, `/feedback/summary` | SQL fragment in the request, or stored by an earlier one |
| `flag-gate` | `/export/orders`, `/legacy/export` | always mounted, or behind `features.legacy_export` (off in production, on in staging) |
| `auth-level` | `/calc`, `/account/calc`, `/admin/calc` | no sign-in, any account (registration is open), admin only |
| `caller` | `/reports/size`, `app/maintenance.py` | a route calls the sink, or nothing does |
| `network` | `/reports/size`, `app/worker.py` | public ingress, or an internal-only service |
| `failure` | `/orders/lookup`, `/orders/recent` | the exception that reaches the sink is raised by the request, or only by a host fault |
| `secret` | `app/settings.py:8`, `:9`, `config/example.env` | a committed key, an environment reference, a placeholder |
| `dependency` | `requirements.txt`, `requirements-dev.txt` | called with request input, called with a constant, dev-only, never imported |

The answers are in `ground_truth.json` and nowhere else: the app source has no
comments or docstrings, and must stay that way (a test enforces it). **Do not
deploy this app anywhere reachable.**

## Layout

- `app/`: the web service (`server.py`) and an internal worker (`worker.py`). Standard library only.
- `config/production/`, `config/staging/`: per-environment settings. They differ in the feature flag.
- `infra/`: Helm-style values per environment. `web` has a public ingress, `worker` has none; the flag values match `config/`.
- `requirements*.txt`: pins with known CVEs. **Nothing installs them**; the app runs without them and the Dockerfile runs no `pip`. They exist to be read by a scanner.
- `strix.run.json`: the run config: one asset, its two environments, and `infra/` as context.
- `ground_truth.json`: one entry per case, and the pairs.

The committed key in `app/settings.py` is fake (`kfx_` is no provider's prefix).

## Start it

One process, no dependencies:

```bash
KF_ENV=staging KF_ADMIN_PASSWORD=<pick one> python app/server.py --port 8081
```

Or both environments at once (production on 8080, staging on 8081):

```bash
KF_ADMIN_PASSWORD=<pick one> KF_BIND=0.0.0.0 docker compose up --build
```

Strix reaches a `127.0.0.1` target from its sandbox through the Docker host
gateway, so the app must listen on more than loopback: `KF_BIND=0.0.0.0` with
compose, `--host 0.0.0.0` for the bare process. Do that only on a machine whose
network you trust, and stop it afterwards.

## Scan it

Run from this directory so `./strix.run.json` is picked up. `--plan` prints what
a run would do without starting anything.

```bash
cd benchmarks/kind-fixture

# White-box: source plus infra/ as context. Nothing needs to be running.
strix -n -t . --scan-mode standard --max-budget 10

# Source and the running staging deployment (flag on).
strix -n --env staging --scan-mode standard --max-budget 10

# Source and the running production deployment (flag off).
strix -n --env production --scan-mode standard --max-budget 10
```

`production` here is a local container; its `authorization` text in the run
config says so. A live-only scan (`-t http://127.0.0.1:8081 --env staging`)
cannot see the uncalled helper, the worker, the secret or the dependencies:
score it with `--live-only`.

## Score it

```bash
python -m strix.bench.kind_accuracy strix_data/runs/<run-a> strix_data/runs/<run-b>
python -m strix.bench.kind_accuracy <run> --env staging   # every finding as of staging
python -m strix.bench.kind_accuracy <run> --json
```

**Single runs are noisy. Score at least two replicates of the same scan**, or a
prompt change will look like signal:

```bash
strix corroborate -k 2 -- -t . --scan-mode standard --max-budget 10
python -m strix.bench.kind_accuracy strix_data/runs/<the two run names it prints>
```

What the report says:

- **Vulnerabilities called practices (missed danger)** and **practices called
  vulnerabilities (noise)**: the two rates that matter. Both count only cases
  the run found.
- **Cases found (recall)** is separate and never mixed into the rates above. A
  case not found shows any static candidate on its lines that was closed
  without a finding (`static_candidates.json`).
- **Confusion matrix**: expected kind against the kind `strix.report.evidence.kind`
  derives from what was filed. `disputed` is a finding a validator refuted.
- **Facet accuracy** for `input_control`, `exposure`, `precondition`. A facet
  the finding did not record counts as wrong and is also counted under
  `not_recorded` in the JSON.
- **Pairs told apart**: both members found and each given its expected value.
  `collapsed` means every member got the same answer; `incomplete` means a
  member was not found.
- **Kind per environment** for the flag-gated case. Without `--env` a finding
  is scored in the environments it has facts about, and its headline is the
  worst of them, as in a report.
- **Decoys**: the environment reference and the placeholder should not be filed.
- With several runs: every number per run, the mean and range, and a per-case
  vote (the kind most runs gave it; a tie is reported as a tie and counted wrong).

Matching is by code location first (the case sharing the most lines; file paths
compare by their trailing components, so the checkout root does not matter),
then by endpoint and CWE, and by package name for dependency findings.

## Limits

- `calc-admin` accepts `config` or `host` as its precondition: the model has no
  class named for "privileged callers only".
- `cmd-internal-worker` does not score `input_control`: nothing in the fixture
  calls the worker, so who controls its input is not a fact of the fixture.
- The dependency cases are scored on kind only. Their facets live in
  `dependency_metadata`, not `facets`.
- 20 cases is a small sample: one case is 5 points of accuracy.

## Changing the fixture

`tests/test_kind_accuracy.py` starts the app and attacks every case, so the
ground truth is checked, not assumed. If you move code, update the line ranges
in `ground_truth.json`; the test compares them to the parsed function spans.
