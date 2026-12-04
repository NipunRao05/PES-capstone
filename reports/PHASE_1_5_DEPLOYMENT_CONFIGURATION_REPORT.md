# Phase 1.5 · Safe local and cloud-public configuration

**Implemented and verified offline on 2026-12-03.** The checkout remains on `deployment` at `d0a9bc690c77a1876102aa2a232435a79bf882e0`, with earlier Phase 1 work preserved. Docker Compose, Terraform and cloud/VM operations were not invoked in this phase. No public port was opened.

## Previous behavior and current authority

The root Compose template declared ordinary loopback publications. The canonical launcher loaded features and generated the effective model, and `scripts/runtime_hardening.py` then rewrote ordinary PostgreSQL and MySQL host publications to wildcard IPv4 on every run. This final rewrite caused the earlier loopback assertion to fail. The operator-validation publications and operator gateway remained loopback. `config/runtime.yaml` controls network, resource and isolation policy. `config/features.yaml` still controls which services are enabled.

The canonical renderer now owns all four proxy host publications. `NEXORA_EXPOSURE_MODE` accepts the exact values `local` and `cloud-public`. Omission selects `local`. The normal process-over-file precedence applies. Unknown or empty explicit values fail validation. No host or cloud platform inference takes place. `scripts/honeypot.py config-status` shows the selected model and exact publications offline.

## Resolved host publications

These are `host IP:host port:container port` in the default feature configuration.

| Listener | LOCAL | CLOUD-PUBLIC |
|---|---|---|
| Ordinary MySQL proxy | `127.0.0.1:3306:3306` | `0.0.0.0:3306:3306` |
| Ordinary PostgreSQL proxy | `127.0.0.1:5432:5432` | `0.0.0.0:5432:5432` |
| MySQL operator validation | `127.0.0.1:13306:13306` | `127.0.0.1:13306:13306` |
| PostgreSQL operator validation | `127.0.0.1:15432:15432` | `127.0.0.1:15432:15432` |
| Operator gateway, including Grafana and management | `127.0.0.1` on same-number host and container ports `3000`, `3100`, `8000`, `8001`, `8003`, `8011`, `8012`, `9090`, `9091`, `9095`, `9096`, `9100` | Same loopback publications |
| Physical databases, Redis, Redpanda and Deception Engine | No direct host publications | No direct host publications |

The `0.0.0.0` listener addresses **inside** the proxy containers are unchanged, including operator-validation listeners. Docker host publications provide the host-side boundary. The operator gateway can still reach its internal services. The two pre-existing ordinary host-port overrides remain available for local loopback use. Cloud-public requires host ports 3306 and 5432. Collisions with the private operator-validation ports are rejected.

## Public startup gate

Setting the mode is enough for an offline preview. A public `compose up` or `compose restart` additionally requires strict deployment mode, an explicit deployment and run ID, and an owner-only `--public-gate` receipt produced by the existing Azure private gate. The launcher verifies freshness within 24 hours, the seven report digests, the matching archived private launch, manifest and image-inventory integrity, and the current source identity. The existing mount, key-continuity, Docker version/root and deployment preflight still run before startup. The receipt records existing private verification and operator attestations. It does not check current cloud firewall behavior or authorize exposure by itself.

Public `prepare` is refused before artifact generation. Non-starting Compose commands use a loopback working model even when the public mode is selected. Public proxy containers rendered for startup use restart policy `no`, so Docker daemon recovery alone does not reopen the listeners. `compose restart` verifies the existing bindings before restarting containers and rejects legacy automatic restart policies on public proxies. A full reviewed `compose up` applies a changed mode through recreation. The launcher refuses `--no-recreate` on `up`. Because this phase ran offline, it made no change to any stored container configuration or live binding.

The existing Azure installer, systemd service, Terraform NSG switch and private bootstrap rules were preserved. The NSG switch remains independent of Docker publication and private bootstrap continues to block public ingress. Later public operation needs a separate authorization, a reviewed host firewall and effective NSG, an approved release and the existing live validation evidence. This phase provides no actual VM, network or firewall verification.

## Principal HMAC configuration

| Check | Observation on this checkout |
|---|---|
| Canonical validation | With deceptive principals enabled, the effective value must be valid base64 that decodes to at least 32 bytes. Strict deployment adds explicit-secret and continuity requirements. |
| Local file | The repo’s `.env` exists. The canonical parser found no `DECEPTIVE_PRINCIPAL_HMAC_SECRET` assignment. |
| Environment precedence | Process variables are applied after file values. The process had no key assignment. The Windows User and Machine checks also found no nonempty value. A process override is possible, but it is not the current cause. |
| Deployment private configuration | No `HONEYPOT_SECRET_FILE` is selected and strict deployment mode was not active. The example files are templates. No original valid key was available through the configured local inputs. Off-workspace or off-VM backups were not accessed. |
| Result | The actual local `config-check` stops at `DECEPTIVE_PRINCIPAL_HMAC_SECRET: missing or empty; restore the existing stable key`. The previous combined missing/format message described the same failing validation. |

The owner must recover the **original** key used with the existing principal data from an authorized private backup and restore that exact value through the intended private configuration. The key participates in the registry HMAC lookup, and deployment storage also checks stable key fingerprints. If the original cannot be recovered, preserving accessibility to the existing `fake_` principal records requires a separate migration or recovery decision. No secret was generated, printed, copied, changed or rotated.

## Changed files

| Files | Reason |
|---|---|
| `docker-compose.yml`, `scripts/configuration.py`, `scripts/runtime_hardening.py` | Centralize proxy publications in the effective model. Resolve and validate mode and ports. Preserve internal listeners and feature topology. |
| `scripts/honeypot.py`, `scripts/deployment_guard.py`, `scripts/validate_azure_gate.py` | Preview the rendered model, require explicit verified evidence before public startup, and guard restarts of existing containers. Reuse the original gate report schema. |
| `scripts/build_deployment_archive.py`, `scripts/validate_runtime_isolation.py`, `scripts/verify_azure_private_deployment.py`, `scripts/verify_state.py` | Propagate resolved settings to model consumers. Keep existing private verification entry points scoped to LOCAL. |
| `scripts/test_runtime_hardening.py`, `scripts/test_azure_preparation.py` | Assert exact host ports, preserved in-container addresses, denied ungated startup, stale restart refusal and the existing gate receipt flow. |
| `RUN_LOCAL.md`, `AZURE_SECURITY_GATE.md` | Describe safe defaults, private-key recovery and the separate public gate and firewall decisions. |
| `reports/PHASE_1_5_DEPLOYMENT_CONFIGURATION_REPORT.md` | Organized Phase 1.5 report. The existing Phase 1 report stays at its original path. |

## Verification results

| Check | Result |
|---|---|
| `py -3.11 -B -m pytest -q -p no:cacheprovider --tb=short --basetemp .runtime/phase1-5-final-tests scripts/test_configuration.py scripts/test_runtime_hardening.py scripts/test_azure_preparation.py scripts/test_runtime_logging.py` | **55 passed.** The existing local loopback assertion passed with its requirement intact. Tests cover both exact binding sets, invalid modes and port collisions, no Docker/artifact call on ungated starts, stale bindings and stale/wrong-run/wrong-source receipts. External-port verifier tests used stub connectors. |
| `py -3.11 -B scripts/honeypot.py config-status` with existing synthetic test inputs in each mode | Both real launcher previews passed and returned the port table above. Both showed 23 services, the same features and all six future flags disabled. No real secrets or Compose invocation. |
| `py -3.11 -B scripts/honeypot.py config-check` with the real local inputs | Expected refusal on the missing HMAC key. An isolated unknown mode selection was rejected with the mode-specific error. |
| `py -3.11 -B -m pytest -q -p no:cacheprovider --tb=short deception_engine/test_brightcart_retail.py -k 'default_catalog or fixture_relationships'` with the existing Phase 1 test dependencies | **2 passed.** Active catalog, all 8,915 generated rows, fixture constraints and the pinned revision checksum passed. A separate in-process decision check returned Brightcart order 2 with total INR `2389.44` under two test session IDs for each protocol. No SQL sockets or physical databases were used. |
| Azure/cloud compatibility | Existing offline gate, host rule and Terraform source tests passed. Terraform plan/apply, provider validation and live Azure checks were outside this phase. |

## Remaining blockers

- Local launch needs the original HMAC key recovered through the supported private configuration. No credential change was made.
- Runtime listener behavior remains unverified. The report records offline model outputs and test results only.
- The older Azure exercise still refers to HR-specific containment probes documented in the Phase 1 report. A real Brightcart private report needs a later reviewed exercise before it can satisfy the public gate.
- No Compose start, deployment, VM/public sensor contact, firewall change, volume/evidence deletion, Git push, Brightcart change, SQL-routing change or Phase 2 work occurred.
