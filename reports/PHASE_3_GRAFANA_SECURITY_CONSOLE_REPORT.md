# Phase 3 · Grafana security console

Open [Security overview](http://127.0.0.1:3000/d/security) with the existing Grafana operator login. All four dashboards share navigation. Choose a session ID to open its investigation. The Grafana time picker uses UTC. The investigation retains the entire available history of the selected connection.

| View | Question it answers |
| --- | --- |
| Security overview | How many connections, explicit auth attempts and SQL outcomes are represented in the retained sample? Which sessions recorded a rejected login, verified policy rejection or trap interaction? What is the trend in newly ingested verified responses? |
| Sessions explorer | Which connection matches the demo? Use the column filter controls for protocol, username, origin, authentication and activity. Each row has its own session ID. |
| Session investigation | What SQL did this client send, how did Nexora respond, and which event records the outcome? Inspect the timeline and the Details field for the complete sanitized query event. Connections sharing a verified deceptive principal have a separate linked table. |
| Engineering health | Are proxy, engine, evidence and telemetry dependencies operating? The existing operations dashboard and its feature-dependent panels are preserved. |

## Source and interpretation

The SQL proxies publish connection and query events through Redpanda. The Session Module supplies derived behavior and session profiles. Evidence Store retains sanitized per-session projections and separate event and trace records. The console uses the retained projection for tables, and Prometheus for the activity trend and engineering metrics. Usernames and session IDs are used as table data. The console adds no Prometheus labels or secondary evidence store.

Overview and explorer select up to 100 recent sessions by indexed last activity in the chosen time range. Counts summarize the retained events of those connections, including events earlier in the session. They are bounded and can differ from lifetime ingress counters. The **Start** column requires a connection start event. **First Seen** can still be available for a rejected connection. Missing auth evidence is **Unknown**. An explicit policy rejection, an observed SQL error and an unavailable outcome have distinct labels. Catalog enumeration describes the recorded SQL. It alone establishes neither malicious intent nor exfiltration.

The investigation shows database and retained asset identity where available. A successful response has an empty error field. The timeline is ordered by retained timestamp and then event ID. Timestamp ties do not establish causal order. Future simulation fields can appear in the full structured event details once those producers actually emit them. No ransomware or PostgreSQL takeover outcomes were synthesized.

## Integration and access

The Grafana image uses its existing pinned 10.2.0 base plus the signed Linux AMD64 Infinity 2.9.0 package, pinned by SHA-256 and installed at build time. Its manifest declares a Grafana minimum of 9.5.15 and a backend executable. [Versioned plugin manifest](https://github.com/grafana/grafana-infinity-datasource/blob/v2.9.0/src/plugin.json)

The datasource uses the backend JSON parser and an allowlisted private gateway listener. That listener serves only GET/HEAD under the console prefix, with no host publication. Evidence Store validates a distinct read token derived from existing private configuration. The provisioning YAML contains an environment reference. Grafana anonymous access is disabled for the investigation console. The historical HTML/JSON interfaces continue to use their existing private gateway. No new service, credential rotation or cloud change is required.

## Authentication correction

Ordinary MySQL frontend proof validation can terminate in `relayClientHandshake`, before the later auth-result publisher. Explicit username, proof or visible database rejection now emits one failure event with the existing session identity and a fixed reason. Transport errors and absent server-side auth configuration do not establish bad credentials. The successful handshake and virtual-principal flows retain their prior behavior. PostgreSQL already publishes results from its contained and principal authentication paths. Historical sessions are read as stored.

## Source changes

- `scripts/security_dashboard.py`, `scripts/configuration.py`, `scripts/runtime_hardening.py`, `scripts/build_deployment_archive.py` implement dashboard and datasource provisioning, private gateway routing, and inclusion in the existing release archive.
- `observability/grafana/image/Dockerfile` builds the pinned plugin into the local Grafana image.
- `evidence_store/console.py`, `evidence_store/main.py`, `evidence_store/test_security_console.py` provide bounded authenticated views and auth/outcome regression tests.
- `mysqlproxy/internal/protocol/backend_auth.go`, `mysqlproxy/internal/protocol/handler.go`, `mysqlproxy/Dockerfile` distinguish explicit frontend rejection and bound compiler parallelism for laptop builds.

## Verification

Before rollout, the canonical LOCAL model and actual Docker publications both showed loopback-only host ports. The physical databases, Redis, Redpanda and Evidence Store had no direct host publication. The private operator gateway was reachable from inside Grafana.

Live Evidence Store data for session `52ed828f-1d44-49ef-9c82-4a0a82f53866` showed MySQL, user `proxyuser`, origin `operator_validation`, an explicit successful auth event, six verified successful deception outcomes and two verified policy rejections. These measurements were read from the retained record independently of Grafana.

### Final local results, 4 December 2026

| Check | Observed result |
| --- | --- |
| Successful MySQL login | The existing configured `proxyuser` credential authenticated through the private validation listener at `127.0.0.1:13306`. The MySQL client returned `brightcart_prod` for `SELECT DATABASE()`. |
| Rejected MySQL login | An unknown test username received MySQL 1045. Evidence Store retained exactly one failed authentication for session `cfb50071-5f83-4f82-a5b2-7dcb15129fba`. Grafana's Sessions Explorer datasource returned **Failed** and **0 queries** for the same ID. |
| Handshake regression | The client previously reported error 2013 (lost connection). The wire-level test reproduced an authentication error packet with sequence 1 where the client expects 2. Both ordinary handshake error paths now return sequence 2. `mysqlproxy/internal/protocol/lifecycle_test.go` checks the actual packet header. The MySQL lifecycle tests passed after this correction. |
| Browser navigation | In an authenticated browser, opened Grafana Home, clicked Sessions Explorer, then clicked the retained MySQL session ID. The investigation selected that ID and rendered eight SQL rows. Returned to the explorer and opened Engineering Health. [Overview](phase3/overview.png) · [Sessions](phase3/sessions.png) · [Investigation](phase3/investigation.png) · [Health](phase3/health.png) |
| Dashboard data | The Grafana datasource query for the eight-event timeline returned six verified successes with deception authority and two verified policy rejections. The browser displayed the same totals, zero other errors and zero unavailable results. The verified-principal lookup returned zero linked rows for this ordinary account. |
| Focused tests | `py -3.11 -B -m pytest -q scripts/test_configuration.py evidence_store/test_security_console.py` passed all 20 tests with the existing project test dependencies on the Python path. In the MySQL module, `go test ./internal/protocol -run TestOrdinarySessionLifecycle -count=1` passed. The local data verifier and browser navigation verifier also passed. |
| Exposure and portability | After the targeted proxy rebuild, `docker ps` showed every host publication on `127.0.0.1`. MySQL ordinary/validation ports were 3306/13306, PostgreSQL 5432/15432, and Grafana 3000. Docker's container-only port listings for internal services had no host mapping. The application uses one Linux AMD64 container implementation and the canonical launcher. The live test ran on Docker Desktop. Ubuntu Docker Engine deployment remains unverified. |

### Presenting the evidence

Open the [verified session](http://127.0.0.1:3000/d/investigation/session-investigation?var-session=52ed828f-1d44-49ef-9c82-4a0a82f53866). The first two retained statements were a version-comment query and `show database` (singular). Both received a policy rejection with code `mysql_1142`. The next statement, `show databases` (plural), received a successful synthetic response. The client then queried the active database name, listed tables, counted customers and requested sample customer and order fields. This sequence answers a concrete research question: did exploration continue after a rejected request, and which assets did the client query next?

For the login-only example, open the [failed session](http://127.0.0.1:3000/d/investigation/session-investigation?var-session=cfb50071-5f83-4f82-a5b2-7dcb15129fba). The explicit auth event supports a failed login finding. Its empty SQL timeline is expected. A historical connection lacking that event shows **Unknown**. Future MITRE mapping, live learning, dynamic steering, intervention, generative AI and local LLM capability are disabled and unavailable for this demo. Their implementation is outside Phase 3.

For research, keep operator-validation observations separate from external traffic and count sessions separately from people. A source hash or reused username alone cannot establish a returning individual. These examples establish that the instrument can reconstruct observed interactions. Claims about real attacker intent, data exfiltration or deception effectiveness would require additional evidence. The choice of UTC timestamps, session IDs, actions, outcomes and restricted credential handling follows [OWASP's application logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).

The local verification is complete. No WSL repair, cloud deployment, credential change or public exposure occurred in the final check.
