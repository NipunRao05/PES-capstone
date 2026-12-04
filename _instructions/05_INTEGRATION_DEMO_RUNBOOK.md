# Phase 5 — Integration, Evidence Validation and Final Panel Runbook

**Prerequisite:** Phases 1–4 implemented or blockers explicitly identified. This is the minimum **functional completion gate**, not comparative benchmarking, Deception Engine-off experiments or a research-test campaign.

## 1. What the panel should see (two compact independent stories)

### Story A — MySQL: fictional retailer held to ransom

1. **Client login**: a standard MySQL client authenticates to the decoy on a private listener.
2. **Business credibility**: `SHOW TABLES`, selected customer/order/payment records, consistent IDs and amounts, backup history.
3. **Sampling**: a bounded customer/payment read and exact observed row counts.
4. **Destruction**: individually `DROP TABLE` supported retail tables; the client receives simulated OK.
5. **Stateful verification**: previous tables vanish from `SHOW TABLES`, and read of a dropped table produces the proper MySQL error.
6. **Ransom note**: a session-local `RECOVER_YOUR_DATA` table is created, the fictional message is inserted, and another SELECT returns **that exact message**.
7. **Fresh connection**: a new ordinary connection sees all base tables with identical original rows; the original session's incident evidence remains available.
8. **Defender**: Open Grafana Home → MySQL Incident → Evidence-backed report. Explain the difference between client-visible simulated destruction and actual infrastructure effects.

### Story B — PostgreSQL: fictional execution and process verification

1. **Client login and apparent privilege**: `psql` sees plausible privileged-looking identity/version through the decoy, without a real privileged backend account.
2. **Before-state**: virtual `pgrep nexora_demo_worker` via `COPY FROM PROGRAM` returns **0** rows.
3. **Encoded stage**: client sends a strictly approved inert stage fixture through server-side `COPY FROM PROGRAM`; the engine **does not execute it**; simulated completion is `COPY 1`.
4. **Output check**: SELECT from the stage scratch table returns the marker `NEXORA_STAGE_ACCEPTED`.
5. **Process check**: subsequent `pgrep` through another supported `COPY` returns the fictional PID from virtual session state; SELECT from the process table returns that same PID.
6. **Fresh connection**: no virtual process is present in a new ordinary PG session.
7. **Defender**: Open Grafana Home → PostgreSQL Incident → Evidence-backed report. Explain that a real attacker might have attempted a cryptominer installation; our fixture and its effects are entirely emulated.

**Presentation distinction:** these are **two independent controlled client simulations**, not one attacker pivoting from MySQL into PostgreSQL. Do not imply real Internet incidents occurred unless actual external evidence is separately shown and labeled.

## 2. Private runtime check, before any live client

The static repo audit warned that ordinary proxy ports can be published on wildcard IPv4 addresses in the effective runtime; the historical loopback instructions may be stale. **Do not assume running `docker compose up` is private.**

The working agent must use the current supported `scripts/honeypot.py` launcher and inspect the **effective** bindings/security configuration before startup. Use the private operator validation listeners/environment if authorized and available. Confirm the local host firewall and external security group, the actual running image/source revision, the restricted backend accounts, and operator API authentication.

- Do not execute destructive SQL against physical DBs, existing user/test volumes or live public listeners.
- Do not open a wildcard listener to untrusted clients just for the demo.
- Do not share actual .env secrets, runtime HMAC keys or decoy passwords in published docs/reports.
- Do not rotate/delete persistent credentials or volume data without explicit user authorization.
- Do not enable disabled MITRE/AI or other optional feature machinery.

If private runtime verification is not possible, provide the exact bounded local commands and mark the scenario `SOURCE_IMPLEMENTED / RUNTIME_UNVERIFIED`. Do not fabricate success transcripts.

## 3. Functional acceptance matrix — exact expected results

| ID | Scenario / action | Expected observable result | Failure meaning |
|---|---|---|---|
| D01 | Fresh ordinary MySQL connection | Seven Brightcart base tables; stable sample customer ID and counts | Wrong active world or connection-seeded data |
| D02 | Two parallel ordinary MySQL connections | A DROP in A does **not** change B's metadata/data | Shared/global state corruption |
| D03 | MySQL `DROP customers` in A | Correct MySQL OK; A read/COUNT/DESCRIBE/SHOW all report absence | Split-brain synthetic schema state |
| D04 | MySQL create/insert/select ransom note | Exact text round trip; table visible; affected row 1 | Fake success without coherent mutation |
| D05 | A disconnect, new session C | C sees original identical rows and no note | Session cleanup or seed inconsistency |
| D06 | Reopen Evidence for A after disconnect | Shows successful simulated steps and note artifact; no complete story invented if events missing | Evidence tied incorrectly to live session state |
| D07 | Fresh ordinary PG connection | Privileged-looking synthetic metadata, restricted actual backend | Privilege persona or containment broken |
| D08 | PG `pgrep` before stage | `COPY 0` and empty scratch SELECT | A default “always running” fake process |
| D09 | PG approved encoded fixture | `COPY 1` and exact marker from `SELECT stage_output` | Wrong command tag / output mismatch |
| D10 | PG `pgrep` after stage | `COPY 1` and one fictional PID row | Virtual state not used in responses |
| D11 | Another PG connection | `COPY 0` for same process check | Leaked virtual process state |
| D12 | PG unapproved `COPY`, malformed encoding, program `TO` | Rejected; no backend execution, no fictional process created | Fail-open routing or over-broad simulator |
| D13 | PG engine outage / unsupported protocol message | Safe error, not forwarded to real executor | Dangerous fallback |
| D14 | PG safety proof | No shell/subprocess/network action in program handler; no program SQL reaches native backend; restricted role verified | **Release blocker** |
| D15 | Grafana Home → incident view/report | Correct session/ordered real events, case links work, provenance visible | Broken panel workflow |
| D16 | Generated report after both sessions closed | Actual accepted Evidence only, no fabricated rows/exfil/OS execution | Reporting reliability failure |
| D17 | Returning `fake_` credential regression | Existing recognition and principal state reuse unchanged | Unrelated existing feature broken |
| D18 | Historical evidence and metrics | Old Evidence persisted, no metric cardinality explosion, existing health panels accessible | Data plane/observability regression |

This is a **small acceptance checklist** needed to demonstrate functioning behavior. Don't build a huge research benchmark harness; only automate a repeatable local smoke run of the exact two stories.

## 4. Client-driver and expected transcript requirements

Create `demo/README.md` with:

- Private environment/ports and an explicit warning not to use production/public listeners.
- How to run the deterministic fixture generator and current configuration launcher without exposing credentials.
- `mysql` invocation or one-connection script for attack A. Use SQL that matches bounded supported grammar; no need for `mysqldump` or a brute-force tool. Demonstrate one optionally failed login only if the proxy actually records it.
- `psql` invocation for attack B, one simple Query statement at a time. Include a **data-only** client-side base64 encoder to build the inert stage SQL. Do not execute the decoded stage in the client or server.
- Exact expected SQL result tags/errors and selected sample IDs/row counts, **separately** from an actual captured transcript.
- Link or commands to open Grafana Home and the operator Evidence/incident report for the **actual emitted session IDs**.
- A clear section for reset: **ordinary disconnect/new connection creates a fresh synthetic view**; the persistent `fake_` principal registry remains intentionally different.
- Limitations: supported SQL subset, fake process is virtual, no actual compromise, observed row delivery is not proof of saved exfiltration.

Provide one deterministic **private demo runner** if useful, but it must not bypass MySQL/PG wire clients, fake the dashboard records or pre-populate the Evidence API with expected outcomes.

## 5. Honest source/evidence conventions

The presenter/report should use the following language:

| Supported statement | Unsupported overclaim |
|---|---|
| “The honeypot observed a client submit a DROP; the client received an OK; a session-local table was marked absent.” | “A real business database was destroyed.” |
| “Eight synthetic customer rows were returned over the database protocol.” | “The attacker exfiltrated and stored the database.” |
| “A ransom-note table was queryable later in the same connection.” | “The note survives every connection and device.” |
| “An inert encoded command was recognized and a simulated COPY result returned.” | “The database executed the script or installed malware.” |
| “A fictional process was visible to subsequent supported SQL process checks.” | “A real process PID was observed on the host.” |
| “The controlled script performed follow-up actions after a plausible response.” | “Real-world attacker engagement was statistically proven.” |

Open the case report with **one important security conclusion** about each incident, then show supporting evidence IDs and limitations. The panel should see why the telemetry matters, not a wall of labels.

## 6. Final handoff artifacts

The working agent's final report should inventory:

1. Active retail schema, fixture and record counts + consistent preview.
2. Exact changed source files/functions by phase, including the decisive routing guards.
3. MySQL client script and actual private transcript.
4. PostgreSQL client fixture/driver and actual private transcript.
5. Exact state authority for table lifecycle and virtual host process.
6. Before/after private screenshots or URLs for **actual** Grafana/incident pages.
7. A sample incident report for MySQL and PG derived from actual accepted Evidence.
8. Minimal functional check outcomes (D01–D18), marking any `NOT RUN` honestly.
9. Explicit proof boundary: fake SQL never reaches privileged backend, no script or subprocess used by PG simulator, and physical backend role remains restricted.
10. Current limitations plus optional later improvements in a **separate future section** (not additional implementation scope now).

## 7. References

- Repository-specific source evidence: `NEXORA_DEMO_AUDIT_REPORT.md`.
- IMC 2025 database honeypots: https://gsmaragd.github.io/publications/IMC2025-DB/
- NDSS 2025 database ransom: https://www.ndss-symposium.org/ndss-paper/all-your-database-are-belong-to-us-characterizing-database-ransomware-attacks/
- PostgreSQL `COPY` semantics: https://www.postgresql.org/docs/current/sql-copy.html
- Grafana navigation: https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/manage-dashboard-links/

**Finish when both complete attack stories can be observed through real private database clients, and each generates a real, evidence-backed, professionally navigable defender investigation.**
