# NEXORA Demo — Implementation Handoff / Start Here

**Status:** Implementation instructions grounded in the **2026-12-03 static repository audit**. They are not a claim that running images or services have been inspected.  
**Repository audited:** `D:/PES-capstone`, branch `deployment`, commit `d0a9bc690c77a1876102aa2a232435a79bf882e0`.  
**Owner's goal:** Two polished, safe, believable capstone demonstrations: (A) MySQL database extortion/ransom note and (B) PostgreSQL *simulated* server-command execution / cryptominer-style host takeover. The investigator-facing evidence and visual presentation are a central deliverable.

## How the working agent must use these documents

Read this file, the **actual current repository code**, and `NEXORA_DEMO_AUDIT_REPORT.md`. Then work through the phase documents in order:

1. `01_RETAIL_DATA_AND_SCHEMA.md` — replace *active demo* HR test data with coherent synthetic retail data.
2. `02_MYSQL_RANSOMWARE_DEMO.md` — make the extortion sequence work through the real MySQL protocol and preserve session-local mutations.
3. `03_EVIDENCE_AND_OBSERVABILITY.md` — design/implement useful events, incident presentation, and multiple navigable Grafana views. Start with MySQL; extend for PostgreSQL later.
4. `04_POSTGRES_SIMULATED_HOST_TAKEOVER.md` — simulate a command-execution attempt with a **stateful, non-executing virtual host**, including follow-up verification.
5. `05_INTEGRATION_DEMO_RUNBOOK.md` — complete the combined demonstration and perform necessary correctness/safety checks.

**Implement one phase at a time.** After each, show the actual changed files, current observable behavior and any blocker. Do not silently extend the scope or skip to another phase. The immediate assignment is Phase 1, not all phases at once. Testing described here is **functionality verification**, not a benchmarking or comparative research project.

## Non-negotiable decisions from the owner

- Keep the **existing hybrid system**, not a new project or a replacement SQL engine.
- **Do not create a physical database per attacker.** The Deception Engine serves synthetic data, with connection-local changes.
- **For the two demonstrations use ordinary decoy connections:** a fresh connection gets a clean initial world; changes in one connection do not leak to another. A completed session's evidence remains independently available. The *initial data values* must also be identical between fresh demo connections.
- **Preserve the existing special `fake_` deceptive-principal mechanism.** The audit verified it recognizes a correctly authenticated returning credential across IP changes, and restores previously committed principal state. This feature is **different from ordinary fresh-on-connect sessions**. Do not delete, disable, or redefine it globally for the demo. Do not make IP an identity key.
- Replace the **active** HR/employee test data with a professionally credible synthetic retail database. Retain historical fixtures/tests as inactive regression assets rather than indiscriminately deleting source history.
- MySQL scenario: login → inspect genuine-looking retail data → sample records → virtual `DROP` operations → create/insert ransom note → same-connection checks demonstrate the changed schema → new ordinary connection sees clean baseline.
- PostgreSQL scenario: login → submit a bounded, inert encoded stage through `COPY ... FROM PROGRAM` → **simulate** success → client queries fictitious process/output → responses depend on stored virtual state. Do **not** execute shell commands, scripts, downloaders, miners or arbitrary programs; do not forward simulated statements to the real backend.
- The analyst must see meaningful **observed evidence** and a clear incident narrative, not arbitrary colored counters. Grafana must stop being a single sprawling page; provide navigation between Overview, MySQL Incident, PostgreSQL Incident and Engineering/Health.
- No Metasploit, extra attack framework, real cryptominer, new identity service, dynamic AI, MITRE agent activation, comparative baselines, or large evaluation suite.

## Current architecture — **confirmed by static audit**, not runtime

```
 mysql / psql clients
      | TCP
      v
 Go mysqlproxy / pgproxy
      |-- local protocol/authentication/allowlist + connection ID
      |-- eligible managed SQL --> Python FastAPI Deception Engine
      |                                |-- schema_loader / generator / api
      |                                |-- mutation_store + exposure state
      |                                +-- redis-deception
      |-- tightly allowlisted native SQL --> restricted MySQL / PostgreSQL backends
      |-- protocol-correct SQL response --> client
      |
      +--> query + session events --> Redpanda
                                     |--> session_module (behavior/summary)
                                     +--> evidence_store (journal, session API, traces)
                                           +--> redis-mitre (evidence)
      +--> metrics --> Prometheus --> Grafana
      +--> operational logs --> Loki --> Grafana
```

Evidence references from `NEXORA_DEMO_AUDIT_REPORT.md`:

- MySQL proxy: `mysqlproxy/internal/protocol/handler.go` (`commandLoop`, `decideWithDeceptionEngine`, `sendMySQLDeceptionResult`) plus `native_policy.go`.
- PostgreSQL proxy: `pgproxy/internal/protocol/handler.go` (`proxyLoop`, `decideWithDeceptionEngine`, `sendPostgresDeceptionResult`, `postgresFakeCommandTag`), `bounded_frontend.go`, `native_policy.go`.
- Engine: `deception_engine/api.py`, `generator.py`, `schema_loader.py`, `mutation_store.py`, `exposure.py`, `base_world.py` and `schemas/hr.yaml`.
- Returning credentials: `deception_engine/principal_registry.py`, `principal_runtime.py`, `principal_state.py`.
- Evidence: both Go `interceptor`/`publisher` implementations, `session_module/redpanda_consumer.py`, `session_engine.py`, `authoritative_state.py`, `evidence_store/main.py` and `research_journal.py`.
- Observability configuration: `scripts/configuration.py`, `scripts/dashboard.py`, `scripts/runtime_hardening.py`, Grafana provisioning, Prometheus and Loki.

### Ownership boundaries that must not be confused

| Concern | Current owner | Rule for implementation |
|---|---|---|
| Live fake SQL contents / table existence | **Deception Engine**, currently schema + generated rows + Redis row mutation overlay | Extend the **same** live query authority for retail data and per-connection virtual DDL. Never ask asynchronous session analytics to serve live SQL. |
| Native constant SQL/transaction control | Guarded restricted backend path | Keep the existing positive allowlist. Never make a new broad “fallback to backend” path for unknown SQL. |
| Ordinary connection state | Proxy connection session ID + engine `mutation:<sid>`/exposure | Add any missing catalog/host fields under the same ownership and cleanup lifecycle. |
| `fake_` credential continuity | Principal registry + principal committed overlay | Preserve untouched; demo connection-scoped state must not accidentally be promoted to a principal record. |
| Query-response outcome | Proxy writer and post-write interceptor | Claim rows/results delivered to the socket **only when** observed at that writer; engine intent alone is not evidence of successful output. |
| Historical incident evidence | Existing Redpanda + Evidence Store | Extend existing schema/journal/projections minimally; do not create another parallel event bus or evidence DB. |
| Aggregate observability | Prometheus, Grafana and Loki | Keep session IDs, usernames, SQL and source IPs **out of Prometheus labels**. Detailed case evidence comes from Evidence Store. |

## Audit discoveries that change how you must implement

1. **Fresh ordinary session ≠ identical generated records.** Current ordinary generator includes the connection ID in its seed. New retail fixture must provide **stable identical starter rows** for all ordinary demo sessions while using the same existing response route.
2. **Existing row DML ≠ table lifecycle.** Row mutation overlays exist; `DROP TABLE` tombstones, dynamic `CREATE TABLE`, exact ransom-note `INSERT`, and metadata consistency do not. The existing INSERT can generate a plausible row instead of preserving literal input. Add only the missing support.
3. **Current fake `COPY PROGRAM` is refused.** This is a useful safety boundary. Add only a strictly controlled **synthetic** route *before* generic rejection and never widen backend forwarding.
4. **PostgreSQL response writer lacks the needed `COPY n` command-only response.** Merely returning a DataRow or default `SELECT n` tag is incorrect. Implement a bounded valid response type that agrees with virtual output rows.
5. **Existing Evidence API is more detailed than Grafana.** Grafana primarily shows aggregate metrics and Loki. The current dashboard does not have a direct Evidence Store incident datasource. Design the panel workflow around that fact; no invented Grafana query source.
6. **Two different session lifetimes:** the behavioral processor has an idle timeout (audit says default 10 s); that is **not** the TCP connection's SQL-state lifetime. Reports must correlate using explicit proxy session IDs, even if presenter pauses between statements.
7. **Source check is not runtime proof.** Current deployment publish logic can bind ordinary 5432/3306 on all IPv4 interfaces. Make all demo runs private/operator-validated and never accidentally open the real physical database or a privileged role.
8. **The `fake_` registry is real.** Source audit confirms stable-HMAC principal recognition, cross-IP credential reuse, committed DML/visibility and persisted exposure. Normal ordinary users instead receive new IDs and fresh mutation keys. A global “reset every same user” change would BREAK an existing feature.

## Do not make these architecture mistakes

- No new full SQL interpreter just because the planned script has a few DDL statements.
- No copying business tables into the physical PostgreSQL/MySQL backends as a second authority unless explicitly justified; engine currently owns managed tables.
- No replacing `session_module`'s post-hoc analytical projection with the live data owner, or vice versa.
- No edits only to legacy Grafana JSON or ignored `.runtime` outputs: follow canonical dashboard generation/provisioning paths.
- No assuming a generic shell or process simulator is required. A **finite, stateful model** of a few well-defined fictional actions is enough.
- Do not treat an `execution_mode=simulated` flag alone as proof nothing ran. Check the routing boundary and guard it.
- Do not mislabel data returned by SELECT as verified off-host exfiltration.
- Do not promise attacker recognition by IP or persistent state for ordinary new connections.

## Required working-agent discipline (each phase)

1. Before touching a file, re-open its code, the relevant existing tests and the audit references. If the current checkout differs from audited commit, **record the differences and reassess affected claims**.
2. Write a tiny change map: existing function → extension → effect → evidence. Prefer contained changes over generalized abstractions.
3. Implement only the assigned phase. Keep existing `fake_` principal, restricted native routing, evidence retention, and feature flags working.
4. Do not run deployments or scripts against public listeners; identify the authorized local/private target and check bindings first. Do not run destructive SQL on a real non-decoy database.
5. Run the smallest relevant local tests and private demonstration checks (one SQL command at a time). Do not declare passing without output. If private runtime access is unavailable, mark `UNVERIFIED` and supply exact commands to run later.
6. Produce `PHASE_N_IMPLEMENTATION_REPORT.md`: changed paths/functions, behavior before/after, command output or reason unverified, known limitations, safety boundary, what remains for next phase. **No invented test results**.
7. Preserve changes in working tree; do not push, wipe volumes, rotate credentials, alter firewalls, or turn on optional services without user approval.

## Suggested implementation architecture (not another service)

```
RetailBase = immutable schema + deterministic relational rows

OrdinaryConnectionState(session_id):
  existing row mutations / transaction state
  relation_delta: {table_name -> dropped | created(schema, rows)}
  pg_host_state: {stage, fictional_process, fictional_artifacts}  # PG only

EffectiveRead(session, table):
  if relation is tombstoned: return missing-table error
  if relation is locally created: read its rows
  else: read RetailBase + any existing supported row mutations

Close(session): remove only that connection's transient state;
                do not remove historical Evidence; do not touch `fake_` principals.
```

The names in this pseudocode are **conceptual**. Reuse existing state APIs and Redis keys; invent new classes only where source code genuinely requires them. Metadata (`SHOW TABLES`, `DESCRIBE`, supported `information_schema`, read/count/insert) must all consult one effective relation view.

## What success means

**Attack A:** MySQL real client sees believable retail tables and consistent records, can virtually drop them, inserts a queryable fictional ransom note, verifies earlier tables are absent, then a fresh ordinary connection sees identical original rows. Previous incident events remain available.

**Attack B:** psql real client sees privileged-looking synthetic metadata, a controlled inert encoded `COPY FROM PROGRAM` request returns a credible PostgreSQL completion, and later queries return *state-dependent* fictional process/output status. **Nothing executes at OS level or is forwarded as command-bearing SQL to physical backend.** Another ordinary connection starts fresh. Events and incident analysis describe an **attempt and an emulated response**, not actual compromise.

**Defender view:** A panel member can go from a concise Home overview to the relevant session, inspect ordered events, find tables/row counts or decoded known synthetic indicators, and read a report sourced from Evidence Store. Engineering metrics are available separately, not mixed into the main threat story.

## References for engineering choices

- `NEXORA_DEMO_AUDIT_REPORT.md` (repository-specific, source-backed **static** audit; highest local authority).
- PostgreSQL documentation: https://www.postgresql.org/docs/current/sql-copy.html (server-side `PROGRAM` semantics, privilege and completion counts).
- IMC 2025 decoy databases: https://gsmaragd.github.io/publications/IMC2025-DB/ (data extortion and database-to-host abuse observed in deployed honeypots).
- NDSS 2025 database ransom: https://www.ndss-symposium.org/ndss-paper/all-your-database-are-belong-to-us-characterizing-database-ransomware-attacks/
- Cowrie structured honeypot events: https://docs.cowrie.org/en/stable/OUTPUT.html (evidence/event design inspiration, not a requirement to copy their schema).
- Grafana dashboard links: https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/manage-dashboard-links/
- Grafana dashboard groupings/tabs (verify installed version): https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/create-dashboard/dashboard-groupings/

**Begin with Phase 1 ONLY (`01_RETAIL_DATA_AND_SCHEMA.md`).**
