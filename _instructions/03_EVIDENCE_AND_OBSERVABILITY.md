# Phase 3 — Professional Honeypot Observability & Evidence-Backed Incident UI

**Prerequisite:** Retail data and MySQL extortion are operational in the approved private environment, or their source changes are finished with explicitly noted runtime gaps. Read `00_START_HERE_ARCHITECTURE_AND_RULES.md` and the audited Evidence/Grafana paths. This is **not** a cosmetic dashboard task: it is the central defender-facing deliverable. A panel member must be able to understand one incident without interpreting hundreds of SQL log lines.

## 1. Research/design decision: professional navigation, not one long dashboard

- Modern Grafana supports **dashboard links** (including transfer of time-range/variables); this is a reliable navigation pattern: https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/manage-dashboard-links/.
- Newer Grafana releases describe **nested tabs and rows**, but the installed Grafana version and the current JSON provisioning format must be checked before adopting tabs: https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/create-dashboard/dashboard-groupings/.
- Existing T-Pot honeypot tools organize several specialized dashboards/attack maps rather than one universal screen: https://github.security.telekom.com/2024/04/honeypot-tpot-24.04-released.html.
- Cowrie's event model illustrates useful honeypot event fundamentals: stable event type, timestamp, sensor, protocol, session and source context: https://docs.cowrie.org/en/stable/OUTPUT.html. **Reuse Nexora's existing fields**, don't blindly import Cowrie's schema or plaintext-password logging behavior.

**Decision:** Build **five linked views** using the current Grafana provisioning mechanism. If native tabs work in the audited pinned version, nested tabs may supplement links, not replace the navigation contract. Preserve current deep engineering dashboards in a separate engineering area.

### Navigation architecture

```
NEXORA / Security Overview (landing)
  |-- Investigations / MySQL Extortion
  |-- Investigations / PostgreSQL Host Execution Attempt
  |-- Sessions & SQL Activity (general activity browsing)
  `-- Engineering / Platform Health (collapsed or separate dashboard)
```

The first view is concise and presentation-ready. Clicking a session or incident opens the **case-specific** detail, not another generic platform counter. A global header or dashboard-link bar provides Home | Investigations | Sessions | Engineering.

**Recommended layout:** 1440p and laptop friendly; restrained visual hierarchy, 4–5 meaningful KPI tiles, one timeline/trend and one recent-incidents table above the fold. No huge map unless valid geo enrichment exists, no red/green decoration with no operational meaning, no random dozens of metrics. Neutral colors and severity only where evidence supports it.

## 2. Critical source-of-truth constraint from the repo audit

The current canonical sources are:

- **Evidence Store** (`evidence_store/main.py`, its journal and `/evidence`/session API): authoritative for accepted detailed events, query/session evidence and correlation.
- **Proxy query outcome**: what response the proxy actually serialized/wrote; engine `APPLIED` is **not** equivalent to completed client-visible output.
- **Session module**: behavior classification/session summaries; an asynchronous analytical projection, not the live deceptive SQL authority.
- **Prometheus**: aggregate traffic/health metrics only; no per-session or arbitrary SQL text labels.
- **Loki**: operational log/event exploration, potentially a safe **derived summary** for dashboard browsing; **not** the historical evidence authority.
- **Grafana**: current provisioned dashboard uses Prometheus and Loki. **There is no existing direct Grafana Evidence Store datasource.** Do not invent one or assume Grafana can query Evidence Redis as SQL.

The audit also found no guaranteed verified row count in existing Evidence records; e.g. MySQL `bytes_out` is not a per-query row count. **Implement result row counting at the response writer**, not from `COUNT(*)` cell values or guesses.

### How to solve the incident-detail presentation without new services

**Preferred minimal architecture:** Keep the authoritative detailed timeline in Evidence Store. Implement a small read-only **operator incident view/report** over its existing authenticated operator API or an existing operator gateway route. Link to it from Grafana; present the report in a clean, structured page with tabs/sections and evidence IDs. The historical audit found an existing operator gateway and evidence endpoint, so reuse them if the current code supports a suitable authenticated route.

For **in-Grafana session summaries**, emit **bounded sanitized incident summary events as structured JSON operational records** from the existing accepted Evidence path, if compatible with current sanitized logging and Promtail setup. They may contain event type, session ID in log **body**, action label, simulated outcome, affected table, row count, and evidence pointer; never raw credentials, ransom-note raw user content or encoded attacker payload. Grafana's Loki datasource can parse JSON fields (`| json`) for tables: https://grafana.com/docs/loki/latest/query/log_queries/.

- Keep `session_id` in JSON **body** or authorized detail route; **do not index session/user/IP/SQL as Prometheus labels or default Loki labels**. Current Promtail deliberately uses only bounded service/level/project labels.
- Derived Loki event summaries can be incomplete due to log retention/drop; when opening a case use the **Evidence API** for the detailed authoritative record.
- **Do not install a new Grafana plugin or database just to expose the Evidence API.** If an in-Grafana timeline cannot be implemented with existing datasources safely, ship a functional operator incident page linked from Grafana. This is an explicit, acceptable UI architecture; no fake panels.
- If you implement a session_id text filter/variable, ensure the 'Recent incidents' table links populate it or link directly to the operator view. No manually typing UUIDs during the panel demo.

The working agent must report **exactly which of these options was used and why**, grounded in the checked-in Grafana version/source.

## 3. Define a minimal typed evidence contract

Extend the **existing** proxy outcome + publisher + Evidence projection/journal **only where needed**. Do not change Redpanda topics or invent another consumer unless current source makes an extension impossible.

Required common fields for a new supported demo event (derive or map from existing schema; do not duplicate current fields):

| Field | Meaning | Source / correctness rule |
|---|---|---|
| `event_id`, `session_id`, `execution_id` or `query_id` | Link one operation to the same connection/case and decision | Existing proxy/Evidence correlation IDs, not IP join |
| `timestamp`, `event_sequence` if available | Ordered timeline | Producer time + topic offset when needed; note when ordering is incomplete |
| `protocol`, `username`, `source_context`, `origin` | Context | Existing auth/proxy fields; `operator_validation` vs `research_external` clearly separated |
| `operation`, `statement_class`, `object_names` | What was attempted | Bounded validated parser/decision; not hand-entered dashboard text |
| `attacker_visible_status` | OK, SQL error code, command tag, row result | Proxy's **post-write** outcome |
| `simulation_kind` / `simulation_id` | `none`, `virtual_db_mutation`, `virtual_host_execution` | Engine/fixture + verified proxy response correlation |
| `effective_state_delta` | Dropped relation, new note, virtual process status | Derived from actually accepted state transition, not initial intent |
| `rows_sent` | Number of rows serialized for this operation | Count in protocol writer. `SELECT COUNT(*)` sends 1 row. Unknown stays null |
| `rows_affected` / `logical_rows_in_table` | Different concepts | INSERT affected rows vs pre-drop logical cardinality; never collapse them |
| `indicator_summary` | Fictional note contact or inert stage URL/process | Bounded extracted strings/IDs only, no secret dumping into common logs |
| `evidence_status` | complete / partial / unknown | Derived from accepted events; no unsupported 100% guarantees |

Rationale: A useful incident view distinguishes **what the client asked**, **what the decoy returned**, **which fictional state changed**, and **what the system can infer**.

Example sanitized **accepted Evidence** event shape (illustrative; adapt to current schema):

```json
{
  "session_id": "<real proxy session ID>",
  "query_id": "<real execution/correlation ID>",
  "protocol": "mysql",
  "event_type": "synthetic_relation_dropped",
  "object_names": ["customers"],
  "attacker_visible_status": "OK",
  "simulation_kind": "virtual_db_mutation",
  "effective_state_delta": {"relation":"customers", "new_status":"absent"},
  "logical_rows_in_table": 600,
  "rows_sent": 0,
  "origin": "operator_validation"
}
```

Do not literally emit the placeholder IDs; obtain them from existing runtime. If a step fails, record the real error and do not mark a state transition completed.

## 4. Views and the exact question each should answer

### View A — Security Overview (new default landing)

**Question:** Is meaningful activity happening, and which incidents warrant inspection?

Above the fold:

1. **Sessions observed** (distinct session IDs in selected range; not 'unique attackers').
2. **Authenticated decoy sessions** (successful auth records, including status origin).
3. **Database destruction events** (verified simulated successful table drops, not raw `DROP` substrings).
4. **Server-command attempts** (intercepted PostgreSQL `COPY PROGRAM`, including denied vs simulated success).
5. **Recent high-signal incidents**: table with time, protocol, source pseudonym/authorized origin, session short ID, dominant behavior, last outcome and direct **Open case** link.
6. Below fold: last 15 minutes/24 hours event-type trend, protocol split. Show zero/none honestly when there are no events; no fake traffic.

Keep health tiles out of this default landing. A small service-status link suffices.

### View B — MySQL Extortion Incident

**Question:** What did the client see, which fictional data was affected, and did the note persist within its connection?

- Case header: session, time, client/credential, operator/demo origin, summary `Observed extortion sequence`, completion status.
- **Ordered timeline table**: login → enum → sample read → backup history read → individual drops → table enumeration → note created → note inserted → note queried → dropped-table error. Each row links to Evidence ID and displays *actual proxy status*.
- Data exposure panel: table, selected fields, **rows sent**, whether sample/broad. **No verified exfiltration** label.
- Destruction panel: named tables + simulated deletion status, optional pre-drop logical row count (clearly fictional). Avoid a graph of production impact.
- Ransom artifact panel: safe, fictional note preview or sanitized excerpt, contact indicator; matched to stored evidence and note verification query.
- Before/after schema: initial retail names vs last verified client-visible `SHOW TABLES` result, not an inferred unconfirmed state.
- Outcome and limitation: base fixture unharmed; new connection gets clean state; note only persisted within attacking connection.

### View C — PostgreSQL Host-Execution Attempt (build real data panels in Phase 4)

**Question:** What OS command was attempted via SQL, what did deception emulate, and what did the client try next?

- Case header identifies `attempted server-side command execution`; never label a real compromised host.
- Ordered timeline: PG login → apparent privilege checks → scratch table creation → controlled encoded `COPY FROM PROGRAM` → fake result → virtual process verification → optional cleanup/recheck.
- **Payload/indicator**: safe parsed fixture ID, hash, inert encoded data marker, fictional domain and process. The detailed decoded text belongs in the authenticated case view, not public Grafana logging.
- **Virtual state history**: `not installed → running (virtual) → stopped (virtual)` only if those transitions actually occurred.
- Returned output: actual `COPY n` tag, output row count and a small safe preview; compare to SELECT from the scratch table.
- Trust boundary strip: `simulation only`, `real subprocesses created: not observed through this path / guard verified`, `real network fetch: not performed by simulator`; do not claim a runtime proof based solely on constant flags.

### View D — Sessions & SQL Activity

- Table of recent **observed sessions**: timestamp, protocol, username/pseudonym, query count, whether relevant attacks were attempted, outcome and link to case.
- Filters: time range, protocol, source origin (`operator_validation` vs public), high-signal event. Distinct sessions must not be labeled as distinct people.
- Optional detailed SQL evidence stays protected in operator case view; Grafana logs can show sanitized statements/classes only.

### View E — Engineering / Platform Health (secondary)

Keep and regroup *existing* operational panels: proxy up, engine/evidence/broker health, delivery backlog where actually measured, query failures, restricted-backend health, metrics ingestion, Prometheus scrape, Loki logs and scaling only if enabled. Hide or move unrelated future-feature metrics. **Do not remove evidence/health capability; remove clutter from presentation's main navigation**. Existing operations dashboard can become this view.

## 5. Incident report — deterministic, evidence-grounded

Generate a concise Markdown or authenticated HTML page **from the existing Evidence API**, not from scripted expected stages or current session mutation data. Template:

1. Incident title (e.g. `MySQL database extortion attempt — simulated impact`) and time/protocol/session.
2. **What happened** (2–4 precise sentences from observed evidence, not generic AI speculation).
3. Stage timeline with real events, query IDs and outcomes.
4. Objects and data exposure (`rows_sent`, tables, effects), showing unknown counts as unknown.
5. Ransom note or PostgreSQL inert indicators from evidence; virtual state transitions.
6. **Observed / simulated / inferred / not established** four-part conclusion.
7. Specific generic defender actions for a real service (harden authentication, remove direct exposure, restrict PG program privilege, preserve independent backups, investigate network egress), clearly separated from fictional impact.
8. Evidence link/index. Missing events should yield an **incomplete report** warning, not a fabricated success.

The report must be generated against **actual stored Evidence**, even if the client disconnected and its fake state was discarded. An empty or partial Evidence result must not produce a complete incident story.

## 6. Precise implementation map

Inspect and extend:

- Go `QueryOutcome`, interceptors, publishers, protocol `sendMySQLDeceptionResult` and `sendPostgresDeceptionResult`: count actual serialized rows and record command status from supported deception paths.
- `deception_engine/api.py`, `live_trace.py`, `decision_trace.py`: send a minimal typed mutation/simulation disposition along the existing correlation path; engine trace alone is **not** final client delivery.
- `session_module/redpanda_consumer.py` / `authoritative_state.py`: report/post-hoc projection only. The audit says the current authoritative state projection returns early on `deception` events; if the report needs synthetic deltas, explicitly and narrowly add confirmed synthetic event handling, without making it the live SQL owner.
- `evidence_store/main.py`, `research_journal.py`: accept/store bounded derived operation, row count, schema/host state change and evidence linkage; keep sanitization/retention/idempotence intact.
- `scripts/dashboard.py` and `scripts/configuration.py`: new **provisioned navigation and dashboards**, preserving generation and supported datasource ownership. Avoid unmounted old static JSON files.
- Existing `operator_gateway`/Evidence read-only route: case viewer if feasible; no unauthenticated raw event API.
- Grafana Loki operational summaries: emit only after accepted evidence if the chosen route needs them; no new high-cardinality labels.

Inspect installed Grafana version from actual pinned image rather than relying on docs for a newer release. Do not assume JSON v2 dashboard tabs are supported.

## 7. Verify the observability with real scenario events

- After Demo A, Home shows **one real observed session**, successful synthetic drops and a case link to the correct session; number of sessions never misrepresented as attackers.
- The incident timeline has the actual operations in order and correct outcomes, row counts and note evidence. It remains available after client disconnect.
- Link from Home to investigation page works, and from investigation to exact Evidence record works without a raw secret in query parameters.
- Report refuses to claim **exfiltration**, real destruction or real host compromise.
- All new panels show meaningful zero/empty states when a scenario hasn't been run yet. Never seed Grafana with hardcoded success data.
- Source `operator_validation` is visibly labeled; genuine captured Internet traffic (if any) is visually distinguishable.
- Health view stays useful; current big dashboard is not the default panel-facing landing.
- Sensitive/raw SQL strings do not enter Prometheus labels, unprotected logs or public routes.
- Later, Phase 4 must populate PostgreSQL view from actual new events without redesigning the dashboard architecture.

## 8. Deliverable

Source modifications, updated canonical provisioned dashboards or operator incident page, a report renderer over the Evidence API, one verified MySQL incident from actual stored events and `PHASE_3_IMPLEMENTATION_REPORT.md` including screenshots/URLs/queries/datasources and evidence IDs. If real runtime verification isn't available, label those outputs planned, not verified.

Next: `04_POSTGRES_SIMULATED_HOST_TAKEOVER.md`.
