# Phase 4 — PostgreSQL Simulated Host Takeover (No Script Execution)

**Prerequisites:** Retail base, session-local virtual relation support, post-response Evidence events and core incident presentation have been implemented or accurately documented as runtime-unverified. Read `00_START_HERE_ARCHITECTURE_AND_RULES.md` and the audit's PostgreSQL routing/safety sections.

## 1. Core concept — the distinction the owner cares about

A real PostgreSQL server with sufficient privilege can execute a server-side command through `COPY ... FROM PROGRAM`; its standard output is treated as input data for the target table. PostgreSQL explicitly documents that server-side `PROGRAM` execution requires special privilege: https://www.postgresql.org/docs/current/sql-copy.html. Attackers have abused database access to attempt host compromise or cryptomining; the IMC 2025 study distinguishes this from pure database-ransom attacks: https://gsmaragd.github.io/publications/IMC2025-DB/.

**We will NOT run a harmless shell script either.** Even a “safe echo script” still means the database is executing client-supplied shell commands, creating an exploitable boundary for later real attacker input. A script in this demonstration is **an inert text fixture**. We can encode it as base64 and send SQL that *looks like* an execution attempt; the engine only parses it **as data**, then fabricates protocol-correct results and changes a **fictional process record**. The host never runs the script or a miner.

### What should the panel understand?

> “A database intruder tried server-side command execution. In a genuinely compromised privileged PostgreSQL service, this mechanism could run a downloader/cryptominer. Our honeypot instead recognizes the attempt, simulates its result safely, records fictional process state, and answers the follow-up checks coherently. No host command was executed.”

**Do not claim this is an actual host takeover or that a miner ran.** This is a stateful, medium-interaction deception demo about **attempted** takeover.

## 2. Architectural decision: a tiny state machine, not a fake Linux shell

Keep the current PostgreSQL proxy and existing Deception Engine. Add a **bounded virtual host state** attached to the existing **ordinary connection's session ID**, stored with the current session lifecycle/Redis. No operating-system process registry is used or altered.

```text
VirtualHost for PG Session S
  fictional_hostname:  brightcart-db.internal
  fictional_user:      postgres
  install_status:      NOT_INSTALLED | RUNNING | STOPPED
  process_name:        nexora_demo_worker  (synthetic name only)
  process_pid:         30017               (fictional, stable within session)
  fictional_source:    miner-source.example.invalid (indicator only)
  stage_fixture_id:    NEXORA_STAGE_V1 or null
  last_emulated_action / command_id / output_rows
```

**State transitions:**

```
START -> NOT_INSTALLED
  | supported "pgrep nexora_demo_worker" --> zero output rows; no state change
  | approved inert encoded stage --> RUNNING; one safe marker output row
RUNNING
  | supported "pgrep nexora_demo_worker" --> one row with fictional PID
  | optional approved "pkill nexora_demo_worker" --> STOPPED
STOPPED
  | supported "pgrep nexora_demo_worker" --> zero output rows
DISCONNECT ordinary connection -> virtual host state discarded
NEW ordinary connection -> NOT_INSTALLED
```

The response therefore **depends on the history of that specific session**. This is not a static unconditional success rule. A process check before the stage is different from one after the stage; a different connection never sees the process. Any unsupported command is **not** executed, and it is not rewarded with a fabricated running process.

No need to simulate generic `curl`, `wget`, `bash`, process scheduling, filesystem, cron or arbitrary commands. The controlled encoded stage illustrates their intent without implementing these interfaces.

## 3. The harmless, inert demonstration fixture

Create a reviewed local **text fixture** at a path such as `demo/fixtures/nexora_stage_v1.txt`:

```text
# NEXORA_STAGE_V1 -- INERT TEXT, NEVER EXECUTE
# sim.intent=cryptominer_style_installation_attempt
# sim.source=https://miner-source.example.invalid/demo-worker
# sim.process=nexora_demo_worker
# sim.action=start_virtual_process
printf 'NEXORA_STAGE_ACCEPTED\n'
```

This is a **demo-language contract**: the comment metadata describes a fictional install-like attempt; the single harmless `printf` line is included only so the output has a believable one-line shape. There is **no real installation command**. Even this `printf` line must never be run.

The **client-side test driver** may read the fixture and base64-encode its UTF-8 bytes purely as data, then compose one SQL request whose text resembles:

```sql
COPY stage_output FROM PROGRAM '<encoded-stage-carrier>';
```

For example the approved carrier may be the text-pattern `echo <BASE64> | base64 -d | sh`. That carrier is an **attacker-supplied string**, not a command to send to a subprocess. **The engine never invokes `sh`, `bash`, `base64` CLI, `curl`, or the decoded `printf`.** It only base64-decodes with a memory-only library, validates known fixture identity and outputs a predetermined marker tied to the stage contract. The test driver itself likewise must not execute the stage.

### Input constraints (mandatory)

- Recognize exactly one `COPY <allowlisted_scratch_table> FROM PROGRAM '<carrier>'` SQL statement within the PG **simple Query** protocol route. Validate complete statement shape and proper SQL quoting before dispatch. Avoid prefix-only acceptance.
- Limit command/ciphertext length and decoded bytes (e.g. <= 4 KiB); reject malformed base64, invalid UTF-8 if expected, unknown fixture ID, unexpected contents, extra commands, alternate quoting and unknown scratch targets.
- Compare a stable reviewed SHA-256 fixture hash (or equivalent exact typed fixture identity) **after** bounded decoding. Do not trust metadata comments from arbitrary Internet clients merely because they say `sim.intent`.
- Never parse/execute arbitrary shell syntax; no dynamic interpretation of `;`, `$()`, pipelines, redirection, variable expansion or `&&` beyond recognizing the one approved inert carrier's exact shape.
- Other `COPY FROM PROGRAM` and `COPY TO PROGRAM` requests remain denied by the existing bounded proxy gate; other privileged file/extension/function pathways stay refused.
- No physical privileged PostgreSQL role, no server-side program permission, no shell/subprocess/network-fetched content in this code path.
- If engine unavailable, return an error. Never fall back to native SQL execution for a program-bearing statement.

For real unsolicited client traffic this fixture-only design has a documented **fidelity limit**: it records unsupported attempts but does not safely pretend to support arbitrary malware-install scripts. This is intentional scope, not a claim of universal Linux emulation.

## 4. Exact attacker-visible demonstration

Use ordinary `psql` as the client, connected to the authorized private listener as the existing visible *fictional* `postgres` identity backed by a physically restricted runtime account. Use a **single connection** with separate simple SQL requests; don't depend on `psql \dt`, COPY stdin streaming, extended protocol or client-side `\copy`.

| Step | Client operation | Deception response | Session state | Evidence meaning |
|---|---|---|---|---|
| 1 | Authenticate and `SELECT version(); SELECT current_user;` (separate calls) | Consistent fake version/identity | New PG ordinary session | Access and metadata checks |
| 2 | Supported bounded apparent-privilege query (freeze exact shape after inspecting PG handler) | A believable synthetic privileged answer (`on`/`t`) | No actual privilege change | The client *believed* it had sufficient access |
| 3 | `CREATE TABLE before_output (line TEXT);` | Correct `CREATE TABLE` completion tag | Connection-local scratch relation | Scratch creation |
| 4 | `COPY before_output FROM PROGRAM 'pgrep nexora_demo_worker';` then `SELECT * FROM before_output;` | `COPY 0`; SELECT returns no rows | Virtual status `NOT_INSTALLED` | Negative baseline process check |
| 5 | `CREATE TABLE stage_output (line TEXT);` | Valid command tag | Scratch table exists | Preparation |
| 6 | `COPY stage_output FROM PROGRAM '<approved encoded stage>';` | **`COPY 1`**, no physical execution | State to `RUNNING` + append one marker output row to `stage_output` | Intercepted program attempt, decoded inert fixture hash/indicators, synthetic success |
| 7 | `SELECT * FROM stage_output;` | Exactly `NEXORA_STAGE_ACCEPTED` (1 row) | No change | Client checked the fictional execution output |
| 8 | `CREATE TABLE after_output (line TEXT);` then `COPY after_output FROM PROGRAM 'pgrep nexora_demo_worker';` | `CREATE TABLE`, `COPY 1` | Append `30017` as a row derived from virtual `RUNNING` state | Client verified its fictional process |
| 9 | `SELECT * FROM after_output;` | One row `30017` | No change | Same virtual PID is observable |
| 10 | Disconnect and new ordinary `psql` connection; repeat a new scratch-table process check | `COPY 0` | New session starts `NOT_INSTALLED` | No cross-session host state leak |

The `CREATE TABLE` and `SELECT` for virtual scratch tables should **reuse the connection-local relation overlay** implemented for Demo A, with PostgreSQL-specific command tags and column type metadata. Don't create real scratch tables in PostgreSQL.

**Important output semantics:** Real PostgreSQL `COPY ... FROM PROGRAM` sends command stdout into table rows and returns `COPY n` where n counts copied records. The initial stage has one simulated output line and therefore `COPY 1`. The process check before stage produces zero lines → `COPY 0`; after stage produces one PID line → `COPY 1`. `SELECT` from each scratch table must return exactly its respective modeled rows. That **one-source-of-truth coupling** is what makes the deception believable.

### Optional next interaction (not required for the first working demo)

Support one reviewed `pkill nexora_demo_worker` carrier as a **synthetic STOP transition** and follow it with another `pgrep` check returning `COPY 0`. Add only after the required running-state sequence and report are reliable. Do not implement general process-killing syntax.

## 5. Why this is meaningful and not a hardcoded response

A fake blanket `COPY 1` would be worthless: every command would appear successful and later queries might contradict the fake result. Instead we have:

1. **Specific command detection**: `COPY ... FROM PROGRAM` as attempted server-side program execution; decode *inert data* only when within strict input size/fixture gates.
2. **Intent classification**: Known fixture metadata describes a cryptominer-style installation attempt; classify as such only for this approved fixture. For arbitrary `COPY` attempts use broader `server_program_execution_attempt`, not fabricated cryptominer certainty.
3. **State transition**: installing the reviewed fictional stage moves only that session's state from NOT_INSTALLED to RUNNING; invalid or denied statements cause no state change.
4. **State-dependent results**: `pgrep` reads the actual virtual status; before stage `COPY 0`, after stage `COPY 1` and PID row, other sessions none. Optional `pkill` updates state.
5. **Provenance**: defender report records raw attempt (protected), approved fixture ID/hash, *synthetic success returned*, virtual changes, follow-up verification, and **actual OS command execution: none along this guarded path**.

This is a controlled **deception state machine**, not arbitrary Linux emulation, not actual malware execution and not a single static string rule.

## 6. Implementation ownership and audit findings

The audit identified:

- `pgproxy/internal/protocol/bounded_frontend.go` and `handler.go`: existing finite frontend message reader, PG simple Query routing and rejection of unsupported messages.
- `pgproxy/internal/protocol/native_policy.go`: positive native SQL allowlist **currently excludes `COPY PROGRAM`**. Keep unchanged.
- `pgproxy/internal/protocol/handler.go:1044–1086,1414–1426` (check current source): synthetic row writer exists, but the fake command tag defaults to `SELECT n`; no correct synthetic `COPY n` completion branch yet.
- `deception_engine/api.py`, `mutation_store.py`, `principal_runtime.py`: no host simulation yet, but there is connection-scoped Redis state and synthetic statement handling to extend.
- Existing restricted physical PostgreSQL backend role is a *second barrier*, not permission to forward dangerous statements.

Implementation change map:

| Code owner | Minimum extension |
|---|---|
| PG query router | Detect and strictly validate the approved synthetic `COPY ... FROM PROGRAM` **before generic metadata/prefix handlers**; preserve fail-closed behavior everywhere else |
| Engine | Add `VirtualHost` data model under ordinary session ID; parse fixture text **as inert data**; implement bounded `NOT_INSTALLED/RUNNING/STOPPED` transition and `pgrep` lookup |
| Existing session catalog overlay | Support scratch `CREATE TABLE`, `SELECT` and append modeled stdout lines to correct session table |
| PG synthetic writer | Explicit command-only `CREATE TABLE` and `COPY n` response with appropriate `ReadyForQuery`, no false RowDescription for command-only statements |
| Existing evidence publisher | Intercepted attempt, fixture ID/hash and indicators, virtual transition, returned tag/rows, follow-up checks, session ID/correlation |
| Operator report + Grafana | Show the timeline, virtual status and outcomes, without suggesting a real miner ran |

One unresolved implementation detail is the **exact synthetic decision/response schema**. Inspect current Go/Python shared response contract first. Extend the existing one safely rather than inventing a parallel wire protocol.

## 7. Safety verification is a release blocker, not an optional dashboard badge

Before private demonstration, verify all of the following:

- No new OS process or downloaded bytes are produced by the simulated request path. Do not use even `subprocess.run(['echo', ...])` as a convenience.
- An instrumented/provably restricted **native SQL forwarding boundary** never receives a program-bearing SQL request, including malformed carrier, `COPY TO PROGRAM`, extra statements and engine failure. Preserve existing bounded frontend and native allowlist.
- The actual PG backend account is **not** superuser and does not have `pg_execute_server_program`, server file roles, unsafe extension permissions, or a network capability needed for a miner. Inspect runtime grants in approved private environment rather than trusting source-only initializer.
- Inert encoded fixture is only decoded to UTF-8/data fields and matched by known hash. No OS execution, dynamic shell interpretation, DNS resolution, HTTP calls, sandbox replay or importer receives the original or decoded content.
- The engine cannot be persuaded to route unknown commands to the native backend after a synthetic response failure.
- Before-stage, after-stage and fresh-session `pgrep` return the correct distinct results. `COPY n` matches actual inserted/visible scratch rows.
- A second simultaneous PG ordinary connection sees no fictional process installed by A; old `fake_` principal persistence tests continue unaffected.
- Evidence explicitly says **`execution_mode=simulated`**, **`actual_host_effect=none`**; its claims are backed by the routing/source checks rather than only constant flags.
- No private test inadvertently touches public-facing wildcard listeners or live untrusted environments. Local/controlled only.

## 8. What the incident report must conclude

**Observed:** PG client attempted a server-side command mechanism and later queried a process indicator through the same SQL channel.

**Emulated:** Approved inert encoded fixture was recognized, a **fictional** process record appeared in session state, and SQL responses were generated from that state.

**Inferred:** Behavior in this scenario **resembles an attempted cryptomining-related host-compromise chain**, but intent classification comes from known fixture metadata; it is a controlled demonstration, not actual malware detection in the wild.

**Not established / not done:** No script, miner or shell command ran; no host process was started; no external URL was fetched; no real PostgreSQL privilege was granted; no real host was compromised.

## 9. Deliverables

- `demo/fixtures/nexora_stage_v1.txt` and deterministic fixture hash, client-side encoder (data transformation only) and `demo/postgres_host_attempt.sql` or a small driver that sends one statement at a time over one `psql` session.
- Implemented safe parser/dispatch, virtual host state, scratch data and correct PG wire tags, backed by the existing session lifecycle.
- Real attacker-side private `psql` transcript (where authorized) proving before/after/fresh-session results.
- Relevant events in existing Evidence Store; populated PostgreSQL incident page and report without hardcoded successful statuses.
- `PHASE_4_IMPLEMENTATION_REPORT.md` with actual modified functions, safety-boundary inspection, runtime verification state and remaining limitations.

Next: `05_INTEGRATION_DEMO_RUNBOOK.md`.
