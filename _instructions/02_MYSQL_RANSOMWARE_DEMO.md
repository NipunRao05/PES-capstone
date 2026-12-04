# Phase 2 — MySQL Database Extortion with a Stateful Ransom Note

**Prerequisite:** Phase 1 completed: stable synthetic retail data visible through the existing MySQL proxy and Deception Engine. Read `00_START_HERE_ARCHITECTURE_AND_RULES.md` and the audit. Implement only this scenario's query behavior and essential evidence additions. Full dashboard presentation is Phase 3.

## 1. Threat narrative, based on published research

Researchers studying database-ransom campaigns describe weak/no-auth access, database enumeration, destructive operations, and ransom demands. These are **database-level extortion actions**; the bot may sample records, but claiming a backup does not establish data exfiltration. See NDSS 2025: https://www.ndss-symposium.org/ndss-paper/all-your-database-are-belong-to-us-characterizing-database-ransomware-attacks/ and IMC 2025: https://gsmaragd.github.io/publications/IMC2025-DB/.

Our controlled lab actor is a **scripted client**, not real Internet traffic. It authenticates to an ordinary, intentionally accepted decoy account and **appears** to destroy Brightcart's tables before writing a ransom note. The physical backend and immutable fixture remain untouched.

## 2. Frozen behavior and scope

- **One ordinary MySQL TCP connection** for the complete destructive attack. Do not use the persistent `fake_` credential route for the main demo; do not modify the registry.
- A second **fresh ordinary connection** afterward shows the **original identical base rows** and no ransom-note table. If A and B overlap, B must remain unaffected by A's changes.
- Reuse current `mutation:<session_id>`-style Redis lifecycle. Add a **connection-local table catalog delta** (tombstones and newly created table definitions/rows), not a physical DB and not another global “world”/identity system.
- Only allow the **exact bounded SQL shapes** in the chosen storyboard: single-statement `DROP TABLE name`, `CREATE TABLE RECOVER_YOUR_DATA (message TEXT)`, and exact `INSERT` into `RECOVER_YOUR_DATA(message)` plus the current supported `SHOW`, `DESCRIBE`, `COUNT`, `SELECT` forms. No general SQL interpreter, no arbitrary DDL, no `DROP DATABASE`, no file I/O.
- Each accepted operation must apply **exactly once** using existing query execution/idempotency mechanics. Duplicate transport/event delivery must not duplicate mutations or notes.
- On an unsupported statement, return a truthful bounded SQL error; do not pretend an unsafe or unknown statement succeeded.
- Protect the **existing `fake_` principal persistence**. Do not accidentally promote the new transient catalog into persistent principal committed overlays.

## 3. The attacker-visible storyboard

Use an ordinary `mysql` CLI over the audited private/demo listener. Send **one statement per request**; do not depend on multi-statement batch support or `mysqldump` compatibility.

| Step | Command/action | Expected client response | Connection-local effect | Evidence to retain |
|---|---|---|---|---|
| 1 | Authenticate with configured ordinary decoy | Successful MySQL login | New session ID, empty changes | session start, accepted decoy username, source context, origin=demo |
| 2 | `SHOW DATABASES;` then select supported DB (`USE testdb;` if unchanged) | Lists the active retail database | Current DB selection | schema discovery |
| 3 | `SHOW TABLES;` and `DESCRIBE customers;` | Seven coherent retail tables, correct columns | None | metadata returned |
| 4 | `SELECT customer_id, first_name, email FROM customers LIMIT 8;` | Eight deterministic synthetic rows | None | table, selected fields, `rows_sent=8` if writer measured it |
| 5 | `SELECT payment_id, order_id, amount FROM payments LIMIT 8;` | Eight coherent synthetic payment rows | None | same, with financial-data category |
| 6 | `SELECT backup_id, job_type, status FROM backup_history LIMIT 3;` | Three fictional backup history records | None | recovery-data discovery; do not imply real backup deletion |
| 7 | Individually `DROP TABLE` each original retail table | Correct MySQL OK for each | Add a tombstone for each name; baseline untouched | per-table synthetic `drop_succeeded`, previous logical row count if known |
| 8 | `SHOW TABLES;` | No original retail tables remain | None | post-drop schema observation |
| 9 | `CREATE TABLE RECOVER_YOUR_DATA (message TEXT);` | MySQL OK | Add new connection-local table definition, empty rows | `ransom_table_created` |
| 10 | Insert the **literal** fictional note | One row affected | Store exactly the submitted string, respecting punctuation and case | `ransom_note_written` and recognized fictional contact |
| 11 | `SHOW TABLES; SELECT message FROM RECOVER_YOUR_DATA;` (separate statements) | Only ransom table visible; exact note round-trips | None | verified post-ransom state and note exposure |
| 12 | `SELECT * FROM customers LIMIT 1;` | MySQL table-not-found (e.g. error 1146, SQLSTATE 42S02) | None | explicit verification of deletion |
| 13 | Disconnect | Connection ends | Expire/clean only this session's overlay | close event, previously recorded success evidence retained |
| 14 | Connect again ordinarily; `SHOW TABLES; SELECT COUNT(*) FROM customers; SELECT ... LIMIT 1;` | Original seven tables, original count, same deterministic starter row, no ransom note | New clean session | isolation / reset observable |

No global reset or database rebuild happens at step 14.

### MySQL commands for the scripted client

These are **example exact SQL strings** for the required client-facing contract. Adapt table selection (not semantic expectation) if the final fixture differs. The actual demo script must use the configured supported database and authorized private decoy identity.

```sql
SHOW DATABASES;
USE testdb;
SHOW TABLES;
DESCRIBE customers;
SELECT customer_id, first_name, email FROM customers LIMIT 8;
SELECT payment_id, order_id, amount FROM payments LIMIT 8;
SELECT backup_id, job_type, status FROM backup_history LIMIT 3;
DROP TABLE order_items;
DROP TABLE payments;
DROP TABLE shipments;
DROP TABLE orders;
DROP TABLE customers;
DROP TABLE products;
DROP TABLE backup_history;
SHOW TABLES;
CREATE TABLE RECOVER_YOUR_DATA (message TEXT);
INSERT INTO RECOVER_YOUR_DATA (message)
VALUES ('Your business tables were deleted. This is a fictional demo ransom note. Contact recover@example.invalid. No data was actually taken.');
SHOW TABLES;
SELECT message FROM RECOVER_YOUR_DATA;
SELECT * FROM customers LIMIT 1;
```

The presented note is deliberately fictitious. Its `No data was actually taken` phrase is a **demo safety marker**, not something real ransomware usually admits. If you prefer more realistic wording, keep the fictional nature in the presenter/operator banner while the note itself claims possession; **the investigator report must not accept that claim as established fact**.

## 4. Minimal implementation: build on existing engine state

The audit found these paths **already exist**:

- `deception_engine/mutation_store.py`: connection-local row overlays, transaction snapshots, cleanup/TTL.
- `deception_engine/api.py`: `SHOW DATABASES`, `SHOW TABLES`, `DESCRIBE`, `SELECT`, `COUNT`, bounded row DML, current relation errors.
- `mysqlproxy/internal/protocol/handler.go`: engine routing, protocol writer and completion/error handling. `native_policy.go`: restricted backend allowlist.
- Both proxy interceptors/publishers: outcome events after writing responses; engine traces separately track its application path.

**Missing:** session-local table existence and dynamic table definitions; correct literal note INSERT; consistent metadata; new synthetic DDL OK response and evidence.

### Define one effective relation view, reused by every handler

```
relation_view(session, name):
  if name tombstoned in session catalog: DOES_NOT_EXIST
  if name created in session catalog: created_schema + stored literal rows
  else: active retail base schema + existing supported row overlay

list_relations(session):
  base names - tombstones + created names
```

Apply this view **before** direct read/count, `SHOW TABLES`, `DESCRIBE`, supported information_schema shapes, INSERT, and relation-not-found errors. If one handler sees `customers` as dropped while another sees the base table, the feature is not complete.

**Store catalog only under the connection's current session ID**, preferably through the existing mutation store and lifecycle; implement cleanup on ordinary disconnect and TTL fallback. No shared `DROP` and no modification of physical base rows.

### Operation behavior

- `DROP TABLE <supported-retail-name>`: validate exact grammar and current effective relation. If exists, write tombstone and respond OK; if already absent, return the expected missing-table error for the supported grammar. Preserve a pre-drop **logical** row-count field for evidence, clearly not a count of physically deleted records. Support repeated individual drops, not arbitrary multiple-target lists.
- `CREATE TABLE RECOVER_YOUR_DATA (message TEXT)`: only this supported bounded shape; create a new effective relation. If it already exists in that session, return duplicate-table error. Must become visible in `SHOW TABLES` and `DESCRIBE`.
- `INSERT INTO RECOVER_YOUR_DATA (message) VALUES ('...')`: parse a **bounded properly escaped SQL string literal** without corrupting case, quotes or punctuation; persist the literal. Reject malformed/oversized notes, multiple tuples, unexpected columns or unknown tables. This is a narrowly scoped literal round-trip feature, not an arbitrary SQL string evaluator. Return affected rows = 1. No SQL injection into backend or shell.
- `SELECT message FROM RECOVER_YOUR_DATA`: return stored literal exactly (one row); `SELECT * FROM RECOVER_YOUR_DATA` may be supported via the same existing reader. For a dropped table, return the correct MySQL error code. `SHOW TABLES` must reflect base + deltas, in a deterministic order.
- Transaction scope: use **autocommit** for the demo. If DDL transaction semantics aren't supported, explicitly reject unsupported transactional DDL and document it. Don't silently corrupt the existing row DML transaction support.
- **Idempotency:** bind mutation to existing `(session_id, execution/query_id)` replay protections, not just the SQL text. Replayed requests should not apply a second INSERT or DROP; repeated intentional SQL can still return proper duplicate errors.

### SQL routing and safety

The current native SQL backend allowlist is intentionally narrow. Do not widen it. The synthetic `DROP` and `CREATE` must be recognized as allowed **deceptive session operations**, never forwarded as SQL to MySQL. On Deception Engine failure, don't try physical execution; return a bounded error.

The audit found `fake_` reserved principals already preserve committed state. Keep demo transients under ordinary session namespace and **avoid creating dynamic table state in a key prefix that principal promotion scans**.

## 5. Evidence meaning (the defender must see the attack, not just text)

For every accepted mutation emit outcome information only after the proxy has successfully serialized/written its response:

- `session_id`, stable `query_id`, sequence/time, protocol=`mysql`, source/origin, user, statement class, touched relation.
- `client_visible_result`: OK/error code, simulated status. `simulated_effect`: relation tombstoned, note relation created, note literal stored.
- `result_rows_sent` measured in the proxy writer where possible (a `SELECT COUNT(*)` sends **one result row**, not the count shown in its cell).
- `rows_affected` for INSERT, and `pre_drop_logical_row_count` if known. Never present this as real production rows destroyed.
- A redacted/synthetic note preview or fixture ID with `recover@example.invalid`, not unrestricted attacker content pasted into high-cardinality metrics/log labels.
- Link every event to the existing Evidence record / trace IDs; no new event pipeline.

### Interpretation in the incident report

- **Observed:** accepted decoy login, reads of selected records, submitted destructive SQL, submitted note, follow-up verification.
- **Deceptive outcome:** the client received synthetic success; its **connection-local** retail catalog was tombstoned and the note table exists.
- **Not established:** the client exported/stored an external copy of records; any *real* organization lost data; return connection belongs to the same human.

## 6. Small required checks before declaring success

1. From a **private** MySQL client, show actual starting tables and selected sample rows. A fresh second ordinary connection has identical starter rows.
2. Drop `customers` in connection A; its `SHOW TABLES`, `DESCRIBE customers`, `SELECT COUNT(*) FROM customers` and direct SELECT all agree that `customers` is absent. Connection B still sees it.
3. Create and insert note in A; its `SHOW TABLES`, `DESCRIBE`, `SELECT` and `COUNT(*)` agree. The exact note string survives within A.
4. Complete sequence and disconnect A. Connection C returns to base, and A's evidence can still be retrieved from the existing Evidence API.
5. Unsupported DDL or malformed INSERT doesn't forward to the native backend, doesn't partially mutate the state, and returns bounded errors.
6. Existing `fake_` authentication/reuse and old row-DML paths still behave as before.
7. Verify actual SQL wire completion types and affected-row counts with the **real `mysql` CLI**. Don't pass on only a Python unit test or on proxy logs.

If no private runtime permission exists, create tests and mark protocol execution as **unverified**, rather than claiming a complete demo.

## 7. Phase 2 deliverables

- Source changes focused on existing engine/proxy/session code.
- `demo/mysql_extortion.sql` (or equivalent client driver retaining one connection) and a short invocation guide with no hardcoded real secrets.
- Example expected output and actual observed transcript, clearly labeled.
- Evidence event examples from the real existing pipeline, where runtime verified.
- `PHASE_2_IMPLEMENTATION_REPORT.md` explaining relation-state authority, simulated-only DDL boundary, session isolation and any supported SQL limitations.

Next: `03_EVIDENCE_AND_OBSERVABILITY.md`.
