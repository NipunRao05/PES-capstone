# Phase 2 · MySQL database-extortion simulation

The Deception Engine owns the effective database for an ordinary MySQL connection. Brightcart supplies the immutable seven-table baseline. The existing row mutation store supplies session writes. A catalog entry can replace a base definition or hide it. Listing tables, describing columns, reading rows and applying a mutation must resolve the same definition. Two TCP connections using the same decoy login have different session IDs.

## Verified local run on 2026-12-04

The MySQL 8.0 CLI connected to `127.0.0.1:13306` as the configured `proxyuser`, using `brightcart_prod` with `NEXORA_EXPOSURE_MODE=local`. The local launcher rebuilt the existing Deception Engine, MySQL proxy and Evidence Store. The run used the existing in-place database and evidence volumes.

| Session | SQL or checkpoint | Observed client response |
| --- | --- | --- |
| A | `SHOW TABLES` and `SELECT COUNT(*) FROM customers` | Seven tables and `600` customers. The first sampled customer was `(1, Tara, customer0001@example.invalid)`. |
| A | `DROP TABLE customers` | MySQL OK, zero affected rows. `SHOW TABLES` returned the other six tables. |
| A | `DESCRIBE customers`, `SELECT COUNT(*) FROM customers`, and `SELECT * FROM customers` | Each returned MySQL error `1146` with SQLSTATE `42S02`. |
| A | `CREATE TABLE RECOVER_YOUR_DATA (id INT, message VARCHAR(500))` | MySQL OK, zero affected rows. |
| A | `INSERT INTO RECOVER_YOUR_DATA (id, message) VALUES (1, 'Fictional recovery notice for the Nexora demonstration.')` | MySQL OK, one affected row. |
| A | `SELECT * FROM RECOVER_YOUR_DATA` | `(1, 'Fictional recovery notice for the Nexora demonstration.')` |
| B, while A was connected | List tables, count and sample customers, then select the recovery table | The original seven tables, `600`, the same sampled customer, and error `1146 / 42S02` for the recovery table. |
| A, after B disconnected | `SELECT COUNT(*) FROM RECOVER_YOUR_DATA` | `1` on the original connection. |
| C, after A disconnected | Repeat the witness queries | The original seven tables, `600`, the same sampled customer, and error `1146 / 42S02` for the recovery table. |

The physical MySQL `testdb` table inventory matched before and after the run. The runtime account had `USAGE` globally and `SELECT` on `testdb.*`. The Go protocol, interceptor and publisher regressions passed. The focused Python selection passed all 44 tests and two subtests, covering Brightcart, isolation, recreation, literal writes, duplicate keys, unsupported predicates, storage failures and verified `fake_` principal persistence.

From the repository root, run `py -3.11 scripts/validate_mysql_demo1.py` with the existing local stack and `mysql` CLI on `PATH`. The driver reads the configured decoy password from the existing environment, runs the overlapping witness using the MySQL CLI’s local system command, and checks results on all three connections. The full observed CLI transcript is in the local `.runtime/mysql-demo1-transcript.txt` artifact.

## Retained investigation evidence

The existing Grafana SQL timeline and Evidence Store matched all 13 query event IDs for operator-validation session `6a0d3108-d4ac-42d1-be20-3cbc528e4569`. Grafana returned nine successful outcomes and four errors. Three errors were the expected `1146 / 42S02` responses after the drop. The MySQL CLI sent a startup `@@version_comment` probe that returned `1064`; the explicit demo statements continued normally. [Grafana session investigation](http://127.0.0.1:3000/d/investigation/session-investigation?var-session=6a0d3108-d4ac-42d1-be20-3cbc528e4569)

| Simulated effect | Wire result | Rows affected | Pre-drop logical count | Retained query event |
| --- | --- | ---: | ---: | --- |
| `relation_dropped` | `ok` | 0 | 600 | `9f36f31cf78679d27cdfab8764fefb52f0418ee1293917063214f1dc4988140b` |
| `relation_created` | `ok` | 0 | | `848abbc1e09d8beb7a9627be65bf9f1c7f9483ca4352bd0b0dca70267be531d2` |
| `row_inserted` | `ok` | 1 | | `e8f57a01a09678b2ea7073e227c6bcd1d9782761c8fcf7e18ff2f7d4f2b05c08` |

## Storage and isolation

The engine stores catalog changes at `mutation-catalog:<session_id>`. A Redis transaction installs the new definition or tombstone and clears the old row overlay. Recreating a table therefore starts with zero rows, even when the immutable fixture has a table of the same name. A dropped table's logical count describes rows in that connection immediately before the drop. The proxy's result-row count describes rows sent in a result set. For example, returning the value 600 from a COUNT sends one row.

Row updates and deletes reuse `mutation:<session_id>:<table>` and the existing transaction snapshot. Ordinary catalog and lease keys sit outside the prefix used to promote verified principal state. This phase uses the existing per-execution replay authority. Separate executions of the same SQL remain distinguishable. Recovery after a lost owner can return an ambiguous outcome, consistent with the existing idempotency contract.

Disconnect uses the existing cleanup endpoint. The four-hour TTL covers abandoned overlays. Activity on an ordinary MySQL session renews its catalog, row overlays and transaction snapshot. Catalogs are capped at 64 distinct names, with a 256 KiB serialized mutation limit per ordinary table. The canonical launcher still exposes the visible name `brightcart_prod` and uses restricted `testdb` internally.

## Supported SQL and limits

- `SHOW TABLES`, `DESCRIBE`, `SHOW COLUMNS`, `SELECT COUNT(*)`, bounded `SELECT` projections, and supported `information_schema` tables and columns use the same session catalog. A dropped relation is absent from listings and returns `1146 / 42S02` on direct access.
- Single-table autocommit `CREATE TABLE` accepts up to 16 distinct `INT` / `INTEGER`, `VARCHAR(1–1024)`, or `TEXT` columns, including an optional inline integer primary key. `DROP TABLE` tombstones a baseline table or removes a session-created table and clears the previous row overlay in the same Redis transaction. Recreating either kind of table starts empty.
- `INSERT` accepts one tuple with an explicit column list, validates supported types and nullability, and returns `1062 / 23000` for a duplicate primary key. `UPDATE` and `DELETE` require a single equality predicate and apply all matching row changes in one overlay write. `UPDATE` accepts literal assignments and supported integer increments on non-key columns. A failed Redis write returns a SQL error.
- The SQL grammar rejects multi-table or transactional DDL, multi-tuple inserts, joins, and compound mutation predicates. Reads cap returned table rows at 100 per query. The `fake_` route retains its existing row-persistence semantics and excludes the ordinary connection catalog.

## How to interpret the demonstration

Use the three operator-validation connection IDs to distinguish the session that changed its view, the simultaneous witness, and the fresh connection after disconnect. SQL text establishes what was requested. A verified response establishes what the proxy wrote. The note's fictional contact is an indicator tied to the demo fixture. The evidence cannot establish an external backup, real data loss, data exfiltration, or a person's identity.

MITRE mapping, live learning, dynamic steering, intervention, generative AI and local LLM remain disabled future plans. None is required to execute or explain this demo. The previous preparation report's startup issue was historical. The current local runtime uses the previously configured credentials and retained volumes.
