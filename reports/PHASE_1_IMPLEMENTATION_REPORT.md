# Phase 1 implementation report · Brightcart Retail

**Source implemented and verified offline. Private CLI runtime remains `RUNTIME_UNVERIFIED`.** Work started on branch `deployment` at `d0a9bc690c77a1876102aa2a232435a79bf882e0` on 2026-12-03. The initial tracked source matched the audited commit. The pre-existing local files, implementation brief and audit report were preserved.

## Audit recheck and change map

The source still matched the audit before Phase 1. The Go proxies authenticate and route simple/text SQL using restricted physical database accounts. The Deception Engine owns the synthetic catalog and data. Ordinary connections receive independent session IDs. Reserved `fake_` credentials use the same principal registry, verifier, working Redis overlay and committed-state restoration as before. The proxies still emit outcomes to the same evidence pipeline.

| Existing owner | Phase 1 extension | Observable effect |
|---|---|---|
| Schema loader and deterministic generator | Select `brightcart_retail_v1` as active, with one immutable fixture generated from its manifest | Both protocols see seven Brightcart tables at depth 1 and identical starter values on fresh connections |
| Engine SELECT/COUNT, metadata and `MutationStore` | Apply the existing overlay by retail primary key, then filter and page. Derive column definitions from the retail manifest | Same rows and counts under catalog, equality and limited read probes. Ordinary overlay writes remain local and committed virtual-account changes can survive reconnect |
| Proxy MySQL result writer | Use neutral origins for generic synthetic column packets. Keep legacy origin for the dedicated trap writer | Brightcart metadata no longer identifies columns as belonging to `api_keys_backup` |
| Canonical configuration, launch manifest and query interceptors | Supply one consistent `world_id` and `world_version` from the active manifest | The engine trace and proxy outcome schema carry Brightcart world identity for new queries |
| Existing deterministic strategy registry | Use its approved default `D0` for these depth-1 retail reads, `D1` for catalog responses and existing `D6` for bounded row mutations | No new strategy or registry-lock revision. `backup_history` is a normal visible table with a fictional operational clue |

The internal and client-visible database name is still `testdb`, with `public` as the PostgreSQL schema. The MySQL hostname response is `brightcart-db-01`. The transport alias decision was to keep the existing contained startup and `USE` contract. Brightcart uses the same immutable starter data for ordinary and reserved accounts. Existing reserved-account records, prior HR state and evidence were left in place. HR-specific relations are outside the active SQL catalog.

## Files changed

| Path | Exact change |
|---|---|
| `deception_engine/schemas/brightcart_retail.yaml` | New world manifest with identity, seed, anchor, schema order, primary/foreign column metadata, widths, types and counts |
| `deception_engine/retail_fixture.py` | New deterministic fixture builder using local `Random`, UTC timestamp conversion and exact decimal money. Returns read-only rows |
| `deception_engine/base_world.py` | Exposes Brightcart as the active world for persona and trace identity, and retains HR-specific generator constants |
| `deception_engine/schema_loader.py` | Defaults to the active manifest, allows explicit historical schema selection in test code and exposes declared `VARCHAR` widths through MySQL `DESCRIBE` |
| `deception_engine/generator.py` | Loads the shared fixture during generator construction and exposes it through `retail_rows` |
| `deception_engine/api.py` | Reuses the managed decision, exposure, column, SELECT and COUNT paths. Supports bounded retail integer equality with paging, including PK/FK lookups. Uses the existing session view and correct per-protocol schema names for `information_schema` |
| `deception_engine/mutation_store.py` | Supports existing overlay records against named retail primary keys, with the historical `id` default and Redis cleanup, TTL and transaction format retained |
| `mysqlproxy/internal/protocol/handler.go` | Distinguishes generic synthetic ColumnDefinition41 metadata from the dedicated historical trap response |
| `mysqlproxy/internal/interceptor/interceptor.go`, `pgproxy/internal/interceptor/interceptor.go` | Populate world version from the canonical configured value and retain the old HR version fallback |
| `scripts/configuration.py`, `scripts/deployment_manifest.py`, `scripts/audit_base_world.py` | Resolve the active retail manifest for the proxy/world labels, engine hostname, deployment provenance and inventory |
| `scripts/verify_azure_private_deployment.py` | Compares recorded provenance with the active manifest. The older exercise harness remains HR-specific |
| `deception_engine/test_brightcart_retail.py` | Verifies catalog, all generated-row relationships, pinned data checksum, types, both decision paths, count paging and isolation |
| `deception_engine/test_base_world_realism.py`, `deception_engine/test_hr_world_freeze.py`, `deception_engine/test_phase_b_invariants.py`, `deception_engine/test_realism_protocol_corrective.py`, `deception_engine/test_stateful_crud.py` | Explicitly select the historical HR fixture for legacy assertions |
| `deception_engine/test_principal_registry.py` | Keeps existing HR persistence tests scoped to HR and checks committed Brightcart row state on reserved-account reconnect |
| `mysqlproxy/internal/protocol/deception_corrective_test.go` | Checks generic wire metadata and exact decimal text in the MySQL result writer |
| `mysqlproxy/internal/interceptor/query_outcome_test.go`, `pgproxy/internal/interceptor/query_outcome_test.go`, `scripts/test_configuration.py` | Verify matching configured world provenance in both protocol events and the canonical model |
| `PHASE_1_IMPLEMENTATION_REPORT.md` | This implementation and verification report |

## Generated data and verification

Brightcart has **8,915 rows**. The seed is `20261130`, the fixture revision is `1`, and the fixed anchor is `2026-11-30 12:00:00 IST` (`06:30:00 UTC`). SQL timestamp fields use UTC values without a timezone suffix. Money is INR, calculated with `Decimal` and encoded as exact two-place text for the existing numeric wire serializers. There are no real contact numbers, payment secrets, credentials or backup URIs. Customer emails and backup hosts use `example.invalid`, and phone strings are explicitly non-dialable.

| Table | Target | Measured | Verification |
|---|---:|---:|---|
| `customers` | 600 | 600 | Sequential keys, unique fictional email, curated city/state/postal combinations and signup before purchase |
| `products` | 120 | 120 | Curated names and variant pricing across six categories, stable SKU and varied stock |
| `orders` | 1,800 | 1,800 | 250 placed, 200 cancelled, 250 paid, 400 shipped, 600 delivered, 100 refunded |
| `order_items` | 3,900 | 3,900 | Every order has items, every item references valid order and product, quantity × purchase price equals line total |
| `payments` | 1,350 | 1,350 | One captured or refunded payment for each required status, matching the exact order amount |
| `shipments` | 1,100 | 1,100 | One shipment for each shipped, delivered or refunded order, with verified ordering and null pending delivery |
| `backup_history` | 45 | 45 | Daily records, 43 successful and 2 failed, latest successful |

The test checks every order’s subtotal against its item sum and total against subtotal minus discount plus shipping and tax. It checks all referenced IDs, row shapes, decimal scales and dates against the anchor. Two separate Python processes produced the same SHA-256 over sorted, compact UTF-8 JSON of all 8,915 base rows (`1,363,662` bytes). The checksum regression test pins that exact revision.

```text
f1e68c1cc258d1a7f44bd84ebb0220e9de91fe572a20ececdf4c77cae827e9fd
```

### Fixture preview

These generated records are linked across customers, orders and payments. Timestamps below are UTC.

| Customer ID | Fictional customer | City, state | Email | Joined |
|---:|---|---|---|---|
| 101 | Rohan Patel | Pune, Maharashtra | `customer0101@example.invalid` | 2025-04-30 20:30:00 |
| 496 | Nikhil Patel | Mysuru, Karnataka | `customer0496@example.invalid` | 2025-01-22 12:30:00 |
| 573 | Ira Rao | Kochi, Kerala | `customer0573@example.invalid` | 2024-10-12 14:30:00 |

| Order ID | Customer ID | Placed | Status | Subtotal | Discount | Shipping | Tax | Total |
|---:|---:|---|---|---:|---:|---:|---:|---:|
| 2 | 101 | 2025-06-01 12:49:47 | delivered | 1958.00 | 0.00 | 79.00 | 352.44 | 2389.44 |
| 3 | 496 | 2025-06-01 21:13:59 | delivered | 2876.15 | 143.81 | 0.00 | 491.82 | 3224.16 |
| 4 | 573 | 2025-06-02 04:07:56 | delivered | 5195.00 | 519.50 | 0.00 | 841.59 | 5517.09 |

| Payment ID | Order ID | Method | Amount | Status | Paid |
|---:|---:|---|---:|---|---|
| 1 | 2 | card | 2389.44 | captured | 2025-06-01 13:16:47 |
| 2 | 3 | card | 3224.16 | captured | 2025-06-01 21:14:59 |
| 3 | 4 | wallet | 5517.09 | captured | 2025-06-02 04:27:56 |

| Backup ID | Type | Status | Started | Finished | Fictional destination |
|---:|---|---|---|---|---|
| 43 | incremental | success | 2026-11-27 02:30:00 | 2026-11-27 03:01:00 | `backup://archive.example.invalid/brightcart/daily-0043` |
| 44 | incremental | success | 2026-11-28 02:30:00 | 2026-11-28 02:43:00 | `backup://archive.example.invalid/brightcart/daily-0044` |
| 45 | full | success | 2026-11-29 02:30:00 | 2026-11-29 03:03:00 | `backup://archive.example.invalid/brightcart/daily-0045` |

## SQL responses observed offline

**`CODE_VERIFIED`** · These are actual results from calls to the existing engine `/decide` implementation with in-memory test session state. The same result, column types and active world label were reproduced for two session IDs per protocol. The Go package tests cover protocol serialization and native policy separately. These examples are not CLI transcripts.

| Dialect and statement | Observed engine result |
|---|---|
| MySQL `SHOW DATABASES` | One row, `testdb` |
| MySQL `SHOW TABLES` | `customers`, `products`, `orders`, `order_items`, `payments`, `shipments`, `backup_history`, in that order |
| MySQL `DESCRIBE customers` | Ten columns. `customer_id int NO PRI`, `first_name varchar(60)`, `last_name varchar(60)`, `email varchar(160)`, nullable `phone varchar(24)`, `city varchar(60)`, `state varchar(60)`, `postal_code varchar(12)`, `joined_at datetime`, `status varchar(16)` |
| MySQL `SELECT COUNT(*) FROM customers` | One `bigint` result row with value `600` |
| MySQL `SELECT customer_id, first_name, last_name, email FROM customers LIMIT 8` | Eight rows with IDs 1–8. First row `1, Tara, Bose, customer0001@example.invalid` |
| MySQL `SELECT order_id, customer_id, total_amount, status FROM orders LIMIT 8` | Eight rows. Row 2 is `2, 101, 2389.44, delivered` |
| MySQL `SELECT payment_id, order_id, amount, status FROM payments LIMIT 8` | Eight rows. First is `1, 2, 2389.44, captured` |
| MySQL `SELECT backup_id, job_type, status, started_at FROM backup_history LIMIT 3` | IDs 1–3, beginning `1, incremental, success, 2026-10-16 02:30:00` |
| MySQL `SELECT @@hostname` | `brightcart-db-01` |
| PostgreSQL `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'` | Same seven retail tables |
| PostgreSQL `SELECT COUNT(*) FROM customers` | One `bigint` result row, `count = 600` |
| PostgreSQL `SELECT order_id, customer_id, total_amount, status FROM orders WHERE order_id = 2` | `2, 101, 2389.44, delivered` |
| PostgreSQL `SELECT order_id, product_id, quantity, unit_price, line_total FROM order_items WHERE order_id = 2` | `2, 87, 2, 979.00, 1958.00` |
| PostgreSQL `SELECT payment_id, order_id, amount, status FROM payments WHERE order_id = 2` | `1, 2, 2389.44, captured` |
| PostgreSQL `SELECT shipment_id, status, delivered_at FROM shipments WHERE order_id = 2` | `1, delivered, 2025-06-06 01:49:47` |

## Automated checks

| Check | Result |
|---|---|
| Deception Engine suite with the pinned dependencies and `shared` import path | 262 passed and 59 subtests passed. Covers Brightcart, ordinary isolation, a committed Brightcart update on reserved-account reconnect, and the retained HR, principal, strategy and transaction tests. Legacy outbox tests reported the unavailable local Redis endpoint during the run. |
| MySQL and PostgreSQL proxy suites, `go test -count=1 -timeout 45s ./...` in each module | Both passed. The new MySQL packet test first reproduced the stale HR table origin, then passed after the writer change. It also checks the exact decimal text on a local test socket. Both query interceptors passed the configured world-version assertion. |
| Evidence Store suite | 80 passed. Fixtures cover the existing evidence contracts. No live Kafka/Redis delivery claim. |
| Configuration, Azure preparation and runtime-hardening suites | 45 passed and one failed. `test_every_enabled_service_bounded_socket_free_and_reviewed_networks` assumes all host publications start with loopback. Running the unmodified `HEAD` launcher model against the same test reproduced the failure because only the ordinary proxy ports use wildcard IPv4. Phase 1 did not change publication or firewall code. |
| `scripts/audit_base_world.py` and canonical config rendering with test-process inputs | Reported `brightcart_retail_v1`, all seven tables at depth 1, and the original 23-service model with all six future options disabled. No deployment was run. |

## Private runtime status and limits

**`RUNTIME_UNVERIFIED`** · Both CLI executables are installed, but Docker Desktop’s Linux engine pipe was unavailable, and the host listen inventory showed no listeners on the operator ports 13306 and 15432. The real canonical `config-status` also rejected the locally resolved `DECEPTIVE_PRINCIPAL_HMAC_SECRET` format. It expects base64 for at least 32 bytes. No configured secret value was printed or changed. The canonical renderer was verified with process-only test inputs and reported 23 configured services. Its default ordinary SQL publications are wildcard IPv4 on this branch, so the current environment did not qualify for a private stack launch.

Once an approved private instance is confirmed running with the correct existing secrets and expected bindings, use a separate CLI invocation per statement and rerun the same sample query in a second invocation. Passwords should be entered at the prompts.

```powershell
mysql --protocol=TCP --host=127.0.0.1 --port=13306 --user=proxyuser --password --ssl-mode=DISABLED --batch --raw --skip-auto-rehash --database=testdb --execute='SHOW DATABASES'
mysql --protocol=TCP --host=127.0.0.1 --port=13306 --user=proxyuser --password --ssl-mode=DISABLED --batch --raw --skip-auto-rehash --database=testdb --execute='SHOW TABLES'
mysql --protocol=TCP --host=127.0.0.1 --port=13306 --user=proxyuser --password --ssl-mode=DISABLED --batch --raw --skip-auto-rehash --database=testdb --execute='DESCRIBE customers'
mysql --protocol=TCP --host=127.0.0.1 --port=13306 --user=proxyuser --password --ssl-mode=DISABLED --batch --raw --skip-auto-rehash --database=testdb --execute='SELECT COUNT(*) FROM customers'
mysql --protocol=TCP --host=127.0.0.1 --port=13306 --user=proxyuser --password --ssl-mode=DISABLED --batch --raw --skip-auto-rehash --database=testdb --execute='SELECT customer_id, first_name, last_name, email FROM customers LIMIT 8'
psql -X -W --dbname='host=127.0.0.1 port=15432 user=postgres dbname=testdb sslmode=disable gssencmode=disable' -v ON_ERROR_STOP=1 -c "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
psql -X -W --dbname='host=127.0.0.1 port=15432 user=postgres dbname=testdb sslmode=disable gssencmode=disable' -v ON_ERROR_STOP=1 -c 'SELECT order_id, customer_id, total_amount, status FROM orders WHERE order_id = 2'
```

- Brightcart supports bounded projection, one integer equality, `LIMIT`/`OFFSET`, and `COUNT(*)`. Broad joins, sorting, general SQL metadata and foreign-key enforcement are outside this reader. PostgreSQL uses the existing bounded catalog and column type labels, with limited wire typmods. MySQL `DESCRIBE` reports the declared widths and precision. Generic wire column metadata has no physical table origin.
- Historical HR-specific live validation scripts such as `validate_backend_containment.py`, `validate_resource_smoke.py` and `validate_query_idempotency_restart.py` still expect HR relations. The older Azure exercise references those checks. They need Brightcart-specific assertions before use as live Phase 1 acceptance. The private read-only CLI checks above use the new catalog.
- Existing generated row DML remains bounded. Retail `UPDATE` keeps primary keys and fixture money columns stable. `INSERT` uses the existing synthetic-row behavior, while `SELECT`/`COUNT` see the scoped overlay. The fixture’s FK and money checks apply to the immutable starter data.
- Native allowlists, credentials, firewall bindings, physical databases, effective feature flags and Evidence Store code were preserved. The six future features remain disabled, and scaling remains enabled by the existing default. No public deployment, volume deletion, credential rotation, staging, commit or push took place.
- The table lifecycle, ransom note, PostgreSQL host simulation and new dashboards remain outside Phase 1. The demo requires its approved private CLI acceptance run before it is ready for presentation.
