# Phase 1 database identity correction

## Why Phase 1 retained `testdb`

Phase 1 replaced the synthetic HR data with Brightcart Retail while preserving the initialized database, backend authentication and restricted grants. At the time, the proxies also used `testdb` for frontend database selection, and the Deception Engine advertised it in the synthetic catalog. Those references coupled the client identity to a physical database name that the managed queries did not need to expose.

## Frontend, backend and world mapping

| Purpose | Value | Source |
| --- | --- | --- |
| Client-visible database | `brightcart_prod` | `settings.database_name` in `deception_engine/schemas/brightcart_retail.yaml` |
| Restricted physical database | `testdb` on both backends | Root Compose database initialization, restricted backend startup in both proxies, and `scripts/backend_containment.py` grants |
| Synthetic schema and evidence world | Schema key `brightcart_retail`, world ID `brightcart_retail_v1`, version `1` | Active world manifest |
| Client-visible PostgreSQL schema | `public` | Existing PostgreSQL metadata and routing contract |

The canonical renderer validates the manifest name as a lowercase SQL identifier of up to 63 characters and passes it to both proxies as `DECEPTION_DATABASE`. The engine reads it from the selected schema manifest through `SchemaLoader.database_name()`. A client database field cannot choose another world. The same name applies on ordinary and private operator-validation listeners. A configuration test substitutes `fictional_office` and verifies that both proxies receive the new name while the world ID and physical database remain stable. The engine test uses the same alternate name for identity, catalog and qualified reads.

The proxies validate client database selection independently from the restricted backend login. They still construct a new backend startup for `honeypot_mysql_runtime` or `honeypot_pg_runtime` against physical `testdb`. MySQL `USE` and `COM_INIT_DB` complete at the proxy. Existing authentication proofs, grants, SQL fallback allowlists, Evidence Store schemas and deployment exposure policy retain their previous behavior. Returning `fake_` principals use the visible database on the frontend. Existing HMAC-derived principal IDs and stored relation commitments retain their keys, including the private historical `testdb.` commitment prefix. This prefix stays in the internal acknowledgement path.

## Supported client behavior

| Protocol | Operation | Offline result |
| --- | --- | --- |
| MySQL | Login with database `brightcart_prod`, or omit the database on an ordinary login | Frontend session selects `brightcart_prod`. The restricted backend starts with `testdb`. |
| MySQL | `USE brightcart_prod`, including backticks, or protocol `COM_INIT_DB` | OK for the visible database. Old physical name and compound `USE` rejected with 1049 / `42000`. Failed selection keeps the active database. |
| MySQL | `SHOW DATABASES` and `SELECT DATABASE()` | One `Database` row named `brightcart_prod`. `DATABASE()` returns `brightcart_prod`. |
| MySQL | `SHOW TABLES`, including `SHOW TABLES FROM brightcart_prod` | Seven table names under `Tables_in_brightcart_prod`. |
| MySQL | `SELECT customer_id FROM brightcart_prod.customers LIMIT 1` | `customer_id = 1`. Backtick-quoted database and table identifiers also work. Managed base-column packets identify `brightcart_prod` as the schema and carry the schema-defined table name. |
| MySQL | `DESCRIBE brightcart_prod.customers`, `SHOW COLUMNS FROM customers FROM brightcart_prod`, and supported `information_schema` queries | YAML-backed column definitions. Catalog table and schema fields surface the visible name. |
| MySQL | `SELECT * FROM brightcart_prod.missing_table` or `SELECT * FROM testdb.customers` | Unknown qualified relation returns 1146 / `42S02` with `brightcart_prod.missing_table`. Explicit physical scope returns generic 1049 / `42000`. |
| PostgreSQL | Startup `dbname=brightcart_prod` | Frontend SCRAM succeeds with the visible database. Backend SCRAM starts independently with `testdb`. Startup using the physical name fails with the existing generic authentication error. |
| PostgreSQL | `SELECT current_database()`, `SELECT pg_catalog.current_database()`, and supported `pg_database` projections | `brightcart_prod`. A filter for the old name returns zero rows. |
| PostgreSQL | `information_schema.tables`, `information_schema.columns`, `information_schema.schemata` and `SELECT customer_id FROM public.customers LIMIT 1` | Catalog `brightcart_prod`, schema `public`, and `customer_id = 1`. An unsupported schema scope gets `3F000` without echoing the physical database. |

The immutable data remains 8,915 rows. Fixture tests verify the seven table counts and relationships, exact monetary reconciliation and deterministic results across fresh sessions. The counts are `customers` 600, `products` 120, `orders` 1,800, `order_items` 3,900, `payments` 1,350, `shipments` 1,100 and `backup_history` 45.

## Files changed

| File | Change |
| --- | --- |
| `deception_engine/schemas/brightcart_retail.yaml` | Set the visible name in the active world manifest. |
| `deception_engine/base_world.py`, `deception_engine/retail_fixture.py` | Give the retail fixture its world-specific manifest reference, separate from the active-world selection. |
| `deception_engine/schema_loader.py`, `deception_engine/persona.py` | Read database identity from the manifest. |
| `deception_engine/api.py`, `deception_engine/models.py` | Apply the canonical name to SQL responses, validate explicit scopes, and carry the validated base table into MySQL column metadata. |
| `deception_engine/principal_registry.py`, `deception_engine/principal_runtime.py` | Check simulated MySQL grant scope against the visible name and keep the existing private commitment namespace. |
| `scripts/configuration.py`, `docker-compose.yml`, `deception_engine/docker-compose.yml` | Render the proxy identities from the same manifest and remove the stale engine database environment entries. |
| `mysqlproxy/internal/protocol/backend_auth.go`, `mysqlproxy/internal/protocol/handler.go`, `mysqlproxy/internal/protocol/principal_auth.go` | Separate the frontend selection and physical handshake, handle local selection, and encode the visible database and source table in base-column packets. |
| `pgproxy/internal/protocol/backend_auth.go`, `pgproxy/internal/protocol/principal_auth.go` | Validate frontend startup against the visible name while keeping the independently constructed restricted backend startup. |
| `deception_engine/test_brightcart_retail.py`, `deception_engine/test_principal_registry.py`, `scripts/test_configuration.py` | Cover canonical identity, a renamed alias, SQL qualification and reconnect behavior. |
| `mysqlproxy/internal/protocol/backend_auth_test.go`, `mysqlproxy/internal/protocol/lifecycle_test.go`, `mysqlproxy/internal/protocol/principal_lifecycle_test.go`, `mysqlproxy/internal/protocol/deception_corrective_test.go` | Exercise both login modes, local selection and denial, backend isolation and MySQL column-origin packets. |
| `pgproxy/internal/protocol/backend_auth_test.go`, `pgproxy/internal/protocol/principal_lifecycle_test.go` | Exercise serialized startup, SCRAM identity separation, physical-name rejection and virtual principal login. |
| `scripts/validate_query_trace_runtime.py`, `RUN_LOCAL.md` | Supply the current alias to the private trace verification driver and document the connection name. |
| `reports/PHASE_1_DATABASE_IDENTITY_CORRECTION.md` | Record the correction and verification. |

## Offline verification

The tests use the repository's local Python dependencies and Go protocol fixtures. SQL catalog assertions executed the real Deception Engine with in-memory state. Go tests used in-process mock backends and socket fixtures to inspect actual frontend and backend protocol frames.

| Check | Command | Result |
| --- | --- | --- |
| Deception Engine | `py -3.11 -B -m pytest -q -p no:cacheprovider -o faulthandler_timeout=30 deception_engine` | 265 passed and 59 subtests passed in 201.77 seconds in the final run. Tests exercised fixture determinism, session isolation, principal reconnect, safety and trace behavior. The offline suite logged an unavailable trace outbox when a legacy test tried its default Redis connection. |
| MySQL and PostgreSQL proxies | `go test -count=1 -timeout 45s ./...` in each proxy module | Both full suites passed. |
| Evidence Store | `py -3.11 -B -m pytest -q -p no:cacheprovider --tb=short evidence_store` | 80 passed. |
| Canonical configuration, runtime and Azure preparation | `py -3.11 -B -m pytest -q -p no:cacheprovider --tb=short --basetemp .runtime/phase1-identity-config-tests scripts/test_configuration.py scripts/test_runtime_hardening.py scripts/test_azure_preparation.py scripts/test_runtime_logging.py` | 56 passed. The resolved model retains Phase 1.5 exposure behavior and the existing disabled future flags. |
| World manifest | `py -3.11 -B scripts/audit_base_world.py` | Reported `brightcart_retail_v1`, `brightcart_prod`, `public` and all seven expected table counts. |
| Updated trace harness and working tree | Parse the harness and embedded Python driver with `ast.parse`, and run `git -c core.safecrlf=false diff --check`. | Both passed. The trace harness was inspected offline. |

## Future Database Extensibility Audit

| Area | Already schema-driven | Remaining coupling |
| --- | --- | --- |
| Identity and world selection | `settings.database_name` flows through `scripts/configuration.py` and `SchemaLoader`. Protocol result writers consume metadata from the engine. Evidence already carries separate world ID and version fields. | `scripts/configuration.active_world()` and `deception_engine/base_world.py` both point to `brightcart_retail.yaml` as the single active manifest. `SchemaLoader.schema_for_database()` returns that configured schema regardless of client input. Selecting a different world would require changing both selectors together or, with approval, introducing one shared selector. |
| Tables, columns and primary keys | `SchemaLoader.get_table`, `get_tables_at_depth`, metadata helpers and result types use the YAML. Retail tables declare `pk_int` columns and `fk` references with explicit target column names. The retail overlay gets its key from the declared `pk_int`. The qualified relation parser reads identifiers without a built-in retail table list. | The existing bounded parser supports specific query shapes. `_mutation_key` and the historical read path still fall back to `id` outside retail. The current mutation overlay expects a single integer key. Other key shapes and generic constraint enforcement would require separate work. |
| Fixture generation | The retail fixture's seed, anchor, counts and email domain come from its own manifest. Generic catalog code uses table and column definitions. | `retail_fixture.py` explicitly builds `customers`, `products`, `orders`, `order_items`, `payments`, `shipments` and `backup_history` with retail column names, hardcoded status distributions, catalogs, addresses, FK allocation and pricing logic. `DataGenerator.retail_rows()` and `api.py`'s `RETAIL_SCHEMA` branches select the specialized snapshot, integer filters, pagination and mutation rules. `_historical_rows` contains HR-specific `employees`, `departments`, `payroll`, `salary_executives` and `employees.id` assumptions. A new world can reuse the catalog and protocols but needs a suitable data provider and deliberate key handling. |
| Exposure and returning principals | The strategy registry and YAML exposure depths govern visible tables. Principal authentication and saved overlays reuse their existing private API and storage. | `deception_engine/strategies/registry.yaml` and proxy trap recognizers still carry legacy asset names. `principal_runtime.observation_candidates()` accepts a bounded read shape with an optional `WHERE id = ...`. Existing commitment subjects retain the `testdb.` prefix. Cross-world persistence or richer observation keys would need an explicit compatibility decision. |
| Session-local table changes | A later implementation can resolve a target with the existing qualifier rules and `SchemaLoader.get_table`, then reuse the session namespace and metadata entry points. Those paths derive the Brightcart table names from the schema. | A session-effective relation catalog would need to represent dropped and newly defined objects and be consulted consistently for enumeration, metadata, reads and mutations. Its identifiers, columns and keys should come from the applicable schema or session definition. The current static loader and row overlay do not represent session-local table existence. |

The current retail fixture directly populates `customer_id`, `product_id`, `order_id`, `item_id`, `payment_id`, `shipment_id` and `backup_id`. Its relationships use `customers.customer_id`, `orders.order_id` and `products.product_id`, and its status, money and timestamp rules depend on retail column names such as `placed_at`, `line_total`, `paid_at`, `delivered_at` and `storage_hint`. These constants live in the retail fixture and its schema. Generic database identity and query qualification do not depend on them.

## Remaining limitations and approval boundaries

- These results cover supported SQL shapes and protocol paths. Full client compatibility, live server login and a private proxy-to-Evidence Store run still require a separately authorized runtime check. The canonical launcher still requires a valid stable HMAC secret, and this correction did not exercise the local configuration blocker documented in Phase 1.5.
- Standalone proxy entry points without canonical configuration retain the legacy default. Use the canonical launcher to apply this alias. The older HR-specific containment and resource smoke scripts still contain HR table probes, and some historical operator scripts still select `testdb` through the proxy. The Azure private validation gate still references the HR containment check. The private query trace driver now takes the active alias, while the historical HR checks require a separately reviewed update before reuse with Brightcart.
- MITRE, live learning, dynamic steering, intervention, generative AI and local LLM remain disabled future plans. They are unavailable in the current configuration and are outside this demo correction. Phase 2 and multi-world switching remain outside scope.

All work was offline. Docker Compose, database contents, credentials, volumes, evidence, firewall rules and deployment were untouched.
