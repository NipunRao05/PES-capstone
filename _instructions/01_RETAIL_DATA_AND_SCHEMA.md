# Phase 1 — Replace the Active Test Data with a Believable Retail Database

**Assignment:** The working agent implementing this phase must read `00_START_HERE_ARCHITECTURE_AND_RULES.md` and the repository audit first. Implement **data and schema only**, plus the minimum existing-reader integration required to show correct results through `mysql` and `psql`. Do not implement the ransom `DROP` or PostgreSQL command simulator in this phase.

## 1. Decision and rationale

Use **Brightcart Retail**, a clearly fictional Indian online retailer. Its operational data tells a coherent story: customers purchase physical products, orders contain items, captured payments reconcile to orders, shipments correspond to fulfilled orders, and an operations table tracks fictitious backups. This supplies sensible targets for a database extortion bot without inventing a cross-database credential pivot.

Research-grounded pattern: standard e-commerce models separate customers, products, orders, order items, payments and shipments. See https://entitymodel.com/docs/examples/ecommerce/ and https://schema-studio.net/en/ecommerce-erd/. We are **not** importing customer data from the web: generate synthetic fixtures deterministically.

The current repository has only the active HR v1 generated world; the audit found HR-specific references in `generator.py`, `api.py`, active manifest/version, strategy registry and both interceptors. **Do not just rename `hr.yaml`**. Activate the retail data across the current base-world machinery as a coherent versioned demo world. Preserve existing historical HR fixtures and tests as inactive reference artifacts.

### Naming

- Decoy company/persona: `Brightcart Retail` (may be renamed later without schema redesign).
- World/fixture identifier: `brightcart_retail_v1` (or match current schema-loader ID style; document exact result).
- **Current internal/transport DB name remains `testdb` unless the agent verifies a safe virtual alias.** `testdb` is currently required by both protocol startup/authorization paths. Do not rename physical backends or stored volumes to improve cosmetics. A public-looking alias such as `brightcart_prod` is desirable, **but is a separate scoped implementation choice**: only add it after verifying `SHOW DATABASES`, MySQL `USE`/`COM_INIT_DB`, PostgreSQL startup dbname, identity/metadata and backend containment can all agree. Report whether achieved; don't block Phase 1 on it.
- Currency: **INR**; no real Indian customers, addresses, phone numbers, government identifiers, PANs or card data.
- Dates: fixed anchor `2026-11-30T12:00:00+05:30` for generation; stored DB timestamps follow the existing system's timezone conventions consistently. One seed + one anchor + one fixture revision must reproduce identical rows after process restarts.

## 2. Exact initial dataset contract

The desired fixture is reasonably sized but still manageable for a bounded emulator. Counts are targets; if the existing generator cannot produce them safely, preserve relationships and report the measured counts before narrowing. **Do not replace them with a 12-customer toy dataset without explaining the limitation.**

| Table | Target rows | Why it exists | Important fields |
|---|---:|---|---|
| `customers` | 600 | Appears sensitive and valuable to an extortion bot | customer_id, name, fake email/phone, city/state, signup/status |
| `products` | 120 | Realistic commerce catalog and inventory | product_id, sku, name/category, unit_price, available_stock |
| `orders` | 1,800 | Core business transaction history | order_id, customer_id, order_ts, order status, amounts |
| `order_items` | 3,900 | Proves relational integrity and monetary totals | item_id, order_id, product_id, qty, unit_price, line_total |
| `payments` | 1,350 | Fictitious payment records with no real card secrets | payment_id, order_id, amount, method, status, reference |
| `shipments` | 1,100 | Fulfillment history related to orders | shipment_id, order_id, carrier, status, timestamps |
| `backup_history` | 45 | Operational lure relevant to extortion | backup_id, job_type, status, timestamps, storage_hint |

`RECOVER_YOUR_DATA` is **not** in the base fixture. The simulated attacker will create it during Phase 2.

### Canonical logical schema

These SQL declarations are the **metadata/data-contract specification**, not an instruction to execute `CREATE TABLE` against the physical backend. Match current engine-supported column typing, stable field order and protocol serialization.

```sql
CREATE TABLE customers (
    customer_id      INT PRIMARY KEY,
    first_name       VARCHAR(60) NOT NULL,
    last_name        VARCHAR(60) NOT NULL,
    email            VARCHAR(160) NOT NULL,
    phone            VARCHAR(24),
    city             VARCHAR(60) NOT NULL,
    state            VARCHAR(60) NOT NULL,
    postal_code      VARCHAR(12) NOT NULL,
    joined_at        DATETIME NOT NULL,
    status           VARCHAR(16) NOT NULL
);

CREATE TABLE products (
    product_id       INT PRIMARY KEY,
    sku              VARCHAR(20) NOT NULL,
    product_name     VARCHAR(120) NOT NULL,
    category         VARCHAR(50) NOT NULL,
    unit_price       DECIMAL(12,2) NOT NULL,
    stock_qty        INT NOT NULL,
    is_active        BOOLEAN NOT NULL
);

CREATE TABLE orders (
    order_id         INT PRIMARY KEY,
    customer_id      INT NOT NULL,
    placed_at        DATETIME NOT NULL,
    status           VARCHAR(20) NOT NULL,
    subtotal         DECIMAL(12,2) NOT NULL,
    discount_amount  DECIMAL(12,2) NOT NULL,
    shipping_fee     DECIMAL(12,2) NOT NULL,
    tax_amount       DECIMAL(12,2) NOT NULL,
    total_amount     DECIMAL(12,2) NOT NULL
);

CREATE TABLE order_items (
    item_id          INT PRIMARY KEY,
    order_id         INT NOT NULL,
    product_id       INT NOT NULL,
    quantity         INT NOT NULL,
    unit_price       DECIMAL(12,2) NOT NULL,
    line_total       DECIMAL(12,2) NOT NULL
);

CREATE TABLE payments (
    payment_id       INT PRIMARY KEY,
    order_id         INT NOT NULL,
    method           VARCHAR(20) NOT NULL,
    amount           DECIMAL(12,2) NOT NULL,
    status           VARCHAR(20) NOT NULL,
    reference        VARCHAR(40) NOT NULL,
    paid_at          DATETIME NOT NULL
);

CREATE TABLE shipments (
    shipment_id      INT PRIMARY KEY,
    order_id         INT NOT NULL,
    carrier          VARCHAR(35) NOT NULL,
    tracking_ref     VARCHAR(40) NOT NULL,
    status           VARCHAR(20) NOT NULL,
    shipped_at       DATETIME NOT NULL,
    delivered_at     DATETIME NULL
);

CREATE TABLE backup_history (
    backup_id        INT PRIMARY KEY,
    job_type         VARCHAR(20) NOT NULL,
    status           VARCHAR(20) NOT NULL,
    started_at       DATETIME NOT NULL,
    finished_at      DATETIME NULL,
    storage_hint     VARCHAR(120) NOT NULL
);
```

Relational references are **semantic fixture constraints**, even if the existing fake SQL engine does not enforce real foreign-key constraints:

```
orders.customer_id        -> customers.customer_id
order_items.order_id      -> orders.order_id
order_items.product_id    -> products.product_id
payments.order_id         -> orders.order_id
shipments.order_id        -> orders.order_id
```

Do not promise the client that `SHOW CREATE TABLE` or foreign-key enforcement works unless actual client support is implemented and verified. The schema contract must drive the supported `SHOW TABLES`, `DESCRIBE` and read metadata.

## 3. Generation rules: make the data feel real, not random

1. Customers: unique synthetic email `customer####@example.invalid`, fake non-dialable phone string, consistent curated Indian city/state/postal-code triples; some repeat buyers; `joined_at` must precede every order they place. Avoid any genuine private contact details.
2. Products: 120 plausible product titles chosen from curated categories (home, kitchen, office, computer accessories, personal care, travel). No product names like `Product_009` in the client-visible rows. INR price bands appropriate to category; `stock_qty` nonnegative and not all identical.
3. Orders: distribute across the 18 months before the fixed anchor. Repeat orders per customer; vary weekdays and totals. Exactly 1,800 with illustrative status counts: **250 placed, 200 cancelled, 250 paid, 400 shipped, 600 delivered, 100 refunded**. `placed_at >= customer.joined_at`.
4. Order items: each order has at least one item; target ~3,900 rows. Price is a fixed *purchase-time* price, not necessarily equal to the current product catalog price. All quantities positive; `line_total = quantity × unit_price` to two decimals.
5. Order totals: `subtotal = sum(order_items.line_total)`; `total_amount = subtotal - discount_amount + shipping_fee + tax_amount`. Discounts never exceed subtotal. Values in `DECIMAL`, never binary float for money. Revenue numbers must agree when selected from the same order.
6. Payments: exactly one final payment for each paid/shipped/delivered/refunded order = **1,350** in the stated distribution. Payment `amount = orders.total_amount`. For refunded order, method stays fictional and payment status `refunded`; for others `captured`. `paid_at >= placed_at`. No card PAN, CVV, real banking details or tokenized secrets.
7. Shipments: one for each shipped/delivered/refunded order = **1,100**. `shipped_at >= placed_at`; delivered/refunded orders have `delivered_at >= shipped_at`, shipped orders have null delivered timestamp. Fictitious tracking identifiers; no real shipping accounts.
8. Backup history: 45 daily synthetic records preceding the anchor; mostly successful, with 2 or 3 historical failures. Fake URI e.g. `backup://archive.example.invalid/brightcart/daily-0045`. At least the latest one should be a plausible successful snapshot. This table is a *narrative clue*, not evidence that real backups exist.
9. Use a **fixed seed**, stable IDs, predictable selected sample rows, and data-revision checksums. Data for ordinary demo sessions must **not vary with session ID**. All clients of the same protocol see the same initial rows before mutations.
10. Provide a small human-readable fixture preview (3 customers, 3 orders, 3 payments, last 3 backups) with IDs and timestamps, included in the Phase 1 report. It should look like business data, not fake placeholders everywhere except reserved contacts.

## 4. The exact integration surfaces to inspect and extend

Repository audit points to:

- `deception_engine/schemas/hr.yaml`, `base_world.py`, `schema_loader.py`: activate a versioned retail manifest; retain HR historical manifest.
- `deception_engine/generator.py`: currently HR employee/dept and generic ID behavior. Ensure **retail record identities and foreign-key relationships are read from the same coherent rows**, not independently generated per table/query/session.
- `deception_engine/api.py`: managed read/count paths; catalog, `DESCRIBE`, `SHOW TABLES`, generated inserts, and exposure/strategy gates. New retail tables must be visible and readable through those existing handlers.
- `deception_engine/strategies/registry.yaml` and `strategy_registry.py`: align allowed assets and exposure depth with the new active tables. Don't accidentally leave all retail tables invisible behind HR-only depth gating.
- `scripts/configuration.py`, `scripts/deployment_manifest.py`, `scripts/audit_base_world.py`, both proxy interceptors' world-version metadata: avoid a YAML-only world swap while outgoing events still say HR v1.
- Existing frozen HR tests: preserve and scope old historical expectations; don't rewrite history or alter `fake_` principal behavior.

### Preferred implementation

Create one immutable retail fixture through the existing Deception Engine schema-loader and data generation/read path. If static JSON/CSV rows are the least intrusive reliable method, use those; if adapting the current seeded generator is smaller, use it. **Do not instantiate a second SQL server and do not create a separate SQL interpreter.** Document your choice using actual code evidence and integrate with current response types.

The engine need only serve the SELECT grammar needed for the demo plus existing supported harmless queries. Avoid a broad JOIN/aggregation rewrite. The ability to return correct **selected rows, counts, metadata and simple equality/LIMIT filters** matters more than supporting every SQL feature.

### Minimum supported inspection SQL

One statement per protocol request. Adapt the current database qualifier (`testdb` by default) to match checked-in startup behavior.

```sql
SHOW DATABASES;
SHOW TABLES;
DESCRIBE customers;
SELECT COUNT(*) FROM customers;
SELECT customer_id, first_name, last_name, email FROM customers LIMIT 8;
SELECT order_id, customer_id, total_amount, status FROM orders LIMIT 8;
SELECT payment_id, order_id, amount, status FROM payments LIMIT 8;
SELECT backup_id, job_type, status, started_at FROM backup_history LIMIT 3;
```

For PostgreSQL, use only its currently supported simple-query metadata path, such as bounded `SELECT` of retail tables, and prevent any old HR names from appearing in the new demo persona.

## 5. Phase 1 verification (functional, not a research test suite)

- The **real CLI** (`mysql`, later `psql`) can connect to the intended **private operator/demo listener** and read the selected retail tables.
- `SHOW TABLES`, `DESCRIBE customers`, `SELECT COUNT(*)` and simple `SELECT ... LIMIT` agree on names, columns, types and row counts.
- Two separate ordinary connections get the **same initial selected rows** for the same SELECT and same schema. Existing `fake_` return-account behavior is untouched.
- All fixture referential and monetary constraints hold in the generator's offline validation. No future-dated rows and no genuine secrets or PII.
- No HR test table appears in the active retail demo catalog; preserved historical schema tests still have their original fixture available.
- The physical MySQL/PostgreSQL database is not reseeded with the retail records; the existing safe native allowlist remains unchanged.
- The current configuration launcher (`scripts/honeypot.py`) is used as documented, not bare legacy Compose commands that bypass canonical feature overrides.

## 6. Phase 1 deliverables

Produce the actual new/modified code, fixture/generator, complete column metadata, a small sample preview, and `PHASE_1_IMPLEMENTATION_REPORT.md` containing source paths, exact row counts, selected queries and observed responses. If private runtime verification was not approved or could not run, separate `CODE_VERIFIED` from `RUNTIME_UNVERIFIED`.

**Do not proceed to Phase 2 until Phase 1 is coherent at the interface.** Next file: `02_MYSQL_RANSOMWARE_DEMO.md`.
