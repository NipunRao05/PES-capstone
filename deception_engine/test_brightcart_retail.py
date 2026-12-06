import asyncio
from collections import Counter, defaultdict
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
import json
import re
from unittest.mock import MagicMock

import pytest

from schema_loader import SchemaLoader


TABLE_COUNTS = {
    "customers": 600,
    "products": 120,
    "orders": 1800,
    "order_items": 3900,
    "payments": 1350,
    "shipments": 1100,
    "backup_history": 45,
}


def test_default_catalog_exposes_brightcart_tables_in_contract_order():
    loader = SchemaLoader()
    schema = loader.schema_for_database("brightcart_prod")
    assert loader.get_tables_at_depth(schema, 1) == list(TABLE_COUNTS)
    assert {table: loader.get_row_count(schema, table) for table in TABLE_COUNTS} == TABLE_COUNTS
    assert loader.schema_for_database("hr_prod") == schema
    assert loader.get_table("hr", "employees")["row_count"] == 847


def test_fixture_relationships_and_money_reconcile():
    from base_world import RETAIL_WORLD
    from retail_fixture import CITIES, retail_tables

    tables = retail_tables()
    assert {table: len(rows) for table, rows in tables.items()} == TABLE_COUNTS
    snapshot = {table: [dict(row) for row in rows] for table, rows in tables.items()}
    for row in snapshot["customers"]:
        del row["email"]
    encoded = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert sha256(encoded).hexdigest() == "3f8b1307094a344ea573f236c4e50cb04416be4c2722b4ea3b62c50dfa71452e"
    loader = SchemaLoader()
    for table, rows in tables.items():
        columns = loader.get_columns("brightcart_retail", table)
        assert all(set(row) == {column["name"] for column in columns} for row in rows)
        assert [row[columns[0]["name"]] for row in rows] == list(range(1, len(rows) + 1))
        for column in columns:
            values = [row[column["name"]] for row in rows]
            if column["type"] == "past_datetime":
                assert all(value is None or datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
                           <= datetime(2026, 11, 30, 6, 30, tzinfo=timezone.utc) for value in values)
            if column["type"] == "money":
                assert all(isinstance(value, str) and Decimal(value).as_tuple().exponent == -2 for value in values)

    customers = {row["customer_id"]: row for row in tables["customers"]}
    assert {row["status"] for row in customers.values()} == {"active", "inactive"}
    localities = {(city, state, pin) for city, state, pins, _ in CITIES for pin in pins}
    assert {(row["city"], row["state"], row["postal_code"]) for row in customers.values()} <= localities
    assert len({row["postal_code"] for row in customers.values()}) > len(CITIES)
    assert len({row["email"] for row in customers.values()}) == 600
    assert len({row["phone"] for row in customers.values()}) == 600
    domains = RETAIL_WORLD["organization"]["email_domains"]
    assert {row["email"].partition("@")[2] for row in customers.values()} == set(domains)
    for row in customers.values():
        local, _, _ = row["email"].partition("@")
        assert any(row[field].lower() in local for field in ("first_name", "last_name"))
        assert re.fullmatch(r"\+91 [6-9]\dXXX X\d{4}", row["phone"])
    products = {row["product_id"]: row for row in tables["products"]}
    assert len({row["product_name"] for row in products.values()}) == 120
    assert len({row["sku"] for row in products.values()}) == 120
    assert all(not re.fullmatch(r"BC-\d+", row["sku"]) for row in products.values())
    orders = {row["order_id"]: row for row in tables["orders"]}
    assert Counter(row["status"] for row in orders.values()) == {
        "placed": 250, "cancelled": 200, "paid": 250, "shipped": 400,
        "delivered": 600, "refunded": 100,
    }
    subtotals = defaultdict(Decimal)
    basket_products = defaultdict(set)
    for item in tables["order_items"]:
        assert item["product_id"] in products and item["order_id"] in orders
        assert item["product_id"] not in basket_products[item["order_id"]]
        basket_products[item["order_id"]].add(item["product_id"])
        assert item["quantity"] > 0
        assert Decimal(item["line_total"]) == item["quantity"] * Decimal(item["unit_price"])
        subtotals[item["order_id"]] += Decimal(item["line_total"])
    assert subtotals.keys() == orders.keys()
    assert len({len(product_ids) for product_ids in basket_products.values()}) == 6
    payments = {row["order_id"]: row for row in tables["payments"]}
    shipments = {row["order_id"]: row for row in tables["shipments"]}
    assert len(payments) == 1350 and len(shipments) == 1100
    assert len({row["reference"] for row in payments.values()}) == 1350
    assert len({row["tracking_ref"] for row in shipments.values()}) == 1100
    assert all(not row["reference"].startswith("BCPAY-") for row in payments.values())
    assert all(not row["tracking_ref"].startswith("BCSHIP-") for row in shipments.values())
    assert payments.keys() <= orders.keys() and shipments.keys() <= orders.keys()
    for order_id, order in orders.items():
        assert order["placed_at"] >= customers[order["customer_id"]]["joined_at"]
        subtotal = Decimal(order["subtotal"])
        discount = Decimal(order["discount_amount"])
        assert subtotal == subtotals[order_id] and 0 <= discount <= subtotal
        assert Decimal(order["total_amount"]) == subtotal - discount + Decimal(order["shipping_fee"]) + Decimal(order["tax_amount"])
        status = order["status"]
        assert (order_id in payments) == (status in {"paid", "shipped", "delivered", "refunded"})
        assert (order_id in shipments) == (status in {"shipped", "delivered", "refunded"})
        if payment := payments.get(order_id):
            assert payment["amount"] == order["total_amount"] and payment["paid_at"] >= order["placed_at"]
            assert payment["status"] == ("refunded" if status == "refunded" else "captured")
        if shipment := shipments.get(order_id):
            assert shipment["shipped_at"] > payments[order_id]["paid_at"]
            if status == "shipped":
                assert shipment["delivered_at"] is None
            else:
                assert shipment["delivered_at"] >= shipment["shipped_at"]

    backups = tables["backup_history"]
    assert Counter(row["status"] for row in backups) == {"success": 43, "failed": 2}
    assert backups[-1]["status"] == "success"
    assert all(row["finished_at"] > row["started_at"] for row in backups)
    assert all(row["storage_hint"].startswith("https://vault.brightcart.example/") for row in backups)
    assert all(("/logs/" in row["storage_hint"]) == (row["status"] == "failed") for row in backups)


@pytest.fixture
def decide(monkeypatch):
    import api
    import live_trace
    from generator import DataGenerator
    from mutation_store import MutationStore
    from test_stateful_crud import RedisMemory

    exposure = MagicMock()
    exposure.get_depth.return_value = 1
    monkeypatch.setattr(api, "_schema_loader", SchemaLoader())
    monkeypatch.setattr(api, "_generator", DataGenerator())
    monkeypatch.setattr(api, "_exposure", exposure)
    monkeypatch.setattr(api, "_mutations", MutationStore(RedisMemory()))
    monkeypatch.setattr(api, "DECIDE_RATE_LIMIT_ENABLED", False)
    monkeypatch.setattr(live_trace, "sink", MagicMock())

    def query(sql, protocol="mysql", session_id="brightcart-a", database="brightcart_prod"):
        response = asyncio.run(api.decide(MagicMock(), dict(
            protocol=protocol, session_id=session_id, database=database, deception_level=1,
            query_raw=sql, query_normalized=sql.lower().rstrip(";"),
        )))
        return json.loads(response.body)

    return query


@pytest.mark.parametrize("protocol", ["mysql", "postgres"])
def test_reads_are_identical_across_fresh_connections_and_support_keys(decide, protocol):
    from retail_fixture import retail_tables

    first = decide("SELECT customer_id, email FROM customers LIMIT 8", protocol)
    second = decide("SELECT customer_id, email FROM customers LIMIT 8", protocol, "brightcart-b")
    assert first["rows"] == second["rows"] == [
        {"customer_id": row["customer_id"], "email": row["email"]}
        for row in retail_tables()["customers"][:8]
    ]
    key = decide("SELECT customer_id FROM customers WHERE customer_id = 601", protocol)
    assert key["rows"] == [] and key["columns"] == ["customer_id"]
    assert decide("SELECT customer_id FROM customers WHERE customer_id = 7", protocol)["rows"] == [{"customer_id": 7}]
    items = decide("SELECT order_id FROM order_items WHERE order_id = 1", protocol)
    assert items["rows"] and all(row == {"order_id": 1} for row in items["rows"])
    count = decide("SELECT COUNT(*) FROM order_items WHERE order_id = 1", protocol)
    assert count["rows"] == [{count["columns"][0]: len(items["rows"])}]
    all_customers = decide("SELECT COUNT(*) FROM customers", protocol)
    assert all_customers["rows"] == [{all_customers["columns"][0]: 600}]
    for tail in ("LIMIT 0", "OFFSET 1"):
        empty_count = decide(f"SELECT COUNT(*) FROM customers {tail}", protocol)
        assert empty_count["rows"] == [] and empty_count["count"] is None
        assert empty_count["column_types"] == ["bigint"]
    assert decide("SELECT customer_id FROM customers ORDER BY customer_id", protocol)["mode"] == "block"
    assert decide("SELECT customer_id FROM customers JOIN orders ON customers.customer_id = orders.customer_id", protocol)["mode"] == "block"


def test_catalog_metadata_and_mysql_widths(decide):
    tables = decide("SHOW TABLES")
    assert tables["rows"] == [{"Tables_in_brightcart_prod": table} for table in TABLE_COUNTS]
    columns = {row["Field"]: row for row in decide("DESCRIBE customers")["rows"]}
    assert columns["customer_id"]["Key"] == "PRI"
    assert columns["email"]["Type"] == "varchar(160)"
    assert columns["phone"]["Type"] == "varchar(24)" and columns["phone"]["Null"] == "YES"
    meta = "SELECT table_name FROM information_schema.tables WHERE table_schema = '%s'"
    for protocol, schema in (("mysql", "brightcart_prod"), ("postgres", "public")):
        assert decide(meta % schema, protocol)["rows"] == [{"table_name": table} for table in TABLE_COUNTS]
    assert decide("SELECT total_amount FROM orders LIMIT 1", "postgres")["column_types"] == ["numeric"]


def test_mysql_visible_database_catalog_qualification_and_errors(decide):
    assert decide("SHOW DATABASES")["rows"] == [{"Database": "brightcart_prod"}]
    assert decide("SELECT DATABASE()", database="testdb")["rows"] == [{"database()": "brightcart_prod"}]
    assert decide("SHOW TABLES FROM `brightcart_prod`")["rows"] == decide("SHOW TABLES")["rows"]
    for sql in ("SELECT customer_id FROM brightcart_prod.customers LIMIT 1",
                "SELECT customer_id FROM `brightcart_prod`.`customers` LIMIT 1"):
        result = decide(sql)
        assert result["rows"] == [{"customer_id": 1}] and result["source_table"] == "customers"
    assert decide("DESCRIBE `brightcart_prod`.`customers`")["rows"] == decide("DESCRIBE customers")["rows"]
    assert decide("SHOW COLUMNS FROM customers FROM `brightcart_prod`")["rows"] == decide("DESCRIBE customers")["rows"]
    assert decide("SELECT schema_name FROM information_schema.schemata")["rows"] == [{"schema_name": "brightcart_prod"}]
    for sql in ("SHOW TABLES FROM testdb", "DESCRIBE testdb.customers", "SELECT customer_id FROM testdb.customers",
                "SHOW COLUMNS FROM customers FROM testdb"):
        result = decide(sql)
        assert (result["mode"], result["error_code"]) == ("block", 1049)
        assert "testdb" not in result["error_msg"]
    result = decide("SELECT * FROM brightcart_prod.missing_table")
    assert result["error_code"] == 1146 and "brightcart_prod.missing_table" in result["error_msg"]


def test_postgres_catalog_uses_visible_database_and_public_schema(decide):
    def query(sql):
        return decide(sql, "postgres", database="testdb")

    assert query("SELECT current_database()")["rows"] == [{"current_database": "brightcart_prod"}]
    assert query("SELECT pg_catalog.current_database()")["rows"] == [{"current_database": "brightcart_prod"}]
    assert query("SELECT datname FROM pg_catalog.pg_database")["rows"] == [{"datname": "brightcart_prod"}]
    assert query("SELECT datname FROM pg_database WHERE datname = 'testdb'")["rows"] == []
    assert query("SELECT table_catalog, table_schema FROM information_schema.tables WHERE table_name = 'customers'")["rows"] == [
        {"table_catalog": "brightcart_prod", "table_schema": "public"},
    ]
    assert query("SELECT customer_id FROM public.customers LIMIT 1")["rows"] == [{"customer_id": 1}]
    assert query("SELECT catalog_name, schema_name FROM information_schema.schemata")["rows"] == [
        {"catalog_name": "brightcart_prod", "schema_name": "public"},
    ]
    error = query("SELECT customer_id FROM testdb.customers")
    assert error["sqlstate"] == "3F000" and "testdb" not in error["error_msg"]


def test_configured_alias_drives_engine_identity_independently_of_world(decide, monkeypatch):
    import api

    settings = api._schema_loader._schemas["brightcart_retail"]["settings"]
    monkeypatch.setitem(settings, "database_name", "fictional_office")
    assert decide("SELECT DATABASE()")["rows"] == [{"database()": "fictional_office"}]
    assert decide("SHOW TABLES FROM fictional_office")["columns"] == ["Tables_in_fictional_office"]
    assert decide("SHOW TABLES FROM brightcart_prod")["error_code"] == 1049
    assert decide("SELECT customer_id FROM fictional_office.customers LIMIT 1")["rows"] == [{"customer_id": 1}]
    assert decide("SELECT current_database()", "postgres")["rows"] == [{"current_database": "fictional_office"}]


def test_existing_row_overlay_uses_retail_keys_and_keeps_fresh_session_clean(decide):
    sql = "SELECT customer_id, status FROM customers WHERE customer_id = 1"
    original = decide(sql)["rows"]
    assert original and original[0]["status"] != "review"
    update = decide("UPDATE customers SET status = 'review' WHERE customer_id = 1")
    assert update["affected_rows"] == 1
    assert decide(sql)["rows"] == [{"customer_id": 1, "status": "review"}]
    assert decide(sql, session_id="brightcart-b")["rows"] == original
