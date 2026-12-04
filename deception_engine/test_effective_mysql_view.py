"""Connection-local SQL contract exercised through /decide with in-memory storage."""
import asyncio
from datetime import datetime, timezone
import json
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from redis.exceptions import ResponseError

import api
import live_trace
from generator import DataGenerator
from mutation_store import MutationStore
from schema_loader import SchemaLoader
from test_brightcart_retail import TABLE_COUNTS
from test_live_trace import Sink
from test_principal_registry import MemoryRedis
from test_query_idempotency import replay_store


CREATE = "CREATE TABLE RECOVER_YOUR_DATA (message TEXT)"
NOTE = "Fixture's Case, punctuation; recover@example.invalid."
INSERT = "INSERT INTO RECOVER_YOUR_DATA (message) VALUES ('Fixture''s Case, punctuation; recover@example.invalid.')"
TABLES = "SELECT table_name FROM information_schema.tables WHERE table_schema = 'brightcart_prod'"


@pytest.fixture
def query(monkeypatch, replay_store):
    exposure = MagicMock()
    exposure.get_depth.return_value = 1
    monkeypatch.setattr(api, "_schema_loader", SchemaLoader())
    monkeypatch.setattr(api, "_generator", DataGenerator())
    monkeypatch.setattr(api, "_exposure", exposure)
    monkeypatch.setattr(api, "_mutations", MutationStore(MemoryRedis()))
    monkeypatch.setattr(api, "DECIDE_RATE_LIMIT_ENABLED", False)
    monkeypatch.setattr(live_trace, "sink", Sink())

    def execute(statement, sid="fixture-a", **metadata):
        body = dict(protocol="mysql", session_id=sid, database="brightcart_prod",
                    username="proxyuser", deception_level=1, query_raw=statement,
                    query_normalized=statement.lower().rstrip(";"))
        response = asyncio.run(api.decide(MagicMock(), {**body, **metadata}))
        return json.loads(response.body)

    return execute


def values(result):
    assert result["mode"] == "fake" and len(result["columns"]) == 1
    return [row[result["columns"][0]] for row in result["rows"]]


def correlation():
    return dict(query_execution_id=str(uuid4()), request_started_at=datetime.now(timezone.utc).isoformat())


def test_dropped_table_is_missing_across_readers_in_one_connection(query):
    assert query("DROP TABLE customers")["affected_rows"] == 0
    assert "customers" not in values(query("SHOW TABLES"))
    for sql in ("DESCRIBE customers", "SHOW COLUMNS FROM customers",
                "SELECT COUNT(*) FROM customers", "SELECT * FROM customers"):
        response = query(sql)
        assert (response["error_code"], response["sqlstate"]) == (1146, "42S02")
    assert values(query("SELECT table_name FROM information_schema . tables WHERE table_name = 'customers'")) == []
    assert "customers" in values(query("SHOW TABLES", "fixture-b"))
    assert values(query("SELECT COUNT(*) FROM customers", "fixture-b")) == [600]


def test_catalog_rows_metadata_and_connection_lifecycle(query):
    sample = "SELECT customer_id, first_name, email FROM customers LIMIT 8"
    original = query(sample)["rows"]
    assert len(original) == 8 and original == query(sample, "fixture-b")["rows"]
    assert values(query("SHOW TABLES")) == values(query(TABLES)) == list(TABLE_COUNTS)

    for table, base_count in TABLE_COUNTS.items():
        assert values(query(f"SELECT COUNT(*) FROM {table}")) == [base_count]
        replay = correlation()
        drop = f"DROP TABLE {table}"
        result = query(drop, **replay)
        assert result["mode"] == "fake" and result["source_table"] == table
        assert result["pre_drop_logical_row_count"] == base_count
        assert result["simulated_effect"] == "relation_dropped" and result == query(drop, **replay)
        assert table not in values(query(TABLES))
        for read in (f"DESCRIBE {table}", f"SELECT COUNT(*) FROM {table}", f"SELECT * FROM {table} LIMIT 1"):
            missing = query(read)
            assert (missing["mode"], missing["error_code"], missing["sqlstate"]) == ("block", 1146, "42S02")
        assert values(query(f"SELECT COUNT(*) FROM {table}", "fixture-b")) == [base_count]

    assert values(query("SHOW TABLES")) == []
    assert query(CREATE)["simulated_effect"] == "relation_created"
    assert query(CREATE)["error_code"] == 1050
    assert values(query("SHOW TABLES")) == values(query(TABLES)) == ["recover_your_data"]
    assert [row["Field"] for row in query("DESCRIBE RECOVER_YOUR_DATA")["rows"]] == ["message"]
    cols = "SELECT column_name FROM information_schema.columns WHERE table_name = 'recover_your_data'"
    assert values(query(cols)) == ["message"]
    count = "SELECT COUNT(*) FROM RECOVER_YOUR_DATA"
    assert values(query(count)) == [0]
    replay = correlation()
    note = query(INSERT, **replay)
    assert note["affected_rows"] == 1 and note["simulated_effect"] == "row_inserted"
    assert note == query(INSERT, **replay)
    assert values(query(count)) == [1] and values(query("SELECT message FROM RECOVER_YOUR_DATA")) == [NOTE]
    assert query(count, "fixture-b")["error_code"] == 1146

    api._mutations.cleanup_session("fixture-a")
    for sid in ("fixture-a", "fixture-b", "fresh-c"):
        assert values(query("SHOW TABLES", sid)) == list(TABLE_COUNTS)
        assert query(sample, sid)["rows"] == original
        assert values(query("SELECT COUNT(*) FROM customers", sid)) == [600]
        assert query(count, sid)["error_code"] == 1146


def test_existing_row_overlay_and_drop_use_same_logical_count(query):
    target = "SELECT customer_id, status FROM customers WHERE customer_id = 1"
    assert query("UPDATE customers SET status = 'review' WHERE customer_id = 1")["affected_rows"] == 1
    assert query(target)["rows"] == [{"customer_id": 1, "status": "review"}]
    assert query("DELETE FROM customers WHERE customer_id = 1")["affected_rows"] == 1
    assert query(target)["rows"] == []
    assert values(query("SELECT COUNT(*) FROM customers")) == [599]
    assert query("DROP TABLE customers")["pre_drop_logical_row_count"] == 599
    assert query("UPDATE customers SET status = 'review' WHERE customer_id = 2")["error_code"] == 1146
    assert len(query(target, "fixture-b")["rows"]) == 1


def test_recreation_replaces_definition_and_discards_old_rows(query):
    assert query("DROP TABLE customers")["simulated_effect"] == "relation_dropped"
    create = "CREATE TABLE customers (id INT PRIMARY KEY, message VARCHAR(500))"
    assert query(create)["affected_rows"] == 0
    assert query(create)["error_code"] == 1050
    assert [(r["Field"], r["Key"]) for r in query("DESCRIBE customers")["rows"]] == [("id", "PRI"), ("message", "")]
    assert values(query("SELECT COUNT(*) FROM customers")) == [0]
    assert query("INSERT INTO customers (id, message) VALUES (1, 'Old')")["affected_rows"] == 1
    assert query("DROP TABLE customers")["pre_drop_logical_row_count"] == 1
    assert query(create)["affected_rows"] == 0
    assert values(query("SELECT COUNT(*) FROM customers")) == [0]
    assert values(query("SELECT COUNT(*) FROM customers", "fixture-b")) == [600]


def test_drop_of_new_table_removes_its_catalog_entry(query):
    assert query(CREATE)["affected_rows"] == 0
    assert query(INSERT)["affected_rows"] == 1
    assert query("DROP TABLE recover_your_data")["pre_drop_logical_row_count"] == 1
    assert api._mutations.catalog("fixture-a") == {}
    assert query("DROP TABLE recover_your_data")["error_code"] == 1146
    assert query(CREATE)["affected_rows"] == 0
    assert values(query("SELECT COUNT(*) FROM recover_your_data")) == [0]


def test_literal_dml_matches_rows_and_preserves_other_fields(query):
    assert query("CREATE TABLE notes (id INT PRIMARY KEY, tag VARCHAR(20), message TEXT)")["affected_rows"] == 0
    for row_id in (1, 2, 3):
        tag = "Other" if row_id == 3 else "Keep Case"
        assert query(f"INSERT INTO notes (tag, id, message) VALUES ('{tag}', {row_id}, NULL)")["affected_rows"] == 1
    assert query("INSERT INTO notes (id) VALUES (1)")["error_code"] == 1062
    update = "UPDATE notes SET message = 'Exact, two  spaces!' WHERE tag = 'Keep Case'"
    assert query(update)["affected_rows"] == 2
    assert query(update)["affected_rows"] == 0
    assert query("SELECT * FROM notes WHERE id = 2")["rows"] == [
        {"id": 2, "tag": "Keep Case", "message": "Exact, two  spaces!"},
    ]
    assert query("SELECT * FROM notes WHERE id = 3")["rows"] == [{"id": 3, "tag": "Other", "message": None}]
    assert query("DELETE FROM notes WHERE id = 1 OR id = 3")["error_code"] == 1064
    assert query("DELETE FROM notes WHERE tag = 'Keep Case'")["affected_rows"] == 2
    assert values(query("SELECT COUNT(*) FROM notes")) == [1]


def test_failed_redis_write_is_a_sql_error(query, monkeypatch):
    assert query(CREATE)["affected_rows"] == 0
    with monkeypatch.context() as patch:
        def fail(*args):
            raise ResponseError("test write failure")
        patch.setattr(api._mutations._redis, "setex", fail)
        response = query(INSERT)
        assert (response["mode"], response["error_code"], response["sqlstate"]) == ("block", 1105, "HY000")
    assert values(query("SELECT COUNT(*) FROM recover_your_data")) == [0]


def test_rejected_requests_leave_effective_state_intact(query):
    assert query(CREATE, transaction_state="in_transaction")["mode"] == "block"
    assert query("DROP TABLE customers", transaction_state="in_transaction")["mode"] == "block"
    assert values(query("SHOW TABLES")) == list(TABLE_COUNTS)
    assert query(CREATE)["mode"] == "fake"
    bad_values = [
        "INSERT INTO RECOVER_YOUR_DATA (message) VALUES ('fixture'), ('second')",
        "INSERT INTO RECOVER_YOUR_DATA (missing_column) VALUES ('fixture')",
        "INSERT INTO RECOVER_YOUR_DATA (message) VALUES ('unterminated)",
        "INSERT INTO RECOVER_YOUR_DATA (message) VALUES ('" + "x" * 8193 + "')",
    ]
    for statement in bad_values:
        assert query(statement)["mode"] == "block"
    assert values(query("SELECT COUNT(*) FROM RECOVER_YOUR_DATA")) == [0]


def test_authenticated_principal_preserves_dml_and_excludes_transient_ddl():
    from test_principal_registry import PersistentStateTests

    fixture = PersistentStateTests()
    fixture.setUp()
    try:
        api._schema_loader = SchemaLoader()
        assert fixture.q("UPDATE products SET stock_qty = 400 WHERE product_id = 1")["affected_rows"] == 1
        assert fixture.q(CREATE)["mode"] == "block"
        assert fixture.q("DROP TABLE customers")["mode"] == "block"
        api._mutations.cleanup_session("s1")
        fixture.native("s2")
        assert values(fixture.q("SELECT stock_qty FROM products WHERE product_id = 1", "s2")) == [400]
        assert values(fixture.q("SHOW TABLES", "s2")) == list(TABLE_COUNTS)
    finally:
        fixture.tearDown()
