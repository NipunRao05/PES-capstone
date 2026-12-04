import pytest

from mutation_store import CATALOG_PREFIX, LEASE_PREFIX, REDIS_TTL_SECONDS, MutationStore
from test_principal_registry import MemoryRedis


def test_relation_replacement_is_session_local_and_discards_previous_rows():
    db = MemoryRedis()
    store = MutationStore(db)
    store.record_insert("a", "notes", {"id": 1})
    store.record_insert("b", "notes", {"id": 2})
    store.set_relation("a", "notes", None)
    assert store.catalog("a") == {"notes": None}
    assert store.catalog("b") == {}
    assert store.get_inserted_rows("a", "notes") == []
    assert store.get_inserted_rows("b", "notes") == [{"id": 2}]
    definition = {"columns": [{"name": "message", "type": "text"}]}
    store.set_relation("a", "notes", definition)
    assert store.catalog("a") == {"notes": definition}
    assert list(db.scan_iter("mutation:a:*")) == []
    store.cleanup_session("a")
    assert store.catalog("a") == {}
    assert store.get_inserted_rows("b", "notes") == [{"id": 2}]


def test_row_storage_failure_cannot_acknowledge_a_successful_insert():
    class FullRedis(MemoryRedis):
        def setex(self, key, ttl, value):
            raise RuntimeError("capacity")

    with pytest.raises(RuntimeError):
        MutationStore(FullRedis()).record_insert("sid", "notes", {"id": 1})


def test_reusing_deleted_key_discards_previous_incarnation():
    store = MutationStore(MemoryRedis())
    store.record_insert("sid", "items", {"sku": 3, "title": "old"}, id_column="sku")
    store.record_update("sid", "items", "", "", 3, {"title": {"op": "set", "value": "obsolete"}})
    store.record_delete("sid", "items", "", 3)
    store.record_insert("sid", "items", {"sku": 3, "title": "new"}, id_column="sku")
    rows = store.get_inserted_rows("sid", "items")
    assert store.apply_rows("sid", "items", rows, id_column="sku") == [{"sku": 3, "title": "new"}]
    assert store.get_count_delta("sid", "items") == 1


def test_active_connection_renews_all_its_tables_and_transaction_snapshot(monkeypatch):
    from unittest.mock import Mock
    db = MemoryRedis()
    db.expire = Mock(wraps=db.expire)
    store = MutationStore(db)
    store.record_insert("b", "untouched", {"id": 10})
    store.record_insert("a", "existing", {"id": 1}, transaction_active=True)
    store.set_relation("a", "created", {"columns": [{"name": "message"}]})
    started = float(db.get(LEASE_PREFIX + "a"))
    monkeypatch.setattr("mutation_store.time.time", lambda: started + REDIS_TTL_SECONDS // 3)
    store.catalog("a")
    renewed = {call.args[0] for call in db.expire.call_args_list}
    assert renewed == {"mutation:a:existing", CATALOG_PREFIX + "a", "mutation-tx:a"}
