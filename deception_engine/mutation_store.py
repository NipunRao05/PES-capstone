"""
mutation_store.py — Per-session Redis mutation state.

When an attacker runs INSERT/UPDATE/DELETE, the changes are stored
in Redis for the duration of the session. Subsequent SELECT queries
reflect those mutations, making consistency probes pass.

This is what defeats honeypot detection via:
  INSERT INTO users VALUES (999, 'test@test.com');
  SELECT COUNT(*) FROM users;   ← must return original_count + 1

Redis key: mutation:{session_id}:{table_name}
Stores: {inserts: [...], updates: [...], deletes: [...], count_delta: int}
TTL: 4 hours
"""

from __future__ import annotations

import json
import logging
import time

import redis
from principal_runtime import principal_seed

log = logging.getLogger(__name__)

REDIS_KEY_PREFIX = "mutation:"
REDIS_TX_KEY_PREFIX = "mutation-tx:"
CATALOG_PREFIX = "mutation-catalog:"
LEASE_PREFIX = "mutation-lease:"
REDIS_TTL_SECONDS = 4 * 60 * 60
MAX_CATALOG_NAMES = 64
MAX_ROW_STATE_BYTES = 256 * 1024


class MutationStore:
    """
    Tracks INSERT/UPDATE/DELETE operations per session per table.
    Provides adjusted row counts and mutated rows for SELECT responses.
    """

    def __init__(self, redis_client: redis.Redis):
        self._redis = redis_client

    def catalog(self, session_id: str) -> dict:
        """Ordinary connection catalog. Principal promotion scans only mutation:<sid>:*."""
        raw = self._redis.get(CATALOG_PREFIX + session_id)
        lease_key = LEASE_PREFIX + session_id
        renewed = self._redis.get(lease_key)
        now = time.time()
        if renewed and now - float(renewed) >= REDIS_TTL_SECONDS // 4:
            # A busy connection can outlive the TTL of an individually idle table.
            keys = list(self._redis.scan_iter(self._pattern(session_id), count=200))
            with self._redis.pipeline(transaction=True) as pipe:
                for key in [*keys, CATALOG_PREFIX + session_id, REDIS_TX_KEY_PREFIX + session_id]:
                    pipe.expire(key, REDIS_TTL_SECONDS)
                pipe.setex(lease_key, REDIS_TTL_SECONDS, str(now))
                pipe.execute()
        return json.loads(raw) if raw else {}

    def set_relation(
        self, session_id: str, table: str, definition: dict | None, *, keep_tombstone: bool = True,
    ) -> None:
        """Replace the definition and remove the prior incarnation's rows in one EXEC."""
        if principal_seed.get():
            raise ValueError("Transient catalog is restricted to ordinary connections")
        relations = self.catalog(session_id)
        if definition is None and not keep_tombstone:
            relations.pop(table, None)
        else:
            relations[table] = definition
        if len(relations) > MAX_CATALOG_NAMES:
            raise ValueError("Session table limit reached")
        self._start_lease(session_id)
        with self._redis.pipeline(transaction=True) as pipe:
            if relations:
                pipe.setex(CATALOG_PREFIX + session_id, REDIS_TTL_SECONDS, json.dumps(relations))
            else:
                pipe.delete(CATALOG_PREFIX + session_id)
            pipe.delete(self._key(session_id, table))
            pipe.execute()

    def update_catalog(self, session_id: str, operation):
        """Commit a scratch statement's rows and host overlay together."""
        if principal_seed.get():
            raise ValueError("Transient catalog is restricted to ordinary connections")
        self.catalog(session_id)  # Renew the existing connection lease when due.
        key = CATALOG_PREFIX + session_id
        with self._redis.pipeline() as pipe:
            pipe.watch(key)
            raw = pipe.get(key)
            catalog = json.loads(raw) if raw else {}
            result = operation(catalog)
            if result.mode == "fake" and result.command:
                pipe.multi()
                pipe.setex(key, REDIS_TTL_SECONDS, json.dumps(catalog))
                pipe.set(LEASE_PREFIX + session_id, str(time.time()), ex=REDIS_TTL_SECONDS, nx=True)
                pipe.execute()
            return result

    def _start_lease(self, session_id: str) -> None:
        if not principal_seed.get() and not self._redis.get(LEASE_PREFIX + session_id):
            self._redis.setex(LEASE_PREFIX + session_id, REDIS_TTL_SECONDS, str(time.time()))

    def _save_rows(self, session_id: str, key: str, state: dict) -> None:
        data = json.dumps(state)
        if not principal_seed.get() and len(data) > MAX_ROW_STATE_BYTES:
            raise ValueError("Session table mutation limit reached")
        self._start_lease(session_id)
        self._redis.setex(key, REDIS_TTL_SECONDS, data)

    def record_insert(
        self, session_id: str, table_name: str, row: dict,
        transaction_active: bool = False, *, id_column: str | None = None,
    ) -> None:
        """Record an INSERT operation for a session."""
        key = self._key(session_id, table_name)
        try:
            if transaction_active:
                self._capture_transaction_table(session_id, table_name)
            raw = self._redis.get(key)
            state = json.loads(raw) if raw else self._empty_state()
            if id_column is not None:
                row_id = row[id_column]
                # The caller checked uniqueness in the effective view. Any
                # previous incarnation of this key was deleted by this session.
                state["inserts"] = [r for r in state["inserts"] if r.get(id_column) != row_id]
                for group in ("updates", "deletes"):
                    state[group] = [r for r in state[group] if r.get("row_id") != row_id]
            state["inserts"].append(row)
            state["count_delta"] += 1
            state["last_modified"] = time.time()
            self._save_rows(session_id, key, state)
        except Exception as e:
            log.error("MutationStore record_insert failed: %s", e)
            raise

    def record_delete(
        self, session_id: str, table_name: str, where_clause: str,
        row_id: int | None = None, transaction_active: bool = False,
    ) -> None:
        """Record a DELETE operation. Decrements count_delta."""
        self._record_changes(session_id, table_name, transaction_active,
                             deletes=[{"where": where_clause, "row_id": row_id}])

    def record_update(
        self, session_id: str, table_name: str, set_clause: str, where_clause: str,
        row_id: int | None = None, assignments: dict | None = None,
        transaction_active: bool = False,
    ) -> None:
        """Record an UPDATE operation."""
        self._record_changes(session_id, table_name, transaction_active, updates=[{
            "set": set_clause, "where": where_clause, "row_id": row_id, "assignments": assignments or {},
        }])

    def record_matched_rows(self, session_id, table_name, transaction_active, *, deleted=(), updated=None):
        """Apply every row matched by a statement in one overlay write."""
        self._record_changes(
            session_id, table_name, transaction_active,
            deletes=[{"where": "", "row_id": row_id} for row_id in deleted],
            updates=[{"set": "", "where": "", "row_id": row_id, "assignments": assignments}
                     for row_id, assignments in (updated or {}).items()],
        )

    def _record_changes(self, session_id, table_name, transaction_active, *, deletes=(), updates=()):
        key = self._key(session_id, table_name)
        if transaction_active:
            self._capture_transaction_table(session_id, table_name)
        raw = self._redis.get(key)
        state = json.loads(raw) if raw else self._empty_state()
        now = time.time()
        deleted_ids = {item.get("row_id") for item in state["deletes"] if isinstance(item, dict)}
        for change in deletes:
            row_id = change["row_id"]
            if row_id is None or row_id not in deleted_ids:
                state["deletes"].append({**change, "ts": now})
                if row_id is not None:
                    deleted_ids.add(row_id)
                    state["count_delta"] -= 1
        state["updates"].extend({**change, "ts": now} for change in updates)
        state["last_modified"] = now
        self._save_rows(session_id, key, state)

    def get_count_delta(self, session_id: str, table_name: str) -> int:
        """
        Return the net row count change for a table in this session.
        Used to adjust COUNT(*) responses. Corrupt or migrated Redis records must
        not break SELECT/COUNT handlers, so non-numeric values fall back to 0.
        """
        key = self._key(session_id, table_name)
        try:
            raw = self._redis.get(key)
            if raw:
                state = json.loads(raw)
                value = state.get("count_delta", 0)
                return int(value)
        except (ValueError, TypeError) as e:
            if principal_seed.get():
                raise
            log.error("MutationStore get_count_delta failed: %s", e)
        return 0

    def get_inserted_rows(self, session_id: str, table_name: str) -> list[dict]:
        """
        Return rows inserted by this session (prepended to SELECT results).
        Ignores malformed entries instead of returning strings/lists that would
        later corrupt the fake result shape.
        """
        key = self._key(session_id, table_name)
        try:
            raw = self._redis.get(key)
            if raw:
                state = json.loads(raw)
                rows = state.get("inserts", [])
                if isinstance(rows, list):
                    return [r for r in rows if isinstance(r, dict)]
        except (ValueError, TypeError) as e:
            if principal_seed.get():
                raise
            log.error("MutationStore get_inserted_rows failed: %s", e)
        return []

    def apply_rows(
        self, session_id: str, table_name: str, rows: list[dict], *, id_column: str = "id",
    ) -> list[dict]:
        """Apply bounded structured UPDATE/DELETE overlays to materialized rows."""
        try:
            raw = self._redis.get(self._key(session_id, table_name))
            state = json.loads(raw) if raw else self._empty_state()
        except (ValueError, TypeError) as e:
            if principal_seed.get():
                raise
            log.error("MutationStore apply_rows failed to load state: %s", e)
            return [dict(row) for row in rows]

        deleted_ids = {
            item.get("row_id")
            for item in state.get("deletes", []) if isinstance(item, dict)
            and item.get("row_id") is not None
        }
        updates = {}
        for item in state.get("updates", []):
            if isinstance(item, dict) and isinstance(item.get("row_id"), int):
                updates.setdefault(item["row_id"], []).append(item)
        result: list[dict] = []
        for source in rows:
            row = dict(source)
            row_id = row.get(id_column)
            if row_id in deleted_ids:
                continue
            for update in updates.get(row_id, ()):
                for column, operation in update.get("assignments", {}).items():
                    if not isinstance(operation, dict):
                        continue
                    op = operation.get("op")
                    value = operation.get("value")
                    if op == "set":
                        row[column] = value
                    elif op == "add" and isinstance(row.get(column), (int, float)):
                        row[column] = row[column] + value
                    elif op == "subtract" and isinstance(row.get(column), (int, float)):
                        row[column] = row[column] - value
            result.append(row)
        return result

    def finalize_transaction(self, session_id: str, action: str) -> None:
        """Commit or restore the session-local mutation snapshot."""
        action = str(action or "").strip().lower()
        if action not in {"commit", "rollback"}:
            raise ValueError("transaction action must be commit or rollback")
        tx_key = REDIS_TX_KEY_PREFIX + session_id
        try:
            raw = self._redis.get(tx_key)
            snapshot = json.loads(raw) if raw else {"tables": {}}
            if action == "rollback":
                for table_name, prior in snapshot.get("tables", {}).items():
                    key = self._key(session_id, table_name)
                    if prior is None:
                        self._redis.delete(key)
                    else:
                        self._redis.setex(key, REDIS_TTL_SECONDS, prior)
            self._redis.delete(tx_key)
        except Exception as e:
            if principal_seed.get():
                raise
            log.error("MutationStore finalize_transaction failed: %s", e)
            raise

    def has_mutations(self, session_id: str, table_name: str) -> bool:
        """Returns True if any mutations exist for this session + table."""
        key = self._key(session_id, table_name)
        return self._redis.exists(key) > 0

    def cleanup_session(self, session_id: str) -> None:
        """Remove all mutation state for a session."""
        try:
            keys = list(self._redis.scan_iter(self._pattern(session_id), count=200))
            if keys:
                self._redis.delete(*keys)
            self._redis.delete(REDIS_TX_KEY_PREFIX + session_id)
            self._redis.delete(CATALOG_PREFIX + session_id, LEASE_PREFIX + session_id)
        except Exception as e:
            if principal_seed.get():
                raise
            log.error("MutationStore cleanup_session failed: %s", e)

    # ─── Helpers ──────────────────────────────────────────────────────────

    def _key(self, session_id: str, table_name: str) -> str:
        return f"{REDIS_KEY_PREFIX}{session_id}:{table_name}"

    @staticmethod
    def _pattern(session_id: str) -> str:
        literal = "".join("\\" + c if c in "\\*?[]" else c for c in session_id)
        return REDIS_KEY_PREFIX + literal + ":*"

    def _capture_transaction_table(self, session_id: str, table_name: str) -> None:
        """Capture a table overlay once, immediately before its first tx mutation."""
        tx_key = REDIS_TX_KEY_PREFIX + session_id
        raw_tx = self._redis.get(tx_key)
        snapshot = json.loads(raw_tx) if raw_tx else {"tables": {}}
        tables = snapshot.setdefault("tables", {})
        if table_name not in tables:
            tables[table_name] = self._redis.get(self._key(session_id, table_name))
            self._redis.setex(tx_key, REDIS_TTL_SECONDS, json.dumps(snapshot))

    @staticmethod
    def _empty_state() -> dict:
        return {
            "inserts":       [],
            "updates":       [],
            "deletes":       [],
            "count_delta":   0,
            "last_modified": time.time(),
        }
