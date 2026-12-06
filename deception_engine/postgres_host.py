"""Pure fictional host and bounded PostgreSQL scratch operations."""

import re

from models import DecisionResponse
from virtual_host import PERSONALITY, VirtualHost, analyze


HOST_KEY = ":pg_host"
IDENT = r"[A-Za-z_][A-Za-z_0-9]{0,62}"
CREATE = re.compile(rf"create\s+table\s+({IDENT})\s*\(\s*({IDENT})\s+text\s*\)", re.I | re.ASCII)
COPY = re.compile(rf"copy\s+({IDENT})\s+from\s+program\s+'((?:[^']|'')*)'", re.I | re.ASCII)
PROGRAM_LITERAL = re.compile(r"\bprogram\s+'((?:[^']|'')*)'", re.I | re.ASCII)
SELECT = re.compile(rf"select\s+(\*|count\(\*\)|{IDENT})\s+from\s+(?:public\.)?({IDENT})", re.I | re.ASCII)
SPECIAL = re.compile(r"(?:copy\b|create\s+table\b)", re.I | re.ASCII)
MAX_ROWS = 128
MAX_TABLES = 16
SQLSTATE = {"ambiguous": "0A000", "unsupported": "0A000", "malformed": "22023", "denied": "42501",
            "missing_resource": "58P01", "unknown_content": "0A000", "limit_exceeded": "54000"}


def rejected(state, message, evidence=None):
    return DecisionResponse(mode="block", sqlstate=state, error_msg=message, host_operation=evidence)


def failed_copy(sql, outcome):
    if not re.match(r"copy\b", sql, re.I | re.ASCII):
        return None
    carrier = PROGRAM_LITERAL.search(sql)
    result = analyze(carrier[1].replace("''", "'") if carrier else "")
    if result.operation == "unmodeled_program":
        result.operation = "copy_attempt"
    result.outcome, result.exit_status = outcome, 1
    return result.evidence()


def statement(sql, catalog, *, idle, base_relation):
    """Operate on a caller-owned catalog snapshot. Persist only successful commands."""
    sql = sql.strip().removesuffix(";").rstrip()
    create, copy, select = (pattern.fullmatch(sql) for pattern in (CREATE, COPY, SELECT))
    if create:
        table, column = (identifier.lower() for identifier in create.groups())
        if not idle:
            return rejected("0A000", "Scratch creation requires autocommit")
        if table.startswith("pg_") or table in catalog or base_relation(table):
            return rejected("42P07", "Relation already exists")
        if len(catalog) - (HOST_KEY in catalog) >= MAX_TABLES:
            return rejected("54000", "Session scratch table limit reached")
        catalog[table] = {"pg_scratch": True, "columns": [
            {"name": column, "type": "sentence", "sql_type": "text", "nullable": True}], "rows": []}
        return DecisionResponse(mode="fake", command="create_table", strategy_id="D6")
    if copy:
        table, command = copy[1].lower(), copy[2].replace("''", "'")
        result = analyze(command)
        relation = catalog.get(table)
        if not idle or not relation or not relation.get("pg_scratch"):
            result.outcome, result.exit_status = "denied", 126
            return rejected("0A000" if not idle else "42P01", "COPY requires an autocommit scratch relation", result.evidence())
        prior = catalog.get(HOST_KEY, {})
        # Legacy sessions used booleans for files and integers for processes.
        # Their live connection state expires or is removed when the proxy restarts.
        prior = {key: entries for key, entries in prior.items() if all(isinstance(value, dict) for value in entries.values())}
        state = {name: entries.copy() for name, entries in prior.items()}
        result = VirtualHost(PERSONALITY, state).run(command, result)
        if result.outcome != "supported":
            return rejected(SQLSTATE[result.outcome], result.stderr, result.evidence())
        lines = result.stdout
        if len(relation["rows"]) + len(lines) > MAX_ROWS:
            result.outcome, result.exit_status = "limit_exceeded", 1
            result.changes.clear()
            return rejected("54000", "Session scratch row limit reached", result.evidence())
        if state != prior:
            catalog[HOST_KEY] = state
        column = relation["columns"][0]["name"]
        relation["rows"].extend({column: line} for line in lines)
        return DecisionResponse(mode="fake", command="copy", affected_rows=len(lines),
                                strategy_id="D6", host_operation=result.evidence())
    if SPECIAL.match(sql):
        return rejected("0A000", "Unsupported scratch statement", failed_copy(sql, "unsupported"))
    if select and (relation := catalog.get(select[2].lower())) and relation.get("pg_scratch"):
        column = relation["columns"][0]["name"]
        projection = select[1].lower()
        if projection == "count(*)":
            return DecisionResponse(mode="fake", columns=["count"], column_types=["bigint"],
                                    rows=[{"count": len(relation["rows"])}])
        if projection not in {"*", column}:
            return rejected("42703", "Column does not exist")
        return DecisionResponse(mode="fake", columns=[column], column_types=["text"], rows=relation["rows"])
    return None
