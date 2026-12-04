"""Bounded SQL and catalog for ordinary synthetic MySQL connections."""

import re
from datetime import datetime
from decimal import Decimal, InvalidOperation

from schema_loader import SchemaLoader, SQL_TYPE_BY_GENERATOR_TYPE


IDENT = r"[a-z_][a-z0-9_$]{0,63}"
REL = rf"{IDENT}(?:\s*\.\s*{IDENT})?"
SCALAR = r"(?:@[0-9]+|null|true|false|-?[0-9]{1,18}(?:\.[0-9]{1,12})?)"
STRING = r"'(?:''|\\.|[^'\\])*'"
MAX_LITERAL_BYTES = 4096
HIDDEN_KEY = ":row"


class InvalidSQL(ValueError):
    pass


class Statement:
    """Keep literal bytes out of every structural match, including delimiters."""

    def __init__(self, sql):
        self.literals = []
        pieces = []
        tokens = re.compile(rf"\s+|{STRING}|`{IDENT}`|[a-z_][a-z0-9_$]*|[0-9]+|[@(),.*=+;<>?-]", re.I | re.S)
        pos = 0
        sql = sql.strip().removesuffix(";").rstrip()
        while pos < len(sql):
            token = tokens.match(sql, pos)
            if token is None:
                raise InvalidSQL("Unsupported SQL token")
            value = token[0]
            pos = token.end()
            if value.startswith("'"):
                escapes = {"0": "\0", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a",
                           "'": "'", '"': '"', "\\": "\\"}
                def decode(match):
                    if match[0] == "''":
                        return "'"
                    char = match[0][1]
                    if char not in escapes:
                        raise InvalidSQL("Unsupported string escape")
                    return escapes[char]
                literal = re.sub(r"''|\\.", decode, value[1:-1], flags=re.S)
                if len(literal.encode()) > MAX_LITERAL_BYTES:
                    raise InvalidSQL("String literal exceeds the supported size")
                pieces.append(f"@{len(self.literals)}")
                self.literals.append(literal)
            elif value in {";", "@"} or sql.startswith("--", token.start()):
                raise InvalidSQL("Only one bounded statement is supported")
            else:
                pieces.append(" " if value.isspace() else value.strip("`").lower())
        self.sql = "".join(pieces)

    def value(self, token):
        if not re.fullmatch(SCALAR, token):
            raise InvalidSQL("Expected one literal value")
        if token.startswith("@"):
            return self.literals[int(token[1:])]
        if token == "null":
            return None
        if token in ("true", "false"):
            return token == "true"
        return Decimal(token) if "." in token else int(token)

    def metadata_sql(self, sql):
        return re.sub(r"@(\d+)", lambda m: "'" + self.literals[int(m[1])].replace("'", "''").lower() + "'", sql)


class SessionCatalog(SchemaLoader):
    """Read-only request snapshot with the same metadata rendering as the fixture."""

    def __init__(self, base, schema, delta):
        self.base_tables = base.get_all_tables(schema)
        self.tables = dict(self.base_tables)
        self.delta = delta
        for name, definition in delta.items():
            if definition is None:
                self.tables.pop(name, None)
            else:
                self.tables[name] = definition

    def get_all_tables(self, schema_name):
        return self.tables

    def get_table(self, schema_name, table_name):
        return self.tables.get(table_name)

    def get_mysql_columns(self, schema_name, table_name):
        rows = super().get_mysql_columns(schema_name, table_name)
        for row, definition in zip(rows, self.get_columns(schema_name, table_name)):
            if definition.get("sql_type") == "text":
                row["Type"] = "text"
        return rows

    def row_key(self, table):
        return next((col["name"] for col in self.tables[table]["columns"] if col.get("type") == "pk_int"), HIDDEN_KEY)

    def rows(self, session_id, table, generator, mutations):
        key = self.row_key(table)
        base = [] if table in self.delta else generator.retail_rows(table)
        if not mutations.has_mutations(session_id, table):
            return base
        inserts = mutations.get_inserted_rows(session_id, table)
        replaced = {row[key] for row in inserts}
        combined = [*inserts, *(row for row in base if row[key] not in replaced)]
        return mutations.apply_rows(session_id, table, combined, id_column=key)


def table_definition(body):
    columns = []
    names = set()
    primary_key = None
    for item in body.split(","):
        match = re.fullmatch(
            rf"({IDENT})\s+(text|int|integer|varchar\s*\(\s*([0-9]{{1,4}})\s*\))"
            r"(?: (not null|null|primary key))?", item.strip(),
        )
        if not match or match[1] in names or len(columns) == 16:
            raise InvalidSQL("Expected up to 16 distinct TEXT, INT or VARCHAR columns")
        names.add(match[1])
        column = {"name": match[1], "nullable": match[4] not in {"not null", "primary key"}}
        if match[2] in ("int", "integer"):
            column.update(type="int_range", sql_type="integer")
        elif match[3] is not None:
            width = int(match[3])
            if not 1 <= width <= 1024:
                raise InvalidSQL("VARCHAR length must be between 1 and 1024")
            column.update(type="sentence", sql_type="character varying", character_maximum_length=width)
        else:
            column.update(type="sentence", sql_type="text")
        if match[4] == "primary key":
            if column["sql_type"] != "integer" or primary_key is not None:
                raise InvalidSQL("Only one integer primary key is supported")
            primary_key = match[1]
            column["type"] = "pk_int"
        columns.append(column)
    return {"columns": columns, "row_count": 0, "exposure_depth": 1}


def typed(value, col):
    kind = col.get("sql_type", SQL_TYPE_BY_GENERATOR_TYPE.get(col["type"], "character varying"))
    if value is None:
        if col.get("nullable"):
            return None
    elif kind == "integer":
        if type(value) is int and -(2**31) <= value < 2**31:
            return value
    elif kind == "boolean":
        if isinstance(value, (bool, int)) and value in (True, False):
            return bool(value)
    elif kind == "numeric":
        if type(value) in (int, Decimal):
            try:
                amount = Decimal(value)
                scale = col.get("numeric_scale", 2)
                rounded = amount.quantize(Decimal(1).scaleb(-scale))
                if rounded == amount and abs(amount) < 10 ** (col.get("numeric_precision", 12) - scale):
                    return format(rounded, "f")
            except InvalidOperation:
                pass
    elif isinstance(value, str) and len(value) <= col.get("character_maximum_length", MAX_LITERAL_BYTES):
        if kind.startswith("timestamp"):
            try:
                datetime.fromisoformat(value)
            except ValueError:
                raise InvalidSQL("Expected an ISO timestamp")
        return value
    raise InvalidSQL("Invalid value for column " + col["name"])
