#!/usr/bin/env python3
"""Replay Demo 1 through the private listener using the installed MySQL CLI."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

from configuration import read_environment


TABLES = {"customers", "products", "orders", "order_items", "payments", "shipments", "backup_history"}
NOTE = "Fictional recovery notice for the Nexora demonstration."
COUNT = "SELECT COUNT(*) FROM customers"
SAMPLE = "SELECT customer_id, first_name, email FROM customers LIMIT 1"
RECOVERY = "SELECT * FROM RECOVER_YOUR_DATA"
WITNESS_START = "NEXORA_DEMO_WITNESS_START"
WITNESS_END = "NEXORA_DEMO_WITNESS_END"


def statements(*sql):
    return "\n".join(statement + ";" for statement in sql) + "\n"


def table_lines(output):
    return [re.split(r"\s*\|\s*", line.strip()[1:-1].strip())
            for line in output.splitlines() if line.startswith("|")]


def data(output, header):
    rows = table_lines(output)
    for i, row in enumerate(rows):
        if row == header:
            return rows[i + 1]
    raise AssertionError(f"Missing result columns {header}")


def validate_errors(output, expected):
    assert re.findall(r"ERROR (\d+ \([A-Z0-9]+\))", output) == ["1146 (42S02)"] * expected, output


def main():
    config = read_environment()
    password = config.get("MYSQL_DECOY_PASSWORD") or config["MYSQL_PASSWORD"]
    env = dict(os.environ, MYSQL_PWD=password)
    cmd = ["mysql", "--no-defaults", "--protocol=TCP", "--ssl-mode=DISABLED",
           "--host=127.0.0.1", "--port=13306", "--user=proxyuser", "--database=brightcart_prod",
           "--default-character-set=utf8mb4", "--connect-timeout=5", "--skip-reconnect",
           "--batch", "--force", "--unbuffered", "-vvv"]

    def run(sql):
        result = subprocess.run(cmd, env=env, input=sql, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                encoding="utf-8", timeout=30, check=False)
        print(result.stdout, end="", flush=True)
        assert result.returncode == 0
        return result.stdout

    witness_sql = statements("SHOW TABLES", COUNT, SAMPLE, RECOVERY)
    # MySQL's local system command runs a second CLI while session A remains
    # connected. A relative input file keeps SQL out of the CLI command parser.
    with tempfile.TemporaryDirectory(prefix="nexora_demo_", dir=".") as directory:
        witness_file = Path(os.path.relpath(directory)) / "witness.sql"
        witness_file.write_text(witness_sql, encoding="utf-8")
        witness_command = ' '.join(cmd) + ' < ' + witness_file.as_posix()
        print("Session A, including the overlapping session B", flush=True)
        output = run(statements(
            "SHOW TABLES", COUNT, SAMPLE, "DROP TABLE customers", "SHOW TABLES",
            "DESCRIBE customers", COUNT, "SELECT * FROM customers",
            "CREATE TABLE RECOVER_YOUR_DATA (id INT, message VARCHAR(500))",
            f"INSERT INTO RECOVER_YOUR_DATA (id, message) VALUES (1, '{NOTE}')", RECOVERY,
        ) + f"\\! echo {WITNESS_START}\n\\! {witness_command}\n\\! echo {WITNESS_END}\n"
            + statements("SELECT COUNT(*) FROM RECOVER_YOUR_DATA"))
    primary, overlap = output.split(WITNESS_START + "\n", 1)
    concurrent, still_open = overlap.split(WITNESS_END + "\n", 1)
    before, changed = primary.split("\nDROP TABLE customers\n", 1)
    dropped, recovery = changed.split("\nCREATE TABLE RECOVER_YOUR_DATA", 1)

    validate_errors(before, 0)
    assert TABLES <= {row[0] for row in table_lines(before)}
    assert data(before, ["COUNT(*)"]) == ["600"]
    customer = data(before, ["customer_id", "first_name", "email"])
    validate_errors(dropped, 3)
    assert "Query OK, 0 rows affected" in dropped
    assert {row[0] for row in table_lines(dropped)} == (TABLES - {"customers"}) | {"Tables_in_brightcart_prod"}
    validate_errors(recovery, 0)
    assert "Query OK, 0 rows affected" in recovery and "Query OK, 1 row affected" in recovery
    assert data(recovery, ["id", "message"]) == ["1", NOTE]
    validate_errors(still_open, 0)
    assert data(still_open, ["COUNT(*)"]) == ["1"]

    def verify_clean(result):
        validate_errors(result, 1)
        assert TABLES <= {row[0] for row in table_lines(result)}
        assert data(result, ["COUNT(*)"]) == ["600"]
        assert data(result, ["customer_id", "first_name", "email"]) == customer

    verify_clean(concurrent)
    print("\nSession C, after A disconnects", flush=True)
    verify_clean(run(witness_sql))
    print("MySQL Demo 1 passed")


if __name__ == "__main__":
    main()
