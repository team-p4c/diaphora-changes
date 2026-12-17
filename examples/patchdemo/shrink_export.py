"""Copy a Diaphora export database, dropping most tables and clearing the columns diaphora-changes does not read.

usage: python3 shrink_export.py <export.sqlite> <output.sqlite>
"""

import shutil
import sqlite3
import sys
from pathlib import Path

KEEP_TABLES = {"functions", "version"}
KEEP_COLUMNS = {
    "id", "name", "address", "rva", "nodes", "edges", "instructions", "names",
    "constants", "cyclomatic_complexity", "loops", "mnemonics", "assembly", "clean_assembly",
    "prototype", "pseudocode", "clean_pseudo",
}

source, destination = sys.argv[1], sys.argv[2]
shutil.copyfile(source, destination)
connection = sqlite3.connect(destination)
tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
for table in tables:
    if table not in KEEP_TABLES and not table.startswith("sqlite_"):
        connection.execute(f"DROP TABLE {table}")
columns = [row[1] for row in connection.execute("PRAGMA table_info(functions)")]
cleared = ", ".join(f"{column} = NULL" for column in columns if column not in KEEP_COLUMNS)
connection.execute(f"UPDATE functions SET {cleared}")
for (index,) in connection.execute(
    "SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL"
).fetchall():
    connection.execute(f"DROP INDEX {index}")
for table in ("sqlite_stat1", "sqlite_stat4"):
    connection.execute(f"DROP TABLE IF EXISTS {table}")
connection.commit()
connection.execute("PRAGMA journal_mode = DELETE")
connection.execute("VACUUM")
connection.close()
for suffix in ("-shm", "-wal"):
    Path(destination + suffix).unlink(missing_ok=True)
