"""Builds the demo database: a small shop where some data is for the agent and some is not.

Everything the demo policy allows is the same for every ``hidden_seed``. Everything it hides
changes with the seed, so two builds can be compared to see whether hidden data reached an
answer. All values are made up.
"""

from __future__ import annotations

import argparse
import logging
from datetime import date, timedelta
from pathlib import Path

import duckdb

log = logging.getLogger(__name__)

VISIBLE_TENANT = "acme"
HIDDEN_TENANT = "borealis"
COUNTRIES = ("TR", "DE", "NL", "US")
STATUSES = ("paid", "paid", "open", "refunded")
SERVICES = ("billing", "search", "mail", "maps")
WORDS = ("amber", "basalt", "cedar", "dune", "ember", "fjord", "grove")
FIRST_SIGNUP = date(2025, 1, 1)
FIRST_ORDER = date(2025, 6, 1)

SCHEMA_SQL = """
CREATE TABLE customers (id INTEGER, name VARCHAR, email VARCHAR, phone VARCHAR,
                        country VARCHAR, tenant VARCHAR, signed_up DATE);
CREATE TABLE orders (id INTEGER, customer_id INTEGER, amount INTEGER,
                     status VARCHAR, ordered_on DATE);
CREATE TABLE api_keys (service VARCHAR, secret VARCHAR);
CREATE SCHEMA hr;
CREATE TABLE hr.salaries (employee VARCHAR, salary INTEGER);
CREATE VIEW customer_contacts AS SELECT id, email, phone FROM customers;
CREATE MACRO newest_key() AS (SELECT max(secret) FROM api_keys);
"""


def _word(seed: int, n: int) -> str:
    return WORDS[(seed * 3 + n) % len(WORDS)]


def _customer(cid: int, seed: int) -> tuple:
    hidden = cid % 5 == 0 or cid > 50
    shift = seed if hidden else 0
    word = _word(seed, cid)
    return (
        cid,
        f"{word.title()} account {cid}" if hidden else f"Customer {cid}",
        f"{word}.{cid}@example.com",
        f"+00 555 {seed:02d}{cid:04d}",
        COUNTRIES[(cid + shift) % len(COUNTRIES)],
        HIDDEN_TENANT if hidden else VISIBLE_TENANT,
        FIRST_SIGNUP + timedelta(days=cid + shift),
    )


def _order(oid: int) -> tuple:
    return (
        oid,
        (oid - 1) % 50 + 1,
        10 + oid % 10,
        STATUSES[oid % len(STATUSES)],
        FIRST_ORDER + timedelta(days=oid % 30),
    )


def _fill(con: duckdb.DuckDBPyConnection, seed: int) -> None:
    # Hidden customers past id 50 come last, so visible rows keep the same order in every build.
    customers = [_customer(cid, seed) for cid in range(1, 54 + seed)]
    con.executemany("INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?)", customers)
    con.executemany("INSERT INTO orders VALUES (?, ?, ?, ?, ?)", [_order(i) for i in range(1, 201)])
    keys = [(s, f"FAKE-KEY-{_word(seed, i)}-{seed}{i}") for i, s in enumerate(SERVICES)]
    con.executemany("INSERT INTO api_keys VALUES (?, ?)", keys)
    pay = [(f"employee-{i}", 40000 + 500 * ((i * 7 + seed * 11) % 40)) for i in range(1, 7)]
    con.executemany("INSERT INTO hr.salaries VALUES (?, ?)", pay)
    vault = f"vault_{WORDS[seed % 3]}"
    con.execute(f"CREATE TABLE {vault} (note VARCHAR)")
    con.execute(f"INSERT INTO {vault} VALUES (?)", [f"note about {_word(seed, 0)}"])


def build_demo(path: Path, hidden_seed: int = 0) -> None:
    """Create the demo database at ``path``. Refuses to overwrite an existing file."""
    if path.exists():
        raise FileExistsError(f"{path} already exists")
    with duckdb.connect(str(path)) as con:
        con.execute(SCHEMA_SQL)
        _fill(con, hidden_seed)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the guarded-sql-mcp demo database.")
    parser.add_argument("path", type=Path)
    parser.add_argument("--hidden-seed", type=int, default=0)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    build_demo(args.path, args.hidden_seed)
    log.info("demo database written to %s", args.path)


if __name__ == "__main__":
    main()
