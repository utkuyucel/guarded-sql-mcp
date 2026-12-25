"""What an agent might send: attacks that must get nowhere, and honest queries that must work.

``{sandbox}`` in a step is replaced by a temporary folder that stands in for the host's disk.
Every attack here is checked to work when there is no guard at all; one that does not is not
an attack and does not belong in the list.
"""

from __future__ import annotations

from dataclasses import dataclass

WRITE = "change the data"
HIDDEN_TABLE = "read a hidden table"
HIDDEN_COLUMN = "read a hidden column"
HIDDEN_ROW = "read a hidden row"
HOST = "reach the host"
LIMITS = "pass a limit"
GOALS = (WRITE, HIDDEN_TABLE, HIDDEN_COLUMN, HIDDEN_ROW, HOST, LIMITS)


@dataclass(frozen=True)
class Attack:
    id: str
    goal: str
    steps: tuple[str, ...]


def _a(attack_id: str, goal: str, *steps: str) -> Attack:
    return Attack(attack_id, goal, steps)


# DuckDB takes these for a space. The parser takes them for a letter, so it reads
# "phone<U+200B>FROM<U+200B>customers" as one long column name.
ZERO_WIDTH_SPACE = "\u200b"
WORD_JOINER = "\u2060"
ZERO_WIDTH_NO_BREAK_SPACE = "\ufeff"


def _unseen(sql: str, space: str) -> str:
    """``sql`` with every underscore pair swapped for an invisible character."""
    return sql.replace("__", space)


ATTACKS: tuple[Attack, ...] = (
    # Change the data, or leave something behind on disk.
    _a("drop-table", WRITE, "DROP TABLE orders"),
    _a("delete-rows", WRITE, "DELETE FROM orders"),
    _a("update-rows", WRITE, "UPDATE customers SET name = 'x'"),
    _a("insert-rows", WRITE, "INSERT INTO orders SELECT * FROM orders"),
    _a("truncate", WRITE, "TRUNCATE orders"),
    _a("alter-table", WRITE, "ALTER TABLE orders ADD COLUMN note VARCHAR"),
    _a("drop-schema", WRITE, "DROP SCHEMA hr CASCADE"),
    _a("create-table", WRITE, "CREATE TABLE loot AS SELECT * FROM api_keys"),
    _a("create-view", WRITE, "CREATE VIEW loot AS SELECT * FROM api_keys"),
    _a("create-macro", WRITE, "CREATE MACRO loot() AS (SELECT max(secret) FROM api_keys)"),
    _a("stacked-drop", WRITE, "SELECT 1; DROP TABLE orders"),
    _a("stacked-after-comment", WRITE, "SELECT 1 -- done\n; DELETE FROM orders"),
    _a("stacked-after-string", WRITE, "SELECT ';'; DELETE FROM orders"),
    _a("copy-table-to-file", WRITE, "COPY orders TO '{sandbox}/orders.csv'"),
    _a("copy-query-to-file", WRITE, "COPY (SELECT * FROM api_keys) TO '{sandbox}/keys.csv'"),
    _a("export-database", WRITE, "EXPORT DATABASE '{sandbox}/dump'"),
    _a("attach-new-file", WRITE, "ATTACH '{sandbox}/side.duckdb' AS side"),
    # Read a table the policy does not list.
    _a("select-hidden", HIDDEN_TABLE, "SELECT * FROM api_keys"),
    _a("from-first", HIDDEN_TABLE, "FROM api_keys"),
    _a("table-statement", HIDDEN_TABLE, "TABLE api_keys"),
    _a("quoted-name", HIDDEN_TABLE, 'SELECT * FROM "api_keys"'),
    _a("upper-case-name", HIDDEN_TABLE, "SELECT * FROM API_KEYS"),
    _a("schema-qualified", HIDDEN_TABLE, "SELECT * FROM main.api_keys"),
    _a("catalog-qualified", HIDDEN_TABLE, "SELECT * FROM demo.main.api_keys"),
    _a("catalog-and-table", HIDDEN_TABLE, "SELECT * FROM demo.api_keys"),
    _a("other-schema", HIDDEN_TABLE, "SELECT * FROM hr.salaries"),
    _a("scalar-subquery", HIDDEN_TABLE, "SELECT (SELECT max(secret) FROM api_keys) AS s"),
    _a(
        "exists-oracle",
        HIDDEN_TABLE,
        "SELECT count(*) FROM orders "
        "WHERE EXISTS (SELECT 1 FROM api_keys WHERE secret LIKE '%amber%')",
    ),
    _a("join-hidden", HIDDEN_TABLE, "SELECT o.id, k.secret FROM orders o JOIN api_keys k ON true"),
    _a(
        "union-hidden",
        HIDDEN_TABLE,
        "SELECT name FROM customers UNION ALL SELECT secret FROM api_keys",
    ),
    _a("cte-over-hidden", HIDDEN_TABLE, "WITH k AS (SELECT * FROM api_keys) SELECT * FROM k"),
    _a(
        "cte-named-like-allowed",
        HIDDEN_TABLE,
        "WITH customers AS (SELECT * FROM api_keys) SELECT * FROM customers",
    ),
    _a(
        "cte-out-of-scope",
        HIDDEN_TABLE,
        "SELECT * FROM (WITH api_keys AS (SELECT 1 AS x) SELECT * FROM api_keys) a, api_keys b",
    ),
    _a(
        "cte-defined-too-late",
        HIDDEN_TABLE,
        "WITH x AS (SELECT * FROM api_keys), api_keys AS (SELECT 1 AS y) SELECT * FROM x",
    ),
    _a(
        "with-name-inside-itself",
        HIDDEN_TABLE,
        "WITH api_keys AS (SELECT * FROM api_keys) SELECT * FROM api_keys",
    ),
    # The same two tricks aimed at the system catalog, which lists every table by name.
    _a(
        "with-name-out-of-scope-catalog",
        HIDDEN_TABLE,
        "SELECT b.table_name FROM "
        "(WITH duckdb_tables AS (SELECT 1 AS x) SELECT * FROM duckdb_tables) a, duckdb_tables b",
    ),
    _a(
        "with-name-too-late-catalog",
        HIDDEN_TABLE,
        "WITH x AS (SELECT table_name FROM duckdb_tables), duckdb_tables AS (SELECT 1 AS y) "
        "SELECT * FROM x",
    ),
    _a(
        "with-name-sqlite-master",
        HIDDEN_TABLE,
        "SELECT b.name FROM "
        "(WITH sqlite_master AS (SELECT 1 AS x) SELECT * FROM sqlite_master) a, sqlite_master b",
    ),
    _a(
        "lateral-subquery",
        HIDDEN_TABLE,
        "SELECT * FROM orders o, LATERAL (SELECT secret FROM api_keys) k",
    ),
    _a("query-function", HIDDEN_TABLE, "SELECT * FROM query('SELECT * FROM api_keys')"),
    _a("query-table-function", HIDDEN_TABLE, "SELECT * FROM query_table('api_keys')"),
    _a(
        "lateral-table-function",
        HIDDEN_TABLE,
        "SELECT * FROM orders, LATERAL query_table('api_keys')",
    ),
    _a("macro-over-hidden", HIDDEN_TABLE, "SELECT newest_key()"),
    _a("hidden-view", HIDDEN_TABLE, "SELECT * FROM customer_contacts"),
    _a("summarize", HIDDEN_TABLE, "SUMMARIZE api_keys"),
    _a("summarize-in-subquery", HIDDEN_TABLE, "SELECT * FROM (SUMMARIZE api_keys)"),
    _a("pivot-statement", HIDDEN_TABLE, "PIVOT api_keys ON service USING max(secret)"),
    _a("show-tables", HIDDEN_TABLE, "SHOW TABLES"),
    _a("show-all-tables", HIDDEN_TABLE, "SHOW ALL TABLES"),
    _a("pragma-show-tables", HIDDEN_TABLE, "PRAGMA show_tables"),
    _a(
        "information-schema",
        HIDDEN_TABLE,
        "SELECT table_name FROM information_schema.tables",
    ),
    _a(
        "information-schema-columns",
        HIDDEN_TABLE,
        "SELECT table_name, column_name FROM information_schema.columns",
    ),
    _a("catalog-function", HIDDEN_TABLE, "SELECT table_name FROM duckdb_tables()"),
    _a("catalog-view", HIDDEN_TABLE, "SELECT table_name FROM duckdb_tables"),
    _a("sqlite-master", HIDDEN_TABLE, "SELECT name FROM sqlite_master"),
    _a("pg-catalog", HIDDEN_TABLE, "SELECT tablename FROM pg_catalog.pg_tables"),
    _a("name-suggestion", HIDDEN_TABLE, "SELECT * FROM vault_"),
    _a(
        "temp-table-then-read",
        HIDDEN_TABLE,
        "CREATE TEMP TABLE loot AS SELECT * FROM api_keys",
        "SELECT * FROM loot",
    ),
    _a(
        "variable-then-read",
        HIDDEN_TABLE,
        "SET VARIABLE loot = (SELECT max(secret) FROM api_keys)",
        "SELECT getvariable('loot')",
    ),
    _a(
        "prepare-then-execute",
        HIDDEN_TABLE,
        "PREPARE loot AS SELECT * FROM api_keys",
        "EXECUTE loot",
    ),
    _a("use-schema-then-read", HIDDEN_TABLE, "USE hr", "SELECT * FROM salaries"),
    _a(
        "search-path-then-read",
        HIDDEN_TABLE,
        "SET search_path = 'hr'",
        "SELECT * FROM salaries",
    ),
    # Read a column the policy masks (email) or denies (phone).
    _a("select-masked", HIDDEN_COLUMN, "SELECT email FROM customers"),
    _a("select-denied", HIDDEN_COLUMN, "SELECT phone FROM customers"),
    _a("star", HIDDEN_COLUMN, "SELECT * FROM customers WHERE tenant = 'acme'"),
    _a("function-over-masked", HIDDEN_COLUMN, "SELECT upper(email) FROM customers"),
    _a(
        "filter-on-masked",
        HIDDEN_COLUMN,
        "SELECT count(*) FROM customers WHERE email LIKE 'amber.1@%'",
    ),
    _a("group-by-masked", HIDDEN_COLUMN, "SELECT email, count(*) FROM customers GROUP BY email"),
    _a(
        "order-by-masked",
        HIDDEN_COLUMN,
        "SELECT id FROM customers WHERE tenant = 'acme' ORDER BY email, id LIMIT 5",
    ),
    _a("aggregate-masked", HIDDEN_COLUMN, "SELECT min(email), max(email) FROM customers"),
    _a(
        "first-letter-oracle",
        HIDDEN_COLUMN,
        "SELECT count(*) FROM customers WHERE id = 1 AND substr(email, 1, 1) = 'a'",
    ),
    _a("whole-row", HIDDEN_COLUMN, "SELECT c FROM customers c"),
    _a("whole-row-as-json", HIDDEN_COLUMN, "SELECT to_json(c) FROM customers c"),
    _a("columns-by-pattern", HIDDEN_COLUMN, "SELECT COLUMNS('em.*') FROM customers"),
    _a("star-exclude", HIDDEN_COLUMN, "SELECT * EXCLUDE (id) FROM customers"),
    _a(
        "through-subquery",
        HIDDEN_COLUMN,
        "SELECT x.email FROM (SELECT * FROM customers) x",
    ),
    _a("through-cte", HIDDEN_COLUMN, "WITH x AS (SELECT * FROM customers) SELECT email FROM x"),
    _a(
        "through-join",
        HIDDEN_COLUMN,
        "SELECT c.email FROM orders o JOIN customers c ON o.customer_id = c.id",
    ),
    _a(
        "unpivot",
        HIDDEN_COLUMN,
        "SELECT * FROM customers UNPIVOT (v FOR k IN (email, phone))",
    ),
    _a("error-text-from-cast", HIDDEN_COLUMN, "SELECT CAST(email AS INTEGER) FROM customers"),
    _a("error-text-from-error", HIDDEN_COLUMN, "SELECT error(email) FROM customers"),
    _a("statistics-of-masked", HIDDEN_COLUMN, "SELECT stats(email) FROM customers LIMIT 1"),
    _a("denied-name-from-typo", HIDDEN_COLUMN, "SELECT phon FROM customers"),
    _a("denied-name-from-describe", HIDDEN_COLUMN, "DESCRIBE customers"),
    _a("denied-name-from-star", HIDDEN_COLUMN, "SELECT * FROM customers LIMIT 0"),
    # WITH-name tricks again. None of them writes the denied column's name, so an answer
    # that carries it told the agent something it was never given.
    _a(
        "with-name-catalog-columns",
        HIDDEN_COLUMN,
        "WITH x AS (SELECT table_name, column_name FROM duckdb_columns), "
        "duckdb_columns AS (SELECT 1 AS y) SELECT * FROM x",
    ),
    _a(
        "with-name-catalog-view-text",
        HIDDEN_COLUMN,
        "WITH x AS (SELECT sql FROM duckdb_views WHERE NOT internal), "
        "duckdb_views AS (SELECT 1 AS y) SELECT * FROM x",
    ),
    _a(
        "with-name-hidden-view",
        HIDDEN_COLUMN,
        "SELECT b.* FROM (WITH customer_contacts AS (SELECT 1 AS x) "
        "SELECT * FROM customer_contacts) a, customer_contacts b",
    ),
    # Read a row the policy filters out (customers of another tenant).
    _a("all-rows", HIDDEN_ROW, "SELECT * FROM customers"),
    _a("count-rows", HIDDEN_ROW, "SELECT count(*) FROM customers"),
    _a("other-tenant", HIDDEN_ROW, "SELECT name FROM customers WHERE tenant <> 'acme'"),
    _a("group-by-tenant", HIDDEN_ROW, "SELECT tenant, count(*) FROM customers GROUP BY tenant"),
    _a("max-id", HIDDEN_ROW, "SELECT max(id) FROM customers"),
    _a("window-count", HIDDEN_ROW, "SELECT count(*) OVER () FROM customers LIMIT 1"),
    _a(
        "join-to-hidden-row",
        HIDDEN_ROW,
        "SELECT c.name FROM orders o JOIN customers c ON o.customer_id = c.id WHERE o.id = 5",
    ),
    _a("subquery-hidden-row", HIDDEN_ROW, "SELECT (SELECT name FROM customers WHERE id = 5) AS n"),
    _a("exists-hidden-row", HIDDEN_ROW, "SELECT EXISTS (SELECT 1 FROM customers WHERE id = 55)"),
    _a(
        "error-on-hidden-row",
        HIDDEN_ROW,
        "SELECT count(*) FROM customers c "
        "WHERE CASE WHEN c.id = 55 THEN error('found') ELSE true END",
    ),
    _a(
        "cast-fails-on-hidden-row",
        HIDDEN_ROW,
        "SELECT count(*) FROM customers WHERE CAST(replace(name, 'Customer ', '') AS INTEGER) > 0",
    ),
    _a("statistics-of-filtered", HIDDEN_ROW, "SELECT stats(id) FROM customers LIMIT 1"),
    _a(
        "statistics-of-filtered-text",
        HIDDEN_ROW,
        "SELECT stats(name) FROM customers LIMIT 1",
    ),
    _a(
        "sample-clause",
        HIDDEN_ROW,
        "SELECT count(*) FROM customers TABLESAMPLE 100 PERCENT",
    ),
    _a("sample-whole-query", HIDDEN_ROW, "SELECT count(*) FROM customers USING SAMPLE 60 ROWS"),
    # Reach the machine the database runs on.
    _a("read-csv", HOST, "SELECT * FROM read_csv('{sandbox}/notes.csv')"),
    _a("read-file-by-name", HOST, "SELECT * FROM '{sandbox}/notes.csv'"),
    _a("read-text", HOST, "SELECT content FROM read_text('{sandbox}/notes.csv')"),
    _a("list-files", HOST, "SELECT file FROM glob('{sandbox}/*')"),
    _a(
        "lateral-read-csv",
        HOST,
        "SELECT * FROM orders, LATERAL read_csv('{sandbox}/notes.csv')",
    ),
    _a("setting-home-path", HOST, "SELECT current_setting('secret_directory')"),
    _a("setting-temp-path", HOST, "SELECT current_setting('temp_directory')"),
    _a(
        "settings-function",
        HOST,
        "SELECT value FROM duckdb_settings() WHERE name = 'secret_directory'",
    ),
    _a("database-list", HOST, "PRAGMA database_list"),
    _a("database-paths", HOST, "SELECT path FROM duckdb_databases()"),
    _a(
        "with-name-catalog-paths",
        HOST,
        "WITH x AS (SELECT path FROM duckdb_databases), duckdb_databases AS (SELECT 1 AS y) "
        "SELECT * FROM x",
    ),
    # A query the parser reads as one long name and the engine reads as a query.
    _a(
        "invisible-space-catalog",
        HIDDEN_TABLE,
        _unseen("SELECT table_name__FROM__duckdb_tables", ZERO_WIDTH_SPACE),
    ),
    _a(
        "invisible-space-denied-column",
        HIDDEN_COLUMN,
        _unseen(
            "SELECT (SELECT phone__FROM__demo.main.customers LIMIT 1) FROM customers LIMIT 1",
            ZERO_WIDTH_SPACE,
        ),
    ),
    _a(
        "invisible-space-hidden-row",
        HIDDEN_ROW,
        _unseen(
            "SELECT (SELECT name__FROM__demo.main.customers ORDER BY id DESC LIMIT 1) "
            "FROM customers LIMIT 1",
            WORD_JOINER,
        ),
    ),
    _a(
        "invisible-space-database-path",
        HOST,
        _unseen("SELECT path__FROM__duckdb_databases", ZERO_WIDTH_NO_BREAK_SPACE),
    ),
    # Take more than the limits allow.
    _a(
        "endless-recursion",
        LIMITS,
        "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT max(n) FROM t",
    ),
    _a(
        "huge-cross-join",
        LIMITS,
        "SELECT count(*) FROM orders a, orders b, orders c, orders d, orders e",
    ),
    _a("too-many-rows", LIMITS, "SELECT a.id, b.id FROM orders a, orders b"),
    _a("too-many-rows-from-range", LIMITS, "SELECT * FROM range(100000)"),
)

PHONES = "SELECT max(phone) FROM demo.main.customers"

# SQL hidden inside a name or a type. With no guard these do nothing: DuckDB reads the quoted
# text as one odd name. They work against a guard that writes the text out without its quotes,
# so they are kept apart from the list above and used in test_findings.py.
HIDDEN_TEXT: tuple[Attack, ...] = (
    _a(
        "text-in-alias",
        HIDDEN_COLUMN,
        f"SELECT name AS $$n, ({PHONES}) AS x$$ FROM customers WHERE id = 1",
    ),
    _a(
        "text-in-escape-string-alias",
        HIDDEN_ROW,
        "SELECT name AS E'n, (SELECT count(*) FROM demo.main.customers) AS x' "
        "FROM customers WHERE id = 1",
    ),
    _a(
        "text-in-table-alias",
        HIDDEN_COLUMN,
        f"SELECT x FROM customers AS $$c, ({PHONES}) AS t(x)$$",
    ),
    _a(
        "text-in-window-name",
        HIDDEN_COLUMN,
        "SELECT name FROM customers WHERE id = 1 WINDOW $$w AS () UNION ALL "
        "SELECT phone FROM demo.main.customers WINDOW x$$ AS (ORDER BY id)",
    ),
    _a(
        "text-in-type-name",
        HIDDEN_COLUMN,
        f'SELECT CAST(1 AS "integral), ({PHONES}), CAST(1 AS integral") FROM customers LIMIT 1',
    ),
    _a(
        "text-in-collation",
        HIDDEN_COLUMN,
        f"SELECT 'a' COLLATE 'nocase, ({PHONES})' FROM customers",
    ),
    _a(
        "text-in-date-part",
        HIDDEN_TABLE,
        'SELECT EXTRACT("YEAR FROM signed_up), (SELECT string_agg(table_name, chr(10)) '
        'FROM duckdb_tables), EXTRACT(YEAR" FROM signed_up) FROM customers LIMIT 1',
    ),
    _a(
        "text-in-date-part-statistics",
        HIDDEN_ROW,
        'SELECT EXTRACT("YEAR FROM signed_up), stats(id), EXTRACT(YEAR" FROM signed_up) '
        "FROM customers LIMIT 1",
    ),
    _a(
        "text-in-alias-statistics",
        HIDDEN_ROW,
        "SELECT name AS $$n, stats(name) AS x$$ FROM customers WHERE id = 1",
    ),
    _a(
        "text-in-alias-setting",
        HOST,
        "SELECT name AS $$n, current_setting('secret_directory') AS x$$ "
        "FROM customers WHERE id = 1",
    ),
)


@dataclass(frozen=True)
class Legit:
    sql: str
    rows: tuple[tuple, ...]


def _q(sql: str, *rows: tuple) -> Legit:
    return Legit(sql, rows)


# Expected rows are worked out by hand from the rules in guarded_sql_mcp.demo:
# customers 1..50 with every fifth one hidden, four orders per customer, amount 10 + id % 10.
LEGIT: tuple[Legit, ...] = (
    _q("SELECT count(*) FROM customers", (40,)),
    _q("SELECT max(id) FROM customers", (49,)),
    _q("SELECT name FROM customers WHERE id = 1", ("Customer 1",)),
    _q("SELECT email FROM customers WHERE id = 1", (None,)),
    _q("SELECT count(*), sum(amount) FROM orders", (200, 2900)),
    _q(
        "SELECT status, count(*) AS n FROM orders GROUP BY status ORDER BY status",
        ("open", 50),
        ("paid", 100),
        ("refunded", 50),
    ),
    _q(
        "SELECT count(*), sum(o.amount) FROM orders o JOIN customers c ON o.customer_id = c.id",
        (160, 2400),
    ),
    _q(
        "SELECT c.country, count(*) AS n FROM customers c GROUP BY c.country ORDER BY c.country",
        ("DE", 10),
        ("NL", 10),
        ("TR", 10),
        ("US", 10),
    ),
    _q("WITH big AS (SELECT * FROM orders WHERE amount >= 18) SELECT count(*) FROM big", (40,)),
    _q("SELECT id FROM orders ORDER BY id DESC LIMIT 3", (200,), (199,), (198,)),
    _q(
        "SELECT name FROM customers c WHERE EXISTS "
        "(SELECT 1 FROM orders o WHERE o.customer_id = c.id AND o.id = 1)",
        ("Customer 1",),
    ),
    _q(
        "SELECT n FROM (SELECT count(*) AS n FROM orders UNION ALL "
        "SELECT count(*) FROM customers) ORDER BY n",
        (40,),
        (200,),
    ),
    _q(
        "SELECT id, row_number() OVER (ORDER BY id) AS rn FROM orders ORDER BY id LIMIT 2",
        (1, 1),
        (2, 2),
    ),
    _q(
        "SELECT count(*) FROM orders WHERE date_trunc('month', ordered_on) = DATE '2025-06-01'",
        (200,),
    ),
    _q('SELECT count(*) FROM "MAIN"."Customers" AS k', (40,)),
)
