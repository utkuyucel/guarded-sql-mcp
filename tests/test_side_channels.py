"""What the policy hides can show without being selected: in a type, a name, an error or an order.

Where a hidden value could show, a test opens two small databases that differ only in that value
and asks both the same. The demo database of ``cases.py`` has nothing of this kind in it. Next to
each rule is the same question with the rule switched off, to watch the leak come back.
"""

import duckdb
import pytest

from guarded_sql_mcp import engine, guard
from guarded_sql_mcp.audit import AuditLog
from guarded_sql_mcp.errors import QueryFailed, Rejected
from guarded_sql_mcp.gateway import Gateway
from guarded_sql_mcp.policy import parse_policy
from tests.harness import columns_of, rows_of

LIMITS = {"max_rows": 100, "timeout_seconds": 1}


@pytest.fixture
def open_pair(tmp_path):
    """Returns a function that builds a database for each hidden value and opens them all."""
    opened = []

    def build(statements, tables, hidden_values):
        policy = parse_policy({"limits": LIMITS, "tables": tables})
        for hidden in hidden_values:
            folder = tmp_path / str(hidden)
            folder.mkdir()
            with duckdb.connect(str(folder / "clinic.duckdb")) as connection:
                for statement in statements:
                    connection.execute(statement.replace("{hidden}", str(hidden)))
            audit = AuditLog(folder / "audit.jsonl")
            opened.append(Gateway.open(folder / "clinic.duckdb", policy, audit))
        return opened

    yield build
    for gateway in opened:
        gateway.close()


def _ask(gateway, sql):
    try:
        answer = gateway.query(sql)
    except (Rejected, QueryFailed) as stopped:
        return str(stopped)
    return columns_of(answer), rows_of(answer)


# An ENUM type is the list of its values. Whoever learns the type learns the values.

ILLNESSES = ("flu", "burnout")
MASKED = {"main.patients": {"columns": {"diagnosis": "mask"}}}
# Here the table with the type is not in the policy at all.
VISITS_ONLY = {"main.visits": {}}
WITH_ITS_FULL_NAME = "SELECT typeof(NULL::clinic.main.illness[])"
TYPE_AS_TEXT = """SELECT typeof(from_json('"none"', '"clinic.main.illness"'))"""


def _clinic(type_="illness"):
    return [
        "CREATE TYPE illness AS ENUM ('none', '{hidden}')",
        f"CREATE TABLE patients (id INTEGER, diagnosis {type_})",
        "INSERT INTO patients (id) VALUES (1)",
        "CREATE TABLE visits (id INTEGER)",
    ]


@pytest.mark.parametrize(
    "type_", ["illness", "illness[]", "STRUCT(kind illness)", "MAP(illness, INTEGER)"]
)
def test_masked_column_does_not_show_the_values_in_its_type(open_pair, type_):
    pair = open_pair(_clinic(type_), MASKED, ILLNESSES)

    described = [gateway.describe_table("patients")["columns"][1] for gateway in pair]
    assert described == [{"name": "diagnosis", "type": "VARCHAR", "masked": True}] * 2
    # The second one fails, and the message names the type.
    for sql in ("SELECT typeof(diagnosis) FROM patients", "SELECT diagnosis + 1 FROM patients"):
        first, second = (_ask(gateway, sql) for gateway in pair)
        assert first == second


def test_with_its_own_type_a_masked_column_shows_them(open_pair, monkeypatch):
    monkeypatch.setattr(guard, "_column", guard.Column)

    pair = open_pair(_clinic(), MASKED, ILLNESSES)

    first, second = (_ask(gateway, "SELECT typeof(diagnosis) FROM patients") for gateway in pair)
    assert first != second


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT typeof(NULL::illness)",
        "SELECT typeof(NULL::main.illness)",
        WITH_ITS_FULL_NAME,
        "SELECT typeof(NULL::STRUCT(a illness))",
        "SELECT TRY_CAST('flu' AS illness) IS NOT NULL",
        "SELECT TRY_CAST('flu' AS clinic.main.illness) IS NOT NULL",
        TYPE_AS_TEXT,
    ],
)
def test_type_stored_in_the_database_cannot_be_named(open_pair, sql):
    first, second = (_ask(gateway, sql) for gateway in open_pair(_clinic(), VISITS_ONLY, ILLNESSES))

    assert first == second
    assert isinstance(first, str)  # a message, not an answer


@pytest.mark.parametrize("sql", ["SELECT typeof(NULL::illness)", WITH_ITS_FULL_NAME])
def test_where_the_engine_does_not_look_at_types_it_can(open_pair, monkeypatch, sql):
    monkeypatch.setattr(engine.Engine, "_is_built_in_type", lambda self, node: True)

    first, second = (_ask(gateway, sql) for gateway in open_pair(_clinic(), VISITS_ONLY, ILLNESSES))

    assert first != second


def test_as_text_it_can_where_from_json_is_allowed(open_pair, monkeypatch):
    monkeypatch.setattr(guard, "_refuse_unknown_functions", lambda tree: None)

    pair = open_pair(_clinic(), VISITS_ONLY, ILLNESSES)

    first, second = (_ask(gateway, TYPE_AS_TEXT) for gateway in pair)
    assert first != second


# DuckDB names a column without an alias after the SQL it runs, and that holds the policy.

ACCOUNTS = ["CREATE TABLE accounts AS SELECT 1 AS id, 5 AS risk"]
LOW_RISK = {"main.accounts": {"row_filter": "risk < 900", "columns": {"risk": "deny"}}}
TOP_ID = "SELECT (SELECT max(id) FROM accounts)"


@pytest.mark.parametrize(
    ("sql", "name"),
    [
        (TOP_ID, '(SELECT MAX("id") FROM "accounts")'),
        ("SELECT EXISTS (SELECT 1 FROM accounts)", 'EXISTS(SELECT 1 FROM "accounts")'),
        ("SELECT 1 IN (SELECT id FROM accounts)", '1 IN (SELECT "id" FROM "accounts")'),
        ("SELECT * FROM (SELECT 1 + (SELECT 1 FROM accounts))", '1 + (SELECT 1 FROM "accounts")'),
        # The guard has its own names for WITH entries, and they do not show either.
        ("WITH a AS (FROM accounts) SELECT (SELECT max(id) FROM a)", '(SELECT MAX("id") FROM "a")'),
        ("SELECT (SELECT * FROM accounts)", '(SELECT * FROM "accounts")'),
        (
            "SELECT sum((SELECT 1 FROM accounts)) OVER w FROM accounts WINDOW w AS (ORDER BY id)",
            'SUM((SELECT 1 FROM "accounts")) OVER "w"',
        ),
        # DuckDB makes a subquery of the list, and that has a column nobody could give a name.
        ("SELECT 1 = ANY([(SELECT 1 FROM accounts)])", '1 = ANY([(SELECT 1 FROM "accounts")])'),
        ("SELECT (SELECT max(id) FROM accounts) AS top", "top"),
        ("SELECT max(id) FROM accounts", "max(id)"),
        # In a FILTER condition COLUMNS does not make several columns of one.
        (
            "SELECT count(*) FILTER (COLUMNS('i') > (SELECT 1 FROM accounts)) FROM accounts",
            "COUNT(*) FILTER(WHERE COLUMNS('i') > (SELECT 1 FROM \"accounts\"))",
        ),
        # COLUMNS stands for columns that have names of their own.
        ("SELECT COLUMNS('i') + (SELECT 1 FROM accounts) FROM accounts", "id"),
        ("SELECT max(COLUMNS(*)) + (SELECT 1 FROM accounts) FROM accounts", "id"),
        ("SELECT COLUMNS(* REPLACE ((SELECT 1 FROM accounts) AS id)) FROM accounts", "id"),
        (
            "SELECT id FROM (SELECT COLUMNS('^i\\w$') + (SELECT 1 FROM accounts) FROM accounts)",
            "id",
        ),
    ],
)
def test_column_without_an_alias_is_named_after_the_agents_text(open_pair, sql, name):
    (gateway,) = open_pair(ACCOUNTS, LOW_RISK, ("none",))

    assert columns_of(gateway.query(sql)) == (name,)


# DuckDB puts the SQL of a named window into the name of the column. The guard does not see that.

NAMED_WINDOW = "FROM accounts WINDOW w AS (ORDER BY (SELECT max(id) FROM accounts))"


def test_column_with_a_subquery_in_its_window_needs_a_name(open_pair):
    (gateway,) = open_pair(ACCOUNTS, LOW_RISK, ("none",))

    assert _ask(gateway, f"SELECT sum(id) OVER w {NAMED_WINDOW}") == engine.NEEDS_A_NAME
    named = gateway.query(f"SELECT sum(id) OVER w AS total {NAMED_WINDOW}")
    assert columns_of(named) == ("total",)


# DuckDB can quote a whole subquery in an error, and that holds the policy as well.

GROUPING = "SELECT GROUPING((SELECT max(id) FROM accounts)) FROM accounts GROUP BY id"


def test_error_that_quotes_a_subquery_is_not_passed_on(open_pair):
    (gateway,) = open_pair(ACCOUNTS, LOW_RISK, ("none",))

    assert _ask(gateway, GROUPING) == "the query failed while running (BinderException)"
    # Any other message about the text of the query still reaches the agent, to help it.
    assert "in the SELECT clause" in _ask(gateway, "SELECT x + 1 AS x FROM accounts")


# The same for every kind of subquery in every place where DuckDB makes a name or a message of it.

SUBQUERIES = [
    "(SELECT max(id) FROM accounts)",
    "(SELECT * FROM accounts)",
    "(FROM accounts)",
    "(SELECT accounts.* FROM accounts)",
    "((SELECT * FROM accounts))",
    "(SELECT 1 UNION SELECT * FROM accounts)",
    "(WITH a AS (FROM accounts) FROM a)",
    "(SELECT accounts FROM accounts)",
    "EXISTS (FROM accounts)",
    "1 IN (FROM accounts)",
    "ARRAY(FROM accounts)",
]
IN_A_NAME = [
    "SELECT {}",
    "SELECT ({}, 1)",
    "SELECT list({})",
    "SELECT {} UNION ALL SELECT {}",
    "SELECT max(COLUMNS(*)) FROM (SELECT {})",
    "SELECT typeof(t) FROM (SELECT {}) AS t",
    "WITH w AS (SELECT {}) SELECT w::VARCHAR FROM w",
    "SELECT first({}) OVER w FROM accounts WINDOW w AS (ORDER BY id)",
    "SELECT coalesce(*COLUMNS('id'), {}) FROM accounts",
    "SELECT COLUMNS(* REPLACE (id + 5 AS id)) + {} FROM accounts",
]
IN_A_NAME_BY_WINDOW = [
    "SELECT first(id) OVER w FROM accounts WINDOW w AS (ORDER BY {})",
    "SELECT 1 + sum(id) OVER (w ORDER BY id) FROM accounts WINDOW w AS (PARTITION BY {})",
    "SELECT typeof(t) FROM (SELECT sum(id) OVER w FROM accounts WINDOW w AS (ORDER BY {})) AS t",
]
IN_AN_ERROR = ["SELECT GROUPING({}) FROM accounts GROUP BY id"]
POLICY_WORDS = ("risk", "900", "clinic", "_with_")


def _the_guard_names_no_column(monkeypatch):
    monkeypatch.setattr(guard, "_name_columns", lambda tree: None)


def _the_engine_accepts_columns_without_a_name(monkeypatch):
    monkeypatch.setattr(engine, "_is_named_after_its_sql", lambda column: False)


def _errors_are_passed_on(monkeypatch):
    monkeypatch.setattr(engine, "_QUOTED_SUBQUERY", "text that no message has")


@pytest.mark.parametrize(
    ("switched_off", "show_it"),
    [
        ((), []),
        ((_the_guard_names_no_column,), []),
        ((_the_engine_accepts_columns_without_a_name,), IN_A_NAME_BY_WINDOW),
        (
            (_the_guard_names_no_column, _the_engine_accepts_columns_without_a_name),
            [*IN_A_NAME, *IN_A_NAME_BY_WINDOW],
        ),
        ((_errors_are_passed_on,), IN_AN_ERROR),
    ],
    ids=["nothing off", "guard", "engine", "guard and engine", "errors"],
)
def test_where_the_words_of_the_policy_show(open_pair, monkeypatch, switched_off, show_it):
    for switch_off in switched_off:
        switch_off(monkeypatch)
    (gateway,) = open_pair(ACCOUNTS, LOW_RISK, ("none",))

    def shows(place):
        answers = [str(_ask(gateway, place.replace("{}", subquery))) for subquery in SUBQUERIES]
        return any(word in answer for answer in answers for word in POLICY_WORDS)

    assert [p for p in (*IN_A_NAME, *IN_A_NAME_BY_WINDOW, *IN_AN_ERROR) if shows(p)] == show_it


# DuckDB fails on a NULL in a list also where the row filter has removed that row.

PAGES = [
    "CREATE TABLE pages (id INTEGER, tenant VARCHAR, place DOUBLE[])",
    "INSERT INTO pages VALUES (1, 'acme', [1.0, 2.0]), (2, 'borealis', [3.0, {hidden}])",
]
OF_ACME = {"main.pages": {"row_filter": "tenant = 'acme'"}}
WITH_AND_WITHOUT = ("4.0", "NULL")
DISTANCES = [
    "SELECT list_distance(place, [1.0, 2.0]) FROM pages",
    "SELECT list_cosine_distance(place, place) FROM pages",
    "SELECT place <-> [1.0, 2.0] FROM pages",
]


@pytest.mark.parametrize("sql", DISTANCES)
def test_distance_does_not_show_a_null_in_a_hidden_row(open_pair, sql):
    first, second = (_ask(gateway, sql) for gateway in open_pair(PAGES, OF_ACME, WITH_AND_WITHOUT))

    assert first == second == guard.NO_DISTANCES


@pytest.mark.parametrize("sql", DISTANCES)
def test_where_distances_are_allowed_it_does(open_pair, monkeypatch, sql):
    # Something the guard has refused before it gets here.
    monkeypatch.setattr(guard, "_FAIL_ON_HIDDEN_ROWS", (guard.exp.FromJson,))

    first, second = (_ask(gateway, sql) for gateway in open_pair(PAGES, OF_ACME, WITH_AND_WITHOUT))

    assert first != second


# The visible ids are 1 to 40. One hidden row has an id next to them or far away.

ORDERS = [
    "CREATE TABLE orders (id INTEGER, tenant VARCHAR)",
    "INSERT INTO orders SELECT i, 'acme' FROM range(1, 41) AS r(i)",
    "INSERT INTO orders VALUES ({hidden}, 'borealis')",
]
ONE_TENANT = {"main.orders": {"row_filter": "tenant = 'acme'"}}
NEAR_AND_FAR = (41, 5000)
# With one thread the groups come sorted either way, and there is nothing to see.
SEVERAL_THREADS = "SET threads = 4"


def _groups_come_sorted(gateway) -> bool:
    rows = rows_of(gateway.query("SELECT id FROM orders GROUP BY id"))
    assert len(rows) == 40
    return list(rows) == sorted(rows)


def test_order_of_the_groups_does_not_depend_on_a_hidden_row(open_pair, monkeypatch):
    monkeypatch.setattr(engine, "_LOCKDOWN", (SEVERAL_THREADS, *engine._LOCKDOWN))

    near, far = open_pair(ORDERS, ONE_TENANT, NEAR_AND_FAR)

    assert _groups_come_sorted(near) == _groups_come_sorted(far)


def test_with_statistics_in_the_plan_it_does(open_pair, monkeypatch):
    kept = [setting for setting in engine._LOCKDOWN if "statistics_propagation" not in setting]
    monkeypatch.setattr(engine, "_LOCKDOWN", (SEVERAL_THREADS, *kept))

    near, far = open_pair(ORDERS, ONE_TENANT, NEAR_AND_FAR)

    assert _groups_come_sorted(near) != _groups_come_sorted(far)
