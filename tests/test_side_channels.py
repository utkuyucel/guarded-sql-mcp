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
        result = gateway.query(sql)
    except (Rejected, QueryFailed) as stopped:
        return str(stopped)
    return result.columns, result.rows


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


def test_with_a_schema_it_can_where_the_engine_does_not_look_at_types(open_pair, monkeypatch):
    outside = engine._outside

    def without_types(*trees):
        return (node for node in outside(*trees) if not node.get("type_name"))

    monkeypatch.setattr(engine, "_outside", without_types)

    pair = open_pair(_clinic(), VISITS_ONLY, ILLNESSES)

    first, second = (_ask(gateway, WITH_ITS_FULL_NAME) for gateway in pair)
    assert first != second


def test_as_text_it_can_where_from_json_is_allowed(open_pair, monkeypatch):
    monkeypatch.setattr(guard, "_refuse_unknown_functions", lambda tree: None)

    pair = open_pair(_clinic(), VISITS_ONLY, ILLNESSES)

    first, second = (_ask(gateway, TYPE_AS_TEXT) for gateway in pair)
    assert first != second


def test_where_bare_names_find_stored_types_it_can(open_pair, monkeypatch):
    monkeypatch.setattr(engine, "_BUILT_INS_ONLY", "SELECT 1")

    pair = open_pair(_clinic(), VISITS_ONLY, ILLNESSES)

    first, second = (_ask(gateway, "SELECT typeof(NULL::illness)") for gateway in pair)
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
        ("SELECT (SELECT max(id) FROM accounts) AS top", "top"),
        ("SELECT max(id) FROM accounts", "max(id)"),
    ],
)
def test_column_without_an_alias_is_named_after_the_agents_text(open_pair, sql, name):
    (gateway,) = open_pair(ACCOUNTS, LOW_RISK, ("none",))

    assert gateway.query(sql).columns == (name,)


def test_left_to_the_engine_its_name_shows_the_filter(open_pair, monkeypatch):
    monkeypatch.setattr(guard, "_name_columns", lambda tree: None)
    (gateway,) = open_pair(ACCOUNTS, LOW_RISK, ("none",))

    (name,) = gateway.query(TOP_ID).columns
    assert "risk < 900" in name


# DuckDB can quote a whole subquery in an error, and that holds the policy as well.

GROUPING = "SELECT GROUPING((SELECT max(id) FROM accounts)) FROM accounts GROUP BY id"


def test_error_that_quotes_a_subquery_is_not_passed_on(open_pair):
    (gateway,) = open_pair(ACCOUNTS, LOW_RISK, ("none",))

    assert _ask(gateway, GROUPING) == "the query failed while running (BinderException)"
    # Any other message about the text of the query still reaches the agent, to help it.
    assert "in the SELECT clause" in _ask(gateway, "SELECT x + 1 AS x FROM accounts")


def test_passed_on_it_shows_the_filter(open_pair, monkeypatch):
    monkeypatch.setattr(engine, "_QUOTED_SUBQUERY", "text that no message has")
    (gateway,) = open_pair(ACCOUNTS, LOW_RISK, ("none",))

    assert "risk < 900" in _ask(gateway, GROUPING)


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
    rows = gateway.query("SELECT id FROM orders GROUP BY id").rows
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
