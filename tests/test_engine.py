"""Layer 4: the engine refuses on its own what the guard should already have refused."""

import time

import duckdb
import pytest

from guarded_sql_mcp import engine as engine_module
from guarded_sql_mcp.demo import build_demo
from guarded_sql_mcp.engine import Engine, QueryResult
from guarded_sql_mcp.errors import QueryFailed, Rejected
from guarded_sql_mcp.guard import build_views
from guarded_sql_mcp.policy import parse_policy

POLICY = parse_policy(
    {"limits": {"max_rows": 5, "timeout_seconds": 1}, "tables": {"main.orders": {}}}
)
NOTHING = ()
# WITH names look like this by the time a query reaches the engine.
ENDLESS = (
    "WITH RECURSIVE _with_1(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM _with_1) "
    "SELECT max(n) FROM _with_1"
)


@pytest.fixture
def engine(tmp_path):
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    opened = Engine(path, POLICY.limits)
    yield opened
    opened.close()


@pytest.fixture
def orders(engine):
    """The one table these tests approve, the way the policy shows it."""
    return build_views(POLICY, engine.read_catalog(POLICY))[("main", "orders")]


def test_rows_and_column_names_come_back(engine, orders):
    result = engine.run(
        f"SELECT id, amount FROM ({orders.sql}) WHERE id <= 2 ORDER BY id", [orders]
    )

    assert result == QueryResult(columns=("id", "amount"), rows=((1, 11), (2, 12)), truncated=False)


def test_answer_longer_than_the_row_limit_is_cut_and_marked(engine, orders):
    result = engine.run(f"SELECT id FROM ({orders.sql}) ORDER BY id", [orders])

    assert result.rows == ((1,), (2,), (3,), (4,), (5,))
    assert result.truncated is True


def test_answer_of_exactly_the_row_limit_is_not_marked_as_cut(engine, orders):
    result = engine.run(f"SELECT id FROM ({orders.sql}) WHERE id <= 5 ORDER BY id", [orders])

    assert (len(result.rows), result.truncated) == (5, False)


def test_query_past_the_time_limit_is_stopped(engine):
    started = time.monotonic()

    with pytest.raises(QueryFailed, match="longer than 1 second"):
        engine.run(ENDLESS, NOTHING)

    assert time.monotonic() - started < 3


def test_engine_answers_again_after_stopping_a_query(engine):
    with pytest.raises(QueryFailed):
        engine.run(ENDLESS, NOTHING)

    assert engine.run("SELECT 42 AS answer", NOTHING).rows == ((42,),)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM api_keys",
        "SELECT * FROM hr.salaries",
        "SELECT * FROM query_table('api_keys')",
        # The inner api_keys is a WITH entry, the outer one is the real table.
        "SELECT * FROM (WITH api_keys AS (SELECT 1 AS x) SELECT * FROM api_keys) a, api_keys b",
        # api_keys is defined after x, so inside x it is still the real table.
        "WITH x AS (SELECT * FROM api_keys), api_keys AS (SELECT 1 AS y) SELECT * FROM x",
        'SELECT * FROM "demo"."main"."customers"',
        # An approved table, but not through the policy's subquery.
        'SELECT * FROM "demo"."main"."orders"',
        'SELECT id FROM (SELECT "id" FROM "demo"."main"."orders") AS orders',
        # System views and functions that list what is in the database.
        "SELECT table_name FROM duckdb_tables",
        "SELECT table_name FROM system.main.duckdb_tables",
        "SELECT table_name FROM information_schema.tables",
        "SELECT name FROM sqlite_master",
        "SELECT table_name FROM duckdb_tables()",
        "SHOW TABLES",
        "DESCRIBE orders",
        "SUMMARIZE orders",
        "SELECT * FROM orders PIVOT (sum(amount) FOR status IN ('paid'))",
        "SELECT * FROM range(3)",
        # Not a name the guard gives out.
        "WITH _with_x AS (SELECT 1) SELECT * FROM _with_x",
    ],
)
def test_anything_but_the_approved_views_is_refused(engine, orders, sql):
    with pytest.raises(Rejected, match="not approved"):
        engine.run(sql, [orders])


@pytest.mark.parametrize(
    ("macro", "sql", "name"),
    [
        ("newest() AS (SELECT max(secret) FROM api_keys)", "SELECT newest()", "newest"),
        # Named like built-in functions, and reading an approved table past its rules.
        ("sum(x) AS (SELECT max(status) FROM demo.main.orders)", "SELECT SUM(1)", "sum"),
        ('"Sum"(x) AS (SELECT max(status) FROM demo.main.orders)', "SELECT sum(1)", "sum"),
        ("date_part(a, b) AS 1", "SELECT EXTRACT(year FROM DATE '2025-01-01')", "date_part"),
        ('"+"(a, b) AS 1', "SELECT 1 + 1", "+"),
        ("unnest(x) AS TABLE FROM api_keys", "SELECT * FROM unnest([1])", "unnest"),
    ],
)
def test_function_stored_in_the_database_is_refused(tmp_path, macro, sql, name):
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    with duckdb.connect(str(path)) as connection:
        connection.execute(f"CREATE MACRO {macro}")
    engine = Engine(path, POLICY.limits)
    orders = build_views(POLICY, engine.read_catalog(POLICY))[("main", "orders")]

    try:
        with pytest.raises(Rejected) as refusal:
            engine.run(sql, [orders])
    finally:
        engine.close()

    assert str(refusal.value) == f"function {name} is not available"


# In the syntax tree these look like a column, so the check of the functions cannot see them.
WITHOUT_BRACKETS = ["current_schema", "current_date", "current_user"]


def _ask_with_a_macro_of_that_name(tmp_path, name) -> str:
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    with duckdb.connect(str(path)) as connection:
        connection.execute(f"CREATE MACRO {name}() AS (SELECT max(secret) FROM api_keys)")
    engine = Engine(path, POLICY.limits)
    try:
        return str(engine.run(f"SELECT {name}", NOTHING).rows)
    finally:
        engine.close()


@pytest.mark.parametrize("name", WITHOUT_BRACKETS)
def test_name_without_brackets_never_calls_a_stored_macro(tmp_path, name):
    assert "FAKE-KEY" not in _ask_with_a_macro_of_that_name(tmp_path, name)


@pytest.mark.parametrize("name", WITHOUT_BRACKETS)
def test_where_bare_names_find_stored_macros_it_does(tmp_path, monkeypatch, name):
    monkeypatch.setattr(engine_module, "_BUILT_INS_ONLY", "SELECT 1")

    assert "FAKE-KEY" in _ask_with_a_macro_of_that_name(tmp_path, name)


@pytest.mark.parametrize("type_", ["main.mood", "demo.main.mood[]", "hr.mood", "STRUCT(a hr.mood)"])
def test_type_written_with_a_schema_is_refused(engine, type_):
    with pytest.raises(Rejected, match="type mood is not available"):
        engine.run(f"SELECT CAST(NULL AS {type_})", NOTHING)


def test_view_with_a_rule_taken_out_is_not_the_approved_view(engine):
    # The engine compares its own reading of the subquery with its own reading of the policy.
    rules = {"row_filter": "tenant = 'acme'", "columns": {"email": "mask", "phone": "deny"}}
    limits = {"max_rows": 5, "timeout_seconds": 1}
    policy = parse_policy({"limits": limits, "tables": {"main.customers": rules}})
    view = build_views(policy, engine.read_catalog(policy))[("main", "customers")]
    without_filter = view.sql.split(" WHERE ")[0]
    without_mask = view.sql.replace('CAST(NULL AS VARCHAR) AS "email"', '"email"')

    assert engine.run(f"SELECT count(*) FROM ({view.sql})", [view]).rows == ((40,),)
    for sql in (without_filter, without_mask):
        assert sql != view.sql
        with pytest.raises(Rejected, match="not approved"):
            engine.run(f"SELECT count(*) FROM ({sql})", [view])


def test_unnest_values_and_joins_of_approved_views_are_fine(engine, orders):
    sql = (
        f"SELECT count(*) FROM ({orders.sql}) AS a JOIN ({orders.sql}) AS b ON a.id = b.id, "
        "(VALUES (1), (2)) AS v(x), unnest([1, 2, 3]) AS u(n)"
    )

    assert engine.run(sql, [orders]).rows == ((200 * 2 * 3,),)


@pytest.mark.parametrize(
    "sql",
    [
        "CREATE TEMP TABLE loot AS SELECT 1",
        "CREATE TABLE loot AS SELECT 1",
        "DELETE FROM orders",
        "SET VARIABLE loot = 1",
        "SET lock_configuration = false",
        "SET enable_external_access = true",
        "RESET enable_external_access",
        "ATTACH ':memory:' AS side",
        "PRAGMA database_list",
        "COPY orders TO 'orders.csv'",
        "EXPORT DATABASE 'dump'",
        "INSTALL httpfs",
        "LOAD httpfs",
        "CHECKPOINT",
        "SELECT 1; SELECT 2",
        "PIVOT orders ON status USING sum(amount)",
        "",
    ],
)
def test_anything_but_one_select_is_refused_by_the_engine_too(engine, sql):
    # The guard refuses these first. The engine must not depend on that.
    with pytest.raises(Rejected, match="single SELECT"):
        engine.run(sql, NOTHING)


def test_lockdown_settings_are_in_force(engine):
    # disabled_filesystems reads back empty even when it is in force, so the file tests
    # below prove that one by what happens.
    names = (
        "access_mode",
        "enable_external_access",
        "lock_configuration",
        "autoload_known_extensions",
        "autoinstall_known_extensions",
        "allow_community_extensions",
        "memory_limit",
    )
    selected = ", ".join(f"current_setting('{name}')" for name in names)

    row = engine.run(f"SELECT {selected}", NOTHING).rows[0]

    assert row == ("read_only", False, True, False, False, False, "488.2 MiB")


@pytest.mark.parametrize(
    "template",
    [
        "SELECT * FROM read_csv('{path}')",
        "SELECT * FROM read_text('{path}')",
        "SELECT * FROM '{path}'",
        "SELECT * FROM glob('{path}')",
    ],
)
def test_file_cannot_be_read_even_when_every_check_lets_the_query_through(
    engine, tmp_path, template
):
    # _fetch() runs the text without looking at it. What is left then is the settings.
    secret = tmp_path / "notes.csv"
    secret.write_text("topic,note\nplan,only-in-the-file\n")

    with pytest.raises(Rejected, match="not approved"):
        engine.run(template.format(path=secret), NOTHING)
    with pytest.raises(duckdb.Error) as stopped:
        engine._fetch(template.format(path=secret))

    assert "only-in-the-file" not in str(stopped.value)


def test_local_file_system_is_switched_off(engine, tmp_path):
    # This setting reads back empty, so it is proved by the engine's own words when a query
    # tries a file. Without it the engine could still write temp files next to the database.
    secret = tmp_path / "notes.csv"
    secret.write_text("topic,note\nplan,only-in-the-file\n")

    with pytest.raises(duckdb.Error, match="File system LocalFileSystem has been disabled"):
        engine._fetch(f"SELECT * FROM read_csv('{secret}')")


def test_run_time_error_text_stays_out_of_the_message(engine, orders):
    # The engine's text quotes the value it choked on, which may be one the agent must not see.
    with pytest.raises(QueryFailed) as failure:
        engine.run(f"SELECT CAST(status AS INTEGER) FROM ({orders.sql})", [orders])

    assert str(failure.value) == "the query failed while running (ConversionException)"
    assert "'paid'" in failure.value.detail


def test_unknown_column_error_keeps_only_its_first_line(engine, orders):
    with pytest.raises(QueryFailed) as failure:
        engine.run(f"SELECT nope FROM ({orders.sql})", [orders])

    assert str(failure.value) == 'Binder Error: Referenced column "nope" not found in FROM clause!'
    assert "Candidate bindings" in failure.value.detail
