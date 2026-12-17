"""Layer 4: the engine refuses on its own what the guard should already have refused."""

import time

import pytest

from guarded_sql_mcp.demo import build_demo
from guarded_sql_mcp.engine import Engine, QueryResult
from guarded_sql_mcp.errors import QueryFailed, Rejected
from guarded_sql_mcp.policy import Limits

ORDERS = '"demo"."main"."orders"'
ONLY_ORDERS = frozenset({"demo.main.orders"})
NOTHING = frozenset()
ENDLESS = "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT max(n) FROM t"


@pytest.fixture
def engine(tmp_path):
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    opened = Engine(path, Limits(max_rows=5, timeout_seconds=1))
    yield opened
    opened.close()


def test_rows_and_column_names_come_back(engine):
    result = engine.run(f"SELECT id, amount FROM {ORDERS} WHERE id <= 2 ORDER BY id", ONLY_ORDERS)

    assert result == QueryResult(columns=("id", "amount"), rows=((1, 11), (2, 12)), truncated=False)


def test_answer_longer_than_the_row_limit_is_cut_and_marked(engine):
    result = engine.run(f"SELECT id FROM {ORDERS} ORDER BY id", ONLY_ORDERS)

    assert result.rows == ((1,), (2,), (3,), (4,), (5,))
    assert result.truncated is True


def test_answer_of_exactly_the_row_limit_is_not_marked_as_cut(engine):
    result = engine.run(f"SELECT id FROM {ORDERS} WHERE id <= 5 ORDER BY id", ONLY_ORDERS)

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
        # A macro stored in the database that reads a hidden table.
        "SELECT newest_key()",
        "SELECT * FROM query_table('api_keys')",
        # The inner api_keys is a WITH entry, the outer one is the real table.
        "SELECT * FROM (WITH api_keys AS (SELECT 1 AS x) SELECT * FROM api_keys) a, api_keys b",
        # api_keys is defined after x, so inside x it is still the real table.
        "WITH x AS (SELECT * FROM api_keys), api_keys AS (SELECT 1 AS y) SELECT * FROM x",
        'SELECT * FROM "demo"."main"."customers"',
    ],
)
def test_table_the_guard_did_not_approve_is_refused(engine, sql):
    with pytest.raises(Rejected, match="not approved"):
        engine.run(sql, ONLY_ORDERS)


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


def test_engine_check_does_not_see_system_views(engine):
    # Pins a limit, not a wish: the engine's own table check is blind to the system catalog,
    # so keeping queries away from it is the guard's job. If this starts failing, the engine
    # got stricter and the note in docs/design.md can go.
    result = engine.run("SELECT table_name FROM duckdb_tables ORDER BY 1", NOTHING)

    assert ("api_keys",) in result.rows


@pytest.mark.parametrize(
    "template",
    [
        "SELECT * FROM read_csv('{path}')",
        "SELECT * FROM read_text('{path}')",
        "SELECT * FROM '{path}'",
        "SELECT * FROM glob('{path}')",
    ],
)
def test_file_cannot_be_read_even_when_the_guard_lets_the_query_through(engine, tmp_path, template):
    secret = tmp_path / "notes.csv"
    secret.write_text("topic,note\nplan,only-in-the-file\n")

    with pytest.raises((Rejected, QueryFailed)) as stopped:
        engine.run(template.format(path=secret), NOTHING)

    assert "only-in-the-file" not in str(stopped.value)


def test_local_file_system_is_switched_off(engine, tmp_path):
    # This setting reads back empty, so it is proved by the engine's own words when a query
    # tries a file. Without it the engine could still write temp files next to the database.
    secret = tmp_path / "notes.csv"
    secret.write_text("topic,note\nplan,only-in-the-file\n")

    with pytest.raises(QueryFailed) as stopped:
        engine.run(f"SELECT * FROM read_csv('{secret}')", NOTHING)

    assert "File system LocalFileSystem has been disabled" in stopped.value.detail


def test_run_time_error_text_stays_out_of_the_message(engine):
    # The engine's text quotes the value it choked on, which may be one the agent must not see.
    with pytest.raises(QueryFailed) as failure:
        engine.run(f"SELECT CAST(status AS INTEGER) FROM {ORDERS}", ONLY_ORDERS)

    assert str(failure.value) == "the query failed while running (ConversionException)"
    assert "'paid'" in failure.value.detail


def test_unknown_column_error_keeps_only_its_first_line(engine):
    with pytest.raises(QueryFailed) as failure:
        engine.run(f"SELECT nope FROM {ORDERS}", ONLY_ORDERS)

    assert str(failure.value) == 'Binder Error: Referenced column "nope" not found in FROM clause!'
    assert "Candidate bindings" in failure.value.detail
