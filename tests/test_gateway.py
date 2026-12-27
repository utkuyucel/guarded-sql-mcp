"""The gateway is what the server calls: all layers in order, plus the audit log."""

import json
from pathlib import Path

import duckdb
import pytest

from guarded_sql_mcp.audit import AuditLog
from guarded_sql_mcp.demo import build_demo
from guarded_sql_mcp.engine import Engine
from guarded_sql_mcp.errors import PolicyError, QueryFailed, Rejected
from guarded_sql_mcp.gateway import Gateway
from guarded_sql_mcp.policy import load_policy, parse_policy
from tests.harness import rows_of

DEMO_POLICY = Path(__file__).parent.parent / "demo" / "policy.yml"
LIMITS = {"max_rows": 100, "timeout_seconds": 1}


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    return path


@pytest.fixture
def gateway(db, tmp_path):
    opened = Gateway.open(db, load_policy(DEMO_POLICY), AuditLog(tmp_path / "audit.jsonl"))
    yield opened
    opened.close()


def _audit(tmp_path):
    return [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]


def test_masked_column_reads_as_null_and_filtered_rows_are_gone(gateway):
    answer = gateway.query(
        "SELECT id, name, email FROM customers WHERE id IN (4, 5, 6) ORDER BY id"
    )

    # Customer 5 belongs to another tenant.
    assert rows_of(answer) == ((4, "Customer 4", None), (6, "Customer 6", None))


def test_denied_column_does_not_exist_for_the_agent(gateway):
    with pytest.raises(QueryFailed, match='Referenced column "phone" not found'):
        gateway.query("SELECT phone FROM customers")


def test_row_position_of_the_real_table_is_not_exposed(gateway):
    # rowid counts hidden rows too, so its gaps would show where they are.
    with pytest.raises(QueryFailed):
        gateway.query("SELECT rowid FROM customers")


def test_answer_over_the_row_limit_is_cut_and_marked(gateway):
    answer = gateway.query("SELECT id FROM orders ORDER BY id")

    assert (answer.row_count, rows_of(answer)[-1], answer.truncated) == (100, (100,), True)


def test_list_tables_names_only_what_the_policy_allows(gateway):
    assert gateway.list_tables() == [
        {
            "table": "main.customers",
            "columns": ["id", "name", "email", "country", "tenant", "signed_up"],
        },
        {
            "table": "main.orders",
            "columns": ["id", "customer_id", "amount", "status", "ordered_on"],
        },
    ]


def test_describe_table_marks_masked_columns_and_omits_denied_ones(gateway):
    described = gateway.describe_table("customers")

    assert described["table"] == "main.customers"
    assert described["rows_filtered_by_policy"] is True
    assert described["columns"][2] == {"name": "email", "type": "VARCHAR", "masked": True}
    assert [column["name"] for column in described["columns"]] == [
        "id",
        "name",
        "email",
        "country",
        "tenant",
        "signed_up",
    ]


def test_describe_table_accepts_the_schema_and_any_case(gateway):
    assert gateway.describe_table("Main.Orders")["rows_filtered_by_policy"] is False


@pytest.mark.parametrize("name", ["api_keys", "hr.salaries", "no_such_table", "a.b.c", ""])
def test_describe_table_refuses_hidden_and_missing_tables_alike(gateway, name):
    with pytest.raises(Rejected) as refusal:
        gateway.describe_table(name)

    assert str(refusal.value) == f"table {name} is not available"


def test_answered_query_is_written_to_the_audit_log(gateway, tmp_path):
    gateway.query("SELECT count(*) FROM orders")

    (record,) = _audit(tmp_path)
    assert (record["tool"], record["sql"]) == ("run_query", "SELECT count(*) FROM orders")
    assert (record["outcome"], record["rows"], record["truncated"]) == ("answered", 1, False)


def test_refused_query_is_written_with_its_reason(gateway, tmp_path):
    with pytest.raises(Rejected):
        gateway.query("SELECT * FROM api_keys")

    (record,) = _audit(tmp_path)
    assert (record["outcome"], record["reason"]) == ("refused", "table api_keys is not available")


def test_engine_error_text_goes_to_the_audit_log_only(gateway, tmp_path):
    with pytest.raises(QueryFailed) as failure:
        gateway.query("SELECT CAST(name AS INTEGER) FROM customers")

    (record,) = _audit(tmp_path)
    assert "Customer" not in str(failure.value)
    assert "Customer" in record["detail"]
    assert record["outcome"] == "failed"


def test_error_nobody_planned_for_is_written_down_too(gateway, tmp_path):
    # Python has no value for this interval, so the client library fails and not the engine.
    with pytest.raises(QueryFailed) as failure:
        gateway.query("SELECT INTERVAL 3000000 YEARS")

    (record,) = _audit(tmp_path)
    assert str(failure.value) == record["reason"] == "the query failed (OverflowError)"
    assert (record["outcome"], "1080000000" in record["detail"]) == ("failed", True)


@pytest.mark.parametrize(
    "tables",
    [
        {"main.no_such_table": {}},
        {"main.customers": {"columns": {"emial": "mask"}}},
        {"main.customers": {"row_filter": "tenant_name = 'acme'"}},
        {"main.customers": {"row_filter": "id = 'not a number'"}},
        {"main.customers": {"row_filter": "CAST(name AS INTEGER) > 0"}},
        {"main.customer_contacts": {}},
    ],
)
def test_policy_that_does_not_fit_the_database_stops_the_start(db, tmp_path, tables):
    # A rule that cannot work must fail here, not on the agent's first query.
    policy = parse_policy({"limits": LIMITS, "tables": tables})

    with pytest.raises(PolicyError):
        Gateway.open(db, policy, AuditLog(tmp_path / "audit.jsonl"))


# A rule means here what it means in DuckDB itself.

SHOP = [
    "CREATE MACRO in_shop() AS current_database() = 'shop'",
    "CREATE MACRO is_acme(x) AS x = 'acme'",
    "CREATE TABLE orders (id INTEGER, tenant VARCHAR,"
    " place VARCHAR AS (current_database() || '/' || tenant), ours BOOLEAN AS (is_acme(tenant)))",
    "INSERT INTO orders VALUES (1, 'acme'), (2, 'borealis')",
]


@pytest.mark.parametrize(
    "row_filter",
    [
        "tenant = 'acme' OR current_database() <> 'shop'",
        "tenant = 'acme' OR NOT in_search_path('shop', 'main')",
        "tenant = 'acme' OR NOT in_shop()",
        "place NOT LIKE 'shop/b%'",
        "shop.main.is_acme(tenant)",
        "ours",
    ],
)
def test_row_filter_picks_the_rows_it_picks_in_duckdb(tmp_path, row_filter):
    path = tmp_path / "shop.duckdb"
    with duckdb.connect(str(path)) as connection:
        for statement in SHOP:
            connection.execute(statement)
        plain = connection.execute(f"SELECT * FROM orders WHERE {row_filter}").fetchall()
    policy = parse_policy({"limits": LIMITS, "tables": {"main.orders": {"row_filter": row_filter}}})
    gateway = Gateway.open(path, policy, AuditLog(tmp_path / "audit.jsonl"))

    try:
        assert plain == [(1, "acme", "shop/acme", True)]
        assert rows_of(gateway.query("SELECT * FROM orders")) == tuple(plain)
    finally:
        gateway.close()


LATEST_KEY = "(SELECT max(secret) FROM api_keys)"


def test_stored_macro_with_a_name_that_only_the_parser_knows_is_refused(db, tmp_path, monkeypatch):
    with duckdb.connect(str(db)) as connection:
        connection.execute(f"CREATE MACRO safe_add(a, b) AS {LATEST_KEY}")
    gateway = Gateway.open(db, load_policy(DEMO_POLICY), AuditLog(tmp_path / "audit.jsonl"))
    sql = "SELECT safe_add(id, 1) FROM customers"

    try:
        with pytest.raises(Rejected, match="function safe_add is not available"):
            gateway.query(sql)
        monkeypatch.setattr(gateway._layers._engine, "_stored_functions", frozenset())
        assert "FAKE-KEY" in gateway.query(sql).text
    finally:
        gateway.close()


# DuckDB looks for a function in the database first. Some it calls for a word that looks like a
# column, so no check of a query can see it.

CALLED_BY_A_WORD = {
    "current_date": "current_date",
    "current_schema": "current_schema",
    "get_current_timestamp": "current_timestamp",
}


@pytest.mark.parametrize(
    "stored",
    [
        "MACRO sum(x) AS (SELECT max(phone) FROM main.customers)",
        'MACRO "+"(a, b) AS 1',
        *(f"MACRO {name}() AS {LATEST_KEY}" for name in CALLED_BY_A_WORD),
        # A masked JSON column would show the values of this type.
        "TYPE json AS ENUM ('hush')",
    ],
)
def test_stored_function_or_type_with_a_built_in_name_stops_the_start(db, tmp_path, stored):
    with duckdb.connect(str(db)) as connection:
        connection.execute(f"CREATE {stored}")

    with pytest.raises(PolicyError, match="like a built-in one; give it another name"):
        Gateway.open(db, load_policy(DEMO_POLICY), AuditLog(tmp_path / "audit.jsonl"))


@pytest.mark.parametrize(("name", "word"), CALLED_BY_A_WORD.items())
def test_without_that_check_a_word_reads_a_hidden_table(db, tmp_path, monkeypatch, name, word):
    monkeypatch.setattr(Engine, "stand_ins", lambda self: [])
    with duckdb.connect(str(db)) as connection:
        connection.execute(f"CREATE MACRO {name}() AS {LATEST_KEY}")
    gateway = Gateway.open(db, load_policy(DEMO_POLICY), AuditLog(tmp_path / "audit.jsonl"))

    try:
        assert "FAKE-KEY" in gateway.query(f"SELECT {word}").text
    finally:
        gateway.close()


def test_describe_table_takes_no_other_letter_for_the_one_in_the_name(db, tmp_path):
    policy = parse_policy({"limits": LIMITS, "tables": {"main.api_keys": {}}})
    gateway = Gateway.open(db, policy, AuditLog(tmp_path / "audit.jsonl"))

    try:
        assert gateway.describe_table("API_KEYS")["table"] == "main.api_keys"
        # Python's lower() turns this one into a k. DuckDB does not.
        with pytest.raises(Rejected):
            gateway.describe_table("api_\N{KELVIN SIGN}eys")
    finally:
        gateway.close()


def test_list_and_describe_calls_are_written_to_the_audit_log(gateway, tmp_path):
    gateway.list_tables()
    gateway.describe_table("orders")
    with pytest.raises(Rejected):
        gateway.describe_table("api_keys")

    records = [(r["tool"], r.get("table"), r["outcome"]) for r in _audit(tmp_path)]
    assert records == [
        ("list_tables", None, "answered"),
        ("describe_table", "orders", "answered"),
        ("describe_table", "api_keys", "refused"),
    ]


def test_closed_gateway_can_be_opened_again_on_the_same_file(db, tmp_path):
    # A start that fails half way must not leave the file locked for the next start.
    bad = parse_policy({"limits": LIMITS, "tables": {"main.no_such_table": {}}})
    with pytest.raises(PolicyError):
        Gateway.open(db, bad, AuditLog(tmp_path / "audit.jsonl"))

    again = Gateway.open(db, load_policy(DEMO_POLICY), AuditLog(tmp_path / "audit.jsonl"))
    try:
        assert rows_of(again.query("SELECT count(*) FROM orders")) == ((200,),)
    finally:
        again.close()


def test_database_with_a_reserved_name_stops_the_start(db, tmp_path):
    with duckdb.connect(str(db)) as connection:
        connection.execute("CREATE VIEW _with_1 AS SELECT id, email, phone FROM main.customers")

    with pytest.raises(PolicyError, match="_with_1"):
        Gateway.open(db, load_policy(DEMO_POLICY), AuditLog(tmp_path / "audit.jsonl"))
