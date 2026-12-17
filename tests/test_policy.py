"""The policy file decides what the agent may read, so a typo in it must never widen access."""

from pathlib import Path

import pytest

from guarded_sql_mcp.errors import PolicyError
from guarded_sql_mcp.policy import Limits, load_policy, parse_policy

DEMO_POLICY = Path(__file__).parent.parent / "demo" / "policy.yml"


def _raw(**customers):
    return {
        "limits": {"max_rows": 10, "timeout_seconds": 2},
        "tables": {"main.customers": customers},
    }


def test_demo_policy_loads_with_its_rules():
    policy = load_policy(DEMO_POLICY)

    assert policy.limits == Limits(max_rows=100, timeout_seconds=1)
    assert sorted(policy.tables) == [("main", "customers"), ("main", "orders")]
    customers = policy.tables[("main", "customers")]
    assert customers.row_filter == "tenant = 'acme'"
    assert customers.masked == frozenset({"email"})
    assert customers.denied == frozenset({"phone"})
    orders = policy.tables[("main", "orders")]
    assert (orders.row_filter, orders.masked, orders.denied) == (None, frozenset(), frozenset())


def test_misspelled_columns_key_is_an_error():
    # Without this, "colums: {email: mask}" would load as a table with no mask at all.
    with pytest.raises(PolicyError, match="colums"):
        parse_policy(_raw(colums={"email": "mask"}))


def test_unknown_column_action_is_an_error():
    # Without this, "email: masked" would be ignored and the column would be readable.
    with pytest.raises(PolicyError, match="masked"):
        parse_policy(_raw(columns={"email": "masked"}))


def test_unknown_top_level_key_is_an_error():
    raw = _raw()
    raw["table"] = {"main.api_keys": {}}
    with pytest.raises(PolicyError, match="table"):
        parse_policy(raw)


@pytest.mark.parametrize("name", ["customers", "a.b.c", "main.cust omers", 'main."x"', ""])
def test_table_name_must_be_schema_dot_table(name):
    # The name is written into generated SQL, so only plain identifiers are accepted.
    raw = {"limits": {"max_rows": 10, "timeout_seconds": 2}, "tables": {name: {}}}
    with pytest.raises(PolicyError):
        parse_policy(raw)


def test_names_are_matched_without_regard_to_case():
    raw = {
        "limits": {"max_rows": 10, "timeout_seconds": 2},
        "tables": {"Main.Customers": {"columns": {"Email": "mask"}}},
    }
    policy = parse_policy(raw)

    assert policy.tables[("main", "customers")].masked == frozenset({"email"})


def test_empty_table_entry_means_no_restriction_inside_the_table():
    raw = {"limits": {"max_rows": 10, "timeout_seconds": 2}, "tables": {"main.orders": None}}

    assert parse_policy(raw).tables[("main", "orders")].row_filter is None


@pytest.mark.parametrize(
    "limits",
    [
        {"max_rows": 0, "timeout_seconds": 2},
        {"max_rows": 10, "timeout_seconds": 0},
        {"max_rows": "10", "timeout_seconds": 2},
        {"max_rows": True, "timeout_seconds": 2},
        {"max_rows": 10},
    ],
)
def test_limits_must_be_positive_numbers(limits):
    # A zero or missing limit would mean "no limit" to the engine.
    with pytest.raises(PolicyError):
        parse_policy({"limits": limits, "tables": {}})


def test_a_column_cannot_be_masked_and_denied_by_two_spellings():
    with pytest.raises(PolicyError, match="email"):
        parse_policy(_raw(columns={"email": "mask", "EMAIL": "deny"}))
