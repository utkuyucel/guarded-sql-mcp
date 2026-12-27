"""The MCP server, as a client sees it: first in memory, then as a real process over stdio."""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from guarded_sql_mcp import server
from guarded_sql_mcp.audit import AuditLog
from guarded_sql_mcp.demo import build_demo
from guarded_sql_mcp.gateway import Gateway
from guarded_sql_mcp.policy import load_policy
from guarded_sql_mcp.server import build_server

DEMO_POLICY = Path(__file__).parent.parent / "demo" / "policy.yml"
CAST_ATTACK = "SELECT CAST(name AS INTEGER) FROM customers"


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


def _session(target, calls):
    """Open one client session on ``target`` and make ``calls``; returns the tools and results."""

    async def run():
        async with Client(target) as client:
            tools = (await client.list_tools()).tools
            return tools, [await client.call_tool(name, args) for name, args in calls]

    return asyncio.run(run())


def _call(gateway, name, **args):
    return _session(build_server(gateway), [(name, args)])[1][0]


def _payload(result):
    assert result.is_error is False
    return json.loads(result.content[0].text)


def _everything_received(result) -> str:
    return json.dumps(result.model_dump(mode="json"))


def test_three_read_only_tools_are_offered(gateway):
    tools, _ = _session(build_server(gateway), [])

    assert [tool.name for tool in tools] == ["list_tables", "describe_table", "run_query"]
    assert all(tool.description and tool.annotations.read_only_hint for tool in tools)


def test_run_query_answers_in_plain_json_values(gateway):
    answer = _payload(
        _call(gateway, "run_query", sql="SELECT id, name, email, signed_up FROM customers LIMIT 1")
    )

    assert answer == {
        "columns": ["id", "name", "email", "signed_up"],
        "rows": [[1, "Customer 1", None, "2025-01-02"]],
        "row_count": 1,
        "truncated": False,
    }


def test_numbers_json_has_no_word_for_become_text(gateway):
    numbers = "CAST('nan' AS DOUBLE), CAST('inf' AS DOUBLE), [CAST('-inf' AS DOUBLE)]"

    result = _call(gateway, "run_query", sql=f"SELECT {numbers}")

    def refuse(word):
        raise AssertionError(f"{word} is not JSON")

    answer = json.loads(result.content[0].text, parse_constant=refuse)
    assert answer["rows"] == [["nan", "inf", ["-inf"]]]


def test_answer_over_the_row_limit_says_it_was_cut(gateway):
    answer = _payload(_call(gateway, "run_query", sql="SELECT id FROM orders"))

    assert (answer["row_count"], answer["truncated"]) == (100, True)


def test_list_tables_names_only_what_the_policy_allows(gateway):
    answer = _payload(_call(gateway, "list_tables"))

    assert [table["table"] for table in answer["tables"]] == ["main.customers", "main.orders"]
    assert "phone" not in json.dumps(answer)


def test_describe_table_shows_what_is_masked(gateway):
    answer = _payload(_call(gateway, "describe_table", table="customers"))

    assert answer["rows_filtered_by_policy"] is True
    assert {"name": "email", "type": "VARCHAR", "masked": True} in answer["columns"]


def test_refusal_reaches_the_client_as_an_error_with_the_safe_message(gateway):
    result = _call(gateway, "run_query", sql="SELECT * FROM api_keys")

    assert result.is_error is True
    assert result.content[0].text == (
        "Error executing tool run_query: table api_keys is not available"
    )


def test_describing_a_hidden_table_is_an_error_too(gateway):
    result = _call(gateway, "describe_table", table="api_keys")

    assert result.is_error is True
    assert "table api_keys is not available" in result.content[0].text


def test_engine_error_text_does_not_reach_the_client(gateway):
    # The engine's message quotes the value it could not convert: a customer's name.
    result = _call(gateway, "run_query", sql=CAST_ATTACK)

    assert result.is_error is True
    assert "Customer" not in _everything_received(result)


def test_unexpected_error_text_does_not_reach_the_client():
    # Pins what the MCP library does with an error nobody planned for. If an upgrade starts
    # passing the text on, this fails before any agent sees it.
    class Broken:
        def query(self, sql):
            raise RuntimeError("row for Customer 1 could not be handled")

    result = _call(Broken(), "run_query", sql="SELECT 1")

    assert result.is_error is True
    assert "Customer 1" not in _everything_received(result)


def _server_process(db, tmp_path) -> StdioServerParameters:
    args = ["-m", "guarded_sql_mcp.server", "--db", str(db), "--policy", str(DEMO_POLICY)]
    args += ["--audit-log", str(tmp_path / "audit.jsonl")]
    return StdioServerParameters(command=sys.executable, args=args)


def test_real_server_process_answers_and_refuses_over_stdio(db, tmp_path):
    calls = [
        ("list_tables", {}),
        ("run_query", {"sql": "SELECT count(*) AS customers FROM customers"}),
        ("run_query", {"sql": CAST_ATTACK}),
        ("run_query", {"sql": "SELECT secret FROM api_keys"}),
        ("run_query", {"sql": "DROP TABLE orders"}),
    ]

    tools, results = _session(_server_process(db, tmp_path), calls)

    assert len(tools) == 3
    assert _payload(results[1])["rows"] == [[40]]
    assert [result.is_error for result in results] == [False, False, True, True, True]
    received = " ".join(_everything_received(result) for result in results)
    assert "Customer 1" not in received and "FAKE-KEY" not in received
    log = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [(r["tool"], r["outcome"]) for r in log] == [
        ("list_tables", "answered"),
        ("run_query", "answered"),
        ("run_query", "failed"),
        ("run_query", "refused"),
        ("run_query", "refused"),
    ]


def _start(*args: str) -> subprocess.CompletedProcess:
    command = [sys.executable, "-m", "guarded_sql_mcp.server", *args]
    return subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)


def test_ctrl_c_stops_the_start_with_one_line(db, tmp_path, monkeypatch):
    def interrupted(*_):
        raise KeyboardInterrupt

    options = ["--db", str(db), "--policy", str(DEMO_POLICY), "--audit-log", str(tmp_path / "a")]
    monkeypatch.setattr(sys, "argv", ["guarded-sql-mcp", *options])
    monkeypatch.setattr(server, "StoppableLayers", interrupted)

    with pytest.raises((SystemExit, KeyboardInterrupt)) as end:
        server.main()

    assert end.value.args == ("guarded-sql-mcp: KeyboardInterrupt",)


def test_missing_database_file_stops_the_start_with_one_line(tmp_path):
    ended = _start("--db", str(tmp_path / "nope.duckdb"), "--policy", str(DEMO_POLICY))

    assert ended.returncode == 1
    assert "no database file" in ended.stderr
    assert len(ended.stderr.splitlines()) == 1
    assert not (tmp_path / "nope.duckdb").exists()


def test_database_in_a_folder_that_may_not_be_entered_stops_the_start_too(db, tmp_path):
    closed = tmp_path / "closed"
    closed.mkdir()
    db.rename(closed / "demo.duckdb")
    closed.chmod(0)
    if os.access(closed, os.X_OK):
        pytest.skip("this user may enter every folder")

    try:
        ended = _start("--db", str(closed / "demo.duckdb"), "--policy", str(DEMO_POLICY))
    finally:
        closed.chmod(0o700)

    assert ended.returncode == 1
    assert len(ended.stderr.splitlines()) == 1


@pytest.mark.parametrize(
    ("tables", "reason"),
    [
        ("{main.nope: {}}", "main.nope is in the policy but not in the database"),
        # The parser takes this for a statement, and has a warning of its own for that.
        ("""{main.orders: {row_filter: "comment = 'x'"}}""", "needs double quotes"),
    ],
)
def test_policy_that_does_not_fit_stops_the_start_with_one_line(db, tmp_path, tables, reason):
    policy = tmp_path / "policy.yml"
    policy.write_text(f"limits: {{max_rows: 10, timeout_seconds: 1}}\ntables: {tables}\n")

    ended = _start("--db", str(db), "--policy", str(policy), "--audit-log", str(tmp_path / "a"))

    assert ended.returncode == 1
    assert reason in ended.stderr
    assert len(ended.stderr.splitlines()) == 1


@pytest.mark.parametrize(
    ("option", "file", "reason"),
    [
        ("--policy", "missing.yml", "the policy file could not be read"),
        ("--db", "notes.txt", "not a valid DuckDB database file"),
        ("--audit-log", "no/such/folder/audit.jsonl", "No such file or directory"),
        ("--audit-log", "a" * 300, "File name too long"),
    ],
)
def test_file_that_cannot_be_used_stops_the_start_with_one_line(db, tmp_path, option, file, reason):
    (tmp_path / "notes.txt").write_text("not a database\n" * 1000)
    paths = {"--db": db, "--policy": DEMO_POLICY, "--audit-log": tmp_path / "audit.jsonl"}
    paths[option] = tmp_path / file

    ended = _start(*(str(part) for pair in paths.items() for part in pair))

    assert ended.returncode == 1
    assert reason in ended.stderr
    assert len(ended.stderr.splitlines()) == 1
