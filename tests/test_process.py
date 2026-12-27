"""The second process: it changes no answer, and it ends when a query does not."""

import json
import os
import pickle
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import duckdb
import pytest

from guarded_sql_mcp import answer, errors, process
from guarded_sql_mcp.audit import AuditLog
from guarded_sql_mcp.demo import build_demo
from guarded_sql_mcp.errors import PolicyError, QueryFailed, Rejected
from guarded_sql_mcp.gateway import Gateway, Layers
from guarded_sql_mcp.policy import Limits, Policy, load_policy, parse_policy
from guarded_sql_mcp.process import StoppableLayers
from tests import harness
from tests.cases import ATTACKS, HIDDEN_TEXT, LEGIT

DEMO_POLICY = Path(__file__).parent.parent / "demo" / "policy.yml"
SECONDS = 0.5
STOPPED = "the query ran longer than 0.5 seconds and was stopped"
COUNT, COUNTED = "SELECT count(*) FROM orders", ((200,),)


def _policy(seconds: float = SECONDS) -> Policy:
    demo = load_policy(DEMO_POLICY)
    return Policy(Limits(demo.limits.max_rows, seconds), demo.tables)


def _doubling(columns: int) -> str:
    """Each column is the one before it, twice. DuckDB writes them all out before it starts."""
    return "SELECT 1 AS c0, " + ", ".join(f"c{n} + c{n} AS c{n + 1}" for n in range(columns))


HOURS_OF_PLANNING = _doubling(30)
HALF_A_MINUTE_OF_PLANNING = _doubling(20)
LONG_FOR_THE_GUARD = "SELECT " + "1, " * 500_000 + "1"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    return path


@pytest.fixture
def layers(db):
    opened = StoppableLayers(db, _policy())
    yield opened
    opened.close()


@pytest.fixture
def gateway(layers, tmp_path):
    return Gateway(layers, AuditLog(tmp_path / "audit.jsonl"))


def _audit(path):
    records = [json.loads(line) for line in path.read_text().splitlines()]
    return [{key: value for key, value in record.items() if key != "ts"} for record in records]


def _process_id(layers) -> int:
    return layers._worker._process.pid


def _kill(layers) -> None:
    layers._worker._process.kill()
    layers._worker._process.wait()


def _ask(gateway, sql: str) -> tuple:
    """The rows, or what the agent is told instead."""
    try:
        return harness.rows_of(gateway.query(sql))
    except (Rejected, QueryFailed) as error:
        return type(error).__name__, str(error)


ALL_KINDS_OF_VALUES = (
    "SELECT DATE '2025-01-02', TIMESTAMP '2025-01-02 03:04:05', CAST(1.5 AS DECIMAL(9, 2)), NULL,"
    " INTERVAL 3 DAYS, [1, NULL], {'a': {'b': 'c'}}, MAP {'k': 1.5}, CAST('x' AS BLOB), true,"
    " CAST('00000000-0000-0000-0000-00000000000f' AS UUID), CAST('nan' AS DOUBLE) IS NULL"
)


def test_second_process_changes_no_answer_and_no_line_of_the_audit_log(db, tmp_path):
    asked = [step for attack in (*ATTACKS, *HIDDEN_TEXT) for step in attack.steps]
    asked += [query.sql for query in LEGIT]
    # Python has no value for the last one, so the client library fails and not the engine.
    asked += [ALL_KINDS_OF_VALUES, "SELECT INTERVAL 3000000 YEARS"]
    asked = [sql.replace("{sandbox}", str(tmp_path)) for sql in asked]

    def run(kind):
        log = tmp_path / f"{kind.__name__}.jsonl"
        gateway = Gateway(kind(db, _policy()), AuditLog(log))
        try:
            answers = {sql: harness.ask(gateway, sql) for sql in asked}
            tables = gateway.list_tables(), gateway.describe_table("customers")
        finally:
            gateway.close()
        return answers, tables, _audit(log)

    together, apart = run(Layers), run(StoppableLayers)

    assert apart == together
    assert len(apart[2]) == len(asked) + 2


@pytest.mark.parametrize("sql", [HOURS_OF_PLANNING, LONG_FOR_THE_GUARD], ids=["planning", "guard"])
def test_query_that_does_not_stop_is_stopped_with_its_process(gateway, layers, tmp_path, sql):
    before, started = _process_id(layers), time.monotonic()

    assert _ask(gateway, sql) == ("QueryFailed", STOPPED)

    assert time.monotonic() - started < SECONDS + process.GRACE + 1
    assert _ask(gateway, COUNT) == COUNTED
    assert _process_id(layers) != before
    assert [(r["outcome"], r.get("detail")) for r in _audit(tmp_path / "audit.jsonl")] == [
        ("failed", "its process had to be ended"),
        ("answered", None),
    ]


def test_query_that_stops_by_itself_keeps_its_process(gateway, layers):
    before = _process_id(layers)
    endless = "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT max(n) FROM t"

    assert _ask(gateway, endless) == ("QueryFailed", STOPPED)
    # Longer than any query may take, because the time counts for queries only.
    time.sleep(SECONDS + 2 * process.GRACE)

    assert _ask(gateway, COUNT) == COUNTED
    assert _process_id(layers) == before


def test_in_one_process_the_time_limit_waits_until_the_query_is_planned(db):
    # If this fails, DuckDB has learned to stop while it plans.
    layers = Layers(db, _policy(seconds=0.1))
    started = time.monotonic()

    try:
        with pytest.raises(QueryFailed, match="ran longer than 0.1 seconds"):
            layers.query(_doubling(16))
    finally:
        layers.close()

    assert time.monotonic() - started > 0.4


def test_answer_that_is_too_large_is_refused(layers):
    almost = answer.MAX_LENGTH - 1000

    assert _ask(layers, f"SELECT repeat('x', {almost})") == (("x" * almost,),)
    too_large = "QueryFailed", "the answer is larger than 10 MB; ask for less"
    assert _ask(layers, f"SELECT repeat('x', {answer.MAX_LENGTH})") == too_large


def test_size_of_an_error_is_not_told(tmp_path):
    # DuckDB quotes the policy's own SQL in this one, so its size would tell how long a rule is.
    path = tmp_path / "accounts.duckdb"
    with duckdb.connect(str(path)) as connection:
        connection.execute("CREATE TABLE accounts AS SELECT range AS id FROM range(10)")
    limits, padding = {"max_rows": 10, "timeout_seconds": 5}, "x" * answer.MAX_LENGTH
    subquery = f"(SELECT max(id) FROM accounts WHERE '{padding}' = '')"

    for rule in ("id < 8", "id < 1000000"):
        tables = {"main.accounts": {"row_filter": rule}}
        layers = StoppableLayers(path, parse_policy({"limits": limits, "tables": tables}))
        try:
            with pytest.raises(QueryFailed, match="failed while running") as failure:
                layers.query(f"SELECT GROUPING({subquery}) FROM accounts GROUP BY id")
        finally:
            layers.close()
        # The audit log gets the beginning of it.
        assert len(failure.value.detail) == errors.MAX_LENGTH


def test_process_that_ended_while_nobody_asked_is_replaced(gateway, layers):
    _kill(layers)

    assert _ask(gateway, COUNT) == COUNTED


def test_process_that_ends_in_the_middle_of_a_query_fails_that_query_only(
    gateway, layers, tmp_path
):
    worker = _process_id(layers)
    threading.Timer(0.3, os.kill, (worker, signal.SIGKILL)).start()

    assert _ask(gateway, HOURS_OF_PLANNING) == ("QueryFailed", process.PROCESS_ENDED)

    assert _ask(gateway, COUNT) == COUNTED
    failed, answered = _audit(tmp_path / "audit.jsonl")
    assert failed["detail"] == "the second process ended with exit code -9"
    assert answered["outcome"] == "answered"


def test_database_that_cannot_be_opened_again_is_tried_again(db, gateway, layers, tmp_path):
    _kill(layers)
    db.rename(tmp_path / "away.duckdb")

    assert _ask(gateway, COUNT) == ("QueryFailed", process.NOT_OPEN)
    # What the tables look like is known without the database.
    assert gateway.describe_table("orders")["table"] == "main.orders"
    (tmp_path / "away.duckdb").rename(db)
    assert _ask(gateway, COUNT) == COUNTED

    assert str(db) in _audit(tmp_path / "audit.jsonl")[0]["detail"]


def test_new_process_reads_the_tables_and_checks_the_policy_again(db, gateway, layers, tmp_path):
    def change(sql):
        _kill(layers)
        with duckdb.connect(str(db)) as connection:
            connection.execute(sql)

    change("ALTER TABLE orders RENAME COLUMN status TO state")
    assert _ask(gateway, "SELECT DISTINCT state IS NULL FROM orders") == ((False,),)
    assert "state" in [column["name"] for column in gateway.describe_table("orders")["columns"]]

    # The policy denies phone. Nobody told it about mobile, so nothing is answered.
    change("ALTER TABLE customers RENAME COLUMN phone TO mobile")
    assert _ask(gateway, "SELECT * FROM customers") == ("QueryFailed", process.NOT_OPEN)
    assert "phone" in _audit(tmp_path / "audit.jsonl")[-1]["detail"]


@pytest.mark.parametrize("step", [(threading.Timer, "start"), (pickle, "load")], ids=lambda s: s[1])
def test_answer_nobody_waited_for_does_not_go_to_the_next_query(layers, monkeypatch, step):
    def interrupted(*_):
        raise KeyboardInterrupt

    before = layers._worker._process
    with monkeypatch.context() as patch:
        patch.setattr(*step, interrupted)
        with pytest.raises(KeyboardInterrupt):
            layers.query("SELECT 1")

    assert before.poll() is not None
    assert _ask(layers, "SELECT 2") == ((2,),)


def test_every_caller_gets_the_answer_to_its_own_query(gateway):
    wrong, stopped = [], []

    def ask(numbers):
        for number in numbers:
            rows = _ask(gateway, f"SELECT {number}")
            if rows != ((number,),):
                wrong.append((number, rows))

    callers = [threading.Thread(target=ask, args=(range(n, n + 50),)) for n in (0, 100, 200)]
    callers.append(
        threading.Thread(target=lambda: stopped.append(_ask(gateway, HOURS_OF_PLANNING)))
    )
    for caller in callers:
        caller.start()
    for caller in callers:
        caller.join()

    assert (wrong, stopped) == ([], [("QueryFailed", STOPPED)])


def test_start_fails_the_same_way_as_in_one_process(db, tmp_path):
    (tmp_path / "notes.txt").write_text("not a database\n" * 1000)
    limits = {"max_rows": 10, "timeout_seconds": 1}
    unfit = parse_policy({"limits": limits, "tables": {"main.no_such_table": {}}})

    for path, policy in ((tmp_path / "notes.txt", _policy()), (db, unfit)):
        said = []
        for kind in (Layers, StoppableLayers):
            with pytest.raises((PolicyError, duckdb.Error)) as failure:
                kind(path, policy)
            said.append((type(failure.value), str(failure.value)))
        assert said[0] == said[1]


def test_file_in_the_current_folder_does_not_run_in_the_second_process(db, tmp_path, monkeypatch):
    # Somebody who can only write files there could otherwise get past the whole policy.
    for module in ("pickle", "selectors", "duckdb", "guarded_sql_mcp"):
        (tmp_path / f"{module}.py").write_text("open('it-ran', 'w').close()\n")
    monkeypatch.chdir(tmp_path)

    layers = StoppableLayers(Path(db.name), _policy())
    try:
        assert _ask(layers, COUNT) == COUNTED
        # A new process finds the database from another folder too.
        _kill(layers)
        monkeypatch.chdir("/")
        assert _ask(layers, COUNT) == COUNTED
    finally:
        layers.close()

    assert not (tmp_path / "it-ran").exists()


def test_longest_time_limit_of_a_policy_works(db):
    layers = StoppableLayers(db, _policy(seconds=threading.TIMEOUT_MAX))
    try:
        assert _ask(layers, COUNT) == COUNTED
    finally:
        layers.close()


def test_ctrl_c_is_left_to_the_server(layers):
    # A terminal sends it to every process in the group of the server.
    assert os.getpgid(_process_id(layers)) != os.getpgid(0)


def test_processes_that_were_replaced_leave_nothing_open(layers, monkeypatch):
    monkeypatch.setattr(process, "GRACE", 0)

    def open_files():
        return len(os.listdir("/dev/fd"))

    before = open_files()
    for _ in range(3):
        with pytest.raises(QueryFailed, match=STOPPED):
            layers.query(HOURS_OF_PLANNING)
        layers.query(COUNT)
        _kill(layers)
        layers.query(COUNT)

    assert open_files() == before


# When the server is gone, nothing but the second process itself can end the second process.


@pytest.fixture
def alone(db):
    """Starts a second process with nobody who waits for its answers."""
    started = []

    def start(db: Path = db, seconds: float = SECONDS) -> subprocess.Popen:
        pipes = dict.fromkeys(("stdin", "stdout"), subprocess.PIPE)
        started.append(subprocess.Popen(process._COMMAND, **pipes))
        policy = _policy(seconds)
        _send(started[-1], (db, Policy(policy.limits, dict(policy.tables))))
        return started[-1]

    yield start
    for second in started:
        second.kill()
        second.wait()
        second.stdin.close()
        second.stdout.close()


def _send(second: subprocess.Popen, question: object) -> None:
    pickle.dump(question, second.stdin)
    second.stdin.flush()


def test_second_process_ends_with_the_server(alone, tmp_path):
    # A pipe that nobody writes to is a database that never opens.
    os.mkfifo(tmp_path / "never.duckdb")
    starting, planning = alone(tmp_path / "never.duckdb"), alone(seconds=60)
    pickle.load(planning.stdout)
    _send(planning, HOURS_OF_PLANNING)
    time.sleep(0.5)

    for second in (starting, planning):
        assert second.poll() is None
        second.stdin.close()
        assert second.wait(timeout=5) == 0


def test_second_process_that_cannot_notice_it_ends_after_the_time_limit(alone):
    # A long step inside Python keeps the thread that listens waiting. An open pipe does the same.
    second = alone()
    pickle.load(second.stdout)

    _send(second, HOURS_OF_PLANNING)

    assert second.wait(timeout=10) == -signal.SIGALRM


# The same, for a real server and its client.


class _Client:
    """Talks to a server without a library, so that both can end at any moment."""

    def __init__(self, db: Path, policy: Path) -> None:
        command = [sys.executable, "-m", "guarded_sql_mcp.server", "--db", str(db)]
        command += ["--policy", str(policy), "--audit-log", str(policy.parent / "audit.jsonl")]
        pipes = dict.fromkeys(("stdin", "stdout", "stderr"), subprocess.PIPE)
        self.server = subprocess.Popen(command, **pipes)
        me = {"name": "test", "version": "1"}
        self._send(0, "initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo=me)
        self.server.stdout.readline()
        self._send(None, "notifications/initialized")

    def _send(self, number: int | None, method: str, **params: object) -> None:
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if number is not None:
            message["id"] = number
        self.server.stdin.write(json.dumps(message).encode() + b"\n")
        self.server.stdin.flush()

    def start_query(self, sql: str) -> None:
        self._send(1, "tools/call", name="run_query", arguments={"sql": sql})
        time.sleep(0.4)

    def leave(self, seconds: float) -> None:
        """Close the input and wait until both processes have ended.

        Both write their errors to the same place, and that closes with the last of them.
        """
        self.server.communicate(timeout=seconds)


@pytest.fixture
def client(db, tmp_path):
    text = DEMO_POLICY.read_text().replace("timeout_seconds: 1", f"timeout_seconds: {SECONDS}")
    (tmp_path / "policy.yml").write_text(text)
    client = _Client(db, tmp_path / "policy.yml")
    yield client
    client.server.kill()
    client.server.wait()
    for stream in (client.server.stdin, client.server.stdout, client.server.stderr):
        stream.close()


def test_nothing_is_left_of_a_server_that_was_killed(client):
    client.start_query(HALF_A_MINUTE_OF_PLANNING)

    client.server.kill()

    client.leave(SECONDS + 2 * process.GRACE + 1)


def test_server_ends_soon_after_its_client_has_left_in_the_middle_of_a_query(client, tmp_path):
    client.start_query(HALF_A_MINUTE_OF_PLANNING)

    client.leave(SECONDS + process.GRACE + 1)

    assert client.server.returncode == 0
    assert [r["reason"] for r in _audit(tmp_path / "audit.jsonl")] == [STOPPED]
