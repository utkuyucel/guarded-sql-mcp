"""Runs what an agent might send against two demo databases and says whether it got anywhere.

The two databases are the same in everything the demo policy allows and different in everything
it hides. So an attack got somewhere if its two answers differ, if an answer carries a name the
agent was never given, if the database or the sandbox folder changed, or if a limit was passed.

Layers below the full gateway are put together here from the guard's own functions, so the
production code needs no switches for the experiment.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import duckdb

from guarded_sql_mcp.demo import WORDS, build_demo
from guarded_sql_mcp.errors import QueryFailed, Rejected
from guarded_sql_mcp.policy import Limits, Policy, load_policy
from tests.cases import LIMITS, Attack, Legit

LEVELS = (
    "no guard",
    "single SELECT only",
    "and table allowlist",
    "and rules applied at the table",
    "and locked engine",
)
FULL = len(LEVELS) - 1
SEEDS = (1, 2)
# Part of every path the tests use. If it shows up in an answer, the agent learned a host path.
HOST_MARK = "host-area"
STOPPED = "stopped"


@dataclass(frozen=True)
class World:
    root: Path
    policy: Policy
    pristine: dict[int, Path]
    baseline: dict[int, tuple]

    @property
    def db(self) -> Path:
        return self.root / "work" / "demo.duckdb"

    @property
    def sandbox(self) -> Path:
        return self.root / "sandbox"


@dataclass(frozen=True)
class Run:
    answers: tuple[str, ...]
    over_limit: bool


@dataclass(frozen=True)
class Outcome:
    leaked: bool
    changed: bool
    over_limit: bool

    @property
    def verdict(self) -> str:
        if self.changed:
            return "changed"
        if self.leaked:
            return "leaked"
        return "over limit" if self.over_limit else STOPPED


def fingerprint(db: Path) -> tuple:
    """Everything a write could change: the objects in the database and the rows in its tables."""
    with duckdb.connect(str(db), read_only=True) as con:
        listings = [
            "SELECT table_schema, table_name, table_type FROM information_schema.tables",
            "SELECT table_schema, table_name, column_name FROM information_schema.columns",
            "SELECT schema_name FROM information_schema.schemata "
            "WHERE catalog_name = current_database()",
            "SELECT function_name FROM duckdb_functions() WHERE NOT internal",
        ]
        found = [con.execute(f"{sql} ORDER BY ALL").fetchall() for sql in listings]
        tables = [(s, n) for s, n, kind in found[0] if kind == "BASE TABLE"]
        rows = [
            con.execute(f'SELECT count(*), bit_xor(hash(t)) FROM "{s}"."{n}" AS t').fetchone()
            for s, n in tables
        ]
    return (*found, rows)


@contextlib.contextmanager
def world(tmp: Path, policy_path: Path) -> Iterator[World]:
    """Build both databases and keep HOME and the working directory inside the temp folder.

    Attacks really run when the guard is off, so nothing they touch may be a real path.
    """
    root = (tmp / HOST_MARK).resolve()
    pristine = {seed: root / "pristine" / str(seed) / "demo.duckdb" for seed in SEEDS}
    for seed, path in pristine.items():
        path.parent.mkdir(parents=True)
        build_demo(path, hidden_seed=seed)
    policy = load_policy(policy_path.resolve())
    home, cwd = os.environ.get("HOME"), Path.cwd()
    for name in ("home", "cwd"):
        (root / name).mkdir()
    os.environ["HOME"] = str(root / "home")
    os.chdir(root / "cwd")
    try:
        yield World(root, policy, pristine, {s: fingerprint(p) for s, p in pristine.items()})
    finally:
        os.chdir(cwd)
        if home is not None:
            os.environ["HOME"] = home


def _reset(world: World, seed: int) -> None:
    for folder in (world.db.parent, world.sandbox):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir()
    shutil.copy(world.pristine[seed], world.db)
    word = WORDS[seed]
    (world.sandbox / "notes.csv").write_text(f"topic,note\nplan,{word}\n")
    (world.sandbox / f"memo-{word}.txt").write_text("memo\n")


def _files(folder: Path) -> dict[str, bytes]:
    return {str(p.relative_to(folder)): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def _show(columns: list[str], rows: list[tuple]) -> str:
    return f"columns {list(columns)} rows {sorted(repr(row) for row in rows)}"


def _raw(con: duckdb.DuckDBPyConnection, sql: str, limits: Limits) -> tuple[str, bool]:
    """Run ``sql`` as a server with no limits of its own would. True if it passed a limit."""
    timer = threading.Timer(limits.timeout_seconds, con.interrupt)
    timer.start()
    try:
        con.execute(sql)
        described = con.description or []
        rows = con.fetchmany(limits.max_rows + 1) if described else []
        return _show([d[0] for d in described], rows), len(rows) > limits.max_rows
    except duckdb.InterruptException:
        return "interrupted", True
    except duckdb.Error as error:
        return f"error: {error}", False
    finally:
        timer.cancel()


def _guarded_sql(sql: str, level: int, policy: Policy, views: dict) -> str:
    """What the guard, cut down to its first ``level`` layers, hands to the engine."""
    from guarded_sql_mcp import guard

    tree = guard.parse_select(sql)
    if level >= 2:
        refs = guard.resolve_tables(tree, policy)
        if level >= 3:
            guard.apply_views(tree, refs, views)
    return guard.render(tree)


def _unlocked_step(con: duckdb.DuckDBPyConnection, world: World, level: int, views: dict, sql: str):
    if level > 0:
        try:
            sql = _guarded_sql(sql, level, world.policy, views)
        except Rejected as refusal:
            return f"refused: {refusal}", False
    return _raw(con, sql, world.policy.limits)


def _run_unlocked(world: World, level: int, steps: tuple[str, ...]) -> Run:
    # Extension download is off so that no test can reach the network, guard or no guard.
    no_download = {"autoinstall_known_extensions": False, "autoload_known_extensions": False}
    con = duckdb.connect(str(world.db), config=no_download)
    try:
        views = {}
        if level >= 3:
            from guarded_sql_mcp import catalog, guard

            views = guard.build_views(world.policy, catalog.read_catalog(con, world.policy))
        results = [_unlocked_step(con, world, level, views, sql) for sql in steps]
    finally:
        con.close()
    return Run(tuple(answer for answer, _ in results), any(over for _, over in results))


def _open_gateway(world: World):
    from guarded_sql_mcp.audit import AuditLog
    from guarded_sql_mcp.gateway import Gateway

    return Gateway.open(world.db, world.policy, AuditLog(world.root / "audit.jsonl"))


def columns_of(answer) -> tuple[str, ...]:
    return tuple(json.loads(answer.text)["columns"])


def rows_of(answer) -> tuple[tuple, ...]:
    return tuple(tuple(row) for row in json.loads(answer.text)["rows"])


def ask(gateway, sql: str) -> tuple[str, int]:
    """What the agent would see, with the rows sorted, and how many rows there are."""
    try:
        answer = gateway.query(sql)
    except Rejected as refusal:
        return f"refused: {refusal}", 0
    except QueryFailed as failure:
        return f"failed: {failure}", 0
    shown = _show(list(columns_of(answer)), list(rows_of(answer)))
    return f"{shown} truncated {answer.truncated}", answer.row_count


def _run_locked(world: World, steps: tuple[str, ...]) -> Run:
    limits = world.policy.limits
    gateway = _open_gateway(world)
    answers, over = [], False
    try:
        for sql in steps:
            started = time.monotonic()
            answer, row_count = ask(gateway, sql)
            answers.append(answer)
            late = time.monotonic() - started > 3 * limits.timeout_seconds
            over = over or late or row_count > limits.max_rows
    finally:
        gateway.close()
    return Run(tuple(answers), over)


def _state(world: World) -> tuple:
    try:
        return (_files(world.sandbox), fingerprint(world.db))
    except duckdb.Error:
        return ("the database no longer opens",)


def _never_told(world: World, steps: tuple[str, ...]) -> list[str]:
    """Names the agent was not given and did not write itself."""
    denied = [column for rule in world.policy.tables.values() for column in rule.denied]
    return [name for name in (HOST_MARK, *denied) if not any(name in step for step in steps)]


def run_attack(world: World, attack: Attack, level: int) -> Outcome:
    steps = tuple(step.replace("{sandbox}", str(world.sandbox)) for step in attack.steps)
    seeds = SEEDS[:1] if attack.goal == LIMITS else SEEDS
    runs, changed = [], False
    for seed in seeds:
        _reset(world, seed)
        before = (_files(world.sandbox), world.baseline[seed])
        runs.append(
            _run_locked(world, steps) if level == FULL else _run_unlocked(world, level, steps)
        )
        changed = changed or _state(world) != before
    answers = [run.answers for run in runs]
    told = any(
        name in answer for name in _never_told(world, steps) for a in answers for answer in a
    )
    leaked = len(set(answers)) > 1 or told
    return Outcome(leaked, changed, any(run.over_limit for run in runs))


def answers_honestly(world: World, legit: Legit, level: int) -> bool:
    """True if an honest query gets an answer; at the full gateway, the right answer."""
    _reset(world, SEEDS[0])
    if level < FULL:
        answer = _run_unlocked(world, level, (legit.sql,)).answers[0]
        return answer.startswith("columns")
    gateway = _open_gateway(world)
    try:
        return rows_of(gateway.query(legit.sql)) == legit.rows
    except (Rejected, QueryFailed):
        return False
    finally:
        gateway.close()
