"""The gateway: every request passes all the layers in order and is written to the audit log."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from guarded_sql_mcp import guard
from guarded_sql_mcp.answer import Answer, write_out
from guarded_sql_mcp.audit import AuditLog
from guarded_sql_mcp.engine import Engine
from guarded_sql_mcp.errors import PolicyError, QueryFailed, Rejected, unforeseen
from guarded_sql_mcp.policy import Policy, TableKey, fold

if TYPE_CHECKING:
    from guarded_sql_mcp.process import StoppableLayers

Views = Mapping[TableKey, guard.TableView]
Columns = Mapping[TableKey, tuple[guard.Column, ...]]


def _check_names(engine: Engine) -> None:
    # A reference outside the scope of a renamed WITH entry must point at nothing.
    taken = engine.reserved_names(guard.WITH_PREFIX)
    if taken:
        reserved = f"names that start with {guard.WITH_PREFIX} are reserved for the gateway"
        raise PolicyError(f"the database has a table or view named {taken[0]}; {reserved}")
    # DuckDB calls some functions by itself, such as the one behind current_date. No check of a
    # query could see that a stored one has taken the name.
    stand_ins = engine.stand_ins()
    if stand_ins:
        same_name = f"the database stores a function or type named {stand_ins[0]}"
        raise PolicyError(f"{same_name}, like a built-in one; give it another name")


def _check_rules(engine: Engine, views: Views) -> None:
    """Run every rule over its whole table once. A rule that cannot work must fail here."""
    for key, view in views.items():
        try:
            engine.run(f"SELECT count(*) FROM ({view.sql}) AS rule_check", [view])
        except (Rejected, QueryFailed) as error:
            reason = (getattr(error, "detail", "") or str(error)).splitlines()[0]
            raise PolicyError(f"the rule for {'.'.join(key)} does not run: {reason}") from error


class Layers:
    """All the layers, for one database and one policy."""

    def __init__(self, db_path: Path, policy: Policy) -> None:
        """Open the database and check that the policy fits it."""
        self.policy = policy
        self._engine = Engine(db_path, policy.limits)
        try:
            _check_names(self._engine)
            self._views = guard.build_views(policy, self._engine.read_catalog(policy))
            _check_rules(self._engine, self._views)
        except BaseException:
            self._engine.close()
            raise
        self.columns: Columns = {key: view.columns for key, view in self._views.items()}

    def close(self) -> None:
        self._engine.close()

    def query(self, sql: str) -> Answer:
        """Take one query through the layers, in order."""
        tree = guard.parse_select(sql)
        refs = guard.resolve_tables(tree, self.policy)
        guard.apply_views(tree, refs, self._views)
        approved = [self._views[key] for key in {ref.key for ref in refs}]
        return write_out(self._engine.run(guard.render(tree), approved))


class Gateway:
    """What the three tools do. Every request is written to the audit log."""

    def __init__(self, layers: Layers | StoppableLayers, audit: AuditLog) -> None:
        self._layers = layers
        self._audit = audit

    @classmethod
    def open(cls, db_path: Path, policy: Policy, audit: AuditLog) -> Gateway:
        """A gateway with its layers in this process. The server has them in a second one."""
        return cls(Layers(db_path, policy), audit)

    def close(self) -> None:
        self._layers.close()

    def list_tables(self) -> list[dict]:
        self._audit.record(tool="list_tables", outcome="answered")
        return [
            {"table": ".".join(key), "columns": [column.name for column in columns]}
            for key, columns in self._layers.columns.items()
        ]

    def describe_table(self, name: str) -> dict:
        schema, _, table = fold(name).rpartition(".")
        key = (schema or guard.DEFAULT_SCHEMA, table)
        columns = self._layers.columns.get(key)
        if columns is None:
            self._audit.record(tool="describe_table", table=name, outcome="refused")
            # The same words for a hidden table and a missing one.
            raise Rejected(guard.NOT_AVAILABLE.format(kind="table", name=name))
        self._audit.record(tool="describe_table", table=name, outcome="answered")
        shown = [{"name": c.name, "type": c.type, "masked": c.masked} for c in columns]
        filtered = self._layers.policy.tables[key].row_filter is not None
        return {"table": ".".join(key), "rows_filtered_by_policy": filtered, "columns": shown}

    def query(self, sql: str) -> Answer:
        """Answer one query, or raise ``Rejected`` or ``QueryFailed`` with a safe message."""
        try:
            answer = self._layers.query(sql)
        except Rejected as refusal:
            self._audit.record(tool="run_query", sql=sql, outcome="refused", reason=str(refusal))
            raise
        except QueryFailed as failure:
            self._record_failure(sql, failure)
            raise
        except Exception as error:
            failure = unforeseen(error)
            self._record_failure(sql, failure)
            raise failure from error
        counted = {"rows": answer.row_count, "truncated": answer.truncated}
        self._audit.record(tool="run_query", sql=sql, outcome="answered", **counted)
        return answer

    def _record_failure(self, sql: str, failure: QueryFailed) -> None:
        said = {"reason": str(failure), "detail": failure.detail}
        self._audit.record(tool="run_query", sql=sql, outcome="failed", **said)
