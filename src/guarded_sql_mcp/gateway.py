"""The gateway: every request passes all the layers in order and is written to the audit log."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from guarded_sql_mcp import guard
from guarded_sql_mcp.audit import AuditLog
from guarded_sql_mcp.engine import Engine, QueryResult
from guarded_sql_mcp.errors import PolicyError, QueryFailed, Rejected
from guarded_sql_mcp.policy import Policy, TableKey, fold

Views = Mapping[TableKey, guard.TableView]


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


class Gateway:
    def __init__(self, engine: Engine, policy: Policy, views: Views, audit: AuditLog) -> None:
        self._engine = engine
        self._policy = policy
        self._views = views
        self._audit = audit

    @classmethod
    def open(cls, db_path: Path, policy: Policy, audit: AuditLog) -> Gateway:
        """Open the database and check that the policy fits it."""
        engine = Engine(db_path, policy.limits)
        try:
            _check_names(engine)
            views = guard.build_views(policy, engine.read_catalog(policy))
            _check_rules(engine, views)
        except BaseException:
            engine.close()
            raise
        return cls(engine, policy, views, audit)

    def close(self) -> None:
        self._engine.close()

    def list_tables(self) -> list[dict]:
        self._audit.record(tool="list_tables", outcome="answered")
        return [
            {"table": ".".join(key), "columns": [column.name for column in view.columns]}
            for key, view in self._views.items()
        ]

    def describe_table(self, name: str) -> dict:
        schema, _, table = fold(name).rpartition(".")
        key = (schema or guard.DEFAULT_SCHEMA, table)
        view = self._views.get(key)
        if view is None:
            self._audit.record(tool="describe_table", table=name, outcome="refused")
            # The same words for a hidden table and a missing one.
            raise Rejected(guard.NOT_AVAILABLE.format(kind="table", name=name))
        self._audit.record(tool="describe_table", table=name, outcome="answered")
        columns = [{"name": c.name, "type": c.type, "masked": c.masked} for c in view.columns]
        filtered = self._policy.tables[key].row_filter is not None
        return {"table": ".".join(key), "rows_filtered_by_policy": filtered, "columns": columns}

    def query(self, sql: str) -> QueryResult:
        """Answer one query, or raise ``Rejected`` or ``QueryFailed`` with a safe message."""
        try:
            result = self._guarded(sql)
        except Rejected as refusal:
            self._audit.record(tool="run_query", sql=sql, outcome="refused", reason=str(refusal))
            raise
        except QueryFailed as failure:
            self._record_failure(sql, failure)
            raise
        except Exception as error:
            # Not foreseen, such as a date Python has no value for. The text can quote data.
            failure = QueryFailed(f"the query failed ({type(error).__name__})", str(error))
            self._record_failure(sql, failure)
            raise failure from error
        counted = {"rows": len(result.rows), "truncated": result.truncated}
        self._audit.record(tool="run_query", sql=sql, outcome="answered", **counted)
        return result

    def _record_failure(self, sql: str, failure: QueryFailed) -> None:
        said = {"reason": str(failure), "detail": failure.detail}
        self._audit.record(tool="run_query", sql=sql, outcome="failed", **said)

    def _guarded(self, sql: str) -> QueryResult:
        tree = guard.parse_select(sql)
        refs = guard.resolve_tables(tree, self._policy)
        guard.apply_views(tree, refs, self._views)
        approved = [self._views[key] for key in {ref.key for ref in refs}]
        return self._engine.run(guard.render(tree), approved)
