"""The guard: reads the agent's SQL, decides whether it may run, and rewrites it to the policy.

Nothing here touches a database. The layers are separate functions so each can be measured
on its own; ``gateway.Gateway`` runs all of them.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from guarded_sql_mcp.errors import PolicyError, Rejected
from guarded_sql_mcp.policy import Policy, TableKey, TableRule

if TYPE_CHECKING:
    from guarded_sql_mcp.catalog import TableInfo

DIALECT = "duckdb"
DEFAULT_SCHEMA = "main"

ONLY_SELECT = "only a single SELECT statement is accepted"
NOT_SQL = "the text could not be read as SQL"
TOO_DEEP = "the query is nested too deeply"
NOT_AVAILABLE = "{kind} {name} is not available"
ODD_SOURCE = "FROM accepts tables, subqueries, VALUES and UNNEST only"
ODD_CLAUSE = "this table clause is not supported: {clause}"
WITH_CLASH = "a WITH name may not be the name of a table: {name}"

# Statements and parameters that can sit inside something that starts with SELECT.
_NOT_A_QUERY = (
    exp.DDL,
    exp.DML,
    exp.Command,
    exp.Into,
    exp.Describe,
    exp.Summarize,
    exp.Show,
    exp.Pivot,
    exp.Placeholder,
    exp.Parameter,
)


def parse_select(sql: str) -> exp.Query:
    """Layer 1. Accept exactly one statement, and only if it is a plain query."""
    try:
        statements = sqlglot.parse(sql, dialect=DIALECT)
    except SqlglotError as error:
        raise Rejected(NOT_SQL) from error
    except RecursionError as error:
        raise Rejected(TOO_DEEP) from error
    if len(statements) != 1 or not isinstance(statements[0], (exp.Select, exp.SetOperation)):
        raise Rejected(ONLY_SELECT)
    tree = statements[0]
    if next(tree.find_all(*_NOT_A_QUERY), None) is not None:
        raise Rejected(ONLY_SELECT)
    return tree


def render(tree: exp.Query) -> str:
    """The SQL that is sent to the engine: the parsed query written out again, without comments.

    The agent's own text never reaches the engine, so the engine cannot read it differently
    from how the guard did.
    """
    try:
        return tree.sql(dialect=DIALECT, comments=False)
    except RecursionError as error:
        raise Rejected(TOO_DEEP) from error


@dataclass(frozen=True)
class TableRef:
    """A place in the query that reads a table the policy allows."""

    node: exp.Table
    key: TableKey


def _refuse_unknown_functions(tree: exp.Query) -> None:
    # A function the parser has no node for could be anything in the engine: a macro stored
    # in the database, a settings reader, or stats(), which reports rows a filter removes.
    unknown = next(tree.find_all(exp.Anonymous), None)
    if unknown is not None:
        raise Rejected(NOT_AVAILABLE.format(kind="function", name=unknown.name))


def _wraps_query(source: exp.Expression) -> bool:
    return isinstance(source, exp.Subquery) and isinstance(source.this, exp.Query)


def _is_plain_source(source: exp.Expression) -> bool:
    if isinstance(source, exp.Lateral):
        return isinstance(source.this, exp.Unnest) or _wraps_query(source.this)
    return isinstance(source, (exp.Table, exp.Values, exp.Unnest)) or _wraps_query(source)


def _cte_names(tree: exp.Query, policy: Policy) -> set[str]:
    names = {cte.alias.lower() for cte in tree.find_all(exp.CTE)}
    clash = sorted(names & {table for _, table in policy.tables})
    if clash:
        raise Rejected(WITH_CLASH.format(name=clash[0]))
    return names


def _resolve(table: exp.Table, policy: Policy, ctes: set[str]) -> TableRef | None:
    if not isinstance(table.this, exp.Identifier):
        raise Rejected(ODD_SOURCE)
    extra = [k for k, v in table.args.items() if v and k not in ("this", "db", "catalog", "alias")]
    if extra:
        raise Rejected(ODD_CLAUSE.format(clause=extra[0]))
    name = table.name.lower()
    qualified = bool(table.db or table.catalog)
    if not qualified and name in ctes:
        return None
    key = ((table.db or DEFAULT_SCHEMA).lower(), name)
    if table.catalog or key not in policy.tables:
        written = ".".join(part for part in (table.catalog, table.db, table.name) if part)
        raise Rejected(NOT_AVAILABLE.format(kind="table", name=written))
    return TableRef(table, key)


def resolve_tables(tree: exp.Query, policy: Policy) -> list[TableRef]:
    """Layer 2. Every table must be in the policy; nothing else may supply rows or run code.

    The message for a table outside the policy is the same whether or not the table exists.
    """
    _refuse_unknown_functions(tree)
    if not all(_is_plain_source(n.this) for n in tree.find_all(exp.From, exp.Join)):
        raise Rejected(ODD_SOURCE)
    ctes = _cte_names(tree, policy)
    resolved = [_resolve(table, policy, ctes) for table in tree.find_all(exp.Table)]
    return [ref for ref in resolved if ref is not None]


@dataclass(frozen=True)
class Column:
    name: str
    type: str
    masked: bool


@dataclass(frozen=True)
class TableView:
    """One allowed table as the agent gets to see it."""

    key: TableKey
    engine_name: str
    columns: tuple[Column, ...]
    select: exp.Select


def _projection(column: Column) -> exp.Expression:
    name = exp.to_identifier(column.name, quoted=True)
    if not column.masked:
        return exp.column(name)
    # A fixed NULL, not a hash: nothing about the hidden value can be worked out from it.
    masked = exp.cast(exp.null(), exp.DataType.build(column.type, dialect=DIALECT))
    return exp.alias_(masked, name)


def _row_filter(rule: TableRule) -> exp.Expression | None:
    if rule.row_filter is None:
        return None
    where = f"row_filter of {rule.schema}.{rule.name}"
    try:
        condition = sqlglot.parse_one(rule.row_filter, dialect=DIALECT)
    except SqlglotError as error:
        raise PolicyError(f"{where} is not valid SQL") from error
    if condition.find(exp.Query) is not None:
        raise PolicyError(f"{where} must be a condition on the table's own columns")
    return condition


def _view(rule: TableRule, info: TableInfo) -> TableView:
    table_name = f"{rule.schema}.{rule.name}"
    present = {name.lower() for name, _ in info.columns}
    unknown = sorted((rule.masked | rule.denied) - present)
    if unknown:
        raise PolicyError(f"{table_name} has no column {unknown[0]}")
    shown = [(name, type_) for name, type_ in info.columns if name.lower() not in rule.denied]
    if not shown:
        raise PolicyError(f"{table_name} has no column left to show")
    columns = tuple(Column(name, type_, name.lower() in rule.masked) for name, type_ in shown)
    table = exp.table_(info.name, db=info.schema, catalog=info.catalog, quoted=True)
    select = exp.select(*map(_projection, columns)).from_(table)
    condition = _row_filter(rule)
    if condition is not None:
        select = select.where(condition)
    return TableView(rule.key, info.engine_name, columns, select)


def build_views(policy: Policy, catalog: Mapping[TableKey, TableInfo]) -> dict[TableKey, TableView]:
    """Work out, once, how each policy table is shown. Fails if the policy does not fit."""
    missing = sorted(key for key in policy.tables if key not in catalog)
    if missing:
        raise PolicyError(f"{'.'.join(missing[0])} is in the policy but not in the database")
    return {key: _view(rule, catalog[key]) for key, rule in policy.tables.items()}


def apply_views(refs: list[TableRef], views: Mapping[TableKey, TableView]) -> None:
    """Layer 3. Swap each allowed table for a subquery that already has its rules applied.

    Masks and filters sit under the agent's query, not on its result, so a function, a
    filter or a grouping on a hidden value has nothing to work with.
    """
    for ref in refs:
        alias = ref.node.args.get("alias") or exp.TableAlias(this=ref.node.this.copy())
        ref.node.replace(exp.Subquery(this=views[ref.key].select.copy(), alias=alias))
