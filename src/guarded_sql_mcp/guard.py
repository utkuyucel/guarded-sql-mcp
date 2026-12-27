"""The guard: reads the agent's SQL, decides whether it may run, and rewrites it to the policy.

Nothing here touches a database. The layers are separate functions so each can be measured
on its own; ``gateway.Layers`` runs all of them.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

import sqlglot
from sqlglot import exp
from sqlglot.errors import ErrorLevel, SqlglotError

from guarded_sql_mcp.dialect import DIALECT
from guarded_sql_mcp.errors import PolicyError, Rejected
from guarded_sql_mcp.policy import Policy, TableKey, TableRule, fold

if TYPE_CHECKING:
    from guarded_sql_mcp.catalog import TableInfo

# The parser warns about text that it cannot read. The guard says so itself.
logging.getLogger("sqlglot").setLevel(logging.ERROR)

DEFAULT_SCHEMA = "main"
# WITH names are swapped for names with this prefix. The gateway does not start on a database
# that has a table or view named like that.
WITH_PREFIX = "_with_"
_RESERVED_NAME = re.compile(rf"{WITH_PREFIX}\d+")
# A quoted string or a quoted name the way render() writes them, with inner quotes doubled.
_QUOTED = re.compile(r"'(?:[^']|'')*'" r'|"(?:[^"]|"")*"')
# DuckDB sets no limit on joins. Some thousands of them overflow its stack in the engine's own
# check, and that crashes the process. Ordinary queries stay below 20 levels.
MAX_DEPTH = 100

ONLY_SELECT = "only a single SELECT statement is accepted"
NOT_SQL = "the text could not be read as SQL"
TOO_DEEP = f"the query is too deep: the limit is {MAX_DEPTH} levels, and each join counts as one"
TWO_READINGS = "the query can be read in more than one way; write date parts and type names in full"
NOT_AVAILABLE = "{kind} {name} is not available"
ODD_SOURCE = "FROM accepts tables, subqueries, VALUES and UNNEST only"
ODD_CLAUSE = "this table clause is not supported: {clause}"
WITH_CLASH = "a WITH name may not be the name of a table: {name}"
NO_DISTANCES = "distances between lists are not available"
UNSAFE_REWRITE = "the query could not be rewritten safely"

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
# These fail on a NULL in a list, also in a row that the row filter has removed already.
_FAIL_ON_HIDDEN_ROWS = (exp.CosineDistance, exp.Distance, exp.EuclideanDistance)
# What YAML makes of \b, \_ and the like in double quotes. A tab or a line break does no harm.
_FROM_AN_ESCAPE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\xa0\u2028\u2029\ud800-\udfff]")


def _depth(tree: exp.Query) -> int:
    """How many levels the query has in DuckDB, where each join sits inside the next one."""
    deepest = 0
    todo = [(tree, 1)]
    while todo:
        node, level = todo.pop()
        level += len(node.args.get("joins") or ())
        deepest = max(deepest, level)
        todo.extend((child, level + 1) for child in node.iter_expressions())
    return deepest


def _one_query(sql: str) -> exp.Query:
    try:
        parsed = sqlglot.parse(sql, dialect=DIALECT)
    except SqlglotError as error:
        raise Rejected(NOT_SQL) from error
    except RecursionError as error:
        raise Rejected(TOO_DEEP) from error
    # A comment or one more semicolon after the query is not a statement.
    statements = [s for s in parsed if s is not None and not isinstance(s, exp.Semicolon)]
    if len(statements) != 1 or not isinstance(statements[0], (exp.Select, exp.SetOperation)):
        raise Rejected(ONLY_SELECT)
    tree = statements[0]
    if next(tree.find_all(*_NOT_A_QUERY), None) is not None:
        raise Rejected(ONLY_SELECT)
    if _depth(tree) > MAX_DEPTH:
        raise Rejected(TOO_DEEP)
    return tree


def render(tree: exp.Query) -> str:
    """The SQL that is sent to the engine: the parsed query written out again, without comments.

    Every name is quoted, so whatever a name contains, it stays a name.
    """
    # Without this sqlglot leaves out what it cannot write, and only a log line says so.
    strict = {"unsupported_level": ErrorLevel.RAISE}
    try:
        return tree.sql(dialect=DIALECT, comments=False, identify=True, **strict)
    except RecursionError as error:
        raise Rejected(TOO_DEEP) from error
    except Exception as error:
        # sqlglot has no one error for this. DATETIME(day) is an AttributeError, for example.
        raise Rejected(UNSAFE_REWRITE) from error


def _read_back(tree: exp.Query) -> exp.Query:
    """Write the query out, read that, and go on with what was read.

    The parser keeps some things as plain text, such as a collation or the part in EXTRACT,
    and writes them out without the quotes they came in. SQL hidden there is one odd word in
    the first tree and SQL in the engine. In the second tree it is SQL as well. If it holds a
    name, the name gets its quotes only now, so the text changes and is refused. If not, the
    later rules see it like the rest of the query.
    """
    text = render(tree)
    again = _one_query(text)
    # DuckDB takes some invisible characters for a space, the parser takes them for a letter.
    if render(again) != text or not _QUOTED.sub("", text).isascii():
        raise Rejected(TWO_READINGS)
    return again


def parse_select(sql: str) -> exp.Query:
    """Layer 1. Accept exactly one statement, and only if it is a plain query.

    The agent's own text goes no further. What comes back is read from the text the engine
    would get, so the later layers check what will run and not what was sent.
    """
    return _read_back(_one_query(sql))


@dataclass(frozen=True)
class TableRef:
    """A place in the query that reads a table the policy allows."""

    node: exp.Table
    key: TableKey


def _refuse_unknown_functions(tree: exp.Query) -> None:
    # A function the parser has no node for could be anything in the engine: a macro stored
    # in the database, a settings reader, or stats(), which reports rows a filter removes.
    if tree.find(exp.FromJson) is not None:
        # It takes the name of a type as text, where no check would see a stored one.
        raise Rejected(NOT_AVAILABLE.format(kind="function", name="from_json"))
    if tree.find(*_FAIL_ON_HIDDEN_ROWS) is not None:
        raise Rejected(NO_DISTANCES)
    unknown = next(tree.find_all(exp.Anonymous), None)
    if unknown is not None:
        raise Rejected(NOT_AVAILABLE.format(kind="function", name=unknown.name.lower()))


def _wraps_query(source: exp.Expression) -> bool:
    return isinstance(source, exp.Subquery) and isinstance(source.this, exp.Query)


def _is_plain_source(source: exp.Expression) -> bool:
    if isinstance(source, exp.Lateral):
        return isinstance(source.this, exp.Unnest) or _wraps_query(source.this)
    return isinstance(source, (exp.Table, exp.Values, exp.Unnest)) or _wraps_query(source)


def _rename_with_names(tree: exp.Query, policy: Policy) -> dict[str, str]:
    """Give every WITH name a reserved name that no table in the database has.

    Which references a WITH name covers depends on scope: outside the subquery that defines
    it, before its definition, or inside its own non-recursive definition, the same name means
    a real table or system view. The guard does not work scope out. After this it does not
    have to: a reference that is out of scope points at a name that does not exist.
    """
    names = sorted({fold(cte.alias) for cte in tree.find_all(exp.CTE)})
    clash = [name for name in names if name in {table for _, table in policy.tables}]
    if clash:
        raise Rejected(WITH_CLASH.format(name=clash[0]))
    reserved = {name: f"{WITH_PREFIX}{number}" for number, name in enumerate(names, 1)}
    for cte in tree.find_all(exp.CTE):
        cte.args["alias"].set("this", exp.to_identifier(reserved[fold(cte.alias)]))
    return reserved


def _point_at_with_entry(table: exp.Table, reserved_name: str) -> None:
    # The written name stays as the alias, so a column written as big.x still resolves.
    if not table.args.get("alias"):
        table.set("alias", exp.TableAlias(this=table.this.copy()))
    table.set("this", exp.to_identifier(reserved_name))


def _resolve(table: exp.Table, policy: Policy, reserved: Mapping[str, str]) -> TableRef | None:
    if not isinstance(table.this, exp.Identifier):
        raise Rejected(ODD_SOURCE)
    extra = [k for k, v in table.args.items() if v and k not in ("this", "db", "catalog", "alias")]
    if extra:
        raise Rejected(ODD_CLAUSE.format(clause=extra[0]))
    name = fold(table.name)
    if not (table.db or table.catalog) and name in reserved:
        _point_at_with_entry(table, reserved[name])
        return None
    key = (fold(table.db or DEFAULT_SCHEMA), name)
    if table.catalog or key not in policy.tables:
        written = ".".join(part for part in (table.catalog, table.db, table.name) if part)
        raise Rejected(NOT_AVAILABLE.format(kind="table", name=written))
    return TableRef(table, key)


def resolve_tables(tree: exp.Query, policy: Policy) -> list[TableRef]:
    """Layer 2. Every table must be in the policy; nothing else may supply rows or run code.

    WITH names are renamed in place. The message for a table outside the policy is the same
    whether or not the table exists.
    """
    _refuse_unknown_functions(tree)
    # Which rows a sample picks can follow how the table is stored, hidden rows included.
    if tree.find(exp.TableSample) is not None:
        raise Rejected(ODD_CLAUSE.format(clause="sample"))
    if not all(_is_plain_source(n.this) for n in tree.find_all(exp.From, exp.Join)):
        raise Rejected(ODD_SOURCE)
    _name_columns(tree)
    reserved = _rename_with_names(tree, policy)
    resolved = [_resolve(table, policy, reserved) for table in list(tree.find_all(exp.Table))]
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
    columns: tuple[Column, ...]
    select: exp.Select

    @property
    def sql(self) -> str:
        return render(self.select)


def _column(name: str, type_: str, masked: bool) -> Column:
    # An ENUM type is the list of its values, so a masked one is shown as plain text.
    return Column(name, "VARCHAR" if masked and "ENUM(" in type_ else type_, masked)


def _projection(column: Column) -> exp.Expression:
    name = exp.to_identifier(column.name, quoted=True)
    if not column.masked:
        return exp.column(name)
    # A fixed NULL, not a hash: nothing about the hidden value can be worked out from it. The type
    # is in DuckDB's own words, which the parser does not know all of.
    return exp.alias_(exp.Var(this=f"CAST(NULL AS {column.type})"), name)


def _row_filter(rule: TableRule) -> exp.Expression | None:
    if rule.row_filter is None:
        return None
    where = f"row_filter of {rule.schema}.{rule.name}"
    odd = _FROM_AN_ESCAPE.search(rule.row_filter)
    if odd:
        # The filter would run, look right, and hide nothing.
        raise PolicyError(
            f"{where} has the character {odd[0]!r}; in double quotes YAML makes such a character "
            "of \\b, for example, so use single quotes"
        )
    hint = "a column named like a SQL word needs double quotes"
    try:
        tokens = sqlglot.tokenize(rule.row_filter, dialect=DIALECT)
        condition = sqlglot.parse_one(rule.row_filter, dialect=DIALECT)
    except SqlglotError as error:
        raise PolicyError(f"{where} is not valid SQL; {hint}") from error
    if any(token.comments for token in tokens):
        # YAML can join lines, and then "--" switches off every condition that comes after it.
        raise PolicyError(f"{where} has a SQL comment; move it above the filter, with # in front")
    if not isinstance(condition, exp.Condition) or condition.find(exp.Query) is not None:
        raise PolicyError(f"{where} must be a condition on the table's own columns; {hint}")
    # The parser only checks the filter. The engine gets it word for word, so its meaning cannot
    # change on the way.
    return exp.Var(this=f"({rule.row_filter})")


def _view(rule: TableRule, info: TableInfo) -> TableView:
    table_name = f"{rule.schema}.{rule.name}"
    present = {fold(name) for name, _ in info.columns}
    unknown = sorted((rule.masked | rule.denied) - present)
    if unknown:
        raise PolicyError(f"{table_name} has no column {unknown[0]}")
    shown = [(name, type_) for name, type_ in info.columns if fold(name) not in rule.denied]
    if not shown:
        raise PolicyError(f"{table_name} has no column left to show")
    columns = tuple(_column(name, type_, fold(name) in rule.masked) for name, type_ in shown)
    table = exp.table_(info.name, db=info.schema, catalog=info.catalog, quoted=True)
    select = exp.select(*map(_projection, columns)).from_(table)
    condition = _row_filter(rule)
    if condition is not None:
        select = select.where(condition)
    return TableView(rule.key, columns, select)


def build_views(policy: Policy, catalog: Mapping[TableKey, TableInfo]) -> dict[TableKey, TableView]:
    """Work out, once, how each policy table is shown. Fails if the policy does not fit."""
    missing = sorted(key for key in policy.tables if key not in catalog)
    if missing:
        raise PolicyError(f"{'.'.join(missing[0])} is in the policy but not in the database")
    return {key: _view(rule, catalog[key]) for key, rule in policy.tables.items()}


def is_reserved_name(name: str) -> bool:
    return _RESERVED_NAME.fullmatch(name) is not None


def _is_with_reference(table: exp.Table) -> bool:
    bare = isinstance(table.this, exp.Identifier) and not (table.db or table.catalog)
    return bare and is_reserved_name(table.name)


def _refuse_stray_tables(tree: exp.Query, placed: set[int]) -> None:
    # The last look before the engine: every table left in the query is one that was placed
    # just now, or a reserved WITH name. Anything else means an earlier step missed something.
    for table in tree.find_all(exp.Table):
        if id(table) not in placed and not _is_with_reference(table):
            raise Rejected(UNSAFE_REWRITE)


def _is_several_columns(item: exp.Expression) -> bool:
    # COLUMNS makes one item several. In a subquery or a FILTER condition it does not, and
    # *COLUMNS is one list.
    return any(
        found.find_ancestor(exp.Select, exp.Where) is item.parent_select
        for found in item.find_all(exp.Columns)
        if not found.args.get("unpack")
    )


def _named(item: exp.Expression) -> exp.Expression:
    # By its kind, not by item.alias or item.is_star. A call with OVER w has the alias "w", and a
    # subquery that selects a star counts as one.
    has_a_name = isinstance(item, (exp.Alias, exp.Column, exp.Columns, exp.Star))
    if has_a_name or item.find(exp.Table) is None:
        return item
    # DuckDB puts the name of each column for "\0".
    name = r"\0" if _is_several_columns(item) else item.sql(dialect=DIALECT)
    return exp.alias_(item, name, quoted=True, copy=False)


def _name_columns(tree: exp.Query) -> None:
    # DuckDB names a column without an alias after the SQL it runs. Once the tables are swapped,
    # that SQL holds the policy, so such a column gets its name from the agent's own text, and
    # before the WITH names in it change.
    for select in list(tree.find_all(exp.Select)):
        select.set("expressions", [_named(item) for item in select.expressions])


def apply_views(tree: exp.Query, refs: list[TableRef], views: Mapping[TableKey, TableView]) -> None:
    """Layer 3. Swap each allowed table for a subquery that already has its rules applied.

    Masks and filters sit under the agent's query, not on its result, so a function, a
    filter or a grouping on a hidden value has nothing to work with.
    """
    placed: set[int] = set()
    for ref in refs:
        alias = ref.node.args.get("alias") or exp.TableAlias(this=ref.node.this.copy())
        select = views[ref.key].select.copy()
        placed.update(id(table) for table in select.find_all(exp.Table))
        ref.node.replace(exp.Subquery(this=select, alias=alias))
    _refuse_stray_tables(tree, placed)
