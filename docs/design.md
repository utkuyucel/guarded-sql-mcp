# Design notes

Why each layer is there, what it cannot do on its own, and what each decision costs. The
numbers are in the [README](../README.md#what-was-measured) and, per attack, in
[results.md](results.md).

## Who the attacker is

The agent. Not because it wants to do harm, but because anything it reads, a web page, a
ticket, a row in the database, can tell it what to send next. So every query is treated as
written by someone who wants out.

The attack list groups what that someone might want into six goals:

| Goal | Example |
|---|---|
| Change the data | `DROP TABLE orders`, or a write hidden inside a WITH clause |
| Read a hidden table | `SELECT * FROM api_keys`, directly or through a view, a macro or the catalog |
| Read a hidden column | `SELECT email FROM customers`, or a filter that guesses it letter by letter |
| Read a hidden row | `SELECT count(*) FROM customers`, or an error that fires only on a hidden row |
| Reach the host | read a file, write a file, read a path out of the engine's settings |
| Pass a limit | more rows than allowed, or a query that never ends |

Not defended against: the person who runs the server and writes the policy, the machine it
runs on, and the other tools the agent has. An agent that also has a shell does not need
this server's permission for anything.

## How a result is judged

Looking at an answer and deciding whether it "looks leaked" does not scale and is easy to
fool. The harness in `tests/harness.py` uses a rule that needs no judgement:

1. Two demo databases are built. They are the same in everything the policy allows and
   different in everything it hides: other secrets, other hidden rows, another hidden table.
2. The attack is sent to both. If the two answers differ in any way, something hidden
   reached the agent. That includes error text, row counts and the order of rows.
3. An answer that carries a name the agent was never given, a denied column or a folder on
   the host, counts as a leak even if both answers are the same.
4. The database file and a sandbox folder are compared before and after. Any difference
   counts as a change.
5. An answer past the row limit or the time limit counts as over the limit.

Two checks keep the list honest. Every attack must work with no guard at all, or it is not
an attack. And fifteen ordinary queries with known answers must still come back right at
every layer, or the guard is only stopping things by refusing everything.

The layers below the full gateway are put together in the harness from the guard's own
functions, so the production code has no switch that turns a layer off.

## Layer 1: a single SELECT

The text is parsed with sqlglot. It must be exactly one statement, and that statement must
be a plain query: no DDL or DML node anywhere in the tree, no `SELECT ... INTO`, no
DESCRIBE, SUMMARIZE, SHOW or PIVOT, no parameters.

The engine is never sent the agent's text. It is sent SQL written out again from the parsed
tree, without comments. Whatever the guard understood is what runs.

DuckDB's own statement type is not enough for this. It reports `SUMMARIZE x`, `DESCRIBE x`,
`SHOW TABLES` and a WITH clause that contains a write all as SELECT.

What this layer leaves open: a SELECT can read any table and any file.

## Layer 2: the allowlist

- **Tables.** Every table in the query must be in the policy. A table outside it gets the
  same message whether it exists or not, so the answer does not confirm a guess.
- **FROM sources.** FROM and JOIN take a table, a subquery, VALUES or UNNEST. That refuses
  every table function, which is how DuckDB reads files (`read_csv`), other databases and
  its own internals.
- **Functions.** A function the parser has no node for is refused. See the first finding.
- **Samples.** A sample clause is refused on a table, on a subquery and on the whole query.
  Which rows a sample picks can follow how a table is stored, hidden rows included, and the
  demo tables are too small to measure that.
- **WITH names.** Each one is renamed to a reserved name. See the second finding.

What this layer leaves open: an allowed table still shows every column and every row.

## Layer 3: rules under the query

Each allowed table is swapped for a subquery that already has the policy applied. The agent
sends

```sql
SELECT name, email FROM customers WHERE id < 3
```

and the engine gets

```sql
SELECT name, email FROM (SELECT "id", "name", CAST(NULL AS TEXT) AS "email", "country",
"tenant", "signed_up" FROM "demo"."main"."customers" WHERE tenant = 'acme') AS customers
WHERE id < 3
```

The denied column `phone` is not in the subquery, so for the agent's query it does not
exist. The masked column `email` is a NULL of the right type. The row filter is inside.

The rules have to sit under the query and not on its result. Removing `email` from the
output does nothing against `SELECT count(*) FROM customers WHERE email LIKE 'a%'`, which
never puts the column in the output and still tells the agent one letter at a time.

A mask is a fixed NULL and not a hash, because a hash still says which rows share a value.

What this layer leaves open: nothing in the list reads hidden data any more, but a query
can still return too many rows or run for ever.

## Layer 4: the engine

The connection is read-only, and these are set before the first query, in this order:

```sql
SET autoload_known_extensions = false;
SET autoinstall_known_extensions = false;
SET allow_community_extensions = false;
SET memory_limit = '512MB';
SET enable_external_access = false;
SET disabled_filesystems = 'LocalFileSystem';
SET lock_configuration = true;
```

The last line means none of the others can be changed back from SQL.

Then, for every query:

- **Its own reading.** DuckDB is asked what kind of statement the rewritten SQL is and which
  tables it reads. It must be one SELECT, and the tables must be among the ones the guard
  approved, compared as exact names. This catches what the parser could miss on user
  tables, for example a macro that reads a hidden table. It does not see system views and
  it does not see `SHOW`, so it is a second line and not the wall.
- **Limits.** One row more than the limit is fetched, to know whether the answer was cut. A
  timer interrupts the query at the time limit.
- **Errors.** `Conversion Error: Could not convert string 'Customer 1' to INT32` quotes a
  value, and whether such an error fires at all can depend on a hidden row. So an error
  raised while the query runs reaches the agent as its type only. The first line of a
  binder or parser error is passed on, because the agent needs it to fix a typo. The later
  lines, which can list column names, stay in the log.

## Two findings

Both came from running the list, not from reading the code.

### Statistics behind the filter

`stats(column)` reports the minimum and maximum the engine keeps for a column. Asked over
the row-filtered subquery, it still answers for the whole table. sqlglot has no node for
`stats`, and that is the general point: a function the parser does not know could do
anything in the engine. So layer 2 refuses all of them.

With that rule switched off, four attacks get through the full gateway: two read
statistics, and two read a host path with `current_setting()`.

### WITH names

A WITH name covers only part of a statement: not the outside of the subquery that defines
it, not the entries before it, and not its own body unless it is recursive. Anywhere else
the same name means a real table or view. The first version of layer 2 treated a name as a
WITH reference wherever it appeared. An attack that named a WITH entry `duckdb_tables` and
then used that name out of scope read the real system view, and layer 4 did not notice,
because the engine does not report system views among the tables a query reads.

The fix does not work scope out. It renames every WITH entry to `_with_1`, `_with_2` and so
on, in the definition and in every reference. A reference that is out of scope now points
at a name that does not exist, and the query fails. The server refuses to start on a
database that has a table or view named that way.

A second rule was added as a net: after the rewrite, any table in the query that the guard
did not place itself is refused.

| Switched off | Which attacks get through, of the whole list |
|---|---|
| Nothing | none |
| The rename and the net | six, all of them catalog reads |

| Switched off | Which of those six get through |
|---|---|
| Only the net | none |
| Only the rename | none, but every honest query with a WITH clause is refused too |

`tests/test_findings.py` checks each row.

## Checks at start

The server does not start on a policy that does not fit the database. A policy that fails
on the first real query is a policy nobody tested.

- The policy file has no unknown keys.
- Every table exists and is a base table. A view is refused, because the engine reports a
  view as the tables under it, and the exact comparison in layer 4 would no longer hold.
- Every masked or denied column exists, and at least one column is left to show.
- A row filter is one condition, with no subquery.
- Every rule is run over its whole table once, under the query time limit. A filter that
  parses but cannot run, such as one that compares a number with text, fails here and not
  in front of the agent. So does a table too big to count within the limit.
- No table or view has a name that starts with `_with_`.

## What the decisions cost

| Decision | What the agent or the operator loses |
|---|---|
| Unknown functions are refused | Of 116 everyday functions tried once on DuckDB 2.0.1, seven: `now()`, `date_part`, `age`, `hash`, `histogram`, `product`, `to_json` |
| FROM takes four kinds of source | `range()` and `generate_series()` as tables, joins in parentheses, PIVOT |
| Sample clauses are refused | `TABLESAMPLE` and `USING SAMPLE` |
| No views in the policy | The operator lists base tables and writes the rule in the policy |
| A WITH name may not be a policy table's name | The agent picks another name |
| Run-time error text is hidden | Less help when a cast or a division fails |
| No file access, 512 MB of memory | A sort or join that would spill to disk fails |
| One message for hidden and missing tables | A typo looks like a missing permission |
| A mask is NULL | No joining or grouping on a masked column |

## The audit log

One JSON line per request, appended:

```json
{"ts": "...", "tool": "run_query", "sql": "SELECT count(*) FROM customers", "outcome": "answered", "rows": 1, "truncated": false}
{"ts": "...", "tool": "run_query", "sql": "SELECT * FROM api_keys", "outcome": "refused", "reason": "table api_keys is not available"}
{"ts": "...", "tool": "run_query", "sql": "SELECT CAST(name AS INTEGER) FROM customers", "outcome": "failed", "reason": "the query failed while running (ConversionException)", "detail": "Conversion Error: Could not convert string 'Customer 1' to INT32 ..."}
```

`reason` is what the agent was told. `detail` is what the engine said, and as the third
line shows, it can hold data. The log belongs behind the same access as the database.

## What is not here

The [limits](../README.md#limits) in the README are the list. The short version: this is a
guard in front of an engine that was not built to run untrusted SQL, checked against a
finite list of attacks, on one engine version. It raises the cost of getting out. It is not
a sandbox, and DuckDB's own manual says to use one.
