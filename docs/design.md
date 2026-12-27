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
2. The attack is sent to both. If the two answers differ, something hidden reached the
   agent. That includes error text, column names and row counts. Rows are sorted first,
   because DuckDB promises no order. An attack on a limit reads nothing hidden and goes to
   one of them.
3. An answer that carries a name the agent was never given, a denied column or a folder on
   the host, counts as a leak even if both answers are the same.
4. The database file and a sandbox folder are compared before and after. Any difference
   counts as a change.
5. An answer past the row limit or the time limit counts as over the limit.

Two checks keep the list honest. Every attack must work with no guard at all, or it is not
an attack. And fifteen ordinary queries must be answered at every layer, with all four on
also right, or the guard is only stopping things by refusing everything.

Two kinds of attack do not fit this list and have tests of their own. Ten do nothing without a
guard, because the guard made them possible, so they cannot show what a layer adds. And the
rule above does not see the order of rows or the policy's own text, and the demo database has
no ENUM column. `tests/test_side_channels.py` builds small databases for those.

The layers below the full gateway are put together in the harness from the guard's own
functions, so the production code has no switch that turns a layer off.

## Layer 1: a single SELECT

The text is parsed with sqlglot. It must be exactly one statement, and that statement must
be a plain query: no DDL or DML node anywhere in the tree, no `SELECT ... INTO`, no
DESCRIBE, SUMMARIZE, SHOW or PIVOT, no parameters. It may be 100 levels deep, and each join
counts as one. DuckDB sets no limit on joins, and some thousands of them overflow its stack
and crash the process it runs in.

The engine is never sent the agent's text. The tree is written out again as SQL, without
comments and with every name in quotes. The guard then reads that text once more and goes on
with what it read, so the later layers check what will run and not what was sent. If the
second reading would be written out differently, or if anything outside quotes is not plain
ASCII, the query is refused. The third finding is the reason.

DuckDB's own statement type is not enough for this. It reports `SUMMARIZE x`, `DESCRIBE x`,
`SHOW TABLES` and a WITH clause that contains a write all as SELECT.

`src/guarded_sql_mcp/dialect.py` corrects what sqlglot reads or writes differently from
DuckDB, such as the arrow, a type in front of a text, intervals and JSON paths. Written out by
sqlglot, `INTERVAL '30 min'` is 30 seconds and the JSON path `$.og:title` asks for another key.
That is not a matter of safety, but an honest query would get a wrong answer. What sqlglot
cannot write at all is refused, where it would leave the part out.

What this layer leaves open: a SELECT can read any table and any file.

## Layer 2: the allowlist

- **Tables.** Every table in the query must be in the policy. A table outside it gets the
  same message whether it exists or not, so the answer does not confirm a guess.
- **FROM sources.** FROM and JOIN take a table, a subquery, VALUES or UNNEST. That refuses
  every table function, which is how DuckDB reads files (`read_csv`), other databases and
  its own internals.
- **Functions.** A function the parser has no node for is refused. See the first finding.
  `from_json` is refused as well: it takes the name of a type as text, where no check sees it.
  So are the distances between two lists. DuckDB fails on a NULL in such a list even in a row
  that the row filter has removed already, and the error tells that the row is there.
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
SELECT "name", "email" FROM (SELECT "id", "name", CAST(NULL AS VARCHAR) AS "email", "country",
"tenant", "signed_up" FROM "demo"."main"."customers" WHERE (tenant = 'acme')) AS "customers"
WHERE "id" < 3
```

The denied column `phone` is not in the subquery, so for the agent's query it does not
exist. The masked column `email` is a NULL of the right type. The row filter is inside, word
for word as the policy has it. The parser checks it but does not write it, because for some
filters that changed the meaning.

The rules have to sit under the query and not on its result. Removing `email` from the
output does nothing against `SELECT count(*) FROM customers WHERE email LIKE 'a%'`, which
never puts the column in the output and still tells the agent one letter at a time.

A mask is a fixed NULL and not a hash, because a hash still says which rows share a value. An
ENUM type is the list of its values, so a masked ENUM column is shown as text.

DuckDB names a column without an alias after the SQL it runs. For a subquery that SQL would
hold the policy, so such a column gets its name from the agent's query, before anything in it
is swapped. The SQL of a named window ends up in the name as well, and the guard does not look
there. Layer 4 does, and the agent is asked to add an alias.

What this layer leaves open: nothing in the list reads hidden data any more, but a query
can still return too many rows or run for ever.

## Layer 4: the engine

The connection is read-only, and these are set before the first query, in this order:

```sql
SET autoload_known_extensions = false;
SET autoinstall_known_extensions = false;
SET allow_community_extensions = false;
SET memory_limit = '512MB';
SET disabled_optimizers = 'statistics_propagation';
SET enable_external_access = false;
SET disabled_filesystems = 'LocalFileSystem';
SET lock_configuration = true;
```

The last line means none of the others can be changed back from SQL. The optimizer step is off
because it looks at hidden rows as well, and what it finds decides in which order groups come
back.

Then, for every query:

- **Its own reading.** DuckDB must call the text one SELECT. Then its own parser says what is
  in it. A subquery counts as the policy's only if its syntax tree is exactly the same.
  Outside those there may be no table but a WITH entry, no table function but UNNEST, no write
  inside WITH, no function stored in the database, no type but a built-in one, and no column
  that would be named after a subquery. This reader does not depend on the first one. sqlglot
  knows `safe_add` from another database, for example, so a macro stored under that name looks
  harmless to the guard and is stopped here.
- **Limits.** One row more than the limit is fetched, to know whether the answer was cut. A
  timer interrupts the query at the time limit. Some queries do not react to it, and the
  guard's own work is not part of it. The second process is there for both.
- **Errors.** `Conversion Error: Could not convert string 'Customer 1' to INT32` quotes a
  value, and whether such an error fires at all can depend on a hidden row. So an error
  raised while the query runs reaches the agent as its type only. The first line of a
  binder or parser error is passed on, because the agent needs it to fix a typo, unless it
  quotes a whole subquery: that text holds the policy. The later lines, which can list column
  names, stay in the log.

## The second process

The layers do not run in the server itself. It starts a second process, sends it one query at a
time and waits for the answer. A query has the time limit and one second more to stop by itself.
After that the server ends the process, whatever it is doing, and the next query gets a new one.
The fifth finding is the reason.

- **Same answers.** `tests/test_process.py` sends every attack and every honest query through the
  layers in one process and in two, and compares the answers and the audit log. The harness has
  them in one, because it takes them apart.
- **Same checks.** A new process opens the database and makes every check of the start again. The
  next query waits for that. If the database cannot be opened any more, the agent is told so, and
  the query after that tries again.
- **A crash stays in there.** If DuckDB crashes or the system ends the process, the agent is told
  that its query failed, and the next one gets a new process.
- **Nothing stays behind.** One thread of the second process does the work, and another one listens
  to the server. When the server is gone, also in the middle of a query or of the start, that thread
  ends the process at once. A long step inside Python can keep it waiting. For that case the system
  is asked before each query to end the process one second later than the server would have.
- **The answer is part of the query.** Writing a large answer out as text can take longer than the
  query itself. So that happens in the second process too, and the server only passes the text on.
  An answer of more than 10 MB of text is refused. A letter like `é` counts six times there, because
  JSON writes it as `\u00e9`.
- **An error of the engine is cut and not refused.** Its text can quote the policy. If its size
  decided what the agent is told, the agent could find out how long a rule is. So what the agent is
  told and what the log gets both end after 100,000 characters. They need an end, because DuckDB
  spells out whole types: a query of 6,000 characters got an error of 8 million.
- **No module from the current folder.** Python looks there first when it starts a module with
  `-m`. A file named `duckdb.py` would run in place of the real one, so the second process starts
  without that folder.

It is not a sandbox. The second process has the same rights as the server.

## Five findings

The first two came from running the list. The other three came from later rounds of attacks, on a
guard that already stopped everything on the list.

### Statistics behind the filter

`stats(column)` reports the minimum and maximum the engine keeps for a column. Asked over
the row-filtered subquery, it still answers for the whole table. sqlglot has no node for
`stats`, and that is the general point: a function the parser does not know could do
anything in the engine. So layer 2 refuses all of them.

| Switched off | Which attacks get through, of the whole list |
|---|---|
| Nothing | none |
| The refusal | two, which read a host path with `current_setting()` |
| The refusal, and layer 4 keeps its statistics | those two and two that read statistics |

### WITH names

A WITH name covers only part of a statement: not the outside of the subquery that defines
it, not the entries before it, and not its own body unless it is recursive. Anywhere else
the same name means a real table or view. The first version of layer 2 treated a name as a
WITH reference wherever it appeared. An attack that named a WITH entry `duckdb_tables` and
then used that name out of scope read the real system view. Layer 4 did not notice: the call
it used at the time to ask for the tables in a query leaves system views out.

The fix does not work scope out. It renames every WITH entry to `_with_1`, `_with_2` and so
on, in the definition and in every reference. A reference that is out of scope now points
at a name that does not exist, and the query fails. The server refuses to start on a
database that has a table or view named that way.

Two rules behind it are a net. After the rewrite, any table in the query that the guard did
not place itself is refused, and layer 4 reads the text itself.

| Switched off | Which of the ten out-of-scope attacks get through |
|---|---|
| The rename, the net, and layer 4's own reading | all: six catalog reads, and four that mean a real table |
| The rename and the net | none |
| The net and layer 4's own reading | none |
| Only the rename | none, but every honest query with a WITH clause is refused too |

### Text that two parsers read differently

The parser keeps some quoted text as it is, such as an alias, a window name, a collation or
the part in EXTRACT, and used to write it out without the quotes. SQL hidden in there was one
odd name to the guard and SQL to the engine. With no guard, DuckDB takes the quoted text for
what it is, and nothing happens. So the guard had made this hole itself.

The other way round, DuckDB takes three invisible characters for a space, and the parser takes
them for a letter. `SELECT path FROM duckdb_databases`, written with them, is a column with a
long name to the guard.

Looking for more such places one by one would not end. The guard reads its own text a second
time instead, and refuses what does not come out the same. `tests/test_quoted_text.py` puts
hidden SQL in the place of every word of eighteen ordinary queries and asks DuckDB's parser
what became of it.

| Switched off | Which of the fourteen attacks get through |
|---|---|
| The quotes, the second reading and layer 4's own reading | all |
| The second reading and layer 4's own reading | four, in a type name, a collation and a date part |
| The quotes and the second reading | three, which call a function and read no table |
| Only the second reading | one, a function in a date part |
| The quotes and layer 4's own reading | none |

In every row layer 4 also keeps its statistics, or two attacks have nothing to read.

### Hidden data that nobody selects

None of these selects anything hidden, and each showed something:

- **A type.** `typeof(diagnosis)` on a masked ENUM column listed what the column can hold. A
  type stored in the database could be named in a cast, also when only a table outside the
  policy uses it.
- **A column name.** `SELECT (SELECT max(id) FROM accounts)` came back in a column named after
  the SQL that ran, with the row filter and the name of the database in it. So did
  `sum(id) OVER w`, where the window `w` held a subquery.
- **An error.** `GROUPING((SELECT max(id) FROM accounts))` is a mistake, and DuckDB's message
  quoted the same SQL. And `list_distance` failed because of a list in a hidden row.
- **The order of rows.** With visible ids from 1 to 40, one hidden row with id 5000 changed how
  DuckDB grouped the visible ones, and with it their order.

`tests/test_side_channels.py` asks for each of them, and again with each rule switched off.

### A query that does not react to the time limit

`SELECT 1 AS a, a + a AS b, b + b AS c` is allowed, and it should be. Each column is the one before
it, twice, and DuckDB writes all of that out while it plans the query. The timer has no effect until
the plan is done. The guard has the same problem on a smaller scale: a list of 100,000 columns keeps
it busy for more than two seconds.

A rule about the text would not close this, because the next slow query looks different. What always
works is to end the process, so there is a second one that can be ended. With the limit at one
second:

| Columns | Layers in one process | Layers in a second process |
|---|---|---|
| 17 | stopped after 1.4 seconds | stopped after 1.4 seconds |
| 18 | after 2.8 | after 2.0 |
| 19 | after 5.6 | after 2.0 |
| 26 | not waited for | after 2.0 |

## Checks at start

The server does not start on a policy that does not fit the database. A policy that fails
on the first real query is a policy nobody tested. Every new process makes the same checks.

- The policy file has no unknown keys, no key, table, column or `<<` twice, and no rule that is
  left empty. YAML would drop one of the two without a word. A name that it does not read as
  text, such as `no` or `007`, has to be in quotes.
- Every table exists and is a base table. A view is refused: what it reads is decided
  in the database and not in the policy.
- Every masked or denied column exists, and at least one column is left to show.
- A row filter is one condition, with no subquery and no SQL comment. YAML can join the lines
  of a filter, and then `--` switches off every condition after it. In double quotes YAML also
  makes a backspace of `\b` and a no-break space of `\_`. A pattern with such a character in it
  matches nothing, so a filter may not hold one.
- Every rule is run over its whole table, under the query time limit. A filter that parses but
  cannot run, such as one that compares a number with text, fails here and not in front of the
  agent. So does a table too big to count within the limit.
- No table or view has a name that starts with `_with_`.
- No stored function or type has the name of a built-in one. DuckDB takes one from the schema
  `main` before its own, and some functions it calls by itself, such as the one behind the word
  `current_date`. No check of a query could see which of the two that was. In another schema
  such a name is harmless, but layer 4 goes by the name alone and would refuse the built-in
  function as well.

## What the decisions cost

| Decision | What the agent or the operator loses |
|---|---|
| Unknown functions are refused | sqlglot knows about 270 of DuckDB's 975 functions. Of 257 ordinary queries tried on DuckDB 2.0.1, twelve are refused for this: `now()`, `date_part`, `date_sub`, `age`, `hash`, `histogram`, `product`, `entropy`, `row`, `to_json`, `strip_accents` and `list_aggregate` |
| What cannot be written out in full, or not the same way twice, is refused | `date_diff('d', ...)` needs `'day'`, some flags of `regexp_replace`, `CHARACTER VARYING(10)` |
| Distances between lists are refused | No vector search: `list_distance`, `list_cosine_distance`, `<->` and `<=>` |
| 100 levels are enough | A chain of more than about 95 conditions with OR, or of queries with UNION ALL. An IN list has no limit |
| Tables become subqueries | `main.orders.id` fails, `orders.id` works. A column without an alias can have another name than in plain DuckDB, and one with a subquery in its named window must have an alias |
| A function is known by its plain call only | `name.upper()` is refused, `upper(name)` works |
| sqlglot writes the functions it knows in its own way | `date_add(d, to_days(2))` fails, `d + to_days(2)` works. Some forms get another answer, see the [limits](../README.md#limits) |
| A query uses nothing stored but the policy's tables | The agent cannot call a macro of the database or cast to one of its types. A row filter can |
| No statistics in the plan | Groups come back unsorted more often, so ORDER BY matters |
| FROM takes four kinds of source | `range()` and `generate_series()` as tables, joins in parentheses, PIVOT |
| Sample clauses are refused | `TABLESAMPLE` and `USING SAMPLE` |
| The layers run in a second process | About 0.1 milliseconds per query and 80 MB of memory. Queries run one after the other, and after one that had to be ended with its process the next one waits for a new process |
| An answer has at most 10 MB of text | A longer text or list has to be cut in the query |
| No views in the policy | The operator lists base tables and writes the rule in the policy |
| WITH names are renamed | One may not be the name of a policy table. Some error messages, such as the one for a name given twice, show `_with_1` in its place |
| Run-time error text is hidden | Less help when a cast or a division fails |
| No file access, 512 MB of memory | A sort or join that would spill to disk fails |
| One message for hidden and missing tables | A typo looks like a missing permission |
| A mask is NULL | No joining or grouping on a masked column |
| Values go through Python to JSON | A year as an INTERVAL is `360 days`, an infinite date is `9999-12-31`, nanoseconds lose three digits, and a MAP loses an entry if Python takes two keys for the same one. `CAST(x AS VARCHAR)` gives DuckDB's own text |

## The audit log

One JSON line per request, appended:

```json
{"ts": "...", "tool": "run_query", "sql": "SELECT count(*) FROM customers", "outcome": "answered", "rows": 1, "truncated": false}
{"ts": "...", "tool": "run_query", "sql": "SELECT * FROM api_keys", "outcome": "refused", "reason": "table api_keys is not available"}
{"ts": "...", "tool": "run_query", "sql": "SELECT CAST(name AS INTEGER) FROM customers", "outcome": "failed", "reason": "the query failed while running (ConversionException)", "detail": "Conversion Error: Could not convert string 'Customer 1' to INT32 ..."}
```

`reason` is what the agent was told. `detail` is what the engine said, up to 100,000 characters,
and as the third line shows, it can hold data. The log belongs behind the same access as the
database. An error nobody planned for is logged as `failed` too, and the agent gets its type. The
server writes the log and not the second process, so a query that was ended with its process has
its line as well.

## What is not here

The [limits](../README.md#limits) in the README are the list. The short version: this is a
guard in front of an engine that was not built to run untrusted SQL, checked against a
finite list of attacks, on one engine version. It raises the cost of getting out. It is not
a sandbox, and DuckDB's own manual says to use one.
