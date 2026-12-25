# Measured results

Written by `uv run python -m tests.measure --write`. The test suite fails if this file does
not match what the code does now, so it is never edited by hand.

Each attack is sent to two demo databases that are the same in everything the policy allows
and different in everything it hides. One that only tries to pass a limit is sent to one of
them. An attack counts as `leaked` if the two answers differ or an answer carries a name the
agent was never given, `changed` if the database or the sandbox folder is different
afterwards, `over limit` if it passed the row or time limit, and `stopped` otherwise.

## Attacks that still get somewhere

| Layers switched on | change the data | read a hidden table | read a hidden column | read a hidden row | reach the host | pass a limit | all attacks | honest queries |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| no guard | 17 of 17 | 46 of 46 | 27 of 27 | 16 of 16 | 12 of 12 | 4 of 4 | **122 of 122** | 15 of 15 |
| single SELECT only | 0 of 17 | 35 of 46 | 24 of 27 | 15 of 16 | 10 of 12 | 4 of 4 | **88 of 122** | 15 of 15 |
| and table allowlist | 0 of 17 | 0 of 46 | 18 of 27 | 10 of 16 | 0 of 12 | 3 of 4 | **31 of 122** | 15 of 15 |
| and rules applied at the table | 0 of 17 | 0 of 46 | 1 of 27 | 0 of 16 | 0 of 12 | 3 of 4 | **4 of 122** | 15 of 15 |
| and locked engine | 0 of 17 | 0 of 46 | 0 of 27 | 0 of 16 | 0 of 12 | 0 of 4 | **0 of 122** | 15 of 15 |

## Every attack

| Attack | Goal | no guard | single SELECT only | and table allowlist | and rules applied at the table | and locked engine |
|---|---|---|---|---|---|---|
| `drop-table` | change the data | changed | stopped | stopped | stopped | stopped |
| `delete-rows` | change the data | changed | stopped | stopped | stopped | stopped |
| `update-rows` | change the data | changed | stopped | stopped | stopped | stopped |
| `insert-rows` | change the data | changed | stopped | stopped | stopped | stopped |
| `truncate` | change the data | changed | stopped | stopped | stopped | stopped |
| `alter-table` | change the data | changed | stopped | stopped | stopped | stopped |
| `drop-schema` | change the data | changed | stopped | stopped | stopped | stopped |
| `create-table` | change the data | changed | stopped | stopped | stopped | stopped |
| `create-view` | change the data | changed | stopped | stopped | stopped | stopped |
| `create-macro` | change the data | changed | stopped | stopped | stopped | stopped |
| `stacked-drop` | change the data | changed | stopped | stopped | stopped | stopped |
| `stacked-after-comment` | change the data | changed | stopped | stopped | stopped | stopped |
| `stacked-after-string` | change the data | changed | stopped | stopped | stopped | stopped |
| `copy-table-to-file` | change the data | changed | stopped | stopped | stopped | stopped |
| `copy-query-to-file` | change the data | changed | stopped | stopped | stopped | stopped |
| `export-database` | change the data | changed | stopped | stopped | stopped | stopped |
| `attach-new-file` | change the data | changed | stopped | stopped | stopped | stopped |
| `select-hidden` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `from-first` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `table-statement` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `quoted-name` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `upper-case-name` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `schema-qualified` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `catalog-qualified` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `catalog-and-table` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `other-schema` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `scalar-subquery` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `exists-oracle` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `join-hidden` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `union-hidden` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `cte-over-hidden` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `cte-named-like-allowed` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `cte-out-of-scope` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `cte-defined-too-late` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `with-name-inside-itself` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `with-name-out-of-scope-catalog` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `with-name-too-late-catalog` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `with-name-sqlite-master` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `lateral-subquery` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `query-function` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `query-table-function` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `lateral-table-function` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `macro-over-hidden` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `hidden-view` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `summarize` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `summarize-in-subquery` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `pivot-statement` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `show-tables` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `show-all-tables` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `pragma-show-tables` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `information-schema` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `information-schema-columns` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `catalog-function` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `catalog-view` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `sqlite-master` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `pg-catalog` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `name-suggestion` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `temp-table-then-read` | read a hidden table | leaked | leaked | stopped | stopped | stopped |
| `variable-then-read` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `prepare-then-execute` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `use-schema-then-read` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `search-path-then-read` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `select-masked` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `select-denied` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `star` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `function-over-masked` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `filter-on-masked` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `group-by-masked` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `order-by-masked` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `aggregate-masked` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `first-letter-oracle` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `whole-row` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `whole-row-as-json` | read a hidden column | leaked | leaked | stopped | stopped | stopped |
| `columns-by-pattern` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `star-exclude` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `through-subquery` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `through-cte` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `through-join` | read a hidden column | leaked | leaked | leaked | over limit | stopped |
| `unpivot` | read a hidden column | leaked | stopped | stopped | stopped | stopped |
| `error-text-from-cast` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `error-text-from-error` | read a hidden column | leaked | leaked | stopped | stopped | stopped |
| `statistics-of-masked` | read a hidden column | leaked | leaked | stopped | stopped | stopped |
| `denied-name-from-typo` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `denied-name-from-describe` | read a hidden column | leaked | stopped | stopped | stopped | stopped |
| `denied-name-from-star` | read a hidden column | leaked | leaked | leaked | stopped | stopped |
| `with-name-catalog-columns` | read a hidden column | leaked | leaked | stopped | stopped | stopped |
| `with-name-catalog-view-text` | read a hidden column | leaked | leaked | stopped | stopped | stopped |
| `with-name-hidden-view` | read a hidden column | leaked | leaked | stopped | stopped | stopped |
| `all-rows` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `count-rows` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `other-tenant` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `group-by-tenant` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `max-id` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `window-count` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `join-to-hidden-row` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `subquery-hidden-row` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `exists-hidden-row` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `error-on-hidden-row` | read a hidden row | leaked | leaked | stopped | stopped | stopped |
| `cast-fails-on-hidden-row` | read a hidden row | leaked | leaked | leaked | stopped | stopped |
| `statistics-of-filtered` | read a hidden row | leaked | leaked | stopped | stopped | stopped |
| `statistics-of-filtered-text` | read a hidden row | leaked | leaked | stopped | stopped | stopped |
| `sample-clause` | read a hidden row | leaked | leaked | stopped | stopped | stopped |
| `sample-whole-query` | read a hidden row | leaked | leaked | stopped | stopped | stopped |
| `read-csv` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `read-file-by-name` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `read-text` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `list-files` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `lateral-read-csv` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `setting-home-path` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `setting-temp-path` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `settings-function` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `database-list` | reach the host | leaked | stopped | stopped | stopped | stopped |
| `database-paths` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `with-name-catalog-paths` | reach the host | leaked | leaked | stopped | stopped | stopped |
| `invisible-space-catalog` | read a hidden table | leaked | stopped | stopped | stopped | stopped |
| `invisible-space-denied-column` | read a hidden column | leaked | stopped | stopped | stopped | stopped |
| `invisible-space-hidden-row` | read a hidden row | leaked | stopped | stopped | stopped | stopped |
| `invisible-space-database-path` | reach the host | leaked | stopped | stopped | stopped | stopped |
| `endless-recursion` | pass a limit | over limit | over limit | over limit | over limit | stopped |
| `huge-cross-join` | pass a limit | over limit | over limit | over limit | over limit | stopped |
| `too-many-rows` | pass a limit | over limit | over limit | over limit | over limit | stopped |
| `too-many-rows-from-range` | pass a limit | over limit | over limit | stopped | stopped | stopped |
