# Project schema version 1

The executable DDL is in `resources/project/database.worker.mjs`. `src/shared/project.ts` defines the document contract; `project-schema.ts` validates documents at the Main boundary. `PRAGMA application_id` is `0x42535455` and `PRAGMA user_version` is `1`. Existing files with an unrecognized application ID, zero version or newer version are rejected, including when requested read-only. There is no implemented migration from an older public project format.

## Tables

| Table                | Stored data / identity                                                                 |
| -------------------- | -------------------------------------------------------------------------------------- |
| `schema_migrations`  | Applied version and timestamp; currently initial version 1                             |
| `project_meta`       | Key/value metadata, including optimistic write generation                              |
| `saved_document`     | Singleton complete explicitly saved JSON project document                              |
| `recovery_document`  | Singleton autosaved document and creation time, separate from explicit save            |
| `binaries`           | Binary UUID, SHA256 and binary record JSON                                             |
| `analysis_runs`      | Run UUID, binary foreign key and run metadata/provenance JSON                          |
| `functions`          | Stable run/function identity, address string, name and original function JSON          |
| `function_ranges`    | Function foreign key and real range JSON                                               |
| `annotations`        | Annotation UUID, binary foreign key, kind, optional address, content and original JSON |
| `bookmarks`          | Annotation foreign key and optional group name                                         |
| `analysis_cache`     | Cache UUID, run foreign key, query method, status and original entry JSON              |
| `ir_cache`           | Foreign key to a corresponding IR analysis-cache entry                                 |
| `comparison_runs`    | Comparison identifier and original comparison JSON                                     |
| `function_matches`   | Comparison foreign key and saved match JSON                                            |
| `workspace_state`    | Named workspace values as JSON                                                         |
| `navigation_history` | Ordered navigation snapshot JSON                                                       |
| `edit_history`       | Bounded save/autosave operation audit, not full undo history                           |
| `search_index`       | Kind/id/text rows for literal symbol/address search                                    |
| `search_fts`         | Optional FTS5 index, created only if SQLite supports FTS5                              |

Foreign keys enforce binary/run/function/cache relationships. Function identity is unique within a run and includes address, address space, instruction mode, architecture slice and analysis source. The database indexes SHA256, annotation binary/address and cache run/method. All 64-bit addresses are hexadecimal strings; JSON payload validation rejects unsafe integer values. Runtime session IDs are not database primary keys. Saved provenance uses the saved run's stable identity for its session reference.

## Document and relational views

The saved JSON document is the reload source. During explicit save, the Worker rebuilds relational rows and search indexes from that same document inside one `BEGIN IMMEDIATE` transaction. If an insertion, constraint or index operation fails, the entire transaction rolls back. Recovery autosave writes only `recovery_document`; it does not replace `saved_document` or rebuild the saved search index. Thus persisted search reflects the last explicit save, not unsaved edits or a merely offered recovery document.

Annotation kinds are `function-comment`, `instruction-comment`, `function-name`, `bookmark`, `note` and `tag`. Records retain binary identity, optional address space/file offset/function address, timestamps and bookmark group. Display-name overrides are user records; they do not imply that an engine's native symbols were renamed.

Query cache states are `saved`, `partial`, `complete`, `invalid`, `unsupported` and `failed`. A missing entry is Not Cached, and optional `value` must be present before offline reading succeeds. Cache keys preserve query method plus serialized arguments within a run. Engine ID/version, backend, decompiler, configuration hash, revision, completeness, field status and warnings are preserved through the original provenance/result objects when supplied by the engine. No empty array is synthesized for a missing arbitrary query result.

## Search and security

Search indexes saved function names/addresses, annotations and selected saved decompilation/string/symbol/import/export query results. Literal bound `LIKE` matching preserves punctuation, code symbols and hexadecimal addresses, with escaped wildcard characters. FTS5 word matching supplements results when supported; the literal path remains available without FTS5. Results are bounded to 200 rows and text previews to 8,192 characters. No automatic full-program decompilation is used for indexing.

Projects supply data only. Worker operation names and SQL are fixed by the application. Schema detection, quick integrity checks, foreign key checks, strict Main document validation and Worker JSON limits reject malformed inputs. The current version does not implement SQLite structural sandboxing, arbitrary archive extraction or native engine project ingestion.
