# Project schema version 1

## Schema2 workspace extension

V1 documents/readers are retained. Multi-file authority uses schemaVersion/user_version2, independent notes, versioned tabs/MRU/closed/pins and per-binary views. Before mutating an existing V1 saved/recovery database, create and verify a consistent `.before-v2-UUID.bstudio` backup, then migrate tables, payloads, version and marker atomically. Failure rolls back; readonly never migrates. Old readers reject user_version>1. Tests cover failed migration, V1 saved versus V2 recovery separation, idempotence and reopen.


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
| `index_metadata`     | Optional V0.3.6 regenerable index status/version/source generation/category metadata |

Foreign keys enforce binary/run/function/cache relationships. Function identity is unique within a run and includes address, address space, instruction mode, architecture slice and analysis source. The database indexes SHA256, annotation binary/address and cache run/method. All 64-bit addresses are hexadecimal strings; JSON payload validation rejects unsafe integer values. Runtime session IDs are not database primary keys. Saved provenance uses the saved run's stable identity for its session reference.

## Document and relational views

The saved JSON document is the reload source. During explicit save, the Worker rebuilds relational rows and search indexes from that same document inside one `BEGIN IMMEDIATE` transaction. If an insertion, constraint or index operation fails, the entire transaction rolls back. Recovery autosave writes only `recovery_document`; it does not replace `saved_document` or rebuild the saved search index. Thus persisted search reflects the last explicit save, not unsaved edits or a merely offered recovery document.

Annotation kinds are `function-comment`, `instruction-comment`, `function-name`, `bookmark`, `note` and `tag`. Records retain binary identity, optional address space/file offset/function address, timestamps and bookmark group. Display-name overrides are user records; they do not imply that an engine's native symbols were renamed.

Query cache states are `saved`, `partial`, `complete`, `invalid`, `unsupported` and `failed`. A missing entry is Not Cached, and optional `value` must be present before offline reading succeeds. Cache keys preserve query method plus serialized arguments within a run. Engine ID/version, backend, decompiler, configuration hash, revision, completeness, field status and warnings are preserved through the original provenance/result objects when supplied by the engine. No empty array is synthesized for a missing arbitrary query result.

## Search and security

Search indexes saved function names/addresses, annotations and selected saved decompilation/string/symbol/import/export query results. Literal bound `LIKE` matching preserves punctuation, code symbols and hexadecimal addresses, with escaped wildcard characters. FTS5 word matching supplements results when supported; the literal path remains available without FTS5. Results are bounded to 200 rows and text previews to 8,192 characters. No automatic full-program decompilation is used for indexing.

Projects supply data only. Worker operation names and SQL are fixed by the application. Schema detection, quick integrity checks, foreign key checks, strict Main document validation and Worker JSON limits reject malformed inputs. The current version does not implement SQLite structural sandboxing, arbitrary archive extraction or native engine session ingestion. The separate `.bstudiox` importer accepts only its fixed, validated resource inventory.

## V0.3.6 compatibility and managed data

`application_id`, `user_version`, the public project document schema and existing authoritative user/cache tables remain at version 1. No new public-format migration or fabricated migration marker is introduced. Managed search operations lazily create optional `index_metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL)`; its `status` JSON records index version, saved source generation, category validity and timestamps. Older readers can ignore this regenerable table. Existing databases without metadata remain openable and report a missing managed index until rebuilt. [Index management](INDEX_MANAGEMENT.md) defines categories, status and compatibility behavior.

Index operations rebuild/update only `search_index`, optional `search_fts` and index bookkeeping inside a worker transaction. Cancellation/failure rolls back that operation, including invalidation metadata. Cache-backed text comes from saved observed results; no new native results are synthesized. Index state is not user data and clearing it must preserve `project_meta`, saved/recovery documents, annotations/bookmarks, edit history, workspace, comparisons and analysis cache. Resource allocation uses optional `dbstat`; unavailable allocation measurements remain unknown.

The [archive version](PROJECT_ARCHIVE.md) is independent of SQLite schema version. Its manifest repeats project/binary/run identity and versions, and import requires those values to match the validated saved document. UUIDs and cache identities survive import. Only a matching embedded binary SHA256 and size permit reference relocation. An imported database is read read-only, then rebuilt canonically; native resources do not change `nativeState: "Reanalysis Required"`. Unknown archive versions/compression, unsafe paths, invalid inventories and hash mismatches fail before publication.

Existing JSON and worker resource budgets remain enforced. Integrity and foreign-key checks, process termination boundaries, and backup restoration procedures are documented in [Crash recovery](CRASH_RECOVERY.md) and [Project recovery](PROJECT_RECOVERY.md); search-table recovery does not repair arbitrary corrupt SQLite pages.
