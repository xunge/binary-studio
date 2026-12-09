# Binary Studio project database

Binary Studio stores public project data in a `.bstudio` SQLite database. This is distinct from a running analysis engine's native Project, Program, Knowledge Base or command session. Every saved analysis run currently declares `Reanalysis Required` for native state. Reading a saved result does not restore a native engine session.

## Implementation boundary

`src/main/project/ProjectManager.ts` owns one project per window owner and observes results that were actually requested from live analysis. `ProjectDatabase.ts` exposes fixed operations to Main and sends them to `resources/project/database.worker.mjs` through a Node Worker Thread. Renderer uses owner-checked project IPC; it cannot submit SQL or open a database directly. The Worker uses built-in `node:sqlite`, bound statement parameters, foreign keys, extension loading disabled and `trusted_schema=OFF`. No additional native SQLite npm module is required.

The Worker reserves 256 MiB from the existing shared resource budget, limits its old-generation heap to 256 MiB, accepts at most eight pending requests and terminates on a 30-second operation deadline. JSON payloads are limited to 64 MiB, individual strings to 8 MiB, nesting to 48 levels and visited values to 1.5 million. Opening files larger than 1 GiB is rejected. These are application limits, not a claim that native SQLite allocation is constrained by the V8 heap limit.

## Saved data and live observations

A project document contains stable project, binary, run and annotation UUIDs; binary SHA256 and byte size; original/relative paths and Binary Info; observed functions and query results; original analysis provenance; user annotations; comparison data; workspace data and migration markers. Address and byte-size identities remain strings. Function identity additionally includes address space, instruction mode, architecture slice and analysis source where available.

Live observations are scoped by session, analysis revision and configuration hash, then stored with a stable run UUID. Only results already retrieved are captured. Saving does not request all functions' pseudocode or IR. The observer bounds individual serialized results to 8,388,608 JSON string code units, retained result entries to 512 per run and observed runs to 16 per owner. It additionally prunes oldest observed cache entries when serialized observed runs exceed 33,554,432 JSON string code units; warnings identify evicted data. Function lists and user records remain independent of query-cache eviction. Older saved runs are separate document records. Missing or evicted observations remain Not Cached. Successful queries are marked `saved`, with explicit `partial`/`unsupported` response statuses preserved; original field status, completeness and warnings remain in its value/provenance and must be checked before treating it as complete.

Binary reopening checks the original and saved relative path using SHA256 and byte size. Missing or changed content leaves saved results available. Relocate accepts only identical content. A filename match alone never establishes identity. Global theme, engine executable/Python paths and API settings remain global; the project stores analysis configuration hashes rather than executable local configuration objects. Exact native reanalysis configuration replay is not implemented.

## Runtime verification

On 2026-12-07, `electron scripts/check-project-sqlite-runtime.mts` ran in normal Electron Main, without `ELECTRON_RUN_AS_NODE`:

| Component                      | Observed value               |
| ------------------------------ | ---------------------------- |
| Electron                       | 44.11.6                      |
| Chromium                       | 152.0.7977.169               |
| Embedded Node, Main and Worker | 24.22.3                      |
| SQLite, Main and Worker        | 3.54.1                       |
| FTS5                           | Available in Main and Worker |
| Schema                         | 1                            |

The script created and saved an actual database through `ProjectDatabase`, separated explicit save from recovery, searched an annotation, closed/reopened read-only, rejected a write and reopened a consistent SQLite backup. One small synthetic database fixture was 176,128 bytes after close; its measured save was 0.787 ms and reopen plus load 10.782 ms. These measurements describe that fixture on this host, not a real four-engine project or a performance guarantee. The fixture's binary metadata is test input, not engine-generated evidence.

The separate real-engine `project-roundtrip.test.ts` acceptance generated four runs from the controlled x86-64 ELF sample, each with three actual functions and six cached queries (functions, assembly, CFG, pseudocode, IR and segments). It saved real matcher comparisons and two user records, reaped all four observed native PIDs, then reopened using a new ProjectManager without an EngineManager. Every saved result matched, Save As preserved identities and replacing the referenced binary was detected. That run took 7.694 seconds; its database was 1,355,776 bytes and explicit save took 54.522 ms. These are sample-specific local measurements.

This validates the Electron runtime and unbundled production Worker resource. It does not establish packaged ASAR/DMG resource availability or GUI acceptance; those require their own checks.

## Current limits

The first workbench presents one main binary, while the document/schema allow multiple binary records. Cached results, user data and workspace snapshots are implemented; embedded binaries, native engine project archives, future-version compatibility mode and a full migration framework are not implemented. The direct-binary workbench prompts for user identity confirmation before loading legacy path-only annotations/bookmarks and preserves original LocalStorage records. This is not an automatic SHA256-verified migration; the presence of `migrationIds` alone is not evidence that legacy records have been migrated. See [schema](PROJECT_SCHEMA.md), [file format](PROJECT_FILE_FORMAT.md), [recovery](PROJECT_RECOVERY.md) and [engine architecture](MULTI_ENGINE_ARCHITECTURE.md).


## Final implementation notes

Explicit snapshot acquisition is implemented and reports Partial when its query/function/byte/deadline bounds prevent complete coverage. Export jobs are owner-scoped, cancellable and streamed; saved SQLite exports reconstruct a fresh database from the canonical saved document after a consistent backup, so unsaved recovery bytes cannot remain in published free pages. Internal low-level backup retains full database state for recovery tests and is not the saved-only export contract. Cache budgets count retained payload bytes; SQLite may retain allocated pages until a fresh Save As/export compacts the logical state. Cache clearing never removes annotations.

The public cache is implemented; durable native Ghidra/Rizin/radare2/angr session restoration is not. Native archives, embedded original files, newer-schema compatibility, OS power-loss guarantees and a multi-file parallel workbench remain outside this release. Schema v1 initial migration and future-version refusal are verified; there is no fabricated migration history from an earlier public schema. Search indexes rebuild transactionally on explicit saves; there is no separately exposed incremental index-rebuild cancellation control.
