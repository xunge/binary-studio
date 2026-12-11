# Binary Studio project database

## Multi-file authority — V0.4.0

Schema2 adds project_notes, binary_workspaces and workspace_manifest; binary/run/cache/annotation identities remain explicit. Scoped index search selects permitted Binary IDs before its result cap. See [schema](PROJECT_SCHEMA.md) and [workspace](MULTI_BINARY_WORKSPACE.md).


Binary Studio stores public project data in a `.bstudio` SQLite database. This is distinct from a running analysis engine's native Project, Program, Knowledge Base or command session. Every saved analysis run currently declares `Reanalysis Required` for native state. Reading a saved result does not restore a native engine session.

## Implementation boundary

`src/main/project/ProjectManager.ts` owns one project per window owner and observes results that were actually requested from live analysis. `ProjectDatabase.ts` exposes fixed operations to Main and sends them to `resources/project/database.worker.mjs` through a Node Worker Thread. Renderer uses owner-checked project IPC; it cannot submit SQL or open a database directly. The Worker uses built-in `node:sqlite`, bound statement parameters, foreign keys, extension loading disabled and `trusted_schema=OFF`. No additional native SQLite npm module is required.

The Worker reserves 256 MiB from the existing shared resource budget, limits its old-generation heap to 256 MiB and accepts at most eight pending requests. Ordinary operations retain a 30-second deadline; V0.3.6 managed index operations and requests queued behind them use a 30-minute deadline. JSON payloads are limited to 64 MiB, individual strings to 8 MiB, nesting to 48 levels and visited values to 1.5 million. Opening files larger than 1 GiB is rejected. These are application limits, not a claim that native SQLite allocation is constrained by the V8 heap limit.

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

The first workbench presents one main binary, while the document/schema allow multiple binary records. Cached results, user data and workspace snapshots remain in `.bstudio`. V0.3.6 optionally embeds original binaries in the separate `.bstudiox` container. Durable native-engine session restoration, future-version compatibility mode and a full migration framework remain unavailable. The direct-binary workbench prompts for user identity confirmation before loading legacy path-only annotations/bookmarks and preserves original LocalStorage records. This is not an automatic SHA256-verified migration; the presence of `migrationIds` alone is not evidence that legacy records have been migrated. See [schema](PROJECT_SCHEMA.md), [file format](PROJECT_FILE_FORMAT.md), [recovery](PROJECT_RECOVERY.md) and [engine architecture](MULTI_ENGINE_ARCHITECTURE.md).


## Final implementation notes

Explicit snapshot acquisition is implemented and reports Partial when its query/function/byte/deadline bounds prevent complete coverage. Export jobs are owner-scoped, cancellable and streamed; saved SQLite exports reconstruct a fresh database from the canonical saved document after a consistent backup, so unsaved recovery bytes cannot remain in published free pages. Internal low-level backup retains full database state for recovery tests and is not the saved-only export contract. Cache budgets count retained payload bytes; SQLite may retain allocated pages until a fresh Save As/export compacts the logical state. Cache clearing never removes annotations.

The public cache is implemented; durable native Ghidra/Rizin/radare2/angr session restoration remains unavailable. V0.3.6 adds a separate portable container with optional verified original bytes and controlled opaque native-resource files, plus independent cancellable index management. Newer-schema compatibility, physical power-loss guarantees and a multi-file parallel workbench remain outside this release. Schema v1 initial migration and future-version refusal remain the compatibility boundary; there is no invented migration history from an earlier public schema.

## V0.3.6 managed indexes, resources and archives

The SQLite application ID, public schema/document version 1, saved/recovery separation, userData location and engine identity rules remain unchanged. Managed indexing may add optional `index_metadata`; this is regenerable search bookkeeping, not a public document migration. [Index management](INDEX_MANAGEMENT.md) adds full/incremental/category rebuild, invalidation detection, recovery, cleanup and retry using the existing search tables and optional FTS5. Its worker transactions consume explicitly saved observations only, never trigger decompilation, and roll back on cancellation or failure. Literal search remains available without FTS5. Index changes preserve saved/recovery documents, annotations, bookmarks, workspace and analysis caches.

Project Settings reports user data, analysis cache, search index, workspace, snapshots, managed native resources and temporary files. SQLite category sizes use allocated `dbstat` pages when available and otherwise report unknown; database, WAL and SHM sizes are separate. Confirmed cleanup targets regenerable cache/index data or private Main-managed temporary files. It preserves user records, edit history, project configuration and saved comparisons; deletion does not promise immediate database shrinkage.

[Portable archives](PROJECT_ARCHIVE.md) are handled by a Main-only service. They use a consistent Backup API snapshot followed by a fresh canonical saved database, excluding unsaved recovery bytes, then optionally include SHA256-verified original binaries. Existing native-resource providers do not expose durable sessions; imported opaque files remain data and every run still requires reanalysis. The container has a 1 MiB manifest, 1,024-file inventory, 8 GiB per-file and 16 GiB total payload ceilings. SQLite's existing 1 GiB database-open and 64 MiB document limits still apply; a valid container budget does not bypass them.

[Crash recovery verification](CRASH_RECOVERY.md) describes separate process-kill, WAL, integrity, backup and bounded disk-full checks. Historical runtime measurements above describe their recorded V0.3.5 runs; they do not establish final V0.3.6 GUI, packaged-app or cross-platform acceptance.
