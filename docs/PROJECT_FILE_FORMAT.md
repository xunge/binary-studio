# `.bstudio` file format

A `.bstudio` file is an ordinary SQLite 3 database identified by application ID `0x42535455` and schema/user version `1`. It is not a ZIP archive or an engine-specific project. The public document has `format: "Binary Studio"`, `schemaVersion: 1`, stable UUIDs and JSON-compatible values. See [PROJECT_SCHEMA.md](PROJECT_SCHEMA.md) for tables and [PROJECT_RECOVERY.md](PROJECT_RECOVERY.md) for WAL and consistent snapshot rules.

## Contents and portability

The document contains:

- Project ID/name and creation/update timestamps.
- Binary ID, SHA256, decimal byte-size string, original/relative paths, Binary Info and import time.
- Analysis Run IDs, actual provenance, function records and already observed query-cache entries.
- User annotations/bookmarks, saved comparison values, workspace data and migration markers.

Addresses are hexadecimal strings up to 64 bits. Architecture, address space and mode stay attached to their relevant records. Content hashes and stable run IDs isolate historical engine/version/configuration/backend results. A current process UUID is never sufficient to identify persistent analysis data.

Original binary bytes and native Ghidra/Rizin/radare2/angr state are not embedded. Consequently this version is not a fully self-contained live analysis archive. A copied project can be browsed using saved data without the original binary or installed engine, but uncached queries require the verified binary and live engine. Relocation checks SHA256 and size and refuses different bytes at the same name or path.

The file can contain absolute local paths, binary names, decompiled source, strings, user notes and analysis metadata. Review those contents before sharing. Saving or exporting does not upload data. Global API keys and full machine engine configuration are not part of the document contract; provenance diagnostics may nevertheless include a local dependency path in a failure reason.

## Export forms

Saved Project Snapshot exports a consistent SQLite backup to a new `.bstudio` destination. Annotation and cache exports are JSON documents with `format`, `projectId`, `kind` and `data`. Cache export contains saved run records; it is not a native session backup. Neither JSON export form currently has an automatic importer. Export does not embed the original binary, package external native projects or perform archive extraction.

The snapshot API refuses overwriting its active database or an already existing destination. Save/Save As use validated project documents and SQLite transactions. Use Main's file dialogs and application APIs rather than editing database rows externally.

## Compatibility and limits

Initial schema version 1 is the only supported public format. Unrecognized/corrupt databases and newer schemas are rejected without destructive repair. The read-only option applies to recognized supported projects; it does not bypass version/schema validation. Maximum open database size is 1 GiB and maximum serialized document is 64 MiB. Offline access preserves explicit cache status and returns Not Cached when a requested result was never saved.

No project-provided SQL, Python pickle, engine command script, executable or native extension is evaluated. radare2 native projects can contain command scripts, so public `.bstudio` loading does not use native `P`/`Po` restore commands. Engine persistence limitations are described in [MULTI_ENGINE_ARCHITECTURE.md](MULTI_ENGINE_ARCHITECTURE.md).


## Final implementation notes

Explicit snapshot acquisition is implemented and reports Partial when its query/function/byte/deadline bounds prevent complete coverage. Export jobs are owner-scoped, cancellable and streamed; saved SQLite exports reconstruct a fresh database from the canonical saved document after a consistent backup, so unsaved recovery bytes cannot remain in published free pages. Internal low-level backup retains full database state for recovery tests and is not the saved-only export contract. Cache budgets count retained payload bytes; SQLite may retain allocated pages until a fresh Save As/export compacts the logical state. Cache clearing never removes annotations.

The public cache is implemented; durable native Ghidra/Rizin/radare2/angr session restoration is not. Native archives, embedded original files, newer-schema compatibility, OS power-loss guarantees and a multi-file parallel workbench remain outside this release. Schema v1 initial migration and future-version refusal are verified; there is no fabricated migration history from an earlier public schema. Search indexes rebuild transactionally on explicit saves; there is no separately exposed incremental index-rebuild cancellation control.
