# Comparison dataset format — schema 1 (V0.3.3 additive extension)

Choose a comparison job, output format and scope, then **Export Dataset**. Main validates the owning window/job and opens the OS save picker. Renderer cannot supply an arbitrary destination path or command. Export writes private adjacent temporary data and renames only after successful completion and final source-identity checks. Cancellation/failure removes the partial output; an existing destination is not replaced with a partial dataset.

## Formats

- **JSON:** `{ "schemaVersion": 1, "comparisonId": "...", "records": [...] }`.
- **JSONL:** one independent schema-1 function/engine record per UTF-8 line.
- **CSV:** function identity, match state and timing summary. Cells quote delimiters/newlines/quotes, and leading spreadsheet formula characters are escaped. Absent measurements are `Unknown`; structured analysis belongs in JSON/JSONL.

Each actual engine/function produces a record. Failed or cancelled engine tasks still produce a status/error record even when no function list exists. There is no fabricated function on such a record.

| Field | Meaning |
| --- | --- |
| `binary_sha256`, `binary_format`, `architecture` | Fixed source identity and actual metadata |
| `engine`, `engine_version`, `analysis_configuration` | Provider identity and import-time configuration snapshot |
| `provenance` | Session/revision/config hash, mode, decompiler/version, query type, measured timing, completeness and warnings |
| `function_name`, `function_address`, `address_space` | Original provider identity |
| `normalized_address`, `normalized_function_ranges` | Unique file entry and observed normalized ranges, or null |
| `function_ranges` | Original provider ranges when supplied; never inferred to exist |
| `match_status`, `match_basis` | Descriptive match classification and evidence |
| `assembly`, `cfg`, `decompile`, `pseudocode`, `intermediate_representation` | Actual queried results; annotations and raw C are preserved |
| `field_status` | Per field: `fetched`, `partial`, `not-fetched`, `failed` or `unsupported` |
| `analysis_time_ms`, `query_time_ms` | Actual scoped wall time, or null |
| `completeness`, `warnings`, `status`, `error` | Partial/failed/unsupported evidence is retained |

All addresses/offsets/ranges remain exact strings. No absent `addressMap` is synthesized. rz-ghidra/r2ghidra annotations retain UTF-8 byte coordinates; full Ghidra tokens retain UTF-16 coordinates, with explicit encoding metadata. Unknown version or timing fields stay absent/null. Nested JVM/native/export timings must not be added to enclosing wall times.

## V0.3.3 provenance and CSV extension

The JSON envelope/record version remains 1 with additive fields. Older readers should ignore unknown keys. New fields include `session_id`, `analysis_revision`, `configuration_hash`, `decompiler_version`, `analysis_mode`, `python_version`, `dependencies`, `metadata_field_status`, `ir_stage` and per-dimension `differences`. angr provenance retains actual Python/angr/CLE/PyVEX versions, CFGFast/decompiler configuration, Worker startup/load/CFG/query/decompile times, cache observations, representation stage and completeness. Timings are scoped/nested and must not be double-counted.

CSV has expanded named columns for session/revision/configuration, analysis mode, dependency versions, address space/body ranges, per-field and metadata status, completeness, IR stage and differences. It remains a summary rather than full C/CFG/IR serialization. Consumers must read the header instead of assuming the previous 14-column order. JSON-encoded cells preserve structured statuses and exact address strings. Leading formula characters, including those preceded by whitespace, are escaped.

VEX/AIL export preserves the actual bounded page, statement/expression metadata, raw text, unmapped nodes, stage and continuation. A continuation or explicit detail truncation is Partial. It does not silently expand every function's IR. Failed/unsupported mapping preserves actual functions/C while normalized offsets remain null; an ET_REL match remains Unsupported. Optional metadata errors remain in `metadata_field_status` and warnings alongside core results.

## Scope, limits and filters

**Known results only** exports metadata and available queried data; it never initiates whole-file decompilation. Unqueried fields are null/`not-fetched`. Observations have a 128-function-entry LRU per job and query promises a separate 64-entry LRU; evicted observations are explicitly not fetched, not silently reconstructed. Renderer observations have their own 64-entry limit.

**Explicit full export** deliberately queries each recognized function, preserves errors/unsupported fields, reports completed/total function records and supports cancellation between queries. An already-running provider command follows its own timeout/lease lifecycle. No function body from a failed provider is filled with another provider's output. Each serialized record is capped at 32 MiB to avoid unbounded transient allocation.

**Differences / unknown results** and the independent Function/Instruction/CFG/Pseudocode/IR/Missing/Unsupported dimensions retain failures and unknown observations. A function-entry match alone never establishes output agreement. Each result records same/different/unknown/Not Comparable with its evidence. Different IR languages, versions or stages are Not Comparable; they are not assigned a semantic-difference score. Missing pages or fields remain unknown/partial. Decisions are made per function match from actual observed or explicitly requested results; full export groups matched providers to avoid repeated whole-file decompilation passes.

Streaming does not hold the entire dataset in memory. Real tests parse every JSONL record, verify source SHA/session/revision, actual C/listing/CFG/IR, preserved failure states, cancellation cleanup and destination errors. Electron verifies Main-picker JSON, JSONL and CSV writing from the real comparison UI.
