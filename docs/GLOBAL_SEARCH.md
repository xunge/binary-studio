# Global Search

Open **Open view → Global Search** (or the Global Search command). Search uses a dedicated Main service and a controlled Worker Thread. It does not filter the command palette or copy the binary file into the renderer.

## Search scopes

| Category             | Real source / syntax                                                                                                                   |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| functions            | Current engine's discovered function names                                                                                             |
| strings              | Current engine's extracted strings                                                                                                     |
| symbols              | Current engine's symbol names                                                                                                          |
| imports / exports    | Current engine's imports and exports; imports lacking an actual engine address remain visible with navigation unavailable              |
| comments / bookmarks | Current project's user annotations and bookmark labels/notes, supplied as a bounded snapshot                                           |
| bytes                | Physical file bytes, streamed in 64 KiB chunks with pattern-length overlap; `AB CD`, `A?`, `?B`, and `??` are accepted                 |
| mnemonic             | Mnemonics of real instructions in discovered functions                                                                                 |
| sequence             | Instruction text, separated by `; `, for example `mov x0, x1; ret`; up to 64 adjacent instructions                                     |
| immediate            | Decimal/hex numeric operand tokens; numeric equality rather than substring matching (register digits are excluded)                     |
| cached-c             | Default: actual decompilation results observed in Main/Compare or deliberately indexed; alternate scope: explicit temporary disk index |

Text searches have case-sensitive and regular-expression controls. Regular expressions are compiled and executed only inside a resource-limited thread. Invalid patterns are reported; a hard wall-clock timeout terminates pathological matching. Byte patterns are validated independently and do not accept regular expressions.

Start/end are hexadecimal virtual addresses, with an inclusive start and exclusive end. Exact section and segment names can narrow searches; specifying both intersects their mappings. Byte searches with virtual range filters consider mapped physical bytes only. A byte match outside load mappings is explicitly labelled **offset** and opens Hex in **File Offset** mode. Other navigable results use the shared virtual-address navigation. No address is fabricated for an unresolved import.

Results include category, address/mode, and bounded context. Cached C previews include the matching part of the source. Each response has at most 100 results, and the visible page uses virtual scrolling. Result limits are configurable from 1 to 10,000. **Previous/Next** pages use retained job results; cancellation, failures, limits and partial scope remain visible.

## Explicit C indexing

Cached C searches never start automatic decompilation. **Build C index…** first displays a CPU/RAM/time and temporary-disk warning. The default deliberate batch is the first 32 discovered functions; **All functions** requests all discovered functions within the budgets below. Confirming starts sequential real `decompileFunction` calls and writes an owned temporary NDJSON index. Selecting **Explicit disk index** searches that file in the worker, line by line.

Progress reports the actual function count only after obtaining the engine's function list, successful functions, failures, bytes, and elapsed time. Budget limits, cancellation, empty/unsupported source and native failures produce explicit partial coverage; `completed` means the index operation settled, not necessarily that every function succeeded. Coverage is always shown as indexed/total. Build again to retry, replacing the previous index for that session.

Cancel stops future native requests. While the current native call is in flight the state is **cancelling**; the shared engine session is not killed. When that call settles, the operation becomes **cancelled**. The partial index can be searched deliberately. Session/window closure removes the temporary index; revision changes cancel stale search/index work and remove its index when its native request settles. Indexes are not persistent project databases.

## Budgets and limitations

- At most two active search/index tasks; eight retained search jobs and eight index sessions.
- Worker V8 heap limit: 128 MiB; stack: 4 MiB. Text/regex worker timeout: 5 seconds per batch; bytes: 30 seconds. Cancellation terminates a running search thread.
- Query: 1,024 characters; result previews: 512 text / 1,024 context characters; annotations: at most 10,000 entries / 2 MiB of text.
- Retry retains validated search/annotation snapshots (at most 4 MiB globally) and bounded index options. Failed/cancelled tasks can restart through Tasks; revision changes and close discard snapshots. Observed C plus retry snapshots share the 16 MiB memory budget.
- Observed C cache: globally at most 16 MiB, at most 128 functions per session, up to eight sessions, and 2 MiB per code result.
- Explicit C indexes: globally 256 MiB disk, at most 20,000 requested functions per index, and 2 MiB per NDJSON record. Budget exhaustion is partial coverage.
- Assembly searches query discovered functions sequentially, deduplicate instruction addresses, and stop with an explicit partial warning after a 120-second overall budget. They do not claim to search speculative decoding of arbitrary data or undiscovered code.
- Backend instruction parsing determines what is recognizable as an immediate; disassembler register names are not treated as numbers. Sequence searches use engine-provided instruction text, including operands and punctuation. They do not assert semantic equivalence.
- The engine APIs currently return complete metadata lists to Main; worker transfers are batched. The renderer receives only bounded result pages, not full lists or the file.

## IPC and production resources

`src/shared/search.ts` defines `SearchApi`. The six `analysis:*` handlers validate bounded queries, UUIDs, pagination, trusted renderer identity and window ownership before accessing a manager-owned session. No frontend path, shell command or worker-script argument is accepted. Search results and indexes are bound to session provenance (analysis revision/config/backend), and stale pages are rejected.

`src/main/search/worker.ts` is maintained TypeScript. Generate the fixed packaged resource with:

```sh
node scripts/build-search-worker.mts
```

The generated `resources/engines/search/worker.cjs` is copied by the existing engine-resource packaging. Packaged execution requires that controlled resource and cannot fall back to a worker in the launch directory. The generated file is excluded from source lint; a unit test compares it byte-for-byte with the compiler output of the maintained source. No new dependency is introduced.

## Verification

```sh
node --experimental-strip-types --test tests/unit/global-search*.* tests/integration/global-search.test.ts
```

The search-focused set currently includes 11 unit tests and 1 real Rizin integration test. It checks chunk-boundary nibble wildcards and virtual ranges; regex syntax/timeouts/cancellation; numeric immediate equality; actual C-match previews; generated-worker synchronization; unresolved imports; result paging/session/revision checks; observed-cache vs explicit-index scope; cancellation while a native decompiler call is in flight; and real Rizin function/string/symbol/import/export/byte/assembly/comment/bookmark/C retrieval.

`scripts/check-search-window.mts` exports `checkSearchWorkspace` for the real Electron acceptance harness. It exercises visible function/string/byte queries, VA range and result navigation, explicit C warning/index/search, and cancellation without replacing backend results. Its optional `fileOffsetPattern` must be an actual known pattern outside that sample's load mappings to exercise Hex offset navigation. This helper is not a claim that GUI acceptance has passed; consult the current consolidated test report for the executed GUI/package results.
