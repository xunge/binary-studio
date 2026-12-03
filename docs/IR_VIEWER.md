# IR Viewer — 0.3.4

Open **View → IR Viewer** or **Show IR Viewer** in the command palette. Compare includes the same viewer. Requests load the selected function through the typed `getIRPage` API; inactive tabs do not request IR. Assembly is fetched independently for real address joins.

| Provider    | Actual representation                                                                              |
| ----------- | -------------------------------------------------------------------------------------------------- |
| Rizin       | RzIL from Rizin 0.9.1 `aoj` instruction `rzil` objects; never ESIL substituted under an RzIL label |
| radare2     | Verbatim ESIL from instruction analysis                                                            |
| Full Ghidra | Instruction P-code from Listing instructions; High P-code from the native HighFunction             |
| angr        | Lifted VEX/IRSB and simplified Clinic `cc_graph` AIL, with distinct stages                         |

Rizin 0.9.1 was checked directly: `ao?` advertises `aoi`/`aoip`, and real ARM64 `aoj` returns nested `rzil` objects including `seq`, `storew` and `set`. An instruction without native lifting is an explicit Unsupported row with Partial warnings. Architecture support remains Rizin's own support; missing operations are not invented. Addresses, offsets and varnode sizes retain backend values. P-code, ESIL and RzIL are not LLVM IR.

Function, block and mapped instruction scope use actual backend block/address metadata. The API also accepts a half-open address range and an address-space filter. Search and copy apply to loaded operations. Page size is selectable from 1 to 500 operations. Rows are virtualized; the viewer retains eight pages and shows when earlier pages were released. A missing instruction mapping remains missing. Assembly joins use the numeric address and compatible address space, preserving 64-bit precision and avoiding ambiguous joins.

## Backend pages and operation details

`getIRPage(sessionId, functionAddress, language, cursor?, limit?, filter?)` accepts `rizin-il`, `esil`, `pcode`, `high-pcode`, `vex` and `ail`. Filters support `blockAddress`, `instructionAddress`, `rangeStart`, `rangeEnd` and `addressSpace`. Cursors authenticate session, analysis revision, function, language and query scope. Native-provider cursors also include the session's configuration snapshot. Stale, forged and foreign cursors are rejected. Existing unfiltered VEX/AIL cursors keep their worker protocol compatibility.

Rizin walks analyzed basic-block ranges and requests bounded native instruction batches. Ghidra walks native Listing/HighFunction iterators and serializes only the requested page. It does not obtain a giant function Bundle before making an IR page. High P-code still requires the native decompiler to create its HighFunction; paging does not remove that native analysis cost. Headless and resident modes use the same native defaults, without changing DecompileOptions. No IR query eagerly requests C for all functions.

Native RzIL/P-code operations exceeding the preview budget become explicitly marked previews. **Load full operation detail** requests the original operation, followed by **Load next detail chunk** when needed. `getIRStatementDetail` returns at most 32,768 UTF-16 code units per chunk with an authenticated continuation bound to the function, revision, language, statement and configuration. Chunk boundaries do not split surrogate pairs. RzIL/P-code details are original structured JSON; ESIL/VEX/AIL details are original backend text. The viewer retains eight chunks for up to eight operations and identifies released chunks.

Ghidra native serialized operation previews are bounded at 32 KiB. Rizin previews are shortened above 32 KiB. Ghidra page payload accounting allows 2 MiB of native operations before the shared response envelope; statements are limited to 500. Rizin additionally limits native command batches to 64 instructions and approximately 2 MiB of statement payload, with transport limits still enforced. Rizin must receive the native JSON for an individual instruction before shortening its preview. These bounds do not imply that the native decompiler/lifter itself has constant memory usage.

angr retains its stricter complete-envelope accounting and bounded expression traversal. Oversized statements carry `IRTruncated` metadata. Detail queries recover their original native statement text. Block `next` expressions can also be preview-truncated; such exports retain Partial status when a full block expression was not recovered. Missing AIL or native high analysis is not replaced with guessed operations. A failed High P-code query attempts Instruction P-code and displays the original High error.

## Loaded export and complete function export

**Export loaded pages** saves the frontend's retained representation and filters, with explicit scope, discarded-page count and partial/completeness metadata. It is a view snapshot.

**Export entire function** opens Main's native save dialog and streams every backend page from the beginning with backpressure. It is independent of retained pages, search, page size and the selected local scope. For preview-truncated operations, each page's `fullStatementDetails` contains `{ statementId, format, chunks }`; concatenate the chunks, then parse JSON when `format` is `json`, to recover the complete original operation. Missing detail support, changed identity or revision, a stale cursor, cancellation and write failures cannot publish a completed file.

Exports write a private adjacent temporary file and rename it only after EOF and ownership checks. Cancellation is shown through Background Tasks; it stops between native requests without killing a shared engine session. Session close and app shutdown wait for export cleanup, including temporary-file removal. Original unsupported lifting or unrecovered data retains Partial status; consuming all pages does not turn unavailable semantics into complete data. No progress percentage is invented when the total is unknown.

Different IR languages, incompatible versions and different analysis stages are **Not Comparable**. Compare retains the real representation labels and only offers descriptive raw differences, without interpreting cross-family text as a semantic correctness score.

## Verification

`tests/integration/ir-paging.test.mjs` checks actual RzIL, ESIL, Instruction P-code, High P-code, VEX and AIL with successive small pages, streaming export over multiple native pages, detail-chunk recovery, scoped cursor rejection and stale revisions. `tests/unit/ir-paging.test.ts` checks cursor binding, all six streaming representations, original long-operation chunk export and cancellation during a native query. `tests/unit/ir-export-ipc.test.ts` checks atomic native-dialog publication and awaited cancellation cleanup. Existing formatting tests cover address-space joins, verbatim ESIL, varnode widths and missing High retention. `scripts/check-ir-window.mts` exercises real RzIL paging, native save-dialog export, mapped scope and native High P-code through the rendered controls; its result must come from the Electron run, not from backend timing.

GUI acceptance supplies the native save-dialog return destination to make the export repeatable; the real Main handler, all backend pages and resulting complete file are verified. OS dialog appearance and manual button interaction are not visually tested.
