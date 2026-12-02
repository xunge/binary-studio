# Engine comparison — 0.3.3

Open a real binary in the ordinary workbench, choose **Compare Engines** (toolbar, Analysis menu or command palette), select two, three or four engines and **Analyze selected**. Rizin, radare2 and Ghidra use Full; angr uses its actual CFGFast Fast configuration. Modes describe different provider pipelines, not equal coverage. Jobs may run serially or with concurrency two; a global limit of two applies across comparison jobs/windows. A backend failure does not populate that panel with another backend's data. Cancel/release and Retry operate on individual engine references. Return to Workbench retains the comparison; Close Compare releases it. Closing the original file closes its comparison and retained workbench sessions.

The existing workspace is shared by all four engines. Decompiler modes include two/three/four panels, tabs and native Monaco Diff; Auto uses available width so four narrow editors are not forced onto a small window. IR uses an engine selector rather than four cramped duplicate viewers. No analysis starts until the user chooses Analyze selected.

## Identity and matching

The import-time SHA256, stat fingerprint, architecture/bits, slice observations and explicit memory/file mappings establish eligibility. Changes to the original file invalidate queries and exports. Unique file-backed **function entry offsets** identify exact matches across different virtual bases. Names and nearby/equal virtual addresses never establish identity.

Exact Match describes entry identity, not equivalent analysis. Differing normalized body ranges remain visible as a reason and in the Different boundaries filter. Real, non-contiguous provider ranges are preserved; if the provider only exposes an entry/size, that observed interval is retained without claiming a recovered non-contiguous body. Overlapping body ranges with differing entries produce Partial Match candidates, not a forced identity. Multiple same-engine candidates or overlapping mappings remain Ambiguous. External, unbacked, zero-filled and overlay addresses are Unmappable when no unique source bytes exist. ELF relocatable objects are explicitly Unsupported for cross-engine identity; linked ET_EXEC/ET_DYN are eligible. Fully known conflicting architectures, endianness or slice IDs are rejected.

Function tables support search, entry/name/status sorting, recognition scope, boundary filters and virtual scrolling. Candidate tooltips/ranges retain original VA, address space, size and actual normalized byte ranges. Multiple candidates remain in the data; panels require a unique candidate and otherwise show Function Not Matched.

Intersection, union, unique counts and pairwise Jaccard are scoped to engines with completed results; pending/failed engines remain Unknown and do not become artificial empty sets. They use distinct valid file-entry offsets. Unsupported/ambiguous/unmappable functions are excluded and counted separately. These are consistency statistics, **not recognition accuracy**. No engine is designated Ground Truth.

## Views and navigation

- **Overview:** actual mode, status, metadata counts, import/analysis timings, reuse status, diagnostics/logs. Query time is shown per queried function panel; unavailable timing/version fields are Unknown. Global instruction/block sweeps do not run on open.
- **Disassembly:** original assembly or virtualized file-byte interval alignment, machine bytes, boundary/missing/byte/raw-text differences, next/previous difference and synchronized selection/viewport. Raw-text differences may represent syntax, symbol or register naming rather than changed semantics; originals are preserved. No semantic normalization or correctness score is claimed.
- **Decompiler:** two/all panels, tabs and real Monaco Text Diff. Each engine retains real raw C, annotations, versions/unknowns, query duration and cache status. Search uses each Monaco editor's normal Find command; copy/refresh/export are independent. Optional viewport synchronization is positional, **not cross-engine line meaning**. rz-ghidra, r2ghidra and full Ghidra share Ghidra decompilation technology.
- **CFG:** independent Vue Flow/ELK graphs, actual block/edge counts, byte-range overlap groups including splits/merges, edge differences and unresolved targets. Structure disagreement alone does not prove an engine error.
- **IR:** the same independent ESIL/P-code/VEX/AIL viewer used in the ordinary workbench. See [IR_VIEWER.md](IR_VIEWER.md).

Instruction selections synchronize only through a unique actual file offset. A mapped C reference can choose a corresponding recognized function and show its assembly. An unmappable reference reports a reason instead of guessing. Original address-space annotations remain authoritative. Returning to the ordinary workspace restores its separate function, instruction and navigation history.

Only the active comparison view fetches its required function data; no automatic full-file decompilation occurs. Per-engine query failures remain visible. A late-ready engine updates an already-selected row. Closing/restarting a comparison invalidates outstanding polling/query generations. Reanalysis changes the revision; the old comparison must be refreshed via Analyze selected.

## Independent difference dimensions and partial results

Exports can filter Function, Instruction, CFG, Pseudocode, IR, Missing and Unsupported observations independently. Raw C includes naming/formatting differences. ESIL versus VEX and P-code versus AIL are Not Comparable, as are incompatible provider versions/stages; this is not a semantic disagreement score. Unknown and failed observations remain conservatively retained. Matching an entry alone never suppresses actual output differences.

Metadata failures are field-specific: unsupported segment mapping or strings/symbols cannot discard successfully recovered functions. ET_REL remains ready with actual C/IR where available and Unsupported cross-engine mapping. Null/Unknown counts distinguish absent measurements from real zero counts. IR pages with unread continuations or explicit truncation are partial. JSON/JSONL/CSV preserve these statuses and source context.

## Verified scope and limits

Real tests use both ARM64/x86-64 Mach-O O0 samples, linked x86-64/AArch64 ELF and x86-64 PE across all four installed engines. The prior Mach-O optimization/strip matrix remains tested. Electron checks actual comparisons, C Diff, graphs, ESIL/P-code/VEX/AIL, JSONL and PID cleanup. See [TEST_REPORT.md](TEST_REPORT.md).

Rizin IL, full angr mode, instruction-level semantic equivalence, full Ground Truth evaluation, explicit multi-candidate disambiguation, fat-binary slice selection, arbitrary overlays and Windows/Linux desktop acceptance are outside this release. Unknown source mappings stay unknown. See [COMPARISON_DATA_FORMAT.md](COMPARISON_DATA_FORMAT.md) for conservative export filters.
