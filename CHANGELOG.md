# Changelog

## 0.3.0 — 2026-11-30 — stage one

- Added BinaryAnalysisEngine, EngineRegistry and EngineManager with isolated engine/session routing, revisions and explicit unsupported-capability errors.
- Retained default Rizin persistent analysis, bounded NUL protocol, queues, lossless addresses, cached metadata and rz-ghidra.
- Added optional radare2 backend with explicit startup, per-session call-target indexing, linear disassembly provider, ESIL provider and optional r2ghidra detection. Actual radare2 validation skipped because it is not installed here.
- Added Analysis Engines settings with path browsing, detection/pipe connection tests, enablement, defaults, timeout, reset and persistent configuration.
- Added toolbar engine selection with session reuse, stale-request invalidation and unique file-offset address restoration. Closing a file or window releases retained engine sessions.
- Added engine/setting/session and address-normalization tests, real manager integration coverage, optional radare2 integration skip reasons and real Electron settings coverage.
- Added installation, architecture and third-party documentation. Full Ghidra, angr, comparisons, dataset export and associated configuration remain later phases.

## 0.2.2 — 2026-11-30

- Corrected rz-ghidra annotation handling: byte ranges are UTF-8 offsets with exclusive ends, converted safely to UTF-16 offsets and Monaco line/column coordinates.
- Preserved real `pdgj` annotation names, address offsets and syntax-highlight kinds; removed fabricated per-line mappings and added a many-to-many source/address index.
- Added bidirectional source/assembly highlighting and verified clicking a real decompiled `printf` reference navigates to its Rizin address in Electron.
- Scoped decompiler caching by session, analysis revision, function address and engine, bounded it with a 24-entry LRU, and fixed loading state on cache hits.
- Cleared stale CFG and function-call graph state on function changes and invalidated derived views on re-analysis.
- Displayed functions and the first function before loading Overview data; Overview now runs asynchronously without blocking initial navigation.
- Added a Rizin session lifecycle state, shared file-handle cleanup, queued-command rejection after failure, and a 16 MiB NUL frame limit.
- Cached per-session functions/sections/segments and indexed virtual address ranges for Hex paging; routed engine logs only to the owning window and closed sessions that finish opening after their window has gone away.
- Added Unicode/byte-offset tests, real `pdgj` integration assertions, oversized-frame coverage, real Rizin PID cleanup checks, and an Electron pseudocode-click test.
- Full linear disassembly, categorized global search, worker-thread streaming statistics, and the additional performance/search acceptance suite remain incomplete.

## 0.2.1 — 2026-11-30

- Added a Binary Overview with streamed file hashes, entropy, format metadata, real section/segment tables, counts and reported protection attributes.
- Added Memory Map search and navigation plus a segment-range navigation band.
- Added Hex Data Inspector for signed/unsigned integers, floats, ASCII, UTF-8 and selectable byte order while preserving exact 64-bit values.
- Cached the Rizin global function call graph per session and indexed caller/callee adjacency.
- Optimized basic block instruction assignment and expanded CFG edge normalization for switch, multiple, indirect and unknown edges.
- Fixed file-boundary reads and virtual address mapping to distinguish file-backed, zero-fill and unmapped bytes.
- Parsed rz-ghidra offset annotations into hexadecimal pseudocode-to-assembly mappings.
- Restricted IPC to trusted application windows, scoped sessions to their owner, released sessions on window close, and allowed only HTTPS external links.
- Captured the renderer WebContents ID before the BrowserWindow `closed` event destroys it, preventing a main-process exception during session cleanup.
- Fixed initial auto-analysis to honor the selected analysis mode and aligned app identity/build metadata.
