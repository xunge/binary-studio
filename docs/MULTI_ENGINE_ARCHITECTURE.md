# Multi-engine architecture — V0.3.1

Full Ghidra is registered as a third backend through BinaryAnalysisEngine, EngineRegistry and EngineManager. Settings v2 preserves legacy two-engine configuration and formally passes an engine configuration object. Detection exceptions are isolated per engine. See [GHIDRA_ENGINE.md](GHIDRA_ENGINE.md) for the new implementation and [ENGINE_PERFORMANCE.md](ENGINE_PERFORMANCE.md) for measured overhead.

Ghidra imports once without analysis, then analyzes and queries the retained Program. Session/revision-scoped LRU caches and project queues prevent repeated imports/analysis and project-lock contention. Java scripts are distributed as extraResources; the user provides Ghidra/JDK. A strict controlled-file envelope separates result JSON from stdout/stderr logs. Original-file hashing/entropy/read data is independent of all analysis backends.

Address Space and real FileBytes mappings accompany Ghidra data. Native decompiler tokens are UTF-16 ranges, while rz-ghidra/r2ghidra ranges remain UTF-8 byte based. Shared navigation only restores unique file mappings; nondefault spaces are not silently treated as default-memory addresses. The latest requested engine is queued during busy switches, and retained sessions are reused. Existing UI remains shared among all three engines.

The compatible provenance API exposes identity/configuration/revision/timing information without replacing all existing result types at once. Ghidra's result completeness is partial where diagnostics, raw-format section semantics or security properties remain unknown. No data is silently borrowed from another backend.

## Historical V0.3.0.1 design (superseded for Ghidra)

# Multi-engine architecture — V0.3.0.1

Current implementation uses the existing Main → Preload → Renderer security boundary. Main registers Rizin and the optional radare2 backend in `EngineRegistry`. `EngineManager` records each UUID session's engine ID, version, revision, path and state. Session operations resolve through that mapping; window ownership is checked before engine lookup. Legacy `window.analysis` methods remain compatible, with an optional engine ID added to `openBinary` and `checkEngine`.

`BinaryAnalysisEngine` describes the existing analysis operations plus detection, capabilities, linear disassembly and IR. `UnsupportedCapability` explicitly represents unsupported operations. Rizin IL is not implemented; radare2 exposes real ESIL only if `pdfj` supplies it. Linear/IR providers are backend interfaces in this stage, without new placeholder viewer buttons.

The radare2 adapter shares the bounded NUL decoder, serialized command transport and JSON normalization with Rizin. Startup is explicit: Rizin uses `-0 -N -x`; radare2 uses `-q0 -N -e scr.color=0`, without writable/debug flags. The radare2-specific adapter normalizes actual 6.2.6 `addr` function/instruction fields to the shared offset contract, decodes Base64 instruction comments and fills incoming xref targets only from the actual queried address. The Rizin normalization hook remains an identity function. r2ghidra help accepts `pd:gj` and `pdgj`; actual decompilation uses `pdgj` with validated JSON. `pdc` is never substituted.

Call graphs now use `afxj` outgoing function references and `axtj` incoming references for only the selected function, rather than scanning every function's disassembly. `agCj` was inspected: it returns name/import lists, with symbol aliases rather than reliable entry-address identities. We therefore use address-bearing reference records, an exact function-entry Map and `afij` for incoming callers only when `fcn_addr` is absent. One selected-function `pdfj` identifies unresolved indirect calls. Results are cached by session/function (up to 64) and invalidated on reanalysis/close; unresolved call sites are preserved and counted in the view. Cancellation closes the owning analysis session, which rejects queued commands. No global graph work starts during file open.

Detection verifies executable identity/version, Ghidra plugin commands, a startup NUL handshake and a framed `ij` response. Architecture/format catalogs are Unknown until per-file analysis; capability flags indicate providers, not guarantees for every target architecture. radare2 6.2.6 and r2ghidra 6.2.6 have now passed actual Mach-O interface and engine-switching validation on this host. Architectures/formats beyond that matrix remain unverified.

Settings are validated in Main and saved under Electron userData (`analysis-engines.json`) using a temporary file and rename. They include executable path, enablement, default engine and command timeout. No system installation or environment mutation is performed. Existing processes retain their own file and session identity. Child stdout is protocol data, stderr is logs routed only to the owning window.

Renderer retains one session per engine for the current file. Switching opens/analyzes only a missing engine session, invalidates request versions, resets derived views and restores an exact file-offset location where it has a unique mapping. File mapping overlaps are retained as multiple candidates; addresses are not matched by proximity. Both the selected function entry and current instruction are mapped independently. An exact instruction present in the restored function is selected; if restoration is ambiguous, unmapped or outside the function, the status bar and Output explain the function-entry fallback. Workbench views are keyed by session so old tables, graph workers and pending view responses cannot appear in the new engine context. No cross-engine comparison or accuracy metric is produced. Closing the file closes all retained engine sessions. Window/quit cleanup releases all backends.

## Future stages

- 0.3.1: full Ghidra implemented above.
- 0.3.2: isolated angr Python Worker, CFGFast, decompiler, VEX and AIL.
- 0.3.3: scheduling, real comparison views and dataset export.
- 0.3.4: resource/performance optimization and full engine switching E2E coverage.

Python/venv, Ghidra installation and Java settings will be introduced alongside functioning backends. Comparison provenance envelopes, binary hashes/configuration on every result and ground-truth metrics remain future work. Rizin's existing plain result types are deliberately retained for compatibility.
