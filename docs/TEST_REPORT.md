# Binary Studio V0.3.0 Verification Report

Date: 2026-11-30 · macOS Apple Silicon. Stage one only.

| Command | Exit | Result |
| --- | ---: | --- |
| `npm run typecheck` | 0 | Main and Renderer checks |
| `npm run lint` | 0 | 0 errors, 0 warnings |
| `npm test` | 0 | 40 unit tests |
| `npm run test:integration` | 0 | 2 passed, 1 skipped |
| `npm run test:electron` | 0 | Real settings/detection and existing Rizin workflows |
| `npm run build` | 0 | Main, Preload, Renderer and workers |

Installed and verified: Rizin 0.9.1, rz-ghidra 0.9.0. Integration tests exercise engine-manager ownership, revision increments, real functions, instructions, linear queries, CFG, metadata, strings, decompilation and cleanup. Existing tests retain actual Rizin PID cleanup coverage. All previous unit tests remain present; nine new unit cases cover engine registration, configuration, permissions, unsupported capabilities and exact/ambiguous address mapping.

radare2 is not found in PATH or checked Homebrew locations. The actual radare2 integration case is **Skipped**, not passed. The radare2 adapter, r2ghidra decompilation, ESIL output and toolbar switching between two available engines have not been validated against a real radare2 install. Ghidra and angr are not implemented in this phase, so no tests for them are counted as passing or skipped.

The real Electron script opens Analysis Engines, verifies actual detection state, closes it, then exercises the previous Rizin open/analysis/disassembly/decompiler-click/CFG/call-graph/annotations/Overview/Memory Map/Hex/close/drop/window-close flows. Cross-engine switching and persisted custom executable UI interaction require additional environment coverage. Comparison interfaces, JSONL export, ELF/PE fixtures and cross-engine performance evaluation are not part of this completed stage.

Known limits: architecture/format catalogs show Unknown rather than inferred support. radare2 call graphs inspect each function once and can be expensive on large binaries. Indirect call targets are unresolved. Source/assembly annotations from r2ghidra require actual-version validation. Existing plain result types are maintained; full hash/configuration/timing provenance envelopes and broad comparison models remain future work. Existing Overview statistics still run on Main, as recorded below. npm reports pre-existing mirror configuration warnings; these are separate from ESLint warnings.

Changed areas: `src/main/engines/core/*`, `src/main/engines/radare2/*`, RizinEngine, Main IPC routing/validation, Preload, shared engine/address/type models, App/Workbench/EngineSettings, unit/integration/Electron tests, package version and release documentation. Electron retains contextIsolation=true, nodeIntegration=false, sandbox=true.

## Previous V0.2.2 verification record


Date: 2026-11-30 · Platform: macOS Apple Silicon · Rizin 0.9.1 · rz-ghidra 0.9.0

## Results

| Command | Exit | Result |
| --- | ---: | --- |
| `npm run typecheck` | 0 | Main and Renderer TypeScript checks pass. |
| `npm run lint` | 0 | ESLint passes. |
| `npm test` | 0 | 31 unit tests pass, including UTF-8/UTF-16 annotation indexing, exclusive annotation ends, unmapped annotations, virtual-range indexing, LRU eviction, oversized NUL frames and existing tests. |
| `npm run test:integration` | 0 | 1 test passes against real ARM64 Mach-O, Rizin 0.9.1 and rz-ghidra 0.9.0. Verifies analysis results, CFG/call graph, strings, `pdgj` names/syntax/address annotations, source mapping, Overview and actual child PID cleanup. |
| `npm run test:electron` | 0 | Electron app is built and launched. Tests open/analysis IPC, views, pseudocode reference click to real address, call graph, close, x86-64 drag/drop and window-close cleanup. |
| `npm run build` | 0 | Main, Preload and Renderer production bundles build, including Monaco and graph-layout workers. |

## Rizin and rz-ghidra observations

- Rizin `ij` returned ARM64 Mach-O metadata including `bits`, `endian`, `baddr`, `entry`, and Boolean protection flags where known.
- `iSj` and `iSSj` returned Section and Segment records with names, virtual/file addresses, sizes and permissions. The Overview uses those outputs and hashes/entropy computed from file bytes.
- `agc json` returned global `nodes` with `id`, `title`, `offset` and `out_nodes`; the session cache indexes those records once and uses outgoing/incoming adjacency maps for function lookup.
- Local rz-ghidra 0.9.0 loaded in Rizin 0.9.1. Actual `pdgj` output includes source annotation byte ranges and records such as `function_name`, `function_parameter`, `local_variable` and `syntax_highlight`, with optional `name`, `syntax_highlight` and numeric/string `offset`. The `start/end` fields describe UTF-8 byte positions, not lines; `end` is exclusive. Tests convert these positions and exercise a GUI click on a real function-reference annotation.
- Virtual reads are mapped from Rizin Segment `vaddr/vsize/paddr/size`. Unit and real file-boundary checks distinguish file-backed, zero-fill, and unmapped data and do not report padded bytes as actual reads.

## Changed files and areas

- Engine/session/frame handling: `src/main/engines/RizinEngine.ts`, `src/main/engines/NulFrameDecoder.ts`.
- Main/Preload/Renderer session ownership and log routing: `src/main/index.ts`.
- Shared source-range contracts/index and bounded cache: `src/shared/types/index.ts`, `src/shared/analysis-data.ts`, `src/shared/lru-cache.ts`.
- Renderer concurrency, Overview scheduling and pseudocode/address navigation: `src/renderer/src/App.vue`, `src/renderer/src/components/Workbench.vue`, `src/renderer/src/components/MonacoEditor.vue`, `src/renderer/src/views/DecompilerView.vue`.
- Tests: `tests/unit/analysis-data.test.ts`, `tests/unit/lru-cache.test.ts`, `tests/unit/nul-frame-decoder.test.mjs`, `tests/integration/rizin-engine.test.mjs`, `scripts/check-open-window.mts`.
- Documentation: `README.md`, `CHANGELOG.md`, `docs/DEVELOPMENT.md`, `docs/TEST_REPORT.md`.

## Limits and not verified

- CFG preserves switch cases and explicit indirect/unknown edges when Rizin supplies those fields. The current Mach-O integration fixture validates actual ordinary branch CFGs; it does not contain a real indirect branch or switch jump table fixture.
- The navigation band is a coarse segment-range overview, not an instruction-density heat map.
- Electron validation is automated DOM interaction in the real Electron process. No separate manual visual review was performed.
- Integration test verifies the Rizin child process PID is gone after `closeBinary`; Electron test verifies window-close cleanup through the existing lifecycle test.
- Overview does not yet run its file statistics in a Worker Thread, and no cancellable background task panel exists.
- Full linear disassembly and global categorized search are not implemented in this iteration. No performance benchmark or switch/indirect jump-table sample acceptance was run.
- Windows and Linux packaging, notarization, signed binaries, and their format-specific protection fields were not exercised on this macOS host.
- Database persistence, dynamic debugging, AI services, and a plugin system remain out of scope.
