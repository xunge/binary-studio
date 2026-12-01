# Binary Studio V0.3.1 Verification Report

Date: 2026-12-01 · macOS Apple Silicon. Scope: full Ghidra integration and necessary configuration, samples and performance work.

## Environment

- Full Ghidra **12.2 PUBLIC**, detected from its installation and verified by actual Java Script execution, processor/compiler catalog enumeration and a native decompiler self-test.
- OpenJDK **25.0.5.1**, compatible with Ghidra's declared JDK 25 minimum. No JDK installation or upgrade was performed.
- Existing Rizin 0.9.1/rz-ghidra and radare2 6.2.6/r2ghidra continue to run independently. No results are borrowed for the full Ghidra backend.

## Commands and actual results

| Command | Exit | Result |
| --- | ---: | --- |
| `npm run typecheck` | 0 | Main and Renderer checks pass |
| `npm run lint` | 0 | 0 errors, 0 warnings |
| `npm test` | 0 | **61 passed**, 0 failed, 0 skipped |
| `npm run test:integration` | 0 | **51 passed**, 0 failed, **1 skipped**; 52 total |
| `npm run test:electron` | 0 | Real three-engine GUI flow, native token click, session reuse and cleanup pass |
| `npm run build` | 0 | Production Main/Preload/Renderer/worker bundles pass |
| `scripts/generate-cross-samples.sh` | 2 | Two real ELF relocatable objects generated; PE unavailable because lld-link is missing |

All previous 44 unit and 26 integration cases remain exercised. New unit coverage includes migration, Java detection, independent limits, Headless argument separation, envelope identity/failure handling, lossless addresses, multiple spaces, UTF-16 ranges, detector isolation, packaged-script resolution, process timeout/exit and owned-project cleanup. New range tests preserve non-contiguous bodies/overlap candidates instead of entry-plus-size approximations.

## Real Ghidra matrix

| Format/architecture | Samples | Result |
| --- | ---: | --- |
| ARM64 Mach-O O0/O1/O2/O3, strip/unstrip | 8 | Passed |
| x86-64 Mach-O O0/O1/O2/O3, strip/unstrip | 8 | Passed |
| x86-64 ELF relocatable object | 1 | Passed; same fixture also passes Rizin/radare2 analysis |
| AArch64 ELF relocatable object | 1 | Passed; same fixture also passes Rizin/radare2 analysis |
| x86-64 PE executable | 0 generated | **Skipped: lld-link not installed** |

Clang produced the ELF objects from the freestanding fixture; `file` independently identified their real format and architectures. They are **relocatable objects**, not linked ELF executables. PE was not replaced with renamed COFF or fabricated data. The generator explicitly returns a nonzero missing-target status.

Every Ghidra sample validates actual format/language/space metadata, functions and body ranges, nonempty listing bytes/mnemonics, real BasicBlockModel CFG, native C code, retained raw C and UTF-16 token ranges, Instruction P-code and High P-code/varnodes, real file bytes matching assembly, explicit MemoryBlock/FileBytes source identity, symbols, known strings and calls. The unit index distinguishes equal numeric offsets in different spaces. Original UTF-8 rz-ghidra/r2ghidra tests remain intact.

The additional Program-reuse case verifies actual imports/exports, incoming/outgoing call-site xrefs, linear instructions, EOF bytesRead, real file hashes/entropy and a second analysis revision. A second analysis invalidates function caches without re-importing the binary. Boolean analyzer option configuration is exercised against the actual Ghidra option registry. Native decompile errors retain their error messages; no pdc/rz-ghidra/r2ghidra fallback exists.

## GUI, sessions and resources

The actual production Electron build is launched with its existing sandbox/context-isolation settings. The test drives Rizin → radare2 → full Ghidra → Rizin and reuses all three sessions. It checks the same original path, exact internal instruction restoration, actual function list/listing/CFG/call graph/native C/Memory Map/Hex/provenance, native Ghidra token-click navigation, preserved local annotations, queued final engine choice during busy switching and explicit fallback for an unmapped address. Main-handler observation confirms one import/open and one automatic analysis per retained engine session.

Closing the file verifies observed Rizin/radare2/JVM/native-decompiler PIDs no longer exist. The test also retains x86-64 drag/drop and window-close regressions. Separate real tests kill an opening Ghidra job and close an active detection probe, await child exit and verify owned projects are removed. Existing radare2 and Rizin lifecycle/PID tests remain passing. Only engine-owned temporary directories are removed.

Java Script production layout is covered by an extraResources configuration and a simulated packaged resource-tree lookup test. A signed installer, DMG and manual packaged-app session were **not** tested.

## Performance and correctness limits

Final 18-sample medians were approximately **3.11 s import**, **4.18 s automatic analysis**, **3.19 s first function batch**. Native decompilation within the batch had a **24.47 ms** median. Repeated current-function views issue no JVM/import/analysis. JVM startup and native/export durations are nested metrics, not additional analysis time. See ENGINE_PERFORMANCE.md for actual ranges and interpretation.

- Headless uncached navigation remains seconds long; no large-binary latency/RSS benchmark was run. No parallel PyGhidra backend was added.
- Some debug samples trigger real Ghidra 12.2 DWARF diagnostics. Logs/warnings and partial completeness are preserved; returned code is not claimed to be a ground-truth reconstruction.
- Raw-format Sections/Segments are not inferred from Ghidra Memory Blocks. FileBytes mappings carry their own source labels; unknown protections and per-block file entropy stay Unknown.
- Ghidra Fast mode and numeric analyzer option mapping return explicit limitations. The full native engine uses its actual analysis defaults or validated Boolean/string option overrides.
- The primary function list is for Program memory functions. External identities remain in imports/symbols/call nodes; external/overlay spaces are not silently navigated as default memory. Dedicated overlay binaries and deliberately non-contiguous/overlapping real function fixtures were not introduced; range/space handling has unit coverage.
- PE, linked ELF executables, Windows/Linux launch/cleanup, signed packaging and other Ghidra/JDK combinations remain unverified.
- P-code has a working typed backend/IPC provider. No new IR viewer, angr backend, comparison workspace, AI service, debugger or database was added.

## Changed areas

- `resources/engines/ghidra/scripts/BinaryStudio.java`: actual Java export/probe/analysis-option script.
- `src/main/engines/ghidra/*`: detection, bounded process handling, envelope/business schema parsing, persistent project sessions, queries/caches, native C/P-code/Hex/Overview/provenance.
- Shared configuration/types/address/source indexes; EngineManager/registry registration; typed Preload and ownership-validated IPC.
- Existing App/Settings/Workbench/Decompiler/Overview/Memory Map/call graph views and range-aware navigation.
- Unit/integration/Electron tests; freestanding fixture/cross-generation script; extraResources; 0.3.1 metadata and required development/release/third-party documentation.

## Historical V0.3.0.1 report

# Binary Studio V0.3.0.1 Verification Report

Date: 2026-12-01 · macOS Apple Silicon. Scope: real radare2 acceptance and compatibility fixes only.

## Environment

- Rizin 0.9.1 (`0.9.1_2` Homebrew) and its Ghidra plugin commands load normally. The local rz-ghidra source identifies as tag v0.9.0; Rizin's `Lc` does not expose a plugin version string, so no separate runtime version is inferred.
- radare2 6.2.6 `+0 abi:174 @ darwin-arm_64`, executable `/opt/homebrew/bin/radare2`.
- r2ghidra is loaded; `Lcj` reports version 6.2.6. Actual `pdg` and `pdgj` return C code and annotations.
- radare2 user plugins: `~/.local/share/radare2/plugins`. Rizin user plugins: `~/.local/lib/rizin/plugins`. Both engines coexist and retain independent sessions. No dependency installation, sudo or engine upgrade was performed.

## Final commands

| Command | Exit | Result |
| --- | ---: | --- |
| `npm run typecheck` | 0 | Main/Renderer pass |
| `npm run lint` | 0 | 0 errors, 0 warnings |
| `npm test` | 0 | 44 passed, including the original 40 |
| `npm run test:integration` | 0 | 26 passed, 0 skipped |
| `npm run test:electron` | 0 | Real Rizin/radare2 GUI switching and PID cleanup pass |
| `npm run build` | 0 | Production bundles and workers pass |

The previous missing-radare2 test now runs and passes. Added 23 real integration cases: 16 architecture/optimization/strip cases, framed queue/stderr, timeout, abnormal exit, decompiler timeout, plugin-disabled fallback, Unicode annotations and call-graph query/cache behavior.

## Verified content

The matrix uses project-generated ARM64 and x86-64 Mach-O, O0/O1/O2/O3, unstripped and stripped. It validates 64-bit file metadata, nonzero distinct function/instruction addresses, disassembly and linear instructions, real basic-block instruction contents and CFG edges, call relationships, known strings, symbols, imports/exports, sections/segments, incoming targets and outgoing call-site xrefs, and Hex bytes matching actual instruction bytes. Legitimate single-block optimized functions have zero CFG edges; tests compare reported edges with their real basic-block edges rather than inventing a branch.

Every matrix case executes both `pdg` and `pdgj`. Decompiler annotations retain function names, real instruction offsets and syntax. A separate test writes only an in-memory Unicode comment (`café 🚀`), verifies actual Unicode `pdgj` output, and checks UTF-8 byte offsets against UTF-16 source offsets, exclusive ends and the source index. Shared Unicode unit coverage remains present. ESIL from `pdfj` is nonempty on both tested architectures and an independent test checks equality with actual `aoj` output for the same instruction; no synthetic semantics or pdc output is used.

Persistent `-q0 -N -e scr.color=0` sessions pass actual startup/JSON requests, concurrent queued commands, empty responses and separate stderr INFO logs. Existing NUL unit tests retain split-chunk, multiple-frame and empty-frame coverage. Actual analysis timeout, pdgj timeout and externally killed processes reject pending/queued work; tests wait for process exit and verify `kill(pid, 0)` reports ESRCH. `R2_NOPLUGINS=1` verifies actual plugin absence while static analysis succeeds and decompilation returns Unsupported.

The Electron script observes actual Main IPC responses without replacing engine output. It opens Rizin, selects an interior instruction, switches to radare2 with the same source path, checks the exact restored instruction and refreshed CFG/Decompiler/Memory Map/Hex, switches back to Rizin, checks UUID reuse and exactly one analysis per engine, sends rapid switch attempts, verifies explicit fallback for an unmapped address, closes the file, and confirms both actual child PIDs are gone. Original annotations, pseudocode reference click, call graph, x86-64 drop and window-close regression coverage is retained.

Call-graph test verifies only one selected-function `pdfj` is issued and a second graph request issues zero commands. It does not benchmark a large binary. Graphs preserve unresolved direct targets and indirect call sites instead of guessing their callees.

## Limitations

- Tested radare2/r2ghidra release is 6.2.6 on this macOS host. Older/newer schemas, ELF/PE, Windows/Linux and other architectures are not validated here.
- Indirect targets remain unresolved. No new indirect-call fixture was introduced; real samples exercise their compiler-generated direct call relationships.
- The rapid-switch policy ignores changes while a switch is busy; it does not queue every selection. Unmapped/data addresses fall back with an explicit status message in Function View.
- Cross-engine selection remounts session-scoped views to prevent stale results; Dockview restores the saved layout. Performance on very large function catalogs has not been measured.
- npm's existing mirror configuration notices and occasional Chromium ResizeObserver notifications are separate from ESLint output.
- Full Ghidra, angr and comparison workspaces remain unimplemented and were not added in this round.

Changed files: RizinEngine adds engine-specific identity hooks; Radare2Engine implements actual field/plugin/xref normalization and demand-driven call graphs; shared call graph type and view preserve unresolved calls; App restores exact instructions and isolates workbench sessions; unit/integration/Electron tests and the requested release/installation/architecture documents are updated.

## Historical V0.3.0 report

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
