# Binary Studio V0.3.2 Verification Report

Date: 2026-12-01 · macOS ARM64, Apple M5, 10 logical CPUs, 16 GiB RAM. This report concerns the final working tree, not only the previous release's tests.

## Environment and samples

Rizin **0.9.1** / rz-ghidra **0.9.0**, radare2 **6.2.6** / r2ghidra **6.2.6**, full Ghidra **12.2 PUBLIC** and OpenJDK **25.0.5.1** are available and exercised independently. This round did not install/upgrade an analysis engine. Actual `ld.lld` and `lld-link` **23.1.6** are now available. The cross-sample generator returned exit **0** and `file` independently confirmed linked x86-64/AArch64 ELF64 ET_EXEC and x86-64 PE32+ console executable. The two ET_REL objects and all 16 Mach-O O0–O3/strip variants are retained. Targets are never executed.

## Final verification commands

| Command | Exit | Passed | Failed | Skipped / detail |
| --- | ---: | ---: | ---: | --- |
| `npm run typecheck` | 0 | — | 0 | Main and Renderer pass |
| `npm run lint` | 0 | — | 0 | 0 ESLint errors, 0 warnings |
| `npm test` | 0 | **102** | 0 | **0 skipped** |
| `npm run test:integration` | 0 | **60** | 0 | **0 skipped** |
| `npm run test:electron` | 0 | Complete scenario | 0 | Real desktop scenario, not Node subtest count |
| `npm run build` | 0 | — | 0 | Main/Preload/Renderer/Workers pass |

All previous 61 unit and 52 integration cases remain, including the formerly skipped PE case, which now executes. Added 41 unit and eight real comparison integration tests. Existing npm mirror configuration notices are npm notices, not suppressed ESLint diagnostics.

During development, a real PE mapping failure exposed empty Rizin/radare2 `iSSj`; the fix uses actual `iSj` file-backed sections. Electron exposed a non-cloneable reactive engine-selection array; the IPC payload is now plain. Review exposed import-time cancellation, early-selected late-engine data and closed-job polling races; all were corrected. The return-to-workbench GUI assertion was synchronized with virtual-list geometry restoration; it still requires the identical complete engine/function/address snapshot. A differences-only regression first failed with zero records and now preserves both exact-entry but different/failed outputs. Final checking also caught an accidental Ghidra-detection edit and an unused template helper; both were fixed and their failed/skipped runs were discarded, not reported as successful acceptance.

## Real comparison matrix

| Same original binary in all three engines | Function counts Rizin/radare2/Ghidra | Unique-entry intersection / union | JSONL records |
| --- | --- | --- | ---: |
| ARM64 Mach-O O0 | 5 / 5 / 5 | 5 / 5 | 15 |
| x86-64 Mach-O O0 | 5 / 5 / 5 | 5 / 5 | 15 |
| x86-64 linked ELF | 3 / 3 / 3 | 3 / 3 | 9 |
| AArch64 linked ELF | 3 / 3 / 3 | 3 / 3 | 9 |
| x86-64 PE | 3 / 3 / 3 | 3 / 3 | 9 |

These fixture counts describe consistency, not accuracy. Tests select actual matching file-offset entries, compare nonempty real listing bytes and CFG ranges/edges, retrieve actual C from all three supported decompilers, validate native UTF-16/token mappings and radare2 ESIL/Ghidra P-code, and parse source SHA/session/revision/status/data from every JSONL record. Rizin IR requests must fail explicitly as unsupported; no invented IR passes the tests. Original real Unicode/UTF-8, queue, stderr, timeout/exit and plugin-disabled tests remain.

Real lifecycle tests isolate an intentionally invalid engine executable, verify unaffected peers and retry, preserve workbench leases, check session reuse without duplicate analysis, reject a foreign owner, cancel queued/active jobs, remove owned Ghidra projects and verify actual child PIDs reach ESRCH. Two additional tests cancel/close **during import**, after checking a live child PID while the task still says loading and has not returned a session ID. Cleanup completed in approximately 1 ms in the focused run; the assertions permit eight seconds. Export tests also verify actual cancellation and invalid destination failure, without treating skipped fields as success.

## Unit coverage

New units cover fixed binary identity and same-size modification; real-header ET_REL/ET_EXEC distinction; matching across bases/aliases, architecture/endian/slice/space isolation, overlaps/zero-fill/non-contiguous ranges; instruction boundaries/missing/byte/text differences; CFG splits/merges/edges/unresolved data; task concurrency (including two simultaneous jobs), independent cancellation/failure/retry/coalescing and cached export observations; failure-aware differences export; atomic switch staging, failures and asynchronous preparation; late-ready selected-row reconciliation, stable polling references and bounded renderer observations; IR formatting, widths/spaces, ESIL retention, missing High retention and search; JSONL and CSV safety.

Synthetic data is limited to explicitly labelled unit fixtures. Real engine integrations and Electron do not substitute mock analysis results.

## Electron GUI acceptance

The existing Electron/debugger harness launches the real production app with `contextIsolation=true`, `nodeIntegration=false`, `sandbox=true`. It drives actual DOM/UI actions and typed Main/Preload IPC. OS file/save pickers are supplied paths by the harness; analysis output remains from real installed backends. No Playwright dependency or mock engine was introduced.

The scenario opens the real ARM64 fixture; verifies existing Overview, Memory Map, Hex/Data Inspector, functions, assembly, annotations/bookmarks/call graph and real source-token navigation; switches through Rizin/radare2/Ghidra and back using the same original file and retained sessions; verifies one analysis per retained session, queued latest switching and explicit unmappable fallback. A one-shot Main getFunctions exception verifies failed switch preparation preserves the old engine, selected function and instruction.

Compare acceptance enters the actual workspace, selects all three engines and Analyze All, verifies ready tasks/reused original sessions, selects `print_result` by real matching evidence, opens aligned assembly, three actual C results, Monaco Text Diff and tabs, three actual CFGs, ESIL/Instruction/High P-code and explicit Rizin Unsupported. JSONL is saved via the Main picker and parsed as 15 records with original session IDs, analysis revision 1, exact original SHA and actual queried data; unqueried functions remain not-fetched. Returning to the ordinary workbench preserves its context. Closing the file verifies all observed Rizin/radare2/JVM/native-decompiler PIDs exit. x86-64 drag/drop and window-close regressions remain exercised.

## Actual large-file observation

The independent benchmark used **13,751,632-byte ARM64 Mach-O xgettext**, not a small generated fixture. Full analysis: Rizin **5.827 s**, radare2 **5.843 s**, Ghidra **40.482 s**; observed function counts **1344 / 1195 / 1196**. Ghidra's two distinct uncached function bundles took **5.158 / 5.228 s**; repeated in-process batch **0.191 ms** with actual cache counter increase. Sampled peak engine RSS: **241,467,392 / 116,342,784 / 1,478,901,760 bytes**. Concurrent benchmark wall time was **64.431 s** with concurrency two.

These are scoped observations under concurrent load, not matched-function correctness comparisons or UI latency. JVM/native/export timings are nested. Rizin IR is unsupported and Ghidra logged VarnodeContext warnings; provenance remains partial. An earlier 64.8 MB Node executable run with only 15-second budgets timed out and is explicitly not a successful latency measurement. See [ENGINE_PERFORMANCE.md](ENGINE_PERFORMANCE.md) and the retained [raw JSON](benchmarks/2026-12-01-xgettext.json).

## Limits and unverified items

- No Ground Truth or semantic-equivalence accuracy claims; assembly syntax/register/symbol naming and raw C formatting may account for differences.
- Cross-engine matching of ET_REL, external/unbacked/overlay addresses without unique bytes, arbitrary fat-binary slice selection and manual ambiguous-candidate disambiguation are unsupported.
- Rizin IL, LLVM IR, angr/VEX/AIL/SIR, PyGhidra resident service, database, dynamic debugging, AI and plugin systems are not implemented.
- Full linear-disassembly/global-search UI and Overview Worker Thread tasks from earlier rounds remain outside this release; existing backend providers remain.
- Ghidra uncached navigation still launches Headless and can take seconds. Query results are bounded by function bundles/record caps; arbitrary giant single-function IR does not have backend continuation pagination. UI rows are virtualized, and export is streamed/cancellable.
- Compare full export can query all recognized functions only on explicit request. Cancellation is checked between function queries; an in-flight shared backend command uses its normal timeout/lease lifecycle. Known-results observations may be evicted and then are not-fetched.
- ESIL/P-code operations do not share an artificial common IR. Different engines can identify different valid function ranges. Some Ghidra debug/analysis diagnostics are preserved as warnings.
- macOS desktop only was tested. Signed installers, DMG, packaged-app manual acceptance, Windows/Linux GUI, UI latency/RSS distributions and universal/fat binary comparison were not verified.

## Changed files

- `CHANGELOG.md`
- `README.md`
- `docs/COMPARISON_DATA_FORMAT.md`
- `docs/DEVELOPMENT.md`
- `docs/ENGINE_COMPARISON.md`
- `docs/ENGINE_PERFORMANCE.md`
- `docs/IR_VIEWER.md`
- `docs/MULTI_ENGINE_ARCHITECTURE.md`
- `docs/TEST_REPORT.md`
- `docs/benchmarks/2026-12-01-xgettext.json`
- `package-lock.json`
- `package.json`
- `scripts/benchmark-large.mts`
- `scripts/check-comparison-window.mts`
- `scripts/check-open-window.mts`
- `scripts/generate-cross-samples.sh`
- `src/main/analysis/BinaryIdentity.ts`
- `src/main/analysis/ComparisonExport.ts`
- `src/main/analysis/MultiEngineAnalysis.ts`
- `src/main/engines/RizinEngine.ts`
- `src/main/engines/core/BinaryAnalysisEngine.ts`
- `src/main/engines/core/EngineManager.ts`
- `src/main/engines/ghidra/GhidraEngine.ts`
- `src/main/index.ts`
- `src/main/ipc/validation.ts`
- `src/preload/index.ts`
- `src/renderer/src/App.vue`
- `src/renderer/src/components/MonacoDiffEditor.vue`
- `src/renderer/src/components/MonacoEditor.vue`
- `src/renderer/src/components/Workbench.vue`
- `src/renderer/src/lib/commands.ts`
- `src/renderer/src/lib/ir-format.ts`
- `src/renderer/src/lib/prepare-engine-switch.ts`
- `src/renderer/src/stores/comparison.ts`
- `src/renderer/src/views/IntermediateRepresentationView.vue`
- `src/renderer/src/views/compare/CFGComparisonView.vue`
- `src/renderer/src/views/compare/CompareWorkspace.vue`
- `src/renderer/src/views/compare/ComparisonOverview.vue`
- `src/renderer/src/views/compare/DecompileComparisonView.vue`
- `src/renderer/src/views/compare/DisassemblyComparisonView.vue`
- `src/renderer/src/views/compare/FunctionComparisonView.vue`
- `src/renderer/src/views/compare/types.ts`
- `src/shared/comparison-api.ts`
- `src/shared/comparison-export.ts`
- `src/shared/comparison.ts`
- `src/shared/engines.ts`
- `src/shared/types/index.ts`
- `tests/integration/comparison.test.mjs`
- `tests/unit/binary-identity.test.ts`
- `tests/unit/comparison-export.test.ts`
- `tests/unit/comparison-state.test.ts`
- `tests/unit/comparison.test.ts`
- `tests/unit/engine-switch.test.ts`
- `tests/unit/ir-format.test.ts`
- `tests/unit/multi-engine-tasks.test.ts`
