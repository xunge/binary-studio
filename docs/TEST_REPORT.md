# Binary Studio V0.3.3 Verification Report

Acceptance date: **2026-12-02**, Asia/Shanghai. Actual development/benchmark observations were made across December 1–2 on macOS ARM64, Apple M5, 10 logical CPUs and 16 GiB RAM. Counts below describe the current changes; earlier failed runs are not counted as passed.

## Environment and Worker architecture

- Existing independent Rizin **0.9.1** / rz-ghidra **0.9.0**, radare2 **6.2.6** / r2ghidra **6.2.6**, full Ghidra **12.2 PUBLIC** / OpenJDK **25.0.5.1** remain available.
- angr uses the actual isolated venv at `~/.binary-studio/engines/angr/bin/python`: **Python 3.12.16 arm64**, angr/CLE/archinfo/PyVEX **10.0.7**, Capstone **5.0.9**. This version embeds Claripy and AIL as `angr.claripy` and `angr.ailment`; missing standalone distributions are not installation failures. Optional Unicorn native support is unavailable here and unused by the static workflow.
- No analysis engine or Python/npm dependency was installed, downgraded or upgraded. Existing Clang/LLD-generated files are retained and never executed.
- One persistent fixed-script Python Worker owns each session's Project/CLE main object, CFGFast, Knowledge Base and bounded query/decompiler caches. Open and analyze are separate operations. Fast is the sole implemented angr analysis mode; Full is explicitly unsupported. No CFGEmulated, symbolic/path exploration, HTTP service, arbitrary Python script interface or target execution is enabled.
- Node validates JSONL envelopes/business data, limits frames/RSS/time, serializes requests and cleans owned process trees. Worker stdout/native fd1 pollution is redirected away from protocol output. Typed Preload/IPC ownership and Electron context isolation/sandbox/no Node integration remain enabled.

## Final command results

| Command                    | Exit |                         Passed | Failed | Skipped / details                                                |
| -------------------------- | ---: | -----------------------------: | -----: | ---------------------------------------------------------------- |
| `npm run typecheck`        |    0 |                Main + Renderer |      0 | —                                                                |
| `npm run lint`             |    0 |                              — |      0 | 0 ESLint errors and 0 warnings                                   |
| `npm test`                 |    0 |                        **132** |      0 | **0 skipped**                                                    |
| `npm run test:integration` |    0 |                         **75** |      0 | **0 skipped**, includes all previous 60 cases                    |
| `npm run test:worker`      |    0 |                         **15** |      0 | **0 skipped**, including a matrix with 21 actual format subcases |
| `npm run test:electron`    |    0 | Complete real desktop scenario |      0 | Original three-engine + new angr/four-engine workflows           |
| `npm run build`            |    0 |  Main/Preload/Renderer/Workers |      0 | Production build with version 0.3.3                              |

All previous 102 unit and 60 integration cases remain. Node protocol child fixtures and explicitly labelled unit data test failure mechanics; integration, Python format matrix and Electron results come from real installed engines and original binary files. The Python total is 15 tests, not 15 plus 21 inflated test counts: the 21-format matrix is a parameterized set inside that suite.

## Real format and architecture matrix

| Actual sample                       | Count | angr load/functions/listing/CFG/calls/C/VEX/AIL | Unique original-file mapping                        | Four-engine comparison                                                            |
| ----------------------------------- | ----: | ----------------------------------------------- | --------------------------------------------------- | --------------------------------------------------------------------------------- |
| x86-64 linked ELF                   |     1 | Verified nonempty real output                   | Verified                                            | Verified 3 functions per engine; common entry offset `0x1a0`                      |
| AArch64 linked ELF                  |     1 | Verified nonempty real output                   | Verified                                            | Verified 3 functions per engine; common offset `0x178`                            |
| x86-64 PE32+                        |     1 | Verified nonempty real output                   | Verified                                            | Verified 3 functions per engine; common offset `0x400`                            |
| x86-64 Mach-O O0–O3 normal/stripped |     8 | All verified by Python matrix                   | Verified                                            | O0 four-engine case verified, 5 functions per engine; common offset `0x4c0`       |
| ARM64 Mach-O O0–O3 normal/stripped  |     8 | All verified by Python matrix                   | Verified                                            | O0 four-engine case verified, 5 functions per engine; common offset `0x4b0`       |
| x86-64/AArch64 ELF ET_REL objects   |     2 | Actual core results verified                    | **Unsupported** for reliable unique offset identity | Actual recovered functions/C retained, mapping field Unsupported; no forced match |

There are **21 actual format samples**. Mach-O inputs were not replaced with ELF or Blob. The runtime environment self-test deliberately verifies a portable controlled AMD64 ELF; the broader table is evidence about this installed version, not a promise that all versions/architectures work. A separate controlled actual ARM Thumb decoder/CFG checks original mode addresses and loader byte addresses. Complete ARM32 ELF/PE/Mach-O support is not claimed.

The five four-engine integration cases assert a genuinely common unique file-backed entry, source SHA equality, nonempty real instructions/CFG/C, native VEX and AIL, representation Not Comparable status, session reuse without repeated analysis and parsed JSON/JSONL/CSV contents. Original optimization/strip/Unicode/plugin-disabled/queue/timeout tests remain exercised.

## Correctness, paging and failure regressions

- Settings version-3 migration preserves prior paths, enablement, timeouts, analysis options and default engine; unsafe options, invalid paths/budgets and unknown engine IDs are rejected.
- JSONL tests exercise split/coalesced/empty frames, stdout pollution, mismatched request/session/schema, oversized data, serial queueing, timeouts, abnormal exits and actual PID cleanup. Native and Python dependency stdout contamination is deliberately injected and proven isolated from protocol frames.
- Real default-mode regression first reproduced an unsupported Full request from `ensureAnalyzed(id)`; default selection now follows each engine's actual descriptor and angr repeats reuse revision 1.
- A real killed Worker initially left a reusable manager session. The regression now checks failed state, refusal to reuse a completed invalid revision, a fresh session on reopen, successful new analysis and old PID ESRCH. Protocol/RSS failure invalidates synchronously through the same liveness mechanism.
- Real ET_REL analysis initially lost its three recovered functions when segment mapping returned Unsupported. The comparison now retains core functions/C, empty unavailable mappings with explicit field status and Unsupported matching classification. Strings/symbols/mappings are independently optional; unknown counts are null rather than fabricated zeroes.
- VEX/AIL pages bind authenticated cursors to session/revision/function/language/stage. Tests inspect real IMark mappings, AIL statements/expressions, continuation and stale-cursor rejection. Only actual codegen positions/instruction tags create Unicode-to-UTF-16 annotations.
- The giant-AIL regression reproduced a single statement exceeding the valid 64 KiB frame even at page size 1. Exact envelope/UTF-8 accounting now budgets the first statement, structured details, duplicated raw text, warnings and continuation. A real AIL expression tree and Unicode node verify bounded nonempty output, explicit truncation/Partial warnings and cursor progress. Original backend objects are preserved.
- Thumb function/instruction/block addresses retain mode identity and separate validated byte addresses. Matching/CFG/Hex/switch tests use explicit byte mappings, never an unconditional mask on arbitrary odd data addresses.
- Different IR languages, versions or stages are Not Comparable, not a semantic disagreement score. Raw compatible IR, C, CFG and instruction differences remain descriptive and preserve unknown/failed/missing fields.
- CSV now includes session/revision/configuration/completeness/dependency/field-status/IR-stage columns. Unit and actual exports verify quoted structured cells, 64-bit strings and formula-prefix escaping.

## Actual Electron GUI and exports

The harness launches the real production Electron application with its existing security settings, drives actual controls and invokes the real Main/Preload/backend interfaces. It supplies only OS picker paths/destinations and retains the existing one-shot getFunctions failure injection; no engine results are mocked.

The original ARM64 Mach-O flow still validates Overview, Memory Map, Hex/Data Inspector, functions/listing, bookmarks/rename/comments, call graph, actual pseudocode reference clicks, Rizin/radare2/Ghidra switching, exact instruction restoration, session reuse, failure rollback, explicit unmappable fallback, three-engine C/Diff/CFG/IR/JSONL, return context and process cleanup.

The new linked x86-64 ELF flow opens Settings, detects/enables angr and saves a plain cloneable configuration. It switches Rizin → angr, displays real functions/assembly/CFG/C, VEX raw/structured and actual Clinic AIL, switches back and confirms the same angr session and a single CFGFast revision. Four-engine Compare uses real uniquely matched functions, four native C results, Ghidra/angr Monaco Diff and tabs, CFG and paged VEX/AIL.

Main save dialogs produce actual **JSON, JSONL and CSV** files. Tests parse them and validate source SHA, engine/session/revision, status and real assembly/CFG/C/IR. Close Compare, file and window checks verify all observed Python/Rizin/radare2/JVM/native-decompiler PIDs exit. Finder-style x86-64 drag/drop remains tested.

Development caught a real Settings Vue Proxy cloning failure, corrected by plain IPC serialization. Test synchronization was also corrected for footer scoping and separate checkbox event/render turns. One final-run single-`ps` PID-count observation failed; independent native-session probes and subsequent full GUI runs did not reproduce a dead source session. The gate now requires two consecutive exact process-count observations, performs no reopen/retry in between, and keeps failure diagnostics. The original process-count assertion and PID exit checks are preserved; failed attempts are not included as successful acceptance.

## Actual performance observations

The retained [performance report](ENGINE_PERFORMANCE.md) and raw [serial](benchmarks/2026-12-01-angr-xgettext-serial.json)/[concurrent](benchmarks/2026-12-01-angr-xgettext-concurrent.json) JSON describe the same **13,751,632-byte ARM64 Mach-O xgettext**, SHA256 `bfe6070f6e6800544427ffb20be074f5e157b23ac517e752e07d669e2056a2fb`. Both runs select the same unique file entry offsets `0x3568`/`0x74a70` in every engine, with no substitutes.

| Scheduling    | Total four-engine wall time | angr CFGFast | angr first/second query batch | angr repeat first | angr sampled peak RSS |
| ------------- | --------------------------: | -----------: | ----------------------------- | ----------------: | --------------------: |
| Serial        |                    91.606 s |      9.841 s | 2568.240 / 55.712 ms          |         11.925 ms |     535,904,256 bytes |
| Concurrency 2 |                    75.052 s |     15.635 s | 4390.566 / 82.937 ms          |         23.716 ms |     420,003,840 bytes |

Each engine has two distinct-function samples per run; medians are reported, P95 is withheld at n=2. These are one serial/concurrent observation, not repeated independent trials or UI latency. Native startup/load/decompile/page timings are nested, not additional costs to sum. Every selected function returned real C/listing/CFG; Rizin IL remains Unsupported. angr pages are bounded first-page VEX/AIL, not whole-function IR throughput. All eight benchmark engine runs reported successful cleanup and no sampled PID survived.

Matching entries do not imply matching function bodies: at `0x74a70`, Rizin/angr return 30 disassembly rows while radare2/Ghidra return 4059. angr identifies 5811 functions versus 1344/1195/1196 for Rizin/radare2/Ghidra. No count/latency is described as accuracy or correctness. Real CLE/Ghidra/angr diagnostics remain in evidence and provenance is partial.

## Known limits and unverified work

- angr currently implements **Fast CFGFast only**. Native defaults/configurations and recovered boundaries differ across engines. No Ground Truth, semantic-equivalence or accuracy ranking is provided.
- Rizin IL, angr Full, raw unoptimized/final region AIL variants, LLVM IR/SIR, symbolic exploration, dynamic debugger, AI/database/plugin systems and a PyGhidra resident service are not implemented.
- ET_REL unique file mapping, arbitrary fat-binary slice selection, unresolved/ambiguous/extern/overlay matching and manual disambiguation remain unsupported where no reliable identity exists. Existing real core results survive optional mapping failures.
- Strings/xrefs and other recovery are partial; absence is not proof of no data. CFG/IR expose actual provider recovery, without fabricating unknown targets or semantic correspondence.
- Single very large IR statements/details can be explicitly truncated to stay within response/structure budgets. The backend preserves originals, but no separate unlimited-detail download is implemented. The viewer exports its bounded retained subset, not unseen continuations.
- Native Ghidra uncached queries still launch Headless and can take seconds. Export cancellation is checked between requests; an in-flight shared provider operation follows its deadline/lease lifecycle.
- Complete ARM32 format workflows are unverified beyond controlled Thumb decoder/normalization. Windows/Linux desktop, signed installers/DMG, manual packaged-app operation, universal/fat binary comparison and repeated performance/UI-latency distributions are not verified.
- Earlier linear/global-search UI and Overview Worker Thread projects remain outside this release; functioning existing providers are retained.

## Changed files

- `CHANGELOG.md`
- `README.md`
- `THIRD_PARTY_NOTICES.md`
- `docs/ANGR_ENGINE.md`
- `docs/ANGR_WORKER_PROTOCOL.md`
- `docs/COMPARISON_DATA_FORMAT.md`
- `docs/DEVELOPMENT.md`
- `docs/ENGINE_COMPARISON.md`
- `docs/ENGINE_INSTALLATION.md`
- `docs/ENGINE_PERFORMANCE.md`
- `docs/IR_VIEWER.md`
- `docs/MULTI_ENGINE_ARCHITECTURE.md`
- `docs/TEST_REPORT.md`
- `docs/benchmarks/2026-12-01-angr-xgettext-concurrent.json`
- `docs/benchmarks/2026-12-01-angr-xgettext-serial.json`
- `docs/superpowers/plans/2026-12-01-angr-engine.md`
- `package-lock.json`
- `package.json`
- `resources/engines/angr/.gitignore`
- `resources/engines/angr/README.md`
- `resources/engines/angr/analysis.py`
- `resources/engines/angr/decompiler.py`
- `resources/engines/angr/detection.py`
- `resources/engines/angr/fixture.py`
- `resources/engines/angr/ir.py`
- `resources/engines/angr/loader.py`
- `resources/engines/angr/protocol.py`
- `resources/engines/angr/requirements.txt`
- `resources/engines/angr/worker.py`
- `scripts/benchmark-large.mts`
- `scripts/check-angr-window.mts`
- `scripts/check-comparison-window.mts`
- `scripts/check-open-window.mts`
- `scripts/test-angr-worker.mts`
- `src/main/analysis/ComparisonExport.ts`
- `src/main/analysis/MultiEngineAnalysis.ts`
- `src/main/engines/angr/AngrAdapter.ts`
- `src/main/engines/angr/AngrDetector.ts`
- `src/main/engines/angr/AngrEngine.ts`
- `src/main/engines/angr/AngrProcess.ts`
- `src/main/engines/angr/AngrProtocol.ts`
- `src/main/engines/angr/AngrSession.ts`
- `src/main/engines/core/BinaryAnalysisEngine.ts`
- `src/main/engines/core/EngineManager.ts`
- `src/main/engines/core/EngineRegistry.ts`
- `src/main/index.ts`
- `src/main/ipc/validation.ts`
- `src/preload/index.ts`
- `src/renderer/src/App.vue`
- `src/renderer/src/components/EngineSettings.vue`
- `src/renderer/src/components/Workbench.vue`
- `src/renderer/src/lib/commands.ts`
- `src/renderer/src/lib/ir-format.ts`
- `src/renderer/src/lib/prepare-engine-switch.ts`
- `src/renderer/src/views/IntermediateRepresentationView.vue`
- `src/renderer/src/views/compare/CFGComparisonView.vue`
- `src/renderer/src/views/compare/CompareWorkspace.vue`
- `src/renderer/src/views/compare/ComparisonOverview.vue`
- `src/renderer/src/views/compare/DecompileComparisonView.vue`
- `src/renderer/src/views/compare/DisassemblyComparisonView.vue`
- `src/renderer/src/views/compare/FunctionComparisonView.vue`
- `src/shared/comparison-api.ts`
- `src/shared/comparison-differences.ts`
- `src/shared/comparison-export.ts`
- `src/shared/comparison.ts`
- `src/shared/engines.ts`
- `src/shared/ir.ts`
- `src/shared/types/index.ts`
- `tests/integration/angr-engine.test.mjs`
- `tests/integration/four-engine.test.mjs`
- `tests/python/.gitignore`
- `tests/python/test_matrix.py`
- `tests/python/test_worker.py`
- `tests/unit/angr-adapter.test.ts`
- `tests/unit/angr-process.test.ts`
- `tests/unit/angr-protocol.test.ts`
- `tests/unit/angr-ui-ir.test.ts`
- `tests/unit/comparison-differences.test.ts`
- `tests/unit/comparison-export.test.ts`
- `tests/unit/comparison.test.ts`
- `tests/unit/engine-catalog.test.ts`
- `tests/unit/engine-switch.test.ts`
- `tests/unit/ghidra.test.ts`
- `tests/unit/multi-engine-tasks.test.ts`
- `docs/benchmarks/2026-12-01-angr-sample-matrix.json`

## macOS identity follow-up — 2026-12-02

This section records the subsequent application-name/icon fix. Analysis-engine implementations and saved-data models were not changed. See [MACOS_APP_IDENTITY.md](MACOS_APP_IDENTITY.md) for reproduction and the development/production acceptance matrix.

| Command/check                                                   | Exit | Result                                                                                                                                                                                                                  |
| --------------------------------------------------------------- | ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run typecheck`                                             | 0    | Main, preload, Renderer and new typed launch/identity scripts                                                                                                                                                           |
| `npm run lint`                                                  | 0    | 0 ESLint errors/warnings                                                                                                                                                                                                |
| `npm test`                                                      | 0    | 135 passed, 0 failed/skipped; includes 3 profile-identity regressions                                                                                                                                                   |
| `npm run test:integration`                                      | 0    | 76 passed, 0 failed/skipped; includes actual macOS copied-runtime verification                                                                                                                                          |
| Updated runtime test after review                               | 0    | Concurrent cold-cache preparation, signatures of both copies, reuse, corruption repair and original Electron plist immutability passed                                                                                  |
| `npm run test:worker`                                           | 0    | 15 passed; real Python format matrix retained                                                                                                                                                                           |
| `npm run test:electron`                                         | 0    | Existing complete real multi-engine GUI/IPC/export/navigation/PID cleanup flow passed                                                                                                                                   |
| `npm run test:identity`                                         | 0    | Real menu roles/labels, window/HTML title, exact Dock bitmap and explicit profile; updated helper additionally verified stored engine configuration through IPC, sessionData, devtools opening and About API invocation |
| `ELECTRON_ENTRY=scripts/check-app-identity.mts npm run dev:mac` | 0    | Actual branded isolated runtime; `isPackaged=false`, Vite HTTP renderer, settings retained, menu/icon/security assertions passed                                                                                        |
| `npm run build`                                                 | 0    | Production Main/preload/Renderer/Monaco workers built                                                                                                                                                                   |
| Local electron-builder `--mac --dir`                            | 0    | Original production config, signing discovery disabled for local unsigned acceptance                                                                                                                                    |
| Local electron-builder `--mac dmg --arm64 --prepackaged …`      | 0    | Final unsigned Binary Studio DMG generated and mounted; contained ICNS SHA256 matched build/icon.icns                                                                                                                   |
| Packaged-app and mounted-DMG drag/drop assertions               | 0    | Actual ARM64 sample; 5 functions, 16 selected-function instructions, printf C pseudocode, engine settings IPC readable                                                                                                  |

Additional actual observations:

- NSWorkspace/NSRunningApplication reported localizedName **Binary Studio** for the isolated development Bundle, unpacked production Bundle and app launched directly from the final mounted DMG. Production Bundle ID remained `com.binarystudio.app`; the independent development ID is `com.binarystudio.app.dev`.
- Both Bundle names, developer-tools category and `CFBundleIconFile=icon.icns` were read from actual production Info.plist. The mounted DMG ICNS SHA256 was `a0a56eae1a8df32d2030ac9e4d2c7e9e4fe15b1e50d93b4a7612b5f9309d1a0b`.
- A temporary welcome-heading source edit reached the live development Renderer through Vite HMR without losing a page-level nonce; source was restored. The dev executable basename remains Electron intentionally, preserving Electron's development detection. Naming that executable Binary Studio initially made `isPackaged=true`; this failed approach was corrected and the helper now asserts false.
- Review found a cache publication race. Immutable per-preparation runtime directories and atomic relative-pointer replacement fixed it; concurrent preparation is now included in the targeted real runtime regression. Existing bundles are never deleted during publication or repair.
- The observed production Rizin PIDs exited after closing their real BrowserWindows. Existing full Electron tests additionally asserted all engine/JVM/native-decompiler/angr process cleanup.
- Actual production acceptance used **unsigned, non-notarized local artifacts**. An earlier experimental ad-hoc + Hardened Runtime package built successfully but failed to launch with dyld library validation (exit 134, different/no Team IDs). It was replaced by the original unsigned-policy app/DMG, which launched and analyzed successfully. No production entitlement, Hardened Runtime setting or renderer security flag was weakened. Developer ID signing/notarization is not verified.
- The native accessibility path failed with `osascript` assistive-access error -1719 and the desktop inspection tool timed out. Native menu rendering/clicks, About panel text, Dock appearance and Finder UI appearance are **not visually verified**. Menu roles/labels, real OS app name, icon payload/resources, window title and renderer analysis were checked programmatically. No claim of full native visual acceptance is made.
- npm emits pre-existing mirror-configuration deprecation messages. Electron 44 also emitted a non-fatal Helper Resources sandbox-extension diagnostic for a development copy; the Renderer loaded, real analysis worked and its sandbox/contextIsolation/nodeIntegration assertions remained correct. These diagnostics were not silenced by disabling security.

Changed files: `src/main/index.ts`, new `src/main/app-identity.ts`, `src/renderer/index.html`, `package.json`, `electron-builder.yml`, `tsconfig.node.json`, new `scripts/dev.mts`, `scripts/macos-runtime.mts`, `scripts/check-app-identity.mts`, `tests/unit/app-identity.test.ts`, `tests/integration/macos-runtime.test.ts`, brand assets `resources/icon.png` and `build/icon.{png,icns,ico}`, README, CHANGELOG, DEVELOPMENT, this report and the macOS identity/implementation notes. Root `logo.png` is the user-supplied unchanged source asset.
