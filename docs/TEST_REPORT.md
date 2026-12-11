# Binary Studio V0.4.0 verification — 2026-12-11

Current source was extended in place. Version **0.4.0**; no engines/dependencies were reinstalled or upgraded, no input binary was executed, and no commit, push or Release was published. Full prior functionality and tests were retained. Acceptance host: macOS ARM64/Apple M5, Electron 44.11.6, Electron Node 24.22.3, host Node 24.11.1 and SQLite 3.54.1/FTS5. Real engine evidence includes Rizin 0.9.1, radare2 6.2.6, Ghidra 12.2 and angr 10.0.7. These are installed-runtime observations, not package-range assumptions.

## Commands and actual outcomes

All commands below were actually executed. Corrected full reruns supersede earlier unsuccessful attempts; failures were not converted to skips. [Machine-readable check inventory](benchmarks/2026-12-11-v040-checks.json) retains command/log locations. Native integration results also explicitly cover 112 tests, zero failures and zero skips.

| Command | Exit | Evidence / scope |
| --- | ---: | --- |
| `npm run typecheck` | 0 | Passed |
| `npm run lint -- --max-warnings=0` | 0 | Passed |
| `npm test` | 0 | 323 passed; 0 skipped |
| `npm run test:integration` | 0 | 112 passed; 0 skipped |
| `npm run test:worker` | 0 | 15 angr + 9 PyGhidra Python tests |
| `npm run test:electron` | 0 | Passed |
| `npm run test:identity` | 0 | Passed |
| `npm run test:project:sqlite` | 0 | Passed |
| `npm run test:project:electron` | 0 | Passed |
| `npm run test:project:index` | 0 | 21 passed |
| `npm run test:project:archive` | 0 | 11 passed |
| `npm run test:project:crash` | 0 | 11 passed |
| `npm run test:project:crash:electron` | 0 | 11 passed in actual Electron children |
| `npm run test:project:disk-full` | 0 | 1 passed; actual bounded HFS+ ENOSPC |
| `npm run test:project:tools` | 0 | Passed |
| `npm run test:workspace` | 0 | 37 passed |
| `npm run test:workspace:sqlite` | 0 | Passed |
| `npm run test:workspace:components` | 0 | Passed |
| `npm run test:workspace:electron` | 0 | Separate writer/reader processes, three files and four-engine Compare |
| `npm run test:workspace:tools` | 0 | Six real shared-library files, search, note, candidate navigation, Compare PID close and readonly dependencies |
| `npm run benchmark:workspace` | 0 | Passed |
| `npm run build` | 0 | Passed |

## Implemented and verified

- Transactional schema2 multi-file authority, V1 saved/recovery separation, consistent backup before migration, rollback, readonly/idempotent reopen, Save As, actual WAL/SIGKILL recovery and integrity/foreign-key checks. Existing legacy schema1 GUI still writes/reads seven genuine saved engine runs with 51 offline query checks in a second process.
- Metadata-only multi-file picker/drop, SHA+size deduplication/aliases, explicit Binary IDs, scoped changed/missing verification, exact-SHA relocation and removal tokens. Tests retain independent annotations at equal virtual addresses and address spaces.
- Project Explorer and pinned/MRU/close/others/all/reopen tabs, one active Workbench, per-file navigation/layout/Hex/Monaco/IR/search/Compare state. Real x64 and AArch64 ELF files sharing a filename plus ARM64 Mach-O are imported without analysis, then two independent Rizin sessions display their actual code. Four actual engines Compare one file; selected matches and cached aligned assembly survive file switches/restart. Explicit radare2 historical-run selection now restores the correct engine identity without forcing detection.
- Actual PID checks verify same-engine isolation, pending-open cancellation, close/retry, shared Compare leases and session pressure cleanup. The workspace-tools GUI verifies that closing an inactive tab retains Compare, closing its source tab releases two actual processes, and readonly projects inspect/resolve saved dependency evidence.
- Saved-index and explicit live-session project search retain binary/run/engine/address-space/source/completeness. Scopes apply before the200-result limit. Jobs have cancellation, bounded concurrency/pages and stale index/revision rejection. Existing cached pseudocode only; no automatic project-wide decompilation.
- Five genuine ELF/PE/Mach-O parser/resolver cases cover SONAME, RPATH/RUNPATH, ELF symbol versions, PE ordinal/forwarders, Mach-O chained imports/export trie, architecture mismatch and ambiguity. A separate six-binary Electron scenario renders three actual dependency edges, resolves/clicks a unique export candidate, searches saved/live data, edits an independent project note and verifies no engine startup until explicit analysis.
- Equal-VA real ELF integration uses a clearly labeled inert-tail identity variant. Both native analyses retain the same code addresses with different Binary IDs/results/processes; closing one leaves the other usable. This is not fabricated analysis data.
- Selected/multiple original archive export, missing-file warnings, strict changed-byte failure, manifest SHA verification, distinct restored paths and canonical schema2/container-v1 roundtrips. Selected reactive arrays are converted to cloneable IPC values.

## Packaging

The unpacked ARM64 app and readonly-mounted DMG are checked with `test:workspace:packaged`: actual sandboxed Preload/IPC, SQLite Worker, three restored tabs, five genuine runs, 67 visible cached instruction rows, two annotations, saved project search, two selected embedded originals, SHA-verified import and normal exit with zero observed engine startup. Main, Preload, Renderer entry and external database Worker hashes must match the tested build. Native picker choices are supplied through a test-launch Main inspector; there is no production test switch or arbitrary filesystem/SQL/process API. Manual dialog/Finder/Dock clicks are not claimed.

Artifact: `dist/v040-release/Binary Studio-0.4.0-arm64.dmg`, **170,244,204 bytes**, SHA256 `e60c36a2a539d73b0dc516964533761a9f9d928d0a1d718b38e691c740c02d20`. Info.plist reports Binary Studio/0.4.0, unchanged `com.binarystudio.app`, developer-tools category and `icon.icns`. The final readonly-mounted bundle passed and its volume was detached.

Final artifact identity and mounted acceptance are recorded in [packaged evidence](benchmarks/2026-12-11-v040-packaged.json). Build is unsigned and not notarized. DMG volumes are detached after testing. The final packaging check is rerun after the last Renderer/IPC corrections; historical earlier package successes are not used as evidence for a changed bundle.

## Performance evidence

[Service measurements](benchmarks/2026-12-11-v040-workspace.json) exercise1/4/8/32 unique records and an actual xgettext-with-three-file project. Each contains one real analyzed/cached binary; five near-capacity files are explicitly labeled inert-tail variants. Archive manifests additionally assert that every selected original is embedded. [Actual Electron RSS/tab observation](benchmarks/2026-12-11-v040-workspace-gui.json) reports Main/Renderer/two-native-process RSS separately. SQLite Worker thread RSS cannot be separated from Main RSS and remains null. One warm observation, influenced by other acceptance jobs, is not a percentile, cold-cache result or32-file full-analysis benchmark. See [method and measured scope](WORKSPACE_PERFORMANCE.md).

## Actual regressions found and fixed

The acceptance work exposed duplicate Monaco `defineExpose`, strip-only TypeScript constructor syntax, stale/incomplete presentation reuse, automatic first-function selection overwriting a user's early selection, close-versus-navigation staging, missing cached Compare restoration, wrong historical engine identity, absent offline engine selector metadata, Compare leases surviving tab closure, readonly dependency checks using a write guard, ambiguous first-binary user records, legacy panel late-arriving binary selection, and reactive archive arrays crossing IPC. Controlled computation fixtures were corrected to state their ELF executable format; missing cache results remain explicit **Not Cached**, never fake successful responses. Early harness failures (probe timing, selecting an unanalyzed tab as if it had assembly, wrong import-button label and profile cleanup before child exit) were corrected and the real scenarios rerun.

## Known limits / not verified

Windows/Linux and macOS x64 workflows remain configured but were not executed here. No CI runtime success, Developer ID signing, notarization, physical power-loss simulation or exhaustive hostile-file fuzzing is claimed. Public saved observations restore offline; native projects/sessions remain **Reanalysis Required**. Dependency edges are static candidates, not runtime loader bindings. A never-observed CFG/decompiler/IR/Xref can correctly report **Not Cached**. Existing ResizeObserver notifications can still appear in some Dockview/Monaco layouts. Engine semantic editing, Binary Diff, type systems, DFG/PDG, AI and dynamic debugging remain outside this release.

## Changed files

The current change includes the following actual paths (generated distribution files are ignored):

- `CHANGELOG.md`
- `README.md`
- `docs/BINARY_DEPENDENCIES.md`
- `docs/DEVELOPMENT.md`
- `docs/MULTI_BINARY_WORKSPACE.md`
- `docs/MULTI_ENGINE_ARCHITECTURE.md`
- `docs/PROJECT_ARCHIVE.md`
- `docs/PROJECT_DATABASE.md`
- `docs/PROJECT_SCHEMA.md`
- `docs/TEST_REPORT.md`
- `docs/WORKSPACE_PERFORMANCE.md`
- `docs/benchmarks/2026-12-11-v040-checks.json`
- `docs/benchmarks/2026-12-11-v040-packaged.json`
- `docs/benchmarks/2026-12-11-v040-workspace-gui.json`
- `docs/benchmarks/2026-12-11-v040-workspace.json`
- `docs/superpowers/plans/2026-12-10-v040-workspace.md`
- `package-lock.json`
- `package.json`
- `resources/project/database.worker.mjs`
- `scripts/benchmark-workspace.mts`
- `scripts/check-packaged-workspace.mts`
- `scripts/check-workspace-components.mts`
- `scripts/check-workspace-sqlite.mts`
- `scripts/check-workspace-tools.mts`
- `scripts/check-workspace-window.mts`
- `scripts/generate-dependency-samples.sh`
- `src/main/analysis/MultiEngineAnalysis.ts`
- `src/main/dependencies/BinaryDependencyProvider.ts`
- `src/main/dependencies/BinaryReader.ts`
- `src/main/dependencies/DependencyResolver.ts`
- `src/main/dependencies/elf.ts`
- `src/main/dependencies/macho.ts`
- `src/main/dependencies/pe.ts`
- `src/main/dependencies/project-dependencies-ipc.ts`
- `src/main/index.ts`
- `src/main/project/BinaryMetadata.ts`
- `src/main/project/ProjectDatabase.ts`
- `src/main/project/ProjectManager.ts`
- `src/main/project/ProjectSearch.ts`
- `src/main/project/archive/ProjectArchive.ts`
- `src/main/project/archive/container.ts`
- `src/main/project/project-ipc.ts`
- `src/main/project/project-search-ipc.ts`
- `src/main/project/project-tools-ipc.ts`
- `src/main/project/workspace-project-ipc.ts`
- `src/main/workspace/WorkspaceLiveSearch.ts`
- `src/main/workspace/WorkspaceSessionManager.ts`
- `src/main/workspace/workspace-ipc.ts`
- `src/preload/index.ts`
- `src/renderer/src/App.vue`
- `src/renderer/src/assets/workspace-menu.css`
- `src/renderer/src/components/BinaryTabs.vue`
- `src/renderer/src/components/MonacoEditor.vue`
- `src/renderer/src/components/ProjectExplorer.vue`
- `src/renderer/src/components/ProjectNotes.vue`
- `src/renderer/src/components/ProjectPanel.vue`
- `src/renderer/src/components/ProjectSettings.vue`
- `src/renderer/src/components/ProjectTools.vue`
- `src/renderer/src/components/Workbench.vue`
- `src/renderer/src/composables/useBinaryWorkspace.ts`
- `src/renderer/src/composables/useWorkspaceController.ts`
- `src/renderer/src/lib/binary-context.ts`
- `src/renderer/src/lib/comparison-snapshot.ts`
- `src/renderer/src/lib/project-api.ts`
- `src/renderer/src/lib/project-workspace.ts`
- `src/renderer/src/lib/workbench-state.ts`
- `src/renderer/src/lib/workspace-api.ts`
- `src/renderer/src/lib/workspace-menu.ts`
- `src/renderer/src/lib/workspace-tabs.ts`
- `src/renderer/src/views/DecompilerView.vue`
- `src/renderer/src/views/IntermediateRepresentationView.vue`
- `src/renderer/src/views/SearchView.vue`
- `src/renderer/src/views/compare/CompareWorkspace.vue`
- `src/shared/archive.ts`
- `src/shared/binary-info.ts`
- `src/shared/dependencies.ts`
- `src/shared/project-dependencies.ts`
- `src/shared/project-schema.ts`
- `src/shared/project-search.ts`
- `src/shared/project-tools.ts`
- `src/shared/project.ts`
- `src/shared/types/index.ts`
- `src/shared/workspace-api.ts`
- `src/shared/workspace-session.ts`
- `src/shared/workspace.ts`
- `tests/integration/workspace-live-search.test.ts`
- `tests/integration/workspace-sessions.test.ts`
- `tests/samples/dependencies/consumer.c`
- `tests/samples/dependencies/exports.def`
- `tests/samples/dependencies/exports.map`
- `tests/samples/dependencies/fixtures/consumer-rpath.elf`
- `tests/samples/dependencies/fixtures/consumer.dylib`
- `tests/samples/dependencies/fixtures/consumer.elf`
- `tests/samples/dependencies/fixtures/consumer.exe`
- `tests/samples/dependencies/fixtures/library-aarch64.elf`
- `tests/samples/dependencies/fixtures/library-x86_64.elf`
- `tests/samples/dependencies/fixtures/libstudio.dylib`
- `tests/samples/dependencies/fixtures/studio.dll`
- `tests/samples/dependencies/library.c`
- `tests/unit/project-workspace.test.ts`
- `tests/unit/workspace-cached-info.test.ts`
- `tests/unit/workspace-comparison.test.ts`
- `tests/unit/workspace-context.test.ts`
- `tests/unit/workspace-database.test.ts`
- `tests/unit/workspace-dependencies.test.ts`
- `tests/unit/workspace-project.test.ts`
- `tests/unit/workspace-search.test.ts`
- `tests/unit/workspace-sessions.test.ts`
- `tests/unit/workspace-view-state.test.ts`

---

# Binary Studio V0.3.6 Verification Report

Acceptance: **2026-12-09–10**, Asia/Shanghai. Existing V0.3.5 source was extended in place. Engines/dependencies were not reinstalled or upgraded; no target binary was executed. Version was promoted to **0.3.6** after the core tests passed. Earlier unsuccessful runs are not counted as passes.

## Environment and original gates

Actual host: macOS ARM64, Apple M5, 16 GiB RAM. Host Node 24.11.1; normal and packaged Electron **44.11.6**, embedded Node **24.22.3**, SQLite **3.54.1**, FTS5 available in Main and the database Worker. Existing Rizin 0.9.1/rz-ghidra 0.9.0, radare2/r2ghidra 6.2.6, Ghidra 12.2/JDK 25.0.5.1, angr 10.0.7/Python 3.12.16 remain independent.

| Command                            | Exit | Actual result                                                                          |
| ---------------------------------- | ---: | -------------------------------------------------------------------------------------- |
| `npm run typecheck`                |    0 | Main/Preload and Renderer passed; repeated in final production builds                  |
| `npm run lint -- --max-warnings=0` |    0 | **0 errors, 0 warnings**                                                               |
| `npm test`                         |    0 | **285 passed, 0 skipped**; original 255 retained                                       |
| `npm run test:integration`         |    0 | **109 passed, 0 skipped**, final run 308.97 s; original 95 retained                    |
| `npm run test:worker`              |    0 | **24 Python tests passed**, 15 angr + 9 PyGhidra; original format matrix retained      |
| `npm run test:electron`            |    0 | Original real four-engine/Compare/IR/export/navigation/process-cleanup scenario passed |
| `npm run test:identity`            |    0 | Brand/menu/title/profile/settings/devtools/security assertions passed                  |
| `npm run build`                    |    0 | Actual Main/Preload/Renderer/Workers production build, version 0.3.6                   |

The final integration run includes the new three-format archive cases and 11 Node crash scenarios. The same 11 crash cases also passed under normal Electron children; they are not counted as 22 distinct scenarios. Experimental node:sqlite/module-format, npm mirror-config and hdiutil deprecation notices are environment/runtime notices, not ESLint warnings. No failed or skipped test has been relabeled as passed.

## Index management and resource protection

Project Settings exposes saved-source FTS5 management, version/staleness/category/time/count/allocated-page status, full/incremental/category rebuild, cleanup/recovery, cooperative cancellation and failed-task retry through Background Tasks. Offline tasks do not invoke native-session APIs. FTS5 absence retains literal LIKE search. Old schema-1 projects remain readable; optional regenerable `index_metadata` does not bump the public SQLite/document schema.

Eight index cases check actual SQLite rebuilds/incremental comparison, source generations, external writers, corruption recovery, FTS fallback, mid-batch cancellation and rollback. Thirteen resource cases verify user comments/names/bookmarks, workspace, configuration, edit history and historical comparisons survive cleanup; single-use owner/epoch/expiry/inventory guards; unsafe directory/link rejection; a real 2,048-file allowed cleanup and the 2,049-file limit. A further lifecycle regression proves release during Save As drains the write and reopens the exact committed value. The ordinary Close API retains its existing in-flight-save guard.

Measurements are one local run, not a throughput guarantee:

| Fixture / measured operation          |     Full | Incremental | Scope                                                                                                      |
| ------------------------------------- | -------: | ----------: | ---------------------------------------------------------------------------------------------------------- |
| Saved 15,000-function document        | 57.79 ms |    35.21 ms | Synthetic saved rows, host Node Worker; unchanged incremental examined 30,000 work items, changed 0        |
| Real Rizin ARM64 project, 5 functions | 56.75 ms |    0.849 ms | GUI roundtrip / worker time respectively; [raw observation](benchmarks/2026-12-10-v036-project-tools.json) |

Large-cache values use existing bounds; no whole-program decompilation is started to build pseudocode indexes. Per-category counts for cache-backed data mean observed result entries, not every string inside each result. `dbstat` allocation is used where available, Unknown otherwise. DB/WAL/SHM are measured separately; cleanup does not promise immediate physical file shrinkage or run VACUUM. Temporary cleanup only touches Main-managed private project files, never arbitrary project-supplied paths or active archive staging.

## Portable format, binary embedding and native resources

`.bstudio` remains directly openable SQLite schema/document v1. `.bstudiox` is an independent **uncompressed streaming container v1**: `BSTUDIOX\n`, uint32BE manifest byte length, UTF-8 JSON, then inventory-ordered file bytes. Limits: 1 MiB manifest, 1,024 entries, 8 GiB per resource, 16 GiB total, 256 KiB streaming chunks; existing 1 GiB SQLite-open and 64 MiB saved-document limits also apply. This is not ZIP. ZIP/compressed input is rejected, so decompression bombs are not processed or claimed as supported ZIP extraction.

Saved-only canonical databases are rebuilt from a consistent SQLite backup; WAL is not ignored and recovery/free-page bytes are excluded. Export/import publish only completed output to absent destinations. Cancellation, owner-bound preview tokens, version/schema compatibility, inventory SHA256, duplicate/case-collision/path/traversal/link/type/size checks and source-change checks are exercised. Embedded binary SHA256 **and size** must match the saved binary identity before linking caches; mismatches publish nothing and offer independent new-binary analysis rather than reusing old identity.

Actual generated **ARM64 Mach-O, x64 ELF and x64 PE** roundtrips preserve exact embedded bytes and user records, including relocation and removal of the external original. All resource hashes are verified during preview/import; files are never executed. Database-only is the default; original binaries are optional. Main-only opaque engine-file inventory is implemented and tested with a labeled fixture. Current adapters do not expose durable native projects: imported opaque resources can be re-exported only in this app process and exact project path. Public caches survive; native sessions always remain **Reanalysis Required**. Native engine session/project restoration is not implemented or claimed. Portable snapshots preserve the canonical document; internal Save/Recover operation audit rows are regenerated rather than exported as a separate historical audit stream.

| Archive observation                            |    Export | SHA preview |    Import | Size / scope                                                                                                                      |
| ---------------------------------------------- | --------: | ----------: | --------: | --------------------------------------------------------------------------------------------------------------------------------- |
| Deterministic 64 MiB RAW                       | 133.49 ms |    26.77 ms | 107.45 ms | 67,285,891 bytes; host Node, synthetic bytes, no analysis; [reproducible result](benchmarks/2026-12-09-v036-archive-service.json) |
| Real ARM64 GUI sample with inert 64 MiB tail   | 381.82 ms |    Verified | 362.04 ms | 67,361,352 bytes; actual Rizin functions/assembly; [result](benchmarks/2026-12-10-v036-project-tools.json)                        |
| Mounted DMG, genuine saved four-engine project | 418.62 ms |    Verified | 313.61 ms | 3,930,388 bytes; [packaged result](benchmarks/2026-12-10-v036-packaged.json)                                                      |

The RAW benchmark streamed fixed chunks and sampled RSS every 5 ms: observed increase 13,975,552 bytes. Sampling can miss short peaks; this is not a formal peak-memory bound or cold-cache result.

## Crash, WAL and actual ENOSPC

`npm run test:project:crash:electron` passed **11/11**, no skips, using normal Electron Main children and actual SQLite Workers. The Node counterparts are included in the 109 integration cases. Barriers exercise actual pending save/autosave, normal close, SIGKILL inside an uncommitted SQL transaction, acknowledged uncheckpointed WAL, Save As interruption, lock contention/external modification, corruption, backup restore, repeated actual recovery and migration idempotence. Every recovery checks real payloads plus `PRAGMA integrity_check` = `ok` and empty `PRAGMA foreign_key_check`; killed/native child PIDs are asserted reaped.

`npm run test:project:disk-full` passed **1/1** using a private maximum **16 MiB mounted HFS+ image**. The kernel returned actual ENOSPC after 15,990,784 filler bytes; the old committed document and relational integrity survived, and a later save succeeded after removing filler. A separate SQLite `max_page_count` test remains explicitly a controlled SQLITE_FULL injection. No host filesystem was filled, no sudo was used, and images/processes were cleaned up. These are process-kill/filesystem tests, **not physical power-loss verification**.

## GUI and actual ARM64 DMG acceptance

- `test:project:sqlite`: Electron Main/Worker SQLite versions and FTS5 agree, write/read-only/backup/recovery separation passed.
- `test:project:electron`: independent real writer/reader Electron processes restored four actual engine runs, 20 saved queries, notes, Compare and native-close staging, with zero offline engine startup.
- `test:project:tools`: actual ARM64 Rizin functions/assembly, visible index/incremental/task/resource-confirmation controls, cancelled export with no destination, embedded-original export, verified preview/import, cached assembly and committed-autosave recovery passed; actual Rizin PID exited.
- `test:monaco:diff`: actual Vue component + Monaco Worker with delayed real replies reproduced the old line-range error, then passed with zero errors, 1,142 replies, correct final 29/21-line models and zero retained models after unmount. The complete four-engine GUI was rerun after the fix without that error.
- Fresh unpacked **and readonly-mounted DMG** apps passed `test:project:packaged` and `test:project:tools:packaged`. Both launch the actual `.app` from a private cwd/profile outside the repository. Packaged Main/Preload and external database Worker hashes match the tested output. Read-only browsing, actual SQLite draft writes, managed-index rebuilding, cancellation, SHA preview, binary-embedded export/import, 20 exact cached results across four runs, one user record and one historical comparison passed. Native PID count remained zero; app exit was normal. The imported-path continuation after the dirty-project confirmation is now exercised, rather than bypassing the prompt.

Packaged tools substitute only native dialog choices through a test-launch Main inspector; Renderer uses the real sandboxed Preload/IPC and visible controls. This does not add a production fixture flag, arbitrary filesystem API, SQL interface or analysis response mock. Manual native-dialog clicks and visual Finder/Dock/system-menu inspection are not claimed.

Artifact: `dist/v036-release/Binary Studio-0.3.6-arm64.dmg`, **170,108,946 bytes**, SHA256 `e6f164e1a78104587d73e4a1d48108707d00109e066c3b58b96ae3e9cbb5715b`. Info.plist reports 0.3.6/Binary Studio; Application ID/profile/security settings remain unchanged. Local build is unsigned/non-notarized. The readonly DMG was detached after successful acceptance.

## Regressions fixed and remaining limits

Fixed during actual checks: SQLite automatic rollback masking the original SQLITE_FULL; linked/changed private cleanup inventory and stale epoch approvals; quadratic temporary cleanup and repeated large-document clones; late-dialog approval reuse after close; close waiting behind indexing; abandoned-owner Save As disposal; Monaco asynchronous stale line ranges and owned-viewmodel cleanup; losing the imported project path after a Save/Discard/Cancel prompt. Initial template parsing/type/test harness failures were corrected and their checks rerun; they are not ignored passes.

The macOS ARM64/x64, Windows x64 and Linux x64 release matrix is **configured but has not run in GitHub Actions**. No CI Build Verified, x64 runtime, Windows/Linux runtime, Developer ID signature or Apple notarization claim is made. Existing optional offline panels can report **Not Cached** for unobserved queries; they do not silently run an engine. Existing ResizeObserver notifications remain visible in some dock/Monaco layouts. No new dynamic debugging, AI, PDG, Binary Diff or multi-file workspace was added. Native project restoration, compressed archives, archive encryption/signatures and exhaustive hostile-input fuzzing remain unsupported/unverified.

See [archive format](PROJECT_ARCHIVE.md), [indexes](INDEX_MANAGEMENT.md), [crash methodology](CRASH_RECOVERY.md), [GUI scope](PROJECT_TOOLS_GUI.md) and the preserved earlier reports below.

## Actual changed files

- `.github/workflows/release-build.yml`
- `CHANGELOG.md`
- `README.md`
- `docs/CRASH_RECOVERY.md`
- `docs/DEVELOPMENT.md`
- `docs/INDEX_MANAGEMENT.md`
- `docs/PROJECT_ARCHIVE.md`
- `docs/PROJECT_DATABASE.md`
- `docs/PROJECT_FILE_FORMAT.md`
- `docs/PROJECT_RECOVERY.md`
- `docs/PROJECT_SCHEMA.md`
- `docs/PROJECT_TOOLS_GUI.md`
- `docs/TEST_REPORT.md`
- `docs/benchmarks/2026-12-09-v036-archive-service.json`
- `docs/benchmarks/2026-12-10-v036-packaged.json`
- `docs/benchmarks/2026-12-10-v036-project-tools.json`
- `docs/superpowers/plans/2026-12-09-v036-reliability.md`
- `package-lock.json`
- `package.json`
- `resources/project/database.worker.mjs`
- `scripts/benchmark-project-archive.mts`
- `scripts/check-monaco-diff.mts`
- `scripts/check-packaged-project-tools.mts`
- `scripts/check-project-crash.mts`
- `scripts/check-project-tools-window.mts`
- `src/main/index.ts`
- `src/main/project/ProjectDatabase.ts`
- `src/main/project/ProjectIndex.ts`
- `src/main/project/ProjectManager.ts`
- `src/main/project/ProjectResources.ts`
- `src/main/project/archive/ProjectArchive.ts`
- `src/main/project/archive/container.ts`
- `src/main/project/project-ipc.ts`
- `src/main/project/project-tools-ipc.ts`
- `src/preload/index.ts`
- `src/renderer/src/App.vue`
- `src/renderer/src/components/MonacoDiffEditor.vue`
- `src/renderer/src/components/ProjectSettings.vue`
- `src/renderer/src/lib/commands.ts`
- `src/renderer/src/views/BackgroundTasksView.vue`
- `src/shared/archive.ts`
- `src/shared/project-index.ts`
- `src/shared/project-tools.ts`
- `src/shared/project.ts`
- `tests/crash/child.mts`
- `tests/crash/disk-full.test.ts`
- `tests/crash/fixture.ts`
- `tests/crash/process.ts`
- `tests/integration/project-archive-formats.test.ts`
- `tests/integration/project-crash.test.ts`
- `tests/unit/project-archive.test.ts`
- `tests/unit/project-index.test.ts`
- `tests/unit/project-lifecycle.test.ts`
- `tests/unit/project-resources.test.ts`

---

# Earlier verification history

The following records describe their named historical versions, not current V0.3.6 limitations or counts.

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

## V0.3.4 acceptance — 2026-12-03

The Stage A full regression completed before Stage B work. The final combined sequence and subsequent focused lifecycle fixes were executed on the same macOS ARM64 host; no engine installation, upgrade, sample execution, security downgrade or test skip was used. Ghidra remains one engine with Headless default and optional resident PyGhidra.

Environment: Rizin 0.9.1 / rz-ghidra 0.9.0; radare2 / r2ghidra 6.2.6; Ghidra 12.2 / JDK 25.0.5.1; Python 3.12.16 with PyGhidra 3.2.0 / JPype 1.5.2; existing angr 10.0.7. Electron 44.11.6 / Vue 3.5.46 / TypeScript 5.9.3 / Node 24.11.1. No extra npm dependency was introduced.

### Required checks

| Command                          | Exit | Actual result                                                                                                                                                                                                                                                                 |
| -------------------------------- | ---: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run typecheck`              |    0 | Main, preload, Renderer and typed launch/package helpers                                                                                                                                                                                                                      |
| `npm run lint`                   |    0 | 0 errors, 0 warnings; independent no-cache ESLint also passed                                                                                                                                                                                                                 |
| `npm test`                       |    0 | **199 passed, 0 failed/cancelled/skipped** in the latest follow-up (196 in the first complete sequence; three further lifecycle regressions added)                                                                                                                            |
| `npm run test:integration`       |    0 | **92 passed, 0 failed/cancelled/skipped**; true Rizin/radare2/Ghidra/angr and resident parity/lifecycle, Mach-O O0–O3/strip plus ELF/PE fixtures                                                                                                                              |
| `npm run test:worker`            |    0 | **15 angr + 9 PyGhidra passed**, including real JVM initialization/lazy query/native decompiler/cleanup; no interpreter-based skip                                                                                                                                            |
| `npm run test:electron`          |    0 | Original complete GUI, engine switching, Compare, Monaco Diff, JSON/JSONL/CSV native-save exports, annotations, decompiler clicks, drag import and owned PID cleanup                                                                                                          |
| `npm run test:identity`          |    0 | Actual app/menu/title/Dock bitmap/profile/settings/devtools/security assertions                                                                                                                                                                                               |
| `npm run build`                  |    0 | Production Main/preload/Renderer and Monaco workers; generated controlled search worker synchronized                                                                                                                                                                          |
| `npm run test:electron:stage-b`  |    0 | Real early-open startup, default Function/Linear mode, unmapped navigation and stale-view clearing, strings/functions/mnemonics/bytes search, VA and raw-offset Hex navigation, explicit C index/cancel, task panel, RzIL/High P-code paging and full native-dialog IR export |
| `npm run test:electron:resident` |    0 | Backend chosen through actual Settings; real assembly/C, three-function switching, no C while inactive, one target JVM and observed Python/JVM/native PID cleanup                                                                                                             |

The checked-in [gate status records](benchmarks/2026-12-03-v034-release-gates.json) retain actual exit statuses/durations and follow-up results. The combined integration run took 345.609 seconds while the initial large GUI acceptance was also active; elapsed time is not a standalone performance claim. The final reviewed full integration run passed all 92 tests in 338.803 seconds; final unit recheck passed 199 in 1.487 seconds. All substantive assertions use real content, exact ranges/counters or operating-system PID checks, not simply successful promises.

### New behavior verified

- Bounded shared JSONL framing, split Unicode/identity checks, request/frame/queue limits, timeout/abnormal exit, queued rejection and actual child release remain covered for angr and Ghidra. New shared reservation tests check combined memory/process budgets, idempotent release, spawn failure rollback and normal PID exit. Statistics tests stream a 32 MiB file, check exact hashes/entropy/file boundaries, cancellation/retry and Main event-loop responsiveness.
- Resident/headless results preserve complete function ranges, assembly, CFG, raw C and annotation coordinates, instruction and High P-code. Assembly/CFG/low IR do not request C in resident mode. Dead workers invalidate even cached metadata; probes remain reserved until project/PID cleanup. Backend/configuration changes keep distinct project/session identities.
- Linear pages distinguish decoded candidates, defined instructions, mapped data/strings, undefined executable bytes, zero-fill and unmapped ranges; real ELF/PE/Mach-O bytes are checked against providers. x86 arbitrary/backward boundaries remain uncertain when no actual boundary establishes them. Ghidra/angr are defined-only.
- Search checks chunk overlap/nibble wildcards, bounded regex timeout/cancellation, exact numeric immediates, scopes/ranges, unresolved imports without invented addresses, revision/session isolation, observed C versus explicit temporary indexing, result pagination and actual assembly/metadata retrieval. Full C indexing never starts from ordinary browsing.
- All six IR representations have true native multi-page tests, scope/revision/configuration-bound cursors, long-operation detail recovery and streaming entire-function exports. Cancelled exports remove private partial files and await cleanup; task-capacity rejection cannot leave a shutdown waiter. GUI full export uses a real native save dialog; loaded-page export remains distinct.

The Electron harness supplies only Open/Save picker return values for repeatable destinations; successful engine responses and exports are native and actual files are parsed. These checks exercise the Main save-dialog handler, **not OS dialog rendering or manual dialog clicks**. Native save-dialog UI visual/interaction acceptance is unverified, alongside the native menu/Dock/Finder visual limits below.

### Measured Ghidra A/B

Small-sample A/B: 112 records, four sessions, two rounds, no mismatches/errors/PID survivors. Large xgettext: **30 identical matched functions × two rounds/backend, 976 records, four sessions, no mismatches/errors/PID survivors**; the complete range digest matches for 1,196 recognized functions. Uncached median / P95 ms: assembly Headless 3062.018 / 5795.721 versus resident 3.586 / 9.926; CFG 3113.040 / 5683.044 versus 3.808 / 13.463; C 3087.459 / 5739.215 versus 8.895 / 39.900; instruction + High P-code 3085.080 / 5413.014 versus 16.213 / 86.077. Resident target JVM/import/analysis/Program/decompiler-open counts are one/session; Headless has 124 script/JVM invocations/session. Detection starts a separate probe JVM. Hot in-process medians are approximately 0.005–0.010 ms and exclude IPC/rendering.

Resident automatic analysis was slower in the measured large runs (84.79/71.74 s versus 56.37/30.68 s). Resident idle RSS was about 644–668 MiB; sampled resident peak about 1.26–1.31 GiB. Headless idle RSS was zero after subprocess exit and sampled peak about 1.43–1.71 GiB. Raw records, configuration, native counters, phase times, full function cohort and measurement qualifications are in [ENGINE_PERFORMANCE.md](ENGINE_PERFORMANCE.md).

The large A/B run was explicitly resumed after an interruption: 732 validated completed records were preserved verbatim; only the missing session was rerun after a 2h39m gap. The OS cache/thermal state was uncontrolled. This is not a continuous controlled experiment or 60 independent cold-start trials. The corrected small run retained the original failing C/High P-code evidence; native option parity, rather than dropping functions or normalizing output, fixed it.

### Failures encountered and corrected

1. A resident `DecompileOptions` object changed readonly-global propagation versus Headless native defaults. Real `main` C/High P-code parity failed; removing the unnecessary override restored the same native defaults. Failed raw evidence remains checked in.
2. Initial lint reported a redundant benchmark variable initialization; it was corrected before final gates.
3. Concurrent scripts rebuilt the same `out` directory, producing a transient empty-title identity assertion. The complete final GUI/identity commands ran sequentially and passed. Do not launch multiple build-bearing npm GUI checks concurrently.
4. The old GUI script expected a previous function's assembly after Memory Map navigated to an unowned file-header address. The updated test asserts stale content is cleared and explicitly selects a real function before continuing all original function/annotation/Compare assertions.
5. The export task-capacity error path left a registered unresolved cleanup promise. A failing regression reproduced it; task registration now precedes cleanup tracking and the regression passes. `closeBinary` also waits for IR partial-file cleanup after releasing the engine.
6. Independent final review found task teardown bypassed manager leases and export bypassed source-file identity verification. Task detachment now leaves native lifetime to EngineManager; shared native cancellation is disabled/guarded while Compare retains a lease. A real Rizin IR query completes after workbench release with the Compare lease preserved. IR export verifies identity before/after the dialog and before atomic publication. Regressions reject changed-source publication and verify cleanup. Trusted task retries also verify identity before/after work; the final Stage B GUI mutates only its private copied fixture and verifies the real retry IPC rejects it as StaleBinary.
7. The first final packaged cold-start check timed out waiting for CDP. Inspection found historical `dist` applications/images included recursively (3.7 GiB ASAR). An explicit root `dist` exclusion reduced final ASAR to about 193 MiB. A new package-content regression rejected the old artifact; rebuilt unpacked and mounted-DMG applications both launched and passed real resident/search/statistics/IR IPC checks. The failed cold-start and the content failure were not counted as passes.
8. The first aggregate-budget test run used a TypeScript parameter property unsupported by Node's strip-only runner. Explicit class fields fixed the syntax; affected tests and the complete unit suite then passed. No compiler/test flag was weakened.

### Production and GUI measurement follow-up

The initial unpacked application actually launched from a fresh profile and working directory outside the repo and used **packaged** resident Python modules, search and statistics workers. Real preload IPC returned three functions, 31 selected-function instructions, native C, paged P-code, a true search result and the expected SHA256; observed owned workers exited after `closeBinary`. The exact cache-instrumented large GUI run also passed: the same 30 addresses were clicked twice/backend. Headless cold median/P95 was 3214.938/3340.333 ms (60 samples); resident cold was 40.188/56.627 ms (30), hot 31.571/43.561 ms (30). Headless's 16-entry LRU evicted the ordered 30-function cohort, so it had no hot samples. See the raw GUI JSON and ENGINE_PERFORMANCE for methodology. The final V0.3.4 application and app mounted read-only from the actual DMG both passed `test:packaged` with exit zero. The checker requires the packaged Main/preload bytes to match the tested production build and forbids historical `dist` content in ASAR. It runs from a fresh temporary profile/work directory and validates native data, packaged Python path and observed PID exit.

### Limits and unverified work

- Headless stays default. Resident is opt-in; failed configuration never silently substitutes another backend. Cancellation of native analysis/IR may invalidate that engine session; reopen to analyze again. Index/export cancellation waits for an in-flight native query within its existing deadline.
- C search/index/IR/statistics/caches use explicit resource limits. Index coverage can be partial and says so; Ghidra's native decompiler keeps its existing 50 MiB result bound. Full exports refuse missing original details rather than silently exporting a preview as complete data.
- Shared reservations cover resident process-tree budgets and search/statistics thread heaps; native Headless/Rizin/radare2/graphics/OS allocations are not falsely advertised as a single hard physical-memory cap. Existing native task and Compare concurrency limits remain enforced.
- Local package acceptance is unsigned and non-notarized. Developer ID/notarization, Windows/Linux runtime behavior and native menu/Dock/Finder/About **visual** inspection are not established. The previous accessibility denial and desktop-tool timeout remain documented in the identity report; programmatic native metadata/menu/icon/security checks did pass.
- Full SQLite projects, Binary Diff, dynamic debugging, AI, manual code/data modification and plugin systems remain outside this release.

### Changed files

The complete [working-tree file manifest](benchmarks/2026-12-03-v034-changed-files.json) records modified/new files, including raw benchmark evidence. Main implementation groups are shared JSONL/resource/task/statistics/linear/search/IR services; Ghidra adapter/detector/native Python modules and Java paging; Rizin/angr IR/statistics integration; owner-checked Main/preload/shared APIs; EngineSettings/Workbench/App/navigation/Hex and independent Linear/Search/Tasks/IR views; real test and package/GUI/benchmark helpers; packaging filters, npm scripts, and the requested development/installation/architecture/performance/IR/worker/search/linear documentation.

### Final macOS ARM64 artifact

- `dist/v034-release/Binary Studio-0.3.4-arm64.dmg`: 169,982,945 bytes; SHA256 `4cf45fa85d69ecbb48c29955fb1f341bbc9919bee7fccbdafb7d2354a80f4cc1`.
- Actual read-only mounted application ran real resident analysis, native C, paged P-code, worker search and statistics, verified title **Binary Studio**, one target JVM and owned Worker exit. The image was detached after the application closed.
- Mounted Info.plist verified version **0.3.4**, both Bundle names, `com.binarystudio.app`, developer-tools category and `icon.icns`. Every shipped engine resource was SHA256-compared with its maintained source; icon bytes match the existing brand ICNS. Exact resources and metadata are in [packaged acceptance JSON](benchmarks/2026-12-03-v034-packaged.json).
- This is an unsigned, non-notarized local artifact. Production Hardened Runtime/entitlements and Renderer security were not weakened. It is not a Developer ID/notarization or native visual acceptance claim.

## V0.3.5 acceptance — 2026-12-09

The working tree was inspected at V0.3.4 before implementation. No database driver, native addon, engine installation or upgrade was added. Normal Electron Main **and its real Worker** report Electron 44.11.6, Node 24.22.3, SQLite 3.54.1 and FTS5 available. System Node results were not used as a substitute for packaged Electron acceptance.

| Check                                 | Exit | Actual result                                                                                                                     |
| ------------------------------------- | ---: | --------------------------------------------------------------------------------------------------------------------------------- |
| `npm run typecheck`                   |    0 | Main/preload/Renderer and existing typed helpers                                                                                  |
| `npm run lint -- --max-warnings=0`    |    0 | Zero ESLint errors/warnings                                                                                                       |
| `npm test`                            |    0 | **255 passed, zero failed/skipped/cancelled**                                                                                     |
| `npm run test:integration`            |    0 | **95 passed, zero failed/skipped/cancelled**, 268.416 seconds on the Dec9 rerun                                                   |
| `npm run test:worker`                 |    0 | **15 angr + 9 PyGhidra**, no skipped native JVM test                                                                              |
| `npm run test:electron`               |    0 | Full original real four-engine GUI/Compare/Monaco Diff/export/annotation/navigation/PID scenarios                                 |
| `npm run test:identity`               |    0 | Brand/menu/icon/title/profile/settings/devtools/security assertions                                                               |
| `npm run build`                       |    0 | Main/preload/Renderer/Monaco production outputs                                                                                   |
| Normal Electron SQLite runtime helper |    0 | Main+Worker actual SQLite, FTS, save/recovery, readonly and consistent backup                                                     |
| Project two-process GUI helper        |    0 | New/Save/Save As, real four-engine data/Compare/notes, restart offline, export, native close staging/Cancel, Dirty Cancel/Discard |
| Existing Stage B GUI helper           |    0 | Linear/search/RzIL/IR paging/native export/cancellation and changed-source retry rejection                                        |
| Local ARM64 app and mounted DMG       |    0 | Actual packaged SQLite Worker, saved four-engine data, readonly enforcement, draft writes, no native analysis subprocesses        |

### Implemented and verified

`.bstudio` is schema1 SQLite with application ID0x42535455, WAL/FULL transactions, prepared/bound SQL, foreign keys, integrity/version checks, optimistic writer generations and consistent backups. The controlled Worker has payload/depth/item/string/queue/file/heap/deadline bounds; extensions and arbitrary Renderer SQL are unavailable. Stable project/binary/run/cache IDs and hexadecimal address identities preserve actual ranges/modes/spaces. Cache records retain source SHA256, version/backend/config/revision/provenance and explicit presence/completeness/failure distinctions.

Projects retain current user data on failed saves and concurrent edits. Explicit saved content and recoverable edits are separate. Untitled drafts live in userData, can be reopened/recovered, require a real destination when saved, and are removed from private storage/recent drafts when consumed. Readonly Save As creates a writable independent copy while preserving the source. Legacy path-only annotations require confirmation; LocalStorage backups remain and repeated record merging is idempotent. No blanket automatic verified migration of all historical profiles is claimed.

Owner-scoped IPC, private Worker resources and native close/Quit preparation preserve contextIsolation=true, nodeIntegration=false, sandbox=true and Application ID/profile/brand. Close first stages pending Renderer state, then presents Save/Discard/Cancel. Save/close concurrency, cache resurrection, invalid annotation mutation and stale observation ownership were corrected. Last analysis release clears transient buffers so a later unrelated binary is not silently included in a new project.

Observed real function/assembly/block/CFG/callgraph/xref/table/map/C/token/IR data are saved without default whole-program decompilation. The explicit snapshot job has cooperative cancellation, real counts, optional C/IR and 1000-function/480-query/32MiB/120-second bounds; Partial is retained when limits/errors prevent complete coverage. User records are independent of regenerable cache. Engine/type/time/payload budget cleanup is available; SQLite physical allocation can remain until a fresh copy/export compacts it. FTS and literal indexed search cover saved metadata/C/records; live byte and instruction search remains separate.

Ghidra Auto uses actual capability and resource checks, records its resolved backend/reason and never changes a running backend. Headless stays default. Public saved data is distinct from native engine state: **all four providers require reanalysis for live restoration**; no untrusted Rizin/radare2 command project or angr pickle is loaded. Last-lease eager release preserves shared workbench/Compare ownership.

### Real data and performance

The real ELF integration roundtrip saved four runs, each with three real functions and six cached query types, actual matcher comparisons and two user records. It reaped four observed native PIDs, reopened through a new ProjectManager without any engine, verified every saved result, copied the project and detected a changed source. Dec9 database size: **1,355,776 bytes**; explicit save **89.141 ms** under concurrent regression load. Earlier sample-specific measurements are retained in PROJECT_DATABASE; these are not large-project performance guarantees.

The GUI check uses **two independent actual Electron processes**. Its writer analyzed all four engines, saved a real Compare record and a note through the UI. Its reader verified twenty cached queries, four runs, displayed saved assembly and Compare C, restored the note and confirmed **zero openBinary/analyze requests and zero native engine descendants**. Missing Hex pages correctly showed Not Cached. Native window close staged the latest edits and Cancel preserved the actual BrowserWindow. Actual consistent snapshot export completed via the Main dialog handler. Only native picker/prompt choices were supplied by the harness; engine responses, database contents and files were real. OS file-dialog rendering/manual clicks are not validated by that substitution.

### Issues found and repaired

- A Proxy over frozen contextBridge properties violated JavaScript invariants. The adapter now proxies a mutable API copy, with a frozen-object regression.
- Restoring the last observed engine could apply another engine's navigation. Stable run/version/config/SHA selection and compatible-space navigation now restore the actual saved run.
- Startup probes spawned engines during offline open. Detection is lazy for live analysis/Settings; offline cold-start PID assertions pass.
- Undefined optional native fields failed strict Worker JSON validation; validated JSON normalization preserves actual fields. Range parsing now retains native blockAddress/instructionMode instead of stripping them.
- Concurrent save/update/close and stale observation buffers could lose or misassociate data. Independent saving flags, revision retention, close guards and ownership epochs now protect it.
- Deleting recovery rows did not remove old bytes from SQLite free pages. Saved-only export now reconstructs a fresh database from the explicit canonical saved document; a byte-level regression proves recovery markers are absent. Cancelled/failed exports publish nothing and remove private output.
- A recovered draft remained in recent entries after consumption; draft recognition/removal is now tested across manager restart.
- Original GUI automation required explicit legacy migration consent and a wait for newly loaded instruction rows; both inputs/readiness conditions were added without substituting engine results or removing assertions.
- Lazy startup left a stale engine label in the early-open flow; the label now comes from the actual opened engine metadata. Stage B GUI rerun passes.

### Limits and unverified scope

No native engine project archive/restoration, embedded original binaries, multi-file parallel UI, Windows/Linux runtime acceptance, Developer ID signing/notarization or OS power-loss guarantee is claimed. Recovery is verified through process/manager restarts and SQLite transactions, not a machine power-cut experiment. Schema1 initialization and rejection of unknown/newer versions are tested; there is no earlier public schema to migrate. Several transitional state names are reserved rather than independently observable lifecycle events.

Search index rebuilding is transactional with saves; separately cancellable incremental rebuild UI is not implemented. Offline regex/range/byte/instruction searches require Resume Live; native original-file-dependent views can be Not Cached. Existing indexed code search never decompiles the whole binary automatically. Budgets intentionally permit partial snapshots. Migration confirmation does not prove the semantic correctness of a user's chosen legacy association. Multiarchitecture container restoration and hostile exhaustive/fuzz testing were not separately validated.

Local package acceptance is unsigned/non-notarized. Renderer GUI and programmatic brand metadata are verified; native menu/Dock/Finder/About visual acceptance and manual OS dialog clicks remain unverified. Diagnostic text may contain local environment paths; the actual engine/global configuration and credentials are not serialized as project settings. No data is uploaded.
