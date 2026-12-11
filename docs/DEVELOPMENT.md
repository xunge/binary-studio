# Development guide

## Multi-file workspace development

Main workspace/ owns the bounded session broker, fixed IPC and live-search adapter; project/ owns metadata, schema2 observations and saved-index search; dependencies/ owns bounded format parsing and candidates. Renderer composables own file context and staging while Explorer/Tabs/ProjectTools/ProjectNotes are independent components. Run `npm run test:workspace`, `npm run test:workspace:sqlite`, `npm run test:workspace:components`, `npm run test:workspace:electron`, `npm run test:workspace:tools`, and `npm run benchmark:workspace`. Existing test commands remain required. Packaged check: `npm run test:workspace:packaged -- <Binary Studio.app> <genuine-multi-file.bstudio>`. No fixture switch or arbitrary command API is added to production.


## Runtime and source layout

Electron Main owns engine processes, source-file identity, configuration, session leases and exports. Preload exposes typed, bounded analysis methods; Vue Renderer uses Pinia, Dockview, Monaco, Vue Flow and ELK. `contextIsolation=true`, `nodeIntegration=false` and `sandbox=true` remain required. Trusted-window IPC and per-window session/job ownership apply to all four engines. Analyzed binaries are never executed.

`src/shared/engines.ts` exports the `builtinEngines` tuple for Rizin, radare2, Ghidra and angr, their supported/default analysis modes, configuration validation and provenance. Registry/manager, defaults, Settings, IPC, selectors, Compare and test tooling share this catalog. Configuration version 3 migrates versionless/v1/v2 settings while retaining existing paths, enablement, timeouts, options and default selection. Save settings as plain cloneable objects: reactive Vue proxies must be converted before invoking Preload.

The existing Rizin/radare2 serialized transports and Ghidra Program/project backend remain independent. angr lives in `src/main/engines/angr` and `resources/engines/angr`. Its worker path is resolved from development resources or packaged `extraResources`; Renderer cannot supply a Python script, code expression or shell command. The worker starts with a fixed script and argument array, without a shell or network server.

`src/main/analysis/{BinaryIdentity,MultiEngineAnalysis,ComparisonExport}.ts` handles source identity, comparisons and streamed exports. Shared comparison/matching/difference modules preserve raw provider data. `src/shared/ir.ts` defines language-specific IR results; `IntermediateRepresentationView.vue` serves the ordinary and Compare workspaces. Engine switching prepares target metadata/listing before committing the new context.

## Installed engines and actual analysis

The verified macOS arm64 environment has Rizin 0.9.1/rz-ghidra 0.9.0, radare2/r2ghidra 6.2.6, Ghidra 12.2/OpenJDK 25.0.5.1 and Python 3.12.16 with angr/CLE/archinfo/PyVEX 10.0.7 and Capstone 5.0.9. Claripy and AIL are integrated as `angr.claripy`/`angr.ailment`; Unicorn is optional and unused by these static operations. Tests and detection use the actual selected environment; they do not install or downgrade dependencies.

angr `openBinary` creates the Project/CLE loader and basic metadata. `analyzeBinary('fast')` performs actual CFGFast on that retained Project. Full mode, CFGEmulated and symbolic/path exploration are not implemented. Queries reuse the CFG/Knowledge Base. Native Decompiler results and actual Clinic `cc_graph` AIL are cached on demand; Clinic AIL is simplified pre-region-identification output, not raw unoptimized AIL. VEX comes from actual lifted blocks and IMark mappings. See [ANGR_ENGINE.md](ANGR_ENGINE.md) and [ANGR_WORKER_PROTOCOL.md](ANGR_WORKER_PROTOCOL.md).

Main enforces per-phase deadlines, serial worker requests, configurable concurrency, frame/output budgets, RSS limits and owned process-tree cleanup. Cancellation/timeout invalidates the affected worker session. `isSessionValid` lets EngineManager reject stale cached sessions and create a fresh session on reopen. A running analysis is not cancelled merely by sending another JSON request. Lease ownership protects sessions still retained by other workspaces.

## Data contracts

File SHA256 and stat fingerprints remain fixed for each imported session. Exact source-file mappings establish cross-engine identity; virtual address minus image base is not a substitute. ET_REL retains real functions/C/IR even when unique segment mappings are unsupported, so unavailable mappings do not discard otherwise usable analysis. Optional strings, symbols and segment failures have explicit field statuses. Unknown counts remain null/Unknown.

Function ranges preserve actual noncontiguous blocks. Thumb mode carries separate `address`, `byteAddress` and `instructionMode`; shared mapping uses real byte identity. A controlled real Thumb decoder validates this behavior, but a complete ARM32 ELF/PE/Mach-O workflow has not been verified. External/synthetic objects, zero fill, overlapping mappings and unsupported relocatable identity remain explicit.

Decompiler annotations never infer an address from line number or text similarity. Rz-ghidra/r2ghidra coordinates are UTF-8 bytes; Ghidra coordinates are UTF-16. The inspected angr codegen uses Python Unicode code-point positions, which are converted to UTF-16 using actual instruction tags. Astral Unicode and exclusive ends are tested. Missing mappings remain unsupported while real pseudocode survives.

VEX/AIL pages bind cursor identity to session, analysis revision, function and language; invalid/stale cursors fail explicitly. Statement/text/expression/block budgets retain truncation warnings and partial status. The viewer keeps a bounded set of pages, separates mapped/unmapped nodes and invalidates retained pages when continuation fails. Different languages, versions or stages are Not Comparable; same-language raw comparisons are not semantic equivalence.

## Commands and verification

```sh
./scripts/generate-samples.sh
./scripts/generate-cross-samples.sh
npm run dev
npm run typecheck
npm run lint
npm test
npm run test:integration
npm run test:worker
npm run test:electron
npm run build
```

The generators use actual Clang/LLD, with `LD_LLD`/`LLD_LINK` overrides, and produce ignored Mach-O optimization/strip variants, ELF relocatable and linked executables, and x86-64 PE. Tests never execute those targets. Unit protocol fixtures are explicitly synthetic child processes; integration and Electron acceptance use installed engines and real files. `test:worker` discovers the actual angr interpreter through the same detector, then runs Python unittest discovery.

Electron acceptance covers Settings detection, engine switching/reuse, four-engine Compare, actual C/CFG/IR, Monaco Diff, JSON/JSONL/CSV Main save dialogs, cleanup and PID checks. Settings Proxy serialization is handled before IPC. Final command totals and any remaining limits belong in [TEST_REPORT.md](TEST_REPORT.md); a backend test does not stand in for GUI verification.

The large-file benchmark supports four engines, concurrency 1/2, an engine subset and strict unique file-offset selections. See [ENGINE_PERFORMANCE.md](ENGINE_PERFORMANCE.md) for reproducible commands, the historical V0.3.2 dataset and actual V0.3.3 serial/concurrent observations. Different recovered function bodies and analysis modes limit performance interpretation.

See [MULTI_ENGINE_ARCHITECTURE.md](MULTI_ENGINE_ARCHITECTURE.md), [ENGINE_COMPARISON.md](ENGINE_COMPARISON.md), [IR_VIEWER.md](IR_VIEWER.md) and [COMPARISON_DATA_FORMAT.md](COMPARISON_DATA_FORMAT.md). A resident PyGhidra service, persistent analysis database, dynamic debugger and AI features remain outside this implementation.

## macOS application identity

See [MACOS_APP_IDENTITY.md](MACOS_APP_IDENTITY.md) for the development bundle, production metadata, preserved profile, commands and exact acceptance limits. `scripts/dev.mts` launches electron-vite with its existing `ELECTRON_EXEC_PATH` override; it does not replace Vite, preload, sandboxing or production startup. `scripts/macos-runtime.mts` copies the installed runtime, preserves relative framework symlinks, sets Bundle metadata/icon, ad-hoc signs and verifies the copy, and atomically publishes a pointer to an immutable cache directory. Concurrent preparers never delete another launch's runtime. Cache invalidation includes the launcher implementation, Electron executable/plist/framework version metadata and ICNS content.

The development executable intentionally remains named `Electron` inside **Binary Studio.app**: Electron uses the executable basename for `app.isPackaged`. Renaming it incorrectly selects packaged resource paths and breaks HMR. Application identity comes from the corrected Bundle fields and native appMenu. New launch scripts and the identity acceptance helper are included in the Node TypeScript check.

## V0.3.4 services and acceptance

Ghidra Headless remains default; `ghidraBackend=resident` selects the same engine through `GhidraWorkerProcess` and fixed packaged Python scripts. `core/JsonLineWorkerProcess` and `JsonLineWorkerProtocol` share bounded framing, queue/deadline/RSS handling with angr. Probe and session reservations are independently bounded; projects are private per session. No automatic fallback changes algorithm or backend provenance. See [PYGHIDRA_WORKER.md](PYGHIDRA_WORKER.md).

`LinearDisassemblyService` combines actual decoded/defined instructions with file mappings and bounded data ranges; `navigation-target.ts` keeps virtual navigation separate from raw offsets. Search IPC owns a separate `SearchService`; heavy scans and regular expressions execute in a bounded Worker Thread. C indexing is explicit, serialized between native queries and uses disposable NDJSON files rather than an unbounded Renderer cache. Source `src/main/search/worker.ts` generates the fixed bundled `resources/engines/search/worker.cjs`; build regenerates it and a unit test checks source/artifact parity.

`FileStatistics.ts` uses a fixed packaged Worker to stream hashes and entropy with mutation detection. Limits are two active statistics jobs, sixteen queued jobs, 128 MiB worker heap and a 120-second deadline. `BackgroundTasks` keeps 128 entries and shares actual search/index progress, with no estimated percentages. Cancellation of native analysis/IR queries invalidates that backend session; index/export cancellation stops safely between native requests.

IR cursors bind session/revision/config/function/language/scope. `core/IRExport.ts` consumes all pages and original long-operation chunks with backpressure; `ipc/ir-export.ts` publishes by atomic rename after ownership/revision checks and awaits temporary-file cleanup on shutdown. Loaded-page export is explicitly separate. An exhausted task budget must not register an unresolved export cleanup waiter (regression covered).

Verification commands are listed in README. Additional scripts: `npm run test:electron:resident`, `npm run test:electron:stage-b`, and `npm run test:packaged -- '/absolute/path/Binary Studio.app'`. The packaged checker runs the actual app from a fresh temporary working directory/profile, calls real preload IPC through a local DevTools connection, asserts package resource paths, checks actual pseudocode/hash/search/IR content and observes Worker PID exit. It never executes the target. Unsigned local acceptance does not establish Developer ID/notarization or native UI visual acceptance. Full timings, failures and limits belong in [TEST_REPORT.md](TEST_REPORT.md) and [ENGINE_PERFORMANCE.md](ENGINE_PERFORMANCE.md).

Resident Python/JVM and CPU threads additionally share the pre-spawn process/memory reservations in `ResourceBudget.ts`; see MULTI_ENGINE_ARCHITECTURE for exact accounting and exclusions.

Packaging explicitly excludes the entire root `dist` tree, including alternative acceptance output directories, so older applications/DMGs cannot be nested in a new ASAR. The packaged checker verifies this and compares the packaged Main/preload bytes with the tested `out` build. Open/save picker returns are supplied by GUI harnesses; native analysis and saved data are real, while OS dialog rendering/clicks remain unverified.

## V0.3.5 projects

`src/main/project` owns ProjectManager, AnnotationService, observed cache isolation, snapshot acquisition, exports and typed owner-checked IPC. `ProjectDatabase` sends only fixed operations to `resources/project/database.worker.mjs`; SQL stays in that Worker, with binding parameters, no extension loading and bounded payloads/queues/timeouts. `src/shared/project{,-schema}.ts` defines stable project/binary/run identities, addresses as hexadecimal strings and bounded JSON. `project-api.ts` adapts saved reads without spawning engines; contextBridge APIs are frozen, so the adapter proxies a mutable copy.

The close handshake requests fresh Renderer workspace state before checking Dirty, with an owner-bound random nonce and a five-second deadline. Save failures preserve memory; concurrent edits remain Dirty after an older save completes. Last analysis ownership release clears transient observation buffers/epochs; previously saved historical runs remain immutable. Raw path-only annotations require user confirmation and are never deleted automatically. FTS indexes saved payloads; literal symbol/address matching supplements natural-language tokenization.

Snapshot tasks have actual function counts, optional C/IR, 1000-function/480-result/32MiB/120-second bounds and cancellation at native query boundaries. Export jobs stream bounded JSON or produce a consistent SQLite backup, then reconstruct the saved document into a fresh database to exclude recovery free-page contents. Existing destinations, project/binary aliases and stale project ownership are rejected. Cancellation reaches a terminal state only after cleanup.

Run `npm run test:project:sqlite` for normal Electron Main/Worker runtime checks; `npm run test:project:electron` for actual two-process save/restore/UI acceptance; `npm run test:project:packaged -- '<Binary Studio.app>' '<real.bstudio>'` for actual production IPC with package resources. GUI checks supply only native picker/prompt choices, use real engine output and assert offline runs create no native engine descendants. Do not run build-bearing GUI scripts concurrently.

## V0.3.6 reliability and archive architecture

`ProjectIndexManager` owns window-scoped cancellable jobs. `ProjectDatabase` exposes fixed worker operations for status/rebuild/cancel/resource accounting; `database.worker.mjs` yields every 128 index rows inside a transaction and rolls back on failure/cancel. Optional index metadata remains compatible with public schema/document version 1. Saved source generation and derived-index revision are checked under the write lock. Closing cancels and waits before database disposal; a queued Save must not make close wait for the entire rebuild. FTS5 absence falls back to literal LIKE search.

`ProjectArchive` uses a versioned, uncompressed, bounded streaming container. A consistent SQLite backup is parsed and reconstructed into a canonical saved-only database, excluding recovery data and free-page remnants. Strict inventory validation and per-file streaming SHA256 happen on preview, transfer and import. Main owns chooser paths and owner-bound approval tokens; Renderer cannot nominate resource paths, SQL or executable content. Imported opaque native resource registration is process-local and bound to the exact project path. The UI explains this limit and always reports Reanalysis Required.

`ProjectResourceManager` measures allocated pages using optional dbstat and actual file stats; it never substitutes JSON bytes for physical allocation. Its single-use approval binds owner, session epoch and expiration. Temporary cleanup checks private directory chains and file identities, rejects links/nested directories/changed inventory, and preserves unrelated files. Existing filtered cache cleanup separately reports matching counts and logical bytes. Physical file shrinkage is not promised.

`ProjectSettings.vue` separates these controls from the existing project records panel. `BackgroundTasksView.vue` merges native and project jobs, including offline index/archive tasks, without loosening native-session ownership. Native close, renderer destruction and Quit cancel/await project tools; late native-dialog responses are rejected by lifecycle generation and project epoch.

Focused commands are listed in README; the original full gates remain required. `test:project:crash:electron` launches normal Electron Main children with actual node:sqlite workers. `test:project:disk-full` mounts a bounded 16 MiB image and requires genuine ENOSPC, integrity and foreign-key checks, then successful save after freeing space. No test executes a target binary or simulates physical power loss.

### Release matrix

`.github/workflows/release-build.yml` defines macOS ARM64 (`macos-15`), macOS Intel (`macos-15-intel`), Windows x64 and Linux x64 builds on manual dispatch or version tags, with type/lint/build checks and artifact upload. Runner labels follow the [GitHub-hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). The workflow is configuration until a real Actions run succeeds; it must not be labeled CI Build Verified before then. Runtime, Developer ID signing and Apple notarization require separate actual evidence. Local packaging retains the existing Application ID, profile, icons, DMG scripts and Electron security settings.

Owner release waits for an in-flight Save As before database disposal; ordinary Close still refuses concurrent saving. Renderer project-open intent survives the custom dirty-project confirmation and is cleared on Cancel. These paths have an exact-value lifecycle regression and actual packaged import/Discard continuation acceptance.

Additional regressions: `npm run test:monaco:diff` builds the actual Vue component in a private fixture and delays real Worker replies to exercise paired-source replacement; it asserts no asynchronous errors and no retained text models. `npm run benchmark:project:archive` streams a fixed 64 MiB RAW fixture and reports its scope honestly. `npm run test:project:tools:packaged -- <bundle.app> <genuine.bstudio>` exercises an actual unpacked or mounted app, substituting only native picker choices through a test-launch Main inspector.
