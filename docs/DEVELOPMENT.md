# Development guide

## V0.3.2 development

The existing three backends are retained. New code is separated into `src/main/analysis/{BinaryIdentity,MultiEngineAnalysis,ComparisonExport}.ts`, `src/shared/{comparison,comparison-api,comparison-export}.ts`, the independent `views/compare` workspace and the Pinia comparison store. `IntermediateRepresentationView.vue` and `lib/ir-format.ts` provide the same real IR UI in the ordinary and comparison workspaces. `prepare-engine-switch.ts` prepares navigation data without mutating the ordinary workbench.

Use `./scripts/generate-cross-samples.sh` with actual Clang, `ld.lld` and `lld-link` (overrides `LD_LLD` and `LLD_LINK`). It retains both ELF relocatable objects and adds two linked ELF executables and x86-64 PE. Generated binaries stay under ignored `tests/samples/generated` and are never executed by the tests. A missing compiler/linker target fails explicitly. On PE, empty `iSSj` falls back to real `iSj` section mappings labelled `section-mapping`.

Run the six verification commands below. The existing Node test runner is retained. Unit fixtures are explicitly synthetic and used only for state/algorithm tests; integration/Electron tests use installed engines and actual generated binaries. The Electron harness supplies only OS picker destinations and observes real Main handlers/PIDs. Its injected getFunctions exception tests state rollback without replacing engine output. `scripts/check-comparison-window.mts` drives the actual Compare workspace. Additional real tests cancel Ghidra while its loading/import PID is alive.

For performance, run `scripts/benchmark-large.mts` against a required absolute regular-file path of at least 10 MiB; see [ENGINE_PERFORMANCE.md](ENGINE_PERFORMANCE.md). Small samples are rejected as performance substitutes. The raw local 13.75 MB observation is retained in `docs/benchmarks/2026-12-01-xgettext.json`.

Renderer IPC payloads must be plain cloneable objects: Vue reactive selections are copied before invoking Preload, and structured view exports are serialized to plain JSON. New handlers enforce top-level trusted-window/session/job ownership, bounded parameters and Main-chosen file destinations. No target execution, shell concatenation or unrestricted Rizin command interface exists.

See [MULTI_ENGINE_ARCHITECTURE.md](MULTI_ENGINE_ARCHITECTURE.md), [ENGINE_COMPARISON.md](ENGINE_COMPARISON.md) and [IR_VIEWER.md](IR_VIEWER.md) for cache bounds, lease/cancellation behavior and interpretation rules. The following older sections retain their version-specific history.

## Architecture

Electron Main owns one persistent, serialized Rizin process and read-only file handle per session. `NulFrameDecoder` handles the startup frame and arbitrary output chunk boundaries. `rizinJson.ts` preserves large JSON integer tokens. Main validates typed IPC arguments, verifies that each sender is a trusted application window, scopes sessions to their owner window, and releases the window's sessions on close. Preload exposes only typed analysis methods. External links are limited to HTTPS. Vue Renderer uses Pinia navigation state, Dockview Vue panels, a searchable keyboard command palette, TanStack virtualized lists, Vue Flow CFG and function call graphs, and ELK layered layout in a Web Worker. `BinaryOverview.vue` and `MemoryMapView.vue` are independent views over engine-derived data. `analysis-data.ts` holds tested block assignment, call graph indexing/cache, address mapping, CFG edge extraction, and decompiler annotation mapping. Per-binary user annotations are stored in Renderer local storage and do not alter the target or Rizin analysis database. Monaco displays read-only C output from `pdgj` and loads its editor Worker through Vite's `?worker` mechanism.

## Local versions

- Electron 44.11.6, electron-vite 6.0.0, Vite 8.4.0, Vue 3.5.46.
- Dockview Vue 8.11.0, Vue Flow core 1.48.2, ELK.js 0.12.2, Monaco 0.58.0, Pinia 4.1.0.
- Rizin 0.9.1 at `/opt/homebrew/bin/rizin`; rz-ghidra 0.9.0 loads from the user's Rizin plugin directory in this environment.
- Electron remains configured with `contextIsolation=true`, `nodeIntegration=false`, `sandbox=true`.

## Commands

```sh
npm run dev
npm run typecheck
npm run lint
npm test
npm run test:integration
npm run test:electron
npm run build
./scripts/generate-samples.sh
```

Generated Mach-O samples live in ignored `tests/samples/generated`. The generator builds ARM64 and x86-64 at O0–O3 and stripped variants; unsupported SDK targets fail with a nonzero exit.

## Real data contracts

- `iSj` and `iSSj` provide section and segment metadata. Overview hashes and entropy stream bytes through the Main process file handle. A protection is shown as enabled/disabled only when Rizin returns a boolean; otherwise it is `Unknown`.
- Virtual Hex addresses are translated through segment virtual/file sizes. Reads label actual file bytes, zero-fill bytes, and unmapped addresses separately. Offset reads return only `bytesRead` bytes at EOF.
- The tested Rizin 0.9.1 `pdgj` response includes `code` and an `annotations` array with `start`, `end`, `type`, and `offset` for offset annotations. `addressMap` is optional and is not assumed. The renderer-facing address map uses hexadecimal strings to preserve 64-bit precision.
- `agc json` is indexed once per analysis session into node, outgoing, and incoming maps. A new analysis invalidates that cache.

## V0.2.2 changes and remaining scope

Rz-ghidra 0.9.0 `pdgj` annotation `start/end` values are UTF-8 byte offsets into generated code, with an exclusive end. `buildDecompileSourceIndex` accepts only valid code-point boundaries, converts them to UTF-16 offsets, and computes one-based Monaco line/column positions. It retains annotation names, syntax types and real addresses, indexes source ranges by address, and never infers an address when an annotation lacks one. The editor uses these ranges for source/assembly highlighting and clickable function-reference navigation.

The decompiler LRU is limited to 24 entries and keyed by session ID, analysis revision, function address and engine identity. Request versions discard stale responses. Initial function display no longer waits for Overview completion. Overview is asynchronous but still runs on the main process; it has not yet been moved to a streaming Worker Thread.

Rizin sessions now track `starting`, `ready`, `closing` and `failed` states. Timeouts, process errors/exits and closes reject queued work and release the file handle. `NulFrameDecoder` avoids repeated concatenation and rejects incomplete or complete frames above 16 MiB.

Implemented and tested this iteration: annotation coordinate conversion and real `pdgj` extraction, pseudocode reference click navigation, bounded decompiler cache, stale call graph clearing, async initial Overview, session lifecycle cleanup, NUL frame limit, and child PID cleanup.

Still outstanding: dedicated Worker Thread/streaming Overview calculations and task panel; cached function/block interval indexes; LinearDisassemblyView; SearchService/SearchView with categorized, paged wildcard/assembly/comment search; real switch/indirect sample matrix; and the requested large-file, linear-navigation and global-search acceptance tests. These are not exposed as completed features.

## Security and identity

The Electron application ID is `com.binarystudio.app` in both runtime and builder configuration. Target binaries are never executed. macOS usage strings for camera, microphone, Documents and Downloads were removed because the application does not request those capabilities.


## V0.3.0 stage one

The Main process now registers Rizin and optional radare2 through `EngineRegistry`, with `EngineManager` routing each existing UUID session to its own backend. The legacy typed Preload methods are retained; `openBinary(path?, engineId?)` and `checkEngine(engineId?)` add optional selection. New settings/detection IPC handlers use the same trusted-renderer boundary and validate all saved configuration. Binary paths resolve to regular files before the child is spawned; addresses are bounded to 64 bits and both Hex APIs validate lengths/modes.

Settings use Electron userData and an atomic file replacement. External execution always uses fixed argument arrays; no shell commands are exposed to Renderer. Engines remain user-installed. Detection checks engine identity, optional plugin commands and a real framed Pipe `ij` query with a five-second timeout. Existing session plugin availability is retained separately from newly detected engines.

See [MULTI_ENGINE_ARCHITECTURE.md](MULTI_ENGINE_ARCHITECTURE.md) for lifecycle and isolation details and [ENGINE_INSTALLATION.md](ENGINE_INSTALLATION.md) for detection paths and optional-engine limitations. Linear disassembly/IR was a backend provider at that stage; V0.3.2 adds the independent viewer. The stage-one radare2 adapters have not been validated against an installed radare2 release on this host.


## V0.3.1 full Ghidra

See [GHIDRA_ENGINE.md](GHIDRA_ENGINE.md) for the implemented Headless/Program lifecycle, Java source, validated file protocol, decompiler token semantics, P-code and resource limits. [ENGINE_PERFORMANCE.md](ENGINE_PERFORMANCE.md) distinguishes JVM/import/analysis/query/native decompile/cache measurements. Full Ghidra is registered through the existing EngineManager and uses the same secure IPC/workbench views.

Settings migration upgrades versionless two-engine files to version 2 without losing prior paths/defaults/timeouts. The interface now formally declares `configure(config)`; the Rizin class retains its string/timeout overload for compatibility. Ghidra uses isolated per-session configuration snapshots. `getAnalysisProvenance` is a separate compatible metadata API; `getIntermediateRepresentation` exposes real providers through typed, address-validated IPC. Both remain subject to window session ownership checks.

Use `scripts/generate-cross-samples.sh` for the independent freestanding C fixture. This host produced real x86-64/AArch64 ELF relocatable objects. PE linking was unavailable (script exit 2 for missing lld-link), so no PE executable is claimed. Existing 16 Mach-O samples and all 70 previous unit/integration cases remain covered.
