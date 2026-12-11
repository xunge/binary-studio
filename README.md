# Binary Studio

Binary Studio is a compact Electron desktop workbench for static binary analysis. V0.4.0 adds identity-isolated multi-file SQLite workspaces, Project Explorer, restorable binary tabs, scoped project search and static dependency candidates and provides four independent engines through a shared manager: Rizin/rz-ghidra, radare2/r2ghidra, full Ghidra (Headless or opt-in resident PyGhidra) and angr.

Use **File · Project → New Project**, then **Add Binaries** in Project Explorer to import multiple files without automatically starting engines. Analyze a selected file explicitly. Tabs preserve each file's views, notes and navigation; saved tabs reopen offline. **Project Search**, **Dependencies**, **Edit project notes**, and selected-original portable archives are available through the project UI. See [multi-file usage](docs/MULTI_BINARY_WORKSPACE.md), [dependency evidence](docs/BINARY_DEPENDENCIES.md), [performance scope](docs/WORKSPACE_PERFORMANCE.md), and [actual verification](docs/TEST_REPORT.md).

Use **Settings · Analysis Engines** on the welcome screen, **Engines** in the toolbar, or **File → Analysis Engines…** to detect engines, set a custom executable, timeout, default engine and enablement. Settings persist under Electron userData. The toolbar selector reuses a separate persistent session for each engine on the current file, with unique file-offset mapping for position restoration. Closing the file releases all engine sessions.

Verified locally: Rizin 0.9.1 / rz-ghidra 0.9.0, radare2 6.2.6 / r2ghidra 6.2.6, Ghidra 12.2 / OpenJDK 25.0.5.1, and Python 3.12.16 arm64 with angr/CLE/archinfo/PyVEX 10.0.7 and Capstone 5.0.9. This angr release embeds `angr.claripy` and `angr.ailment`; standalone legacy packages are not required. Each backend supplies its own analysis and decompilation. The four-engine Compare workspace retains real assembly, CFG, raw C, ESIL/P-code/VEX/AIL and streamed dataset export. See [angr](docs/ANGR_ENGINE.md), [Ghidra](docs/GHIDRA_ENGINE.md), [installation](docs/ENGINE_INSTALLATION.md), [architecture](docs/MULTI_ENGINE_ARCHITECTURE.md), [measured performance](docs/ENGINE_PERFORMANCE.md) and [third-party notices](THIRD_PARTY_NOTICES.md).

## Linear browsing and global search

Disassembly keeps Function Mode as its default and offers Linear Mode for bounded virtual-address pages, function boundaries, mapped data, strings, undefined bytes and unmapped ranges. Rizin/radare2 decoded candidates are distinguished from Ghidra/angr defined instructions; uncertain x86 boundaries remain visible. Context actions connect Hex, Xrefs and the owning function's Decompiler. [Linear browsing details](docs/LINEAR_DISASSEMBLY.md).

Open **Global Search** or **Background Tasks** from Open view, the View menu or the command palette. Search results navigate by their reported address mode: unmapped file matches open Hex in File Offset mode without treating offsets as virtual addresses. Global search includes explicit cancellable C indexing; ordinary browsing does not automatically decompile every function.

## Resident Ghidra and background work

Headless remains the default. In **Settings → Analysis Engines → Ghidra**, select **Resident Worker (PyGhidra)** and configure the existing compatible Python environment, Ghidra installation, JDK, deadlines and memory budgets. One JVM/Program/DecompInterface is retained per resident session; assembly and CFG queries do not eagerly decompile. Backend failures remain explicit. The two backends share the same Ghidra engine ID and record `backendType` in provenance. See [resident protocol and setup](docs/PYGHIDRA_WORKER.md).

Overview hashes and entropy stream in a Worker Thread. Background Tasks exposes real analysis, search, explicit indexing, IR queries, IR export and Overview states, elapsed time, cancellation and supported retries. Search covers metadata, annotations, bytes/wildcards, assembly and observed C; full C indexing requires an explicit bounded task. [Search semantics and budgets](docs/GLOBAL_SEARCH.md).

The IR Viewer pages all six real representations, supports block/instruction scopes and on-demand long operation details, and distinguishes **Export loaded pages** from **Export entire function**. Complete export streams all backend pages through a native save dialog. See [IR paging and export](docs/IR_VIEWER.md).

## Persistent projects

Use **File · Project** or the native File menu for New/Open/Save/Save As/Close, recent projects, properties and exports. Direct **Open Binary** remains available; Save Project captures real results already queried, without decompiling every function. `.bstudio` is a versioned SQLite file owned by a controlled Worker using Electron's built-in `node:sqlite` (SQLite 3.54.1/FTS5 verified). No extra native database dependency is required.

Projects reopen as **Offline · Saved Snapshot** with original provenance, cached views, notes/bookmarks and saved Compare. Missing fields show **Not Cached**. Startup and offline reads do not start native engines. **Resume Live** verifies SHA256/size, relocates only a matching binary, and reanalyzes with a new engine session; cached views are not native engine restoration. Installation paths and global settings stay outside shared project data.

Explicit saves and recoverable autosaves are separate. Untitled drafts use private recovery databases; dirty close offers Save/Discard/Cancel and stages current Renderer edits before native close/Quit. Read-only projects support offline browsing and Save As to a new writable copy. Snapshot acquisition is explicit, bounded and cooperatively cancellable; optional C/IR are unchecked initially. Exports distinguish explicitly saved SQLite snapshots from current user/cache JSON and support cancellation with private-file cleanup. Snapshot exports rebuild clean databases, excluding unsaved recovery bytes even from SQLite free pages. Plain `.bstudio` projects reference external binaries; portable `.bstudiox` archives can optionally embed verified originals.

See [database](docs/PROJECT_DATABASE.md), [schema](docs/PROJECT_SCHEMA.md), [recovery](docs/PROJECT_RECOVERY.md), [file format](docs/PROJECT_FILE_FORMAT.md) and [acceptance](docs/TEST_REPORT.md). Ghidra now offers **Auto** with actual probe/budget checks and recorded selection reasons; Headless remains the default.

## Indexes, portable archives and resource management

Open **File · Project → Project Settings** (also available in the native File menu and command palette). **Index Management** reports FTS5/fallback capability, saved-source staleness, version, category counts, allocated space and timestamps. Rebuild all, update incrementally, rebuild a category, recover derived tables, cancel or retry through Background Tasks. Only saved observations are indexed; no automatic full-program decompilation occurs. Cancellation rolls back its SQLite transaction.

**Portable Archive** exports `.bstudiox` separately from the unchanged SQLite `.bstudio` format. Database Only is the default. **Include Original Binary** streams actual bytes and verifies their saved SHA256/size; optional engine resources are limited to trusted files from imports in this app process and exact project path. Preview checks version, inventory, budgets and every SHA256 before extraction. Import requires approval and a new destination directory, preserves public cached analysis, and never executes embedded files. Native engines remain **Reanalysis Required**. Unsupported compression and unsafe paths/links/duplicates are rejected. Export/import/verification can be cancelled; incomplete output is not published.

**Resources** reports database/WAL/SHM sizes and allocated user/cache/index/workspace pages (Unknown when `dbstat` is unavailable), plus managed snapshot/native/temporary files. Cleanup presents its impact and asks for confirmation. User notes, renames, bookmarks, edit history, workspace and historical comparisons remain protected. Temporary cleanup only touches the private Main-managed project directory.

See [index management](docs/INDEX_MANAGEMENT.md), [portable format and security](docs/PROJECT_ARCHIVE.md), [actual crash/ENOSPC tests](docs/CRASH_RECOVERY.md) and [GUI acceptance](docs/PROJECT_TOOLS_GUI.md). SIGKILL tests are not physical power-loss verification. Cross-platform CI configuration does not establish runtime or signing/notarization results.

## Requirements

- Node.js 24+ and npm
- Rizin 0.9.x on `PATH`, `/opt/homebrew/bin/rizin`, or `/usr/local/bin/rizin`; override with `BINARY_STUDIO_RIZIN`.
- A compatible rz-ghidra plugin enables Rizin decompilation; command help and actual structured output are checked separately.
- Optional radare2/r2ghidra, Ghidra with a compatible JDK, and an independent Python/angr environment. Engines are user-installed; Binary Studio does not install or upgrade them.

## Run and verify

```sh
./scripts/generate-samples.sh
./scripts/generate-cross-samples.sh # real Clang/LLD targets; LD_LLD/LLD_LINK overrides
npm run dev # automatically uses the branded isolated runtime on macOS
npm run dev:mac # explicit macOS launcher
npm run typecheck
npm run lint
npm test
npm run test:integration
npm run test:worker # actual angr and PyGhidra Python environments
npm run test:electron
npm run test:electron:resident
npm run test:electron:stage-b
npm run test:identity
npm run test:project:sqlite
npm run test:project:electron
npm run test:project:index
npm run test:project:archive
npm run test:project:crash
npm run test:project:crash:electron
npm run test:project:disk-full # macOS private 16 MiB test image, never host disk exhaustion
npm run test:project:tools
npm run test:monaco:diff
npm run benchmark:project:archive
npm run build
```

On macOS, `npm run dev`, `npm run dev:mac` and `npm start` use a project-local **Binary Studio.app** with the existing black/orange icon. The installed Electron.app is unchanged. The historical `binary-studio` user-data directory is retained. `npm run dev:mac:prepare` prepares/verifies the cached development runtime; `npm run test:identity` checks the native menu, title, icon, settings retention, devtools and renderer security. `npm run build:mac` builds the branded application/DMG; release signing and notarization require the appropriate Apple credentials. See [macOS identity and acceptance](docs/MACOS_APP_IDENTITY.md).

## Compare and IR Viewer

Open a binary, choose **Compare Engines** in the toolbar or command palette, select installed engines, then **Analyze selected**. Compare owns separate references to shared analysis sessions; returning to the ordinary workbench preserves its context. Closing Compare releases only its references. Comparison tasks use Full for Rizin/radare2/Ghidra and the actual supported CFGFast Fast mode for angr. Full angr analysis is explicitly unsupported.

The Overview shows measured metadata/counts/status/timings and Jaccard entry-set consistency; this is not an accuracy score. Functions can be searched, sorted and filtered by recognition scope or differing body ranges. Select a uniquely matched row to inspect file-byte-aligned assembly, raw C in two, three or four panels, responsive tabs or Monaco Diff, independent CFGs and actual ESIL/Instruction/High P-code/VEX/Clinic AIL. Rizin 0.9.1 provides actual nested RzIL where its native lifter supports the instruction. Unknown mappings never create cross-engine navigation targets. Different IR languages, provider versions or analysis stages are Not Comparable. Optional metadata failures retain functions and available results with explicit field statuses; unknown counts are not converted to zero.

**Export Dataset** writes JSON, JSONL or CSV through a Main-process save dialog. Known-results export does not decompile all functions; explicit full export is cancellable. Fetched, partial, missing, failed and unsupported fields remain distinct. Function/instruction/CFG/pseudocode/IR differences and missing/unsupported results have independent conservative filters. The real Electron flow exercises JSON, JSONL and CSV saves; current gate results and limitations are recorded in the test report. See [comparison rules](docs/ENGINE_COMPARISON.md), [IR Viewer](docs/IR_VIEWER.md), [dataset schema](docs/COMPARISON_DATA_FORMAT.md), and [actual test results](docs/TEST_REPORT.md).

## Core analysis views

- **Disassembly:** aligned virtual address, machine code, mnemonic, operands and comments; syntax colors, virtual scrolling, copy/context actions, current instruction selection and branch target navigation.
- **Graph View:** real engine basic blocks and branch edges in Vue Flow, layered by ELK in a Worker. Supports zoom, fit/reset, dragging, and block-to-address navigation.
- **Hex View:** 4 KiB paged virtual-address and file-offset reads, mapped/file/zero-fill/unmapped byte states, 16-byte rows, ASCII, virtualization, paging, selection, copy, and a Data Inspector for signed/unsigned integers, floats, ASCII, UTF-8, and either byte order. 64-bit values remain exact.
- **Binary Overview:** real file hashes, format metadata, counts, entropy, sections/segments, protection flags when Rizin reports them, and engine/plugin status.
- **Memory Map:** engine-derived sections and segments with virtual address, file offset, size and permissions; address/name/range search and direct Disassembly/Hex navigation. The navigation band follows segment virtual ranges.
- **Decompiler:** read-only Monaco C editor populated by `pdgj` through the persistent Rizin/radare2 session, or by full Ghidra or angr native C decompilation. Ghidra tokens use UTF-16 coordinates; angr converts only verified codegen position mappings from Python Unicode indices to UTF-16, including astral characters. Missing mappings stay explicitly unsupported. Rz-ghidra `start/end` byte offsets are converted from UTF-8 bytes to UTF-16/Monaco positions, preserving exclusive ends, annotation names, syntax kinds and exact hexadecimal addresses. Address annotations create a many-to-many source index; annotations without a real address do not create navigation targets. Clicking a real function reference navigates to that address, and the current assembly address highlights mapped source ranges.
- **Workbench/navigation:** Dockview Functions, Overview, Memory Map, Disassembly/Graph/Function Call Graph/Hex, Decompiler, Xrefs and Output panels; layout persistence, panel reopen/reset, Pinia navigation history and a searchable `⌘⇧P` command palette.
- **User annotations:** per-binary bookmarks with editable notes, function display-name overrides and comments, and instruction comments. These are kept in the local workspace and never modify the analyzed file.

Sessions are static and read-only; Binary Studio does not execute the target program. Electron uses context isolation, sandboxing, disabled Node integration, trusted-window IPC checks, and HTTPS-only external links. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the architecture and [docs/TEST_REPORT.md](docs/TEST_REPORT.md) for test results and limits.

angr uses one persistent Python worker per session with bounded JSONL, query/decompiler caches, response and RSS limits, real termination on timeout/cancel and dead-worker detection before session reuse. VEX/AIL use backend continuation pages. Linear browsing and bounded worker-backed global search are available; symbolic execution, dynamic debugging, AI and a persistent analysis database remain outside this release.
