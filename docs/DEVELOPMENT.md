# Development guide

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
