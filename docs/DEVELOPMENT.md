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

## Security and identity

The Electron application ID is `com.binarystudio.app` in both runtime and builder configuration. Target binaries are never executed. macOS usage strings for camera, microphone, Documents and Downloads were removed because the application does not request those capabilities.
