# Development guide

## Architecture

Electron Main owns one persistent, serialized Rizin process and read-only file handle per session. `NulFrameDecoder` handles the startup frame and arbitrary output chunk boundaries. `rizinJson.ts` preserves large JSON integer tokens. Main validates business IPC arguments; Preload exposes only typed analysis methods. Vue Renderer uses Pinia navigation state, Dockview Vue panels, a searchable keyboard command palette, a TanStack virtualized disassembly and Hex list, Vue Flow CFG and function call graphs, and ELK layered layout in a Web Worker. Per-binary user annotations are stored in Renderer local storage and do not alter the target or Rizin analysis database. Monaco displays read-only C output from `pdgj` and loads its editor Worker through Vite's `?worker` mechanism.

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
npm run build
./scripts/generate-samples.sh
```

Generated Mach-O samples live in ignored `tests/samples/generated`. The generator builds ARM64 and x86-64 at O0–O3 and stripped variants; unsupported SDK targets fail with a nonzero exit.
