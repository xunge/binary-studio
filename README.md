# Binary Studio

A dark, compact static binary analysis workbench built with Electron, Vue 3, TypeScript and Rizin.

## Requirements

- macOS Apple Silicon supported; Node.js and npm
- Rizin 0.9.x (`rizin` on PATH, `/opt/homebrew/bin/rizin`, or `/usr/local/bin/rizin`). Set `BINARY_STUDIO_RIZIN` to override.
- Optional rz-ghidra plugin compatible with the installed Rizin. The engine probes `pdgj`; decompilation is disabled when unavailable.

## Development

```sh
npm run dev
npm run typecheck
npm run lint
npm run build
```

## Architecture

- `src/main/engines/RizinEngine.ts`: persistent `rizin -0` process per binary; serialized NUL-framed commands; static read-only mode.
- `src/main/index.ts`: validated IPC handlers and native menus.
- `src/preload`: narrow contextBridge API, no renderer Node.js access.
- `src/shared/types`: shared analysis models.
- `src/renderer`: Vue workbench, virtualizable function/instruction lists, Monaco decompiler pane.

The renderer opens binaries through the native file dialog or file drop. Analysis output is generated from the opened file by Rizin; this initial workbench exposes function listing, disassembly, strings, symbols, imports, exports and sections. CFG and hex workspaces are present and are being expanded. No target binary is executed.
