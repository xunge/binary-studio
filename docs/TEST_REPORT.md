# Binary Studio V0.2.1 Verification Report

Date: 2026-11-30 · Platform: macOS Apple Silicon · Rizin 0.9.1 · rz-ghidra 0.9.0

## Results

| Command | Exit | Result |
| --- | ---: | --- |
| `npm run typecheck` | 0 | Main and Renderer TypeScript checks pass. |
| `npm run lint` | 0 | ESLint passes with 0 errors and 0 warnings. |
| `npm test` | 0 | 25 unit tests pass. Includes CFG edge extraction, block/instruction assignment, call graph adjacency/cache, virtual mapping, rz-ghidra address annotation mapping, data decoding, IPC validation, session lifecycle, and destroyed-window cleanup. |
| `npm run test:integration` | 0 | 1 integration test passes against the generated ARM64 Mach-O and local Rizin/rz-ghidra. Verifies metadata, analysis, functions, instructions, CFG, call graph, strings, EOF byte behavior, `pdgj` code/annotations/address map, Overview hashes/entropy/sections/segments and session close. |
| `npm run test:electron` | 0 | Production build plus Electron test passes. Drives the actual Open action through Renderer → Preload → IPC → Rizin; verifies Overview, Memory Map, Hex Inspector, disassembly, annotation flows, decompiler, call graph, file close, x86-64 drag/drop, and closing a BrowserWindow with an active session. |
| `npm run build` | 0 | Main, Preload and Renderer production bundles build successfully, including Monaco and graph layout workers. |

## Rizin and rz-ghidra observations

- Rizin `ij` returned ARM64 Mach-O metadata including `bits`, `endian`, `baddr`, `entry`, and Boolean protection flags where known.
- `iSj` and `iSSj` returned Section and Segment records with names, virtual/file addresses, sizes and permissions. The Overview uses those outputs and hashes/entropy computed from file bytes.
- `agc json` returned global `nodes` with `id`, `title`, `offset` and `out_nodes`; the session cache indexes those records once and uses outgoing/incoming adjacency maps for function lookup.
- Local rz-ghidra 0.9.0 loaded in Rizin 0.9.1. Actual `pdgj` output contained `code` and an array of offset annotations shaped with `start`, `end`, `type: "offset"`, and `offset`. The returned `addressMap` may be empty, so the engine derives line-to-address mappings from those annotations and keeps addresses as hexadecimal strings.
- Virtual reads are mapped from Rizin Segment `vaddr/vsize/paddr/size`. Unit and real file-boundary checks distinguish file-backed, zero-fill, and unmapped data and do not report padded bytes as actual reads.

## Changed files and areas

- Engine and shared models: `src/main/engines/RizinEngine.ts`, `src/shared/analysis-data.ts`, `src/shared/types/index.ts`.
- IPC/security/lifecycle: `src/main/index.ts`, `src/main/ipc/validation.ts`, `src/preload/index.ts`.
- Renderer and tests: `src/renderer/src/App.vue`, `src/renderer/src/components/Workbench.vue`, `src/renderer/src/views/BinaryOverview.vue`, `MemoryMapView.vue`, `HexView.vue`, `GraphView.vue`, `src/renderer/src/lib/data-inspector.ts`, `src/renderer/src/assets/base.css`, unit/integration tests and `scripts/check-open-window.mts`.
- App metadata: `package.json`, `package-lock.json`, `electron-builder.yml`, `build/entitlements.mac.plist`.
- Documentation: `README.md`, `docs/DEVELOPMENT.md`, `docs/TEST_REPORT.md`, `CHANGELOG.md`.

## Limits and not verified

- CFG preserves switch cases and explicit indirect/unknown edges when Rizin supplies those fields. The current Mach-O integration fixture validates actual ordinary branch CFGs; it does not contain a real indirect branch or switch jump table fixture.
- The navigation band is a coarse segment-range overview, not an instruction-density heat map.
- Electron validation is automated DOM interaction in the real Electron process. No separate manual visual review was performed.
- Electron test verifies that closing a BrowserWindow with an active session no longer raises a main-process exception. It does not separately inspect the Rizin child PID after closure.
- Windows and Linux packaging, notarization, signed binaries, and their format-specific protection fields were not exercised on this macOS host.
- Database persistence, dynamic debugging, AI services, and a plugin system remain out of scope.
