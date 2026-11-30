# Binary Studio feature verification

Environment: macOS Apple Silicon; Rizin 0.9.1; rz-ghidra 0.9.0; Electron 44.11.6; Vue 3.5.46; Vue Flow core 1.48.2; Dockview Vue 8.11.0; Monaco 0.58.0; ELK.js 0.12.2.

| Command                         | Exit | Result                                                                                                                                                                                         |
| ------------------------------- | ---: | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run typecheck`             |    0 | Main and Renderer type checks pass.                                                                                                                                                            |
| `npm run lint`                  |    0 | 0 errors, 0 warnings.                                                                                                                                                                          |
| `npm test`                      |    0 | 16 unit tests pass, including project note persistence, annotation updates, command search, IPC validation, virtual navigation and Rizin session framing/teardown.                            |
| `npm run test:integration`      |    0 | 1 real ARM64 Mach-O integration test passes: metadata, analysis, functions, disassembly, CFG, caller/callee relationships from Rizin `agc json`, strings, bytes, and rz-ghidra pseudocode.  |
| `npm run build`                 |    0 | electron-vite bundles Main, Preload, Renderer, Monaco Worker and graph layout Worker.                                                                                                          |
| `npm run test:electron`         |    0 | Electron starts against real ARM64/x86-64 samples; verifies bookmarks/notes, function rename/comment, instruction comment, command palette, real call graph, close and drag/drop.               |
| `./scripts/generate-samples.sh` |    0 | ARM64/x86-64 O0–O3 and stripped Mach-O samples generated.                                                                                                                                      |

## GUI verification

`npm run test:electron` launched the packaged Electron build and exercised the Renderer → Preload → IPC → Rizin path using real samples. It also injects a zero-height saved Dockview layout and verifies that the workspace recovers. This is DOM-based Electron verification rather than a manual visual review.

## Feature status

- **Disassembly:** implemented as a structured, virtualized instruction view with aligned fields, syntax colors, selection, copy, context menu, function copy, byte toggle, and target navigation. Mnemonic/operand formatting is covered by regression cases for no-operand, prefixed x86 and ARM64 branch instructions.
- **Graph View:** implemented with real `afbj`/`pdfj` basic blocks and edges, custom Vue Flow nodes/edges, ELK layered layout in a Worker, zoom, fit/reset, node dragging, and block navigation. Tested through real graph data and a loop sample.
- **Hex View:** implemented with 4 KiB paged virtual-address or file-offset reads, virtualized rows, ASCII, byte selection and copy actions. Integration test verifies both address modes against the real binary.
- **Decompiler:** implemented with persistent-session `pdgj`, result cache, loading/error state, duration, copy/refresh and read-only Monaco C editor. Monaco editor worker, ResizeObserver and disposal are configured. Address navigation occurs only if the engine returns an address map.
- **Navigation:** Pinia tracks functions, addresses, blocks, and history. Function, instruction, graph, Hex, Xrefs, back/forward, `G`, `Escape`, `Space`, `X`, `F5`, `Cmd/Ctrl+O`, and `Cmd/Ctrl+F` handlers are wired.
- **Function call graph:** implemented using real Rizin `agc json` output. The view displays the selected function and its direct callers/callees; selecting a node navigates to that function.
- **Annotations:** bookmark notes, function name overrides/comments and instruction comments persist per binary path in Renderer local storage and never alter the binary.
- **Command palette:** `Cmd/Ctrl+Shift+P` opens searchable commands for navigation, annotations, analysis and panel switching.
- **Dockview:** integrated for Functions, Disassembly/CFG/Function Calls/Hex, Decompiler, Xrefs and Output with persisted layout, panel reopen buttons, and reset layout.

Known limits: function call graph requests parse Rizin's global call graph and return the selected function plus one-hop neighbors to keep the view focused. User annotations are local to the current Electron profile. Structured `pdgj` address maps are used when available; the UI does not invent pseudo-to-assembly mappings. Hex offset reads reject offsets beyond Node's safe filesystem position range. Dynamic analysis and binary modification remain out of scope.
