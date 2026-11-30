# Binary Studio

Binary Studio is a compact Electron desktop workbench for static binary analysis using Rizin and rz-ghidra.

## Requirements

- Node.js 24+ and npm
- Rizin 0.9.x on `PATH`, `/opt/homebrew/bin/rizin`, or `/usr/local/bin/rizin`; override with `BINARY_STUDIO_RIZIN`.
- Optional compatible rz-ghidra plugin. The application checks the `pdg?` command and actual `pdgj` output separately.

## Run and verify

```sh
npm run dev
npm run typecheck
npm run lint
npm test
npm run test:integration
npm run build
./scripts/generate-samples.sh
```

## Core analysis views

- **Disassembly:** aligned virtual address, machine code, mnemonic, operands and comments; syntax colors, virtual scrolling, copy/context actions, current instruction selection and branch target navigation.
- **Graph View:** real Rizin basic blocks and branch edges in Vue Flow, layered by ELK in a Worker. Supports zoom, fit/reset, dragging, and block-to-address navigation.
- **Hex View:** virtual-address (`pxj`) and file-offset (paged file handle) modes; 16-byte rows, ASCII, virtualization, paging, selection and copy.
- **Decompiler:** read-only Monaco C editor populated by `pdgj` through the current persistent Rizin session; cache, loading/error state, refresh/copy, and actual address mappings when returned by the plugin.
- **Workbench/navigation:** Dockview Functions, Disassembly/Graph/Function Call Graph/Hex, Decompiler, Xrefs and Output panels; layout persistence, panel reopen/reset, Pinia navigation history and a searchable `⌘⇧P` command palette.
- **User annotations:** per-binary bookmarks with editable notes, function display-name overrides and comments, and instruction comments. These are kept in the local workspace and never modify the analyzed file.

Sessions are static and read-only; Binary Studio does not execute the target program. Electron uses context isolation, sandboxing, and disabled Node integration. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the architecture and [docs/TEST_REPORT.md](docs/TEST_REPORT.md) for test results and limits.
