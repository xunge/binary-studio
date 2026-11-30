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
npm run test:electron
npm run build
./scripts/generate-samples.sh
```

## Core analysis views

- **Disassembly:** aligned virtual address, machine code, mnemonic, operands and comments; syntax colors, virtual scrolling, copy/context actions, current instruction selection and branch target navigation.
- **Graph View:** real Rizin basic blocks and branch edges in Vue Flow, layered by ELK in a Worker. Supports zoom, fit/reset, dragging, and block-to-address navigation.
- **Hex View:** 4 KiB paged virtual-address and file-offset reads, mapped/file/zero-fill/unmapped byte states, 16-byte rows, ASCII, virtualization, paging, selection, copy, and a Data Inspector for signed/unsigned integers, floats, ASCII, UTF-8, and either byte order. 64-bit values remain exact.
- **Binary Overview:** real file hashes, format metadata, counts, entropy, sections/segments, protection flags when Rizin reports them, and engine/plugin status.
- **Memory Map:** Rizin sections and segments with virtual address, file offset, size and permissions; address/name/range search and direct Disassembly/Hex navigation. The navigation band follows segment virtual ranges.
- **Decompiler:** read-only Monaco C editor populated by `pdgj` through the current persistent Rizin session; cache, loading/error state, refresh/copy, and line mappings extracted from the plugin's actual `offset` annotations (plus an explicit `addressMap` when present).
- **Workbench/navigation:** Dockview Functions, Overview, Memory Map, Disassembly/Graph/Function Call Graph/Hex, Decompiler, Xrefs and Output panels; layout persistence, panel reopen/reset, Pinia navigation history and a searchable `⌘⇧P` command palette.
- **User annotations:** per-binary bookmarks with editable notes, function display-name overrides and comments, and instruction comments. These are kept in the local workspace and never modify the analyzed file.

Sessions are static and read-only; Binary Studio does not execute the target program. Electron uses context isolation, sandboxing, disabled Node integration, trusted-window IPC checks, and HTTPS-only external links. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the architecture and [docs/TEST_REPORT.md](docs/TEST_REPORT.md) for test results and limits.
