# Binary Studio

Binary Studio is a compact Electron desktop workbench for static binary analysis. V0.3.2 provides Rizin/rz-ghidra, radare2/r2ghidra and a complete Ghidra Headless backend through a shared engine manager.

Use **Settings · Analysis Engines** on the welcome screen, **Engines** in the toolbar, or **File → Analysis Engines…** to detect engines, set a custom executable, timeout, default engine and enablement. Settings persist under Electron userData. The toolbar selector reuses a separate persistent session for each engine on the current file, with unique file-offset mapping for position restoration. Closing the file releases all engine sessions.

Rizin 0.9.1 / rz-ghidra 0.9.0 are verified on this host. V0.3.0.1 also verifies radare2 6.2.6 and r2ghidra 6.2.6 against 16 ARM64/x86-64 Mach-O samples (O0–O3, stripped and unstripped), real Unicode decompiler annotations, ESIL and Electron engine switching. No other engine's results are used as a fallback. Full Ghidra 12.2 / JDK 25 is now integrated with persistent projects, native decompilation and Instruction/High P-code. V0.3.2 adds a three-engine Compare workspace, verified file-offset matching, real C/assembly/CFG comparisons, an ESIL/P-code viewer and streamed dataset export. angr remains outside this release. See [Ghidra engine](docs/GHIDRA_ENGINE.md) and [performance observations](docs/ENGINE_PERFORMANCE.md). See [engine installation](docs/ENGINE_INSTALLATION.md), [architecture](docs/MULTI_ENGINE_ARCHITECTURE.md), and [third-party notices](THIRD_PARTY_NOTICES.md).

## Requirements

- Node.js 24+ and npm
- Rizin 0.9.x on `PATH`, `/opt/homebrew/bin/rizin`, or `/usr/local/bin/rizin`; override with `BINARY_STUDIO_RIZIN`.
- Optional compatible rz-ghidra plugin. The application checks the `pdg?` command and actual `pdgj` output separately.

## Run and verify

```sh
./scripts/generate-samples.sh
./scripts/generate-cross-samples.sh # real Clang/LLD targets; LD_LLD/LLD_LINK overrides
npm run dev
npm run typecheck
npm run lint
npm test
npm run test:integration
npm run test:electron
npm run build
```

## Compare and IR Viewer

Open a binary, choose **Compare Engines** in the toolbar or command palette, select installed engines, then **Analyze All**. Compare owns separate references to shared analysis sessions; returning to the ordinary workbench preserves its context. Closing Compare releases only its references. Full and Fast modes remain independent per engine; comparison tasks currently use Full.

The Overview shows measured metadata/counts/status/timings and Jaccard entry-set consistency; this is not an accuracy score. Functions can be searched, sorted and filtered by recognition scope or differing body ranges. Select a uniquely matched row to inspect file-byte-aligned assembly, raw C in two/three panels, tabs or Monaco Diff, independent CFGs and actual ESIL/Instruction/High P-code. Rizin IL displays Unsupported. Unknown mappings never create cross-engine navigation targets.

**Export Dataset** writes JSON, JSONL or CSV through a Main-process save dialog. Known-results export does not decompile all functions; explicit full export is cancellable. Missing, failed and unsupported fields remain distinct. See [comparison rules](docs/ENGINE_COMPARISON.md), [IR Viewer](docs/IR_VIEWER.md), [dataset schema](docs/COMPARISON_DATA_FORMAT.md), and [actual test results](docs/TEST_REPORT.md).

## Core analysis views

- **Disassembly:** aligned virtual address, machine code, mnemonic, operands and comments; syntax colors, virtual scrolling, copy/context actions, current instruction selection and branch target navigation.
- **Graph View:** real engine basic blocks and branch edges in Vue Flow, layered by ELK in a Worker. Supports zoom, fit/reset, dragging, and block-to-address navigation.
- **Hex View:** 4 KiB paged virtual-address and file-offset reads, mapped/file/zero-fill/unmapped byte states, 16-byte rows, ASCII, virtualization, paging, selection, copy, and a Data Inspector for signed/unsigned integers, floats, ASCII, UTF-8, and either byte order. 64-bit values remain exact.
- **Binary Overview:** real file hashes, format metadata, counts, entropy, sections/segments, protection flags when Rizin reports them, and engine/plugin status.
- **Memory Map:** Rizin sections and segments with virtual address, file offset, size and permissions; address/name/range search and direct Disassembly/Hex navigation. The navigation band follows segment virtual ranges.
- **Decompiler:** read-only Monaco C editor populated by `pdgj` through the persistent Rizin/radare2 session, or by full Ghidra native C decompilation. Full Ghidra tokens already use UTF-16 coordinates. Rz-ghidra `start/end` byte offsets are converted from UTF-8 bytes to UTF-16/Monaco positions, preserving exclusive ends, annotation names, syntax kinds and exact hexadecimal addresses. Address annotations create a many-to-many source index; annotations without a real address do not create navigation targets. Clicking a real function reference navigates to that address, and the current assembly address highlights mapped source ranges.
- **Workbench/navigation:** Dockview Functions, Overview, Memory Map, Disassembly/Graph/Function Call Graph/Hex, Decompiler, Xrefs and Output panels; layout persistence, panel reopen/reset, Pinia navigation history and a searchable `⌘⇧P` command palette.
- **User annotations:** per-binary bookmarks with editable notes, function display-name overrides and comments, and instruction comments. These are kept in the local workspace and never modify the analyzed file.

Sessions are static and read-only; Binary Studio does not execute the target program. Electron uses context isolation, sandboxing, disabled Node integration, trusted-window IPC checks, and HTTPS-only external links. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the architecture and [docs/TEST_REPORT.md](docs/TEST_REPORT.md) for test results and limits.

The current V0.2.2 work also hardens the persistent Rizin session state and bounds NUL frame buffering. Full linear disassembly and categorized global search remain planned; this release does not expose them as completed features.
