# Multi-engine architecture — V0.3.0, stage one

Current implementation uses the existing Main → Preload → Renderer security boundary. Main registers Rizin and the optional radare2 backend in `EngineRegistry`. `EngineManager` records each UUID session's engine ID, version, revision, path and state. Session operations resolve through that mapping; window ownership is checked before engine lookup. Legacy `window.analysis` methods remain compatible, with an optional engine ID added to `openBinary` and `checkEngine`.

`BinaryAnalysisEngine` describes the existing analysis operations plus detection, capabilities, linear disassembly and IR. `UnsupportedCapability` explicitly represents unsupported operations. Rizin IL is not implemented; radare2 exposes real ESIL only if `pdfj` supplies it. Linear/IR providers are backend interfaces in this stage, without new placeholder viewer buttons.

The radare2 adapter shares the bounded NUL decoder, serialized command transport and JSON normalization with Rizin. Startup is explicit: Rizin uses `-0 -N -x`; radare2 uses `-q0 -N -e scr.color=0`, without writable/debug flags. Its call graph is derived from actual function disassembly call targets, cached per session, instead of assuming Rizin's `agc json` schema exists in radare2. This can be expensive on large files and does not resolve indirect calls. r2ghidra is detected using `pdg?`; `pdgj` is validated as JSON on actual queries. `pdc` is not relabeled as Ghidra.

Detection verifies executable identity/version, Ghidra plugin commands, a startup NUL handshake and a framed `ij` response. Architecture/format catalogs are Unknown until per-file analysis; capability flags indicate providers, not guarantees for every target architecture. radare2 was not installed on this validation host, so its binary adapters and switching are implemented but unverified with an actual radare2 version.

Settings are validated in Main and saved under Electron userData (`analysis-engines.json`) using a temporary file and rename. They include executable path, enablement, default engine and command timeout. No system installation or environment mutation is performed. Existing processes retain their own file and session identity. Child stdout is protocol data, stderr is logs routed only to the owning window.

Renderer retains one session per engine for the current file. Switching opens/analyzes only a missing engine session, invalidates request versions, resets derived views and restores an exact file-offset location where it has a unique mapping. File mapping overlaps are retained as multiple candidates; addresses are not matched by proximity. If no unique function-entry mapping exists, the first discovered function is selected. No cross-engine comparison or accuracy metric is produced. Closing the file closes all retained engine sessions. Window/quit cleanup releases all backends.

## Future stages

- 0.3.1: full Ghidra headless import, persistent projects, metadata, functions, disassembly, CFG, decompiler and P-code.
- 0.3.2: isolated angr Python Worker, CFGFast, decompiler, VEX and AIL.
- 0.3.3: scheduling, real comparison views and dataset export.
- 0.3.4: resource/performance optimization and full engine switching E2E coverage.

Python/venv, Ghidra installation and Java settings will be introduced alongside functioning backends. Comparison provenance envelopes, binary hashes/configuration on every result and ground-truth metrics remain future work. Rizin's existing plain result types are deliberately retained for compatibility.
