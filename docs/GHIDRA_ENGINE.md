# Full Ghidra engine

Binary Studio uses the user's full Ghidra installation, not rz-ghidra, r2ghidra or another engine's output. The implemented and tested environment is Ghidra 12.2 PUBLIC with JDK 25.0.5.1 on macOS Apple Silicon. No system Java or existing analysis engine is installed or upgraded by this integration.

## Detection and settings

The versioned settings migration retains existing Rizin/radare2 executable paths, enablement, defaults and timeouts. Configuration version 2 adds Ghidra, installation/Java/Python paths, startup/analysis/query/decompiler timeouts, concurrency and analysis options. Headless does not use Python. The optional Resident Worker (PyGhidra) backend uses the configured independent Python environment; missing backend fields in old settings default to Headless. Both backends keep the same `ghidra` engine identity and record `backendType` in provenance. See [PYGHIDRA_WORKER.md](PYGHIDRA_WORKER.md) for the resident protocol and lifecycle. The legacy `timeoutMs` remains accepted.

Detection resolves custom Headless/installation paths, `BINARY_STUDIO_GHIDRA_HEADLESS`, `GHIDRA_INSTALL_DIR`, PATH and Homebrew `opt/ghidra` layouts. `Ghidra/application.properties` supplies the actual version and minimum JDK. Java reports its own home and version; configured Java homes are placed first in the child PATH. A Java Script probe enumerates actual Language IDs/compiler specs and statically decompiles an internal one-instruction RET self-test using a temporary Program. This self-test is never returned as a user's binary result. Native startup failure makes detection unavailable. Engine detection failures remain confined to their own settings row.

Configure Ghidra's installation or `support/analyzeHeadless`, a JDK home when required, and separate startup/analysis/query/decompiler limits in Analysis Engines. Full mode uses the actual default Ghidra analyzers. Fast mode returns Unsupported and is disabled for Ghidra in the toolbar; there is no invented Fast/Full distinction. Boolean and string entries in `analysisOptions` are checked against the current Program's real analysis option names in a pre-script. Unknown names/types abort instead of being silently ignored. Numeric analyzer option mapping is not implemented.

## Session lifecycle

`openBinary` validates a regular file, creates an owned `binary-studio-ghidra-*` temporary directory and imports once with `-noanalysis`. Metadata includes the original path, actual format, processor, bitness, Language ID, Compiler Spec, endian, image base, entry point and memory/file mappings.

`analyzeBinary` uses `-process <program>` in that same project, performs real automatic analysis and caches metadata/functions. It increments the revision and invalidates function/reference caches. Automatic analysis timeout is checked by the Java script, in addition to the external process deadline. Analyzer warnings/errors remain in Output and provenance; for example, Ghidra 12.2 reports unsupported DWARF expressions on some sample debug data.

All accesses to a project are serialized. Across sessions, a configurable semaphore limits JVM tasks (default one). The preserved Headless function batch contains listing, CFG, calls, native decompilation and both P-code forms, avoiding a new JVM for each view. This deliberately batches native decompilation with the first function query; it does not pre-decompile every function. Results are coalesced and kept in a 16-function LRU per session/revision; reference pairs have a 128-entry LRU. Metadata reads and repeated current-function queries launch no JVM.

Closing/cancelling rejects queued work, kills the POSIX process group, awaits process close and removes only a project directory recorded as owned by this engine. Each JVM has a 2 GiB heap limit and two analyzer CPUs; logs are limited to 8 MiB and result files to 32 MiB. stdout/stderr are diagnostics, never parsed as analysis JSON. Windows process-tree cleanup and platform-specific launch behavior remain unverified; macOS process-group cleanup is tested.

## Data fidelity

- Function bodies retain actual inclusive/exclusive address ranges and their Address Spaces, namespaces, signatures, calling conventions, external/thunk flags. The main function list contains Program memory functions; external symbols/imports and call-graph nodes retain external identity.
- Listing instructions retain real bytes, mnemonic, operands, size, FlowType, branch/fallthrough addresses and comments.
- `BasicBlockModel` supplies real destination edges. Decompiler HighFunction jump-table addresses identify switch blocks; unknown/computed control flow remains explicit.
- Calls come from FunctionManager call references, not a whole-program disassembly scan. External/thunk/recursive relationships retain their own addresses; unresolved indirect sites remain unresolved.
- Strings, symbols, imports, exports and entry points come from Program APIs.
- Memory Blocks are labeled **Ghidra Memory Blocks**, not original format sections. Mapping rows are labeled **FileBytes mappings**, using `MemoryBlockSourceInfo` plus the FileBytes file offset. No file offset is guessed from image base. Non-file-backed initialized memory is unmapped for original-file Hex; uninitialized ranges are distinguished as zero fill. Unknown protections and per-block file entropy remain Unknown.
- Filesystem hashes/whole-file entropy and paged reads use original bytes, never another engine's analysis results. EOF reads use actual bytesRead.

## Decompiler and P-code

`DecompInterface.openProgram`, `decompileFunction`, completion/error checks, `getDecompiledFunction().getC()`, `getCCodeMarkup()` and `getHighFunction()` are used directly. Raw `getC()` is retained as `rawCode`. Display code and annotation ranges are generated together from the **same** PrettyPrinter lines/tokens. Coordinates are explicitly UTF-16 and end-exclusive; the shared source index does not reapply rz-ghidra's UTF-8 conversion. Token names, syntax kinds, machine address links and real function targets are retained. Address-less tokens never create navigation targets.

Instruction P-code contains real opcode, sequence, instruction address/space, inputs/output, sizes, offsets and varnode kinds. High P-code also retains its AST block association. It is not LLVM IR. Native decompiler failure remains a real error; IR can retain instruction P-code with `highError` when High P-code could not be produced. The existing IR Viewer and Compare workspace consume the typed backend/IPC provider. Resident queries separate instruction P-code from explicit High P-code export; a C-only query does not serialize High P-code.

## Source/protocol and packaging

`resources/engines/ghidra/scripts/BinaryStudio.java` is Binary Studio's own script, distributed through electron-builder `extraResources` to `engines/ghidra/scripts`. Runtime resolution checks the packaged resources location and development layout. Unit tests simulate the packaged resource tree; a signed installer/DMG was not built or manually tested.

Each script writes a controlled UUID-named file inside the owned project. The versioned envelope includes request/session/engine/version/operation/status/data/warnings/errors. Main validates its identity, business schemas and size, then removes the result file. A successful Headless exit without a valid matching envelope is a failure.

`getAnalysisProvenance` is an independent compatible metadata API. It returns the real file SHA256, engine/session/revision, configuration hash, completeness/warnings and timings. Ghidra records subprocess phases and native decompiler/export timing separately. Startup is a nested timing, not additional analysis time. Rizin/radare2 currently expose import/analysis timing only. This session-level metadata is not a per-row ground-truth accuracy measure.

## Resident backend and verified formats

The opt-in resident backend imports once and keeps its JVM/Program/reusable DecompInterface. Listing, CFG, calls, xrefs, C, low/high P-code and defined-instruction linear queries are independent; no automatic all-function decompilation is added. Reanalysis and explicit function invalidation have revision-aware cache handling. Worker timeout/exit invalidates the backend session before cached metadata/query results can be served. Existing Headless sessions retain their behavior between individual JVM calls.

Real tests retain the ARM64/x86-64 Mach-O O0–O3 stripped/unstripped matrix and linked/relocatable ELF and PE coverage. New real backend parity tests compare ordinary functions including `main`, exact ranges/listing/CFG, C, UTF-16 annotations and low/high P-code. An actual readonly-global constant-propagation mismatch caused by setting broad DecompileOptions was caught and fixed by keeping the same native defaults as Headless. Failed measurements are retained as failures.

The optional PyGhidra backend does not install Ghidra, JDK, Python or packages and never falls back silently. Headless remains the default. Native/plugin/format failures are reported without substituting another engine's output. See [ENGINE_PERFORMANCE.md](ENGINE_PERFORMANCE.md), [PYGHIDRA_WORKER.md](PYGHIDRA_WORKER.md) and [TEST_REPORT.md](TEST_REPORT.md) for actual results, budgets and verification limits.
