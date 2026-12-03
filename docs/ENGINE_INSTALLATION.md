# Analysis engines

Open **Settings · Analysis Engines** from the welcome screen, **Engines** in the toolbar, or **File → Analysis Engines…**. Enable the required engine, choose a default, optionally Browse to its executable and set the timeout. **Save & Test Connection** saves and detects; **Detect** rechecks saved settings. **Reset** resets a row locally; Save applies it.

No engine is installed automatically. Optional engine absence does not prevent the default Rizin workflow. Missing engines remain disabled in the toolbar selector and show diagnostic output and official links. Custom paths are executable files, not shell commands; command arguments cannot be entered here.

## Rizin / rz-ghidra

- [Rizin](https://github.com/rizinorg/rizin) and [installation](https://rizin.re/install/).
- [rz-ghidra](https://github.com/rizinorg/rz-ghidra): install a release compatible with the installed Rizin version.
- Search order: custom path, `BINARY_STUDIO_RIZIN`, PATH, Homebrew `/opt/homebrew/bin` and `/usr/local/bin`, then the corresponding `opt/rizin/bin` directories.
- Tested: Rizin 0.9.1, rz-ghidra 0.9.0, ARM64 and x86-64 Mach-O.

## radare2 / r2ghidra

- [radare2](https://github.com/radareorg/radare2), [r2pipe](https://github.com/radareorg/radare2-r2pipe), [r2ghidra](https://github.com/radareorg/r2ghidra).
- Search order: custom path, `BINARY_STUDIO_RADARE2`, PATH, Homebrew bin and opt directories.
- Set a custom path if your executable is named only `r2`.
- Install r2ghidra separately to enable structured `pdgj` decompilation. Static analysis remains usable without it. There is no `pdc` fallback presented as Ghidra.
- Verified 2026-12-01: radare2 6.2.6 (`+0 abi:174`, darwin-arm_64), r2ghidra 6.2.6 as reported by `Lcj`. Rizin and radare2 run concurrently in separate processes and use separate plugin directories.
- Query actual paths with `radare2 -H R2_USER_PLUGINS` and `rizin -H RZ_USER_PLUGINS`. On this macOS host they resolve to `~/.local/share/radare2/plugins` and `~/.local/lib/rizin/plugins`, respectively. r2ghidra is loaded from `core_ghidra.dylib`; its help displays `pd:gj` although the executable command is `pdgj`.
- To inspect your install: `radare2 -v`, `radare2 -q -N -c 'Lcj' malloc://1`, and `radare2 -q -N -c 'pdg?' malloc://1`. `R2_NOPLUGINS=1` intentionally disables shared plugins; the acceptance test confirms static analysis remains usable and decompilation returns Unsupported.
- If radare2 is missing, install it yourself with `brew install radare2`. For a matching optional plugin, use the upstream r2ghidra instructions or `r2pm -ci r2ghidra` in your own environment. Binary Studio does not execute those installation commands or upgrade Rizin. Run `npm run test:integration` after installing; an unavailable engine is reported as Skipped, never Passed.

## Full Ghidra

[Full Ghidra](https://github.com/NationalSecurityAgency/ghidra) is now a registered independent backend. Tested Ghidra 12.2 PUBLIC requires JDK 25 according to its own application.properties; this host uses OpenJDK 25.0.5.1. Configure a compatible JDK home in Analysis Engines instead of upgrading system Java automatically.

Set an installation directory containing `support/analyzeHeadless`, or its exact Headless executable. Homebrew's `libexec` layout, `GHIDRA_INSTALL_DIR`, `BINARY_STUDIO_GHIDRA_HEADLESS` and PATH are supported. Java/script/native decompiler diagnostics are visible in the engine row. Full mode uses real Ghidra defaults; Fast is explicitly unsupported. Advanced startup/analysis/query/decompile limits are separate. Details and resource/layout tests are in [GHIDRA_ENGINE.md](GHIDRA_ENGINE.md).

## angr / Python

[angr](https://angr.io/) is an independent static analysis/decompiler backend. Configure its **Python executable**, not an angr CLI or arbitrary script. Detection searches, in order:

1. The configured Python path, which is authoritative if supplied.
2. `BINARY_STUDIO_ANGR_PYTHON`.
3. `~/.binary-studio/engines/angr/bin/python` (`Scripts/python.exe` on Windows).
4. Available system Python candidates.

A dedicated Python 3.12 venv is the recommended layout. Binary Studio does not create it, use Conda, install requirements, upgrade packages or change the user's environment. Point Settings to an existing interpreter, or set `BINARY_STUDIO_ANGR_PYTHON` before starting the application. The checked-in `resources/engines/angr/requirements.txt` records the versions actually verified in this release; it is not executed automatically.

The observed installation is **Python 3.12.16 arm64; angr, CLE, archinfo and PyVEX 10.0.7; Capstone 5.0.9**. This angr version integrates Claripy and AIL as `angr.claripy` and `angr.ailment`. Do not add old standalone packages merely to satisfy legacy import names. The detector checks real imports, installed dependency versions, Python architecture and a controlled ELF CFGFast/native decompiler self-test. Optional Unicorn is not needed for this workflow.

Settings show Available, Not Installed, Misconfigured, Disabled, Unsupported, Timeout or Failed with real diagnostics. A successful dependency probe verifies its controlled AMD64 ELF sample; it does not claim that every target architecture/format works. The real target matrix includes linked x86-64/AArch64 ELF, x86-64 PE, ARM64/x86-64 Mach-O and ELF objects, with per-capability limits retained. Thumb byte-address handling has a real controlled decoder test; a complete ARM32 format workflow remains unverified. Consult [ANGR_ENGINE.md](ANGR_ENGINE.md) and [TEST_REPORT.md](TEST_REPORT.md) for the actual matrix.

angr supports **Fast (CFGFast)** only; Full is explicitly unsupported. Startup/analysis/query/decompiler timeouts are independent. `maxConcurrentTasks` is bounded to 1–4, `maxWorkerMemory` to 256–16384 MiB (default 2048), and `maxResponseBytes` to 64 KiB–32 MiB (default 8 MiB). CFGFast options are an allowlisted set of booleans. Decompiler configuration accepts the supported optimization preset and function-size budget; arbitrary Python is not accepted. Settings version 3 migrates prior configurations without discarding existing engine paths, options, timeouts or the default.

Each session owns a persistent Python worker. Cancelling or timing out active work terminates that worker and invalidates the session; reopening creates a fresh session and analysis. Window/file/application close cleans up owned process trees. Worker startup/resource problems are reported rather than silently switching providers.

Run `npm run test:worker` to test the discovered actual interpreter and `npm run test:integration` for real Node-to-worker interfaces. See [ANGR_WORKER_PROTOCOL.md](ANGR_WORKER_PROTOCOL.md) for framing and [ENGINE_PERFORMANCE.md](ENGINE_PERFORMANCE.md) for measured resource use. Full Ghidra remains a separate engine from both plugins and angr.

## Optional resident Ghidra environment

Headless remains the compatible default. To use Resident Worker, select it under Settings → Analysis Engines → Ghidra and supply an existing PyGhidra Python environment. The tested pair is Ghidra12.2 / PyGhidra3.2.0, with JDK25.0.5.1 and Python3.12.16 arm64. Binary Studio does not install or upgrade these components. The actual version-specific Ghidra distribution supplies its matching PyGhidra package and [upstream API documentation](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/PyGhidra/src/main/py/README.md).

Detection prefers explicit Python Path, then `BINARY_STUDIO_PYGHIDRA_PYTHON`, then `~/.binary-studio/engines/pyghidra/bin/python` (Windows Scripts/python.exe). An explicit bad selection fails rather than silently switching environments. Set Ghidra Install Directory or Headless executable, Java Home and separate startup/analysis/query/decompilation deadlines. JVM memory and measured process-tree RSS have separate budgets. Existing engine paths, enabled states, defaults, historical userData and records are retained. Backend changes affect new sessions: close/reopen the file for the new backend.

Installation, if needed on another machine, is a separate user action: create a dedicated Python virtual environment and install the wheel supplied with the selected Ghidra distribution, using that environment's `python -m pip`. Do not replace the existing angr environment or upgrade the installed Ghidra/JDK merely to enable this optional backend. No dependency installation was performed during this implementation. See [PYGHIDRA_WORKER.md](PYGHIDRA_WORKER.md) for resource paths, precise protocol, lifecycle and test commands.

Resident worker processes and CPU search/statistics threads additionally share a global reservation of eight workers and half of physical RAM capped at 8192 MiB. Configured per-worker maxima are not promises that multiple workers can all start together. Oversubscription fails explicitly; close a retained session or lower its budget. See MULTI_ENGINE_ARCHITECTURE for exclusions and per-provider limits.
