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

## Later stages

[angr](https://docs.angr.io/) and Python/venv execution remain unimplemented. Its path field is reserved configuration, not a functioning engine. Full Ghidra is distinct from rz-ghidra and r2ghidra.
