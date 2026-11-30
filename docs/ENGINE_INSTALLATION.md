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
- Not installed on the validation host; actual radare2 response compatibility and cross-engine GUI switching are unverified. Run `npm run test:integration` after installation; skips must become passing real tests before treating a version as supported.

## Later stages

[Full Ghidra](https://github.com/NationalSecurityAgency/ghidra) and [angr](https://docs.angr.io/) are not registered backends in stage one. Ghidra Java/headless paths and angr Python/venv paths are deferred to the backend implementation stages. They are different engines from rz-ghidra/r2ghidra.
