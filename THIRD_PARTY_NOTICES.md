# Third-party notices

External analysis engines are user-installed programs, not bundled by this application. Their dependencies, runtime libraries and plugins carry their own notices. The following links identify upstream license texts; use the notices for the exact installed release when redistributing it.

| Project | License / upstream notices | Use |
| --- | --- | --- |
| [Rizin](https://github.com/rizinorg/rizin) | [LGPL v3](https://github.com/rizinorg/rizin/blob/dev/COPYING.LESSER), incorporating [GPL v3](https://github.com/rizinorg/rizin/blob/dev/COPYING); components may differ | External default engine |
| [rz-ghidra](https://github.com/rizinorg/rz-ghidra) | [LGPL v3](https://github.com/rizinorg/rz-ghidra/blob/dev/COPYING), Ghidra core has separate notices | External optional Rizin plugin |
| [radare2](https://github.com/radareorg/radare2) | [Primarily LGPL v3, mixed component licenses](https://github.com/radareorg/radare2/blob/master/COPYING.md) | External optional backend |
| [r2ghidra](https://github.com/radareorg/r2ghidra) | [GPL v3](https://github.com/radareorg/r2ghidra/blob/master/COPYING), Ghidra core has separate notices | External optional plugin |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | [Apache 2.0](https://github.com/NationalSecurityAgency/ghidra/blob/master/LICENSE), additional bundled notices | User-installed full Headless backend (12.2 tested) |
| [angr](https://github.com/angr/angr) | [BSD 2-clause](https://github.com/angr/angr/blob/master/LICENSE), dependencies have separate licenses | Backend planned |

## Existing runtime libraries

Local package metadata reports MIT for Electron 44.11.6, Vue 3.5.46, Pinia 4.1.0, Monaco Editor 0.58.0, Dockview Vue 8.11.0, Vue Flow 1.48.2, TanStack Vue Virtual 3.13.55 and Zod 4.6.7. ELK.js 0.12.2 reports `EPL-2.0 OR GPL-3.0-or-later`. These packages and transitive dependencies retain their individual LICENSE/NOTICE files inside their distribution packages; this inventory does not replace those files or their copyright notices.

No new npm runtime dependency was added for multi-engine support.


Binary Studio's own Java export/probe script is shipped under resources/engines/ghidra/scripts. The full Ghidra distribution, JDK and native decompiler remain user-installed; no upstream Ghidra source or binary distribution is embedded by this change. Its Apache 2.0 and bundled-component notices continue to apply to the installed engine.
