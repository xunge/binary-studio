# Third-party notices

External analysis engines are user-installed programs, not bundled by this application. Their dependencies, runtime libraries and plugins carry their own notices. The following links identify upstream license texts; use the notices for the exact installed release when redistributing it.

| Project                                                    | License / upstream notices                                                                                                                                              | Use                                                |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| [Rizin](https://github.com/rizinorg/rizin)                 | [LGPL v3](https://github.com/rizinorg/rizin/blob/dev/COPYING.LESSER), incorporating [GPL v3](https://github.com/rizinorg/rizin/blob/dev/COPYING); components may differ | External default engine                            |
| [rz-ghidra](https://github.com/rizinorg/rz-ghidra)         | [LGPL v3](https://github.com/rizinorg/rz-ghidra/blob/dev/COPYING), Ghidra core has separate notices                                                                     | External optional Rizin plugin                     |
| [radare2](https://github.com/radareorg/radare2)            | [Primarily LGPL v3, mixed component licenses](https://github.com/radareorg/radare2/blob/master/COPYING.md)                                                              | External optional backend                          |
| [r2ghidra](https://github.com/radareorg/r2ghidra)          | [GPL v3](https://github.com/radareorg/r2ghidra/blob/master/COPYING), Ghidra core has separate notices                                                                   | External optional plugin                           |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | [Apache 2.0](https://github.com/NationalSecurityAgency/ghidra/blob/master/LICENSE), additional bundled notices                                                          | User-installed full Headless backend (12.2 tested) |
| [angr](https://github.com/angr/angr)                       | [BSD 2-clause](https://github.com/angr/angr/blob/master/LICENSE), dependencies have separate licenses                                                                   | User-installed independent backend (10.0.7 tested) |

## Existing runtime libraries

Local package metadata reports MIT for Electron 44.11.6, Vue 3.5.46, Pinia 4.1.0, Monaco Editor 0.58.0, Dockview Vue 8.11.0, Vue Flow 1.48.2, TanStack Vue Virtual 3.13.55 and Zod 4.6.7. ELK.js 0.12.2 reports `EPL-2.0 OR GPL-3.0-or-later`. These packages and transitive dependencies retain their individual LICENSE/NOTICE files inside their distribution packages; this inventory does not replace those files or their copyright notices.

No new npm runtime dependency was added for multi-engine support.

Binary Studio's own Java export/probe script is shipped under resources/engines/ghidra/scripts. The full Ghidra distribution, JDK and native decompiler remain user-installed; no upstream Ghidra source or binary distribution is embedded by this change. Its Apache 2.0 and bundled-component notices continue to apply to the installed engine.

## angr worker dependencies in V0.3.3

Binary Studio ships its own Python worker/protocol/analysis adapters under `resources/engines/angr`; it does not bundle or automatically install Python, angr, native libraries or their distributions. The verified environment uses Python 3.12.16 arm64, angr/CLE/archinfo/PyVEX 10.0.7 and Capstone 5.0.9. Installed distribution metadata reports `BSD-2-Clause` for angr, CLE and archinfo, and `BSD-2-Clause AND GPL-2.0-or-later` for PyVEX. Native/transitive components retain their own licenses and notices, including LibVEX and Capstone; consult the exact installed distribution before redistribution.

This angr version supplies Claripy and AIL through `angr.claripy` and `angr.ailment`; neither a missing standalone distribution nor an absent optional Unicorn installation causes Binary Studio to install another package. The controlled dependency probe performs actual imports and a real CFG/decompiler self-test. No upstream angr output is replaced with another engine's decompilation.

## Optional resident Ghidra Python bridge

The optional resident backend uses externally installed PyGhidra3.2.0 and JPype1.5.2 in the verified Ghidra12.2/Python3.12.16 environment. Both installed distribution metadata identify Apache2.0 licensing; see the [Ghidra license](https://github.com/NationalSecurityAgency/ghidra/blob/master/LICENSE) and [JPype license](https://github.com/jpype-project/jpype/blob/master/LICENSE). Binary Studio ships its own controlled Python adapters, not the PyGhidra/JPype, Ghidra, JDK or native decompiler distributions. Existing upstream/transitive notices continue to apply. No new npm runtime dependency was added.
