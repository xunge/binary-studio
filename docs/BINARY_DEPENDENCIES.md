# Static dependency and symbol candidates

`BinaryDependencyProvider` inspects original files through bounded Main-owned file handles. It verifies SHA256 before and after inspection. No dependency is loaded or executed, no search path is fetched, and no network resolution takes place. Tables are limited to16,384 records,8 MiB per read and24 MiB cumulative reads; strings are bounded at4 KiB. File offsets and virtual addresses use checked BigInt arithmetic; truncated reads and invalid ranges fail explicitly.

- ELF: DT_NEEDED, SONAME, distinct RPATH/RUNPATH, dynamic imports/exports and symbol-version requirements/definitions.
- PE: named/ordinal imports, exports and forwarders. A forwarder is retained as evidence rather than fabricated local code.
- Mach-O: declared dylib install names, load/rpath evidence, dyld chained imports and export-trie symbols. Unsupported or incomplete structures retain warnings.

The resolver checks format, architecture/bits, declared library identity or filename, symbol/ordinal and ELF version. Results are **UniqueCandidate**, **MultipleCandidates**, **Unresolved**, or **Unsupported**. These are static candidates, never runtime-confirmed calls. Duplicate compatible providers remain ambiguous. Architecture mismatches, absent libraries and unresolved indirect relationships are not approximated.

The Project Dependencies tool explicitly inspects or refreshes files, displays a Vue Flow candidate graph and source/reverse edge evidence, resolves an import, and can switch to a candidate binary. Clicking a real export address requires an appropriate analyzed/saved target context; otherwise it asks for explicit analysis. Candidate cache is keyed by binary identity and project epoch, saved with the workspace for offline inspection, cancellable and invalidated on project close. Readonly projects can inspect their saved dependency index and resolve imports without a write permission check. One missing/changed file is reported separately and does not suppress the other files.

Generate genuine small shared-library fixtures with `bash scripts/generate-dependency-samples.sh`. It requires clang and LLD (`ld.lld`, `lld-link`, `ld64.lld`); compilation failures remain failures. Sources exercise real ELF SONAME/version/RPATH, PE ordinal/forwarder and Mach-O chained import/export relationships. Nothing is run. Five parser/resolver unit tests validate their real bytes. The Electron workspace-tools check imports six genuine consumer/library files, verifies three format-specific candidate edges, resolves and clicks the ELF symbol candidate, and verifies zero engine startup before explicit Analyze.

Limits: bounded parsing is not exhaustive format coverage or security certification; Mach-O universal-slice and uncommon dyld/import encodings can report partial/unsupported. Shared-library candidates do not prove runtime loader choices, interposition or indirect calls. Dynamic analysis and Binary Diff remain outside this release.
