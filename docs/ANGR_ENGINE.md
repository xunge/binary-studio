# angr static analysis engine

The worker uses the installed angr directly. The validated environment is
Python 3.12.16 arm64, angr 10.0.7, CLE 10.0.7, archinfo 10.0.7, PyVEX 10.0.7,
and Capstone 5.0.9. Versions come from `importlib.metadata` after real imports.
In angr 10, Claripy is `angr.claripy` backed by `angr.rustylib.claripy`; AIL is
`angr.ailment` backed by Rust classes. Their standalone packages are absent.
Detection records the integrated version and module paths instead of requiring
obsolete standalone imports. The optional Unicorn native library fails to
load on this machine and is unused by CFGFast, lifting, or the decompiler.

`open` creates one `angr.Project(path, auto_load_libs=False)` and retains the
CLE loader and main object. `analyze` performs real CFGFast and retains its
Knowledge Base and Function Manager. Subsequent queries reuse these objects.
Only the real fast analysis mode exists. A `full` request is explicitly
unsupported. Main-object code functions exclude external SimProcedures and
alignment objects. Function ranges come from actual blocks rather than
entry-plus-summed-size intervals. Imports/PLT functions preserve their identity.

The decompiler runs only for requested functions and uses actual
`project.analyses.Decompiler(function, cfg=cfg.model, preset=...)` output.
It validates a nonempty `codegen.text`. Actual C codegen position mappings
whose nodes carry instruction address tags are converted from Python Unicode
codepoint offsets into UTF-16 offsets. This follows the installed CConstruct
renderer advancing positions by `len(s)`. Missing/unknown mappings return
empty annotations with `AddressMappingUnsupported`; no guessed line mappings
are generated. Unicode astral-character conversion is separately tested.

VEX pages retain IMark-derived instruction relationships and real typed
statements, register/temp operations, expressions, next and jumpkind.
AIL pages expose the actual simplified Clinic `cc_graph` with its distinct
stage name and expression hierarchy. The worker does not claim that graph is
unoptimized AIL or final region-simplified AIL. Both use authenticated,
revision-bound pagination. Query/graph caches are bounded; see the
[protocol](ANGR_WORKER_PROTOCOL.md).

Actual generated-sample validation on 2026-12-01 covered 21 binaries:

| Samples | Count | Load / functions / assembly / CFG / calls / decompile / VEX / AIL | File mappings |
| --- | ---: | --- | --- |
| Linked x86-64 ELF | 1 | Verified real contents | Verified |
| Linked AArch64 ELF | 1 | Verified real contents | Verified |
| x86-64 PE | 1 | Verified real contents | Verified |
| ELF relocatable objects, x86-64/AArch64 | 2 | Verified real contents | Unsupported, retained limitation |
| x86-64 Mach-O O0–O3, normal and stripped | 8 | Verified real contents | Verified |
| ARM64 Mach-O O0–O3, normal and stripped | 8 | Verified real contents | Verified |

The standalone `detect` operation deliberately reports only the portable
controlled AMD64 ELF capability it reruns in every selected Python environment.
The broader matrix above describes the actual installed environment and real
project samples, not a universal compatibility claim for every angr version.
No Mach-O input was replaced with Blob or another format. ET_REL mapping
remains unsupported for cross-engine unique-file-offset matching.

The first successful matrix run observed these medians across 21 samples,
with one worker per sample, serial operation, and one selected function per
sample: open including dependency imports 471.305 ms, CFGFast 4.474 ms,
functions 0.132 ms, disassembly 0.412 ms, function CFG query 0.406 ms,
decompilation 71.263 ms. These are one-run observations across distinct small
inputs, not repeated benchmark estimates or cross-engine comparisons. Each
Mach-O optimization/stripping variant is counted separately. The test emits
an operation-level JSON report to the system temporary directory.

Run the Python tests using the configured angr Python:

```sh
"$HOME/.binary-studio/engines/angr/bin/python" -m unittest discover -s tests/python -v
```

The real matrix requires generated samples; missing inputs fail instead of
skipping all installed-angr integration. Additional tests cover strict frames,
protocol versions, native/Python stdout pollution, bounded input/output,
64-bit address strings, real CFG and pseudocode content, VEX/AIL pages,
revision invalidation, Unicode coordinates, configuration allowlists, and
real CLE file mappings. Node lifecycle, four-engine comparison, export and
Electron GUI results are reported by their corresponding project tests;
these Python tests do not establish GUI acceptance.

Limitations: fast analysis only; strings and xrefs remain explicitly partial;
ET_REL cross-engine mappings are unsupported; no ARM32/Thumb real-sample
validation; pseudocode mappings exist only where the actual codegen provides
them; AIL may fail independently of VEX; max-function-size and parent process
budgets can stop complex decompilation. No target execution, dynamic emulation,
whole-program decompilation, network model or package installation is performed.

Primary references: [angr 10.0.7 decompiler API](https://docs.angr.io/en/v10.0.7/api/angr.analyses.decompiler.html),
[angr decompiler pipeline](https://docs.angr.io/en/latest/analyses/decompiler.html).
The installed 10.0.7 source is authoritative for the integrated module paths,
Clinic graph stage, codegen position semantics and actual preset allowlist.
