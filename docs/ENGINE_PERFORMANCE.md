# Engine performance observations

Measured 2026-12-01 on the local macOS Apple Silicon host with Ghidra 12.2 and JDK 25.0.5.1. The first sections describe historical small fixtures; the later V0.3.2 section records a separate actual large-file benchmark. Concurrent build/test load changes wall times.

The first real ARM64 O0 run measured approximately:

| Operation                                            |                                  Wall time |
| ---------------------------------------------------- | -----------------------------------------: |
| Ghidra detection / Java Script probe                 | 2.4 s before the expanded native self-test |
| Cold import with no automatic analysis               |                                      2.7 s |
| Automatic analysis of the existing Program           |                                      3.8 s |
| First function batch (listing/CFG/decompiler/P-code) |                                      2.6 s |
| Same-function cache read                             |                              no JVM launch |

The complete initial successful matrix observed roughly 2.5–5.3 s import, 3.2–5.5 s automatic analysis and 2.6–5.6 s first function batch depending on sample/load. Typical native decompiler time within the batch was approximately 16–51 ms; JSON/token/graph/P-code export approximately 250–292 ms. Most end-to-end query latency is JVM/application startup and Program loading, not native decompilation. Logs contain exact per-sample measurements and counters during integration runs.

`getAnalysisProvenance` records cumulative `import`, `analysis`, `function`, `refs` and `linear` subprocess durations. `jvmStartup` is measured from Headless's explicit startup timing and is **nested** in those durations. `nativeDecompileMs` and `queryExportMs` are measured by the Java script; they are also nested in function duration. `cacheHits` and `cacheQueryMs` report reuse. Do not add nested timing fields to claim a larger total. SHA256/configuration identity and analysis revision accompany these measurements.

The backend batches metadata once and a function's related views together, uses bounded caches, serializes project access and defaults to a single JVM task. Repeated listing/CFG/decompile/P-code requests for the current function cause no additional import, analysis or JVM. Reanalysis invalidates those caches and reuses the Program.

The measured seconds-long latency is an explicit limitation for uncached navigation. A future, separately measured PyGhidra resident worker could reduce startup overhead. This version does not ship both backend designs. That historical small-fixture run did not measure large-file RSS or Windows/Linux timing. V0.3.2 measurements follow below; no comparative correctness score is produced.

## Final 0.3.1 matrix measurements

The final release run recorded 18 Ghidra sample rows (16 Mach-O, two ELF objects). Values below are real measurements in milliseconds; test/build load was present.

| Field                                     |  Minimum |   Median |  Maximum |
| ----------------------------------------- | -------: | -------: | -------: |
| Import subprocess                         | 2497.667 | 3111.063 | 4605.946 |
| Automatic-analysis subprocess             | 3356.339 | 4184.168 | 6599.064 |
| First function subprocess                 | 2709.188 | 3189.204 | 5042.900 |
| Native decompilation within function      |   14.989 |   24.474 |   37.569 |
| Function export within function           |  249.172 |  273.855 |  305.828 |
| Cumulative cached promise reads in sample |    0.003 |    0.006 |    0.021 |

Cache timings exclude IPC, serialization and Monaco rendering, and are accumulated over the sample's cache hits. They are not an end-to-end UI response measurement. The current function batch is computed only for the requested function; other functions are not eagerly decompiled.

## Reproducible large-file benchmark

`scripts/benchmark-large.mts` runs the existing `EngineManager` registry with the real Rizin, radare2, Ghidra and angr implementations. Run it from the repository root with Node 24 and installed dependencies. It performs static analysis only; it never executes the target binary. A required absolute `BINARY_STUDIO_BENCHMARK_PATH` must identify an existing regular file of at least 10 MiB. Small generated fixtures are rejected before engine work starts.

```sh
BINARY_STUDIO_BENCHMARK_PATH=/absolute/path/to/large/binary \
  ANALYSIS_TIMEOUT_MS=120000 QUERY_TIMEOUT_MS=30000 FUNCTION_QUERY_LIMIT=3 \
  BENCHMARK_CONCURRENCY=1 BINARY_STUDIO_BENCHMARK_OFFSETS=0x3568,0x74a70 \
  node --experimental-strip-types scripts/benchmark-large.mts \
  > /tmp/binary-studio-large-benchmark.json
```

The JSON on stdout records OS/release, CPU model/count, architecture, physical memory, Node version, exact file size in bytes, engine detection results and actual opened engine versions. Engine diagnostics go to stderr. Existing `BINARY_STUDIO_RIZIN`, `BINARY_STUDIO_RADARE2`, `BINARY_STUDIO_GHIDRA_HEADLESS`, `GHIDRA_INSTALL_DIR`, and `BINARY_STUDIO_ANGR_PYTHON` discovery overrides continue to apply. A missing engine is a reported failure, not a fabricated measurement.

Each engine runs in a fresh Node supervisor worker and analysis session, with a fresh Ghidra project or persistent angr Python worker. `BENCHMARK_CONCURRENCY` accepts 1 (serial) or 2; default 2. `ENGINES=rizin,radare2,ghidra,angr` optionally selects a subset. Rizin, radare2 and Ghidra use Full analysis; angr uses the actual supported CFGFast Fast mode. These modes perform different analyses and do not establish equivalent coverage. “Cold” means a fresh application session, with the OS page cache retained. Detection, open/import, analysis and function enumeration have separate measurements.

For matched navigation measurements, `BINARY_STUDIO_BENCHMARK_OFFSETS` supplies distinct comma-separated hexadecimal file offsets, up to `FUNCTION_QUERY_LIMIT` (2 or 3). Each engine must expose exactly one eligible main-object, non-thunk function entry with exactly one real file mapping at an offset. Missing and ambiguous entries are recorded in `selectionErrors`; they receive no substitute function or fabricated latency. The output retains the actual name, virtual address and unique file offset. Without this option, sampling uses deterministic positions in each provider's function list and is explicitly not matched across engines.

Each query batch requests disassembly, CFG, decompilation and IR together; angr additionally requests actual AIL. Ghidra coalesces its views into one function bundle; angr serializes requests through its persistent worker. Operation wall times therefore include queueing/bundling and are nested inside the batch duration. VEX/AIL summaries describe bounded first pages, including their real analysis stage and whether a continuation exists. They do not measure serialization of the complete IR. Unsupported and failed operations retain their individual errors. The first selected function is then queried again. Provenance before and after each batch retains real cache counters, dependency versions, phase durations and configuration. Distinct-batch statistics include the successful sample count and median; nearest-rank P95 is emitted only with at least three samples. Repeat latency is reported separately.

`ANALYSIS_TIMEOUT_MS` defaults to 60000 and bounds each detection, cold-open and analysis stage separately. `QUERY_TIMEOUT_MS` defaults to 20000 and bounds each query batch and enumeration; these limits are also configured on the engines. A worker supervisor allows three analysis-stage budgets, `FUNCTION_QUERY_LIMIT + 2` query budgets and 20 seconds overhead, then requests cancellation; it permits another 15 seconds for cleanup before terminating the current worker process tree. Failure, timeout, cancellation, missing provenance and absent metrics remain explicit, with unavailable values represented as `null`. Inspect each engine's status and individual query results even when the benchmark command exits normally.

On systems supporting `ps`, the parent samples RSS every 500 ms. It discovers live descendants of each worker and attributes only recognized Rizin/radare2/Java/headless/Python roots and their descendants. The report includes observed PIDs and phase peaks; the Node worker is excluded. These are sampled sums of process RSS, not OS high-water marks, unique physical memory, or instantaneous total machine consumption. Short-lived subprocesses can be missed. RSS remains `null` when no attributable process was observed, including unsupported sampling environments. Detection JVMs may contribute to the detection phase. Concurrent engines can compete for CPU, disk and memory, and the page cache is shared.

Provenance is retained as returned by the actual engine/manager. Native decompiler/export/JVM timings can be nested inside subprocess timings and must not be summed as independent costs. This harness does not measure Electron IPC, rendering, UI interaction latency or comparative correctness.

### Historical V0.3.2 large-file run, 2026-12-01

The final run used the actual Homebrew `xgettext` Mach-O ARM64 executable at `/opt/homebrew/Cellar/gettext/1.0/bin/xgettext`, exactly **13,751,632 bytes**. All three provenance records agree on SHA256 `bfe6070f6e6800544427ffb20be074f5e157b23ac517e752e07d669e2056a2fb`, independently checked with `shasum -a 256`. The host reported Darwin 27.0.0, Apple M5, 10 logical CPUs, 17,179,869,184 bytes physical memory, arm64 and Node v24.11.1. The benchmark ran from 07:03:45.788 to 07:04:50.219 UTC, with Full mode, concurrency 2, 120000 ms analysis-stage budgets, 15000 ms query budgets and two distinct functions per engine. Concurrent development/test work was present; this is one observation, not a distribution.

| Engine/version                 | Cold open ms | Full analysis ms | Functions | Distinct query 1 ms | Distinct query 2 ms | Same-function repeat ms | Sampled peak RSS bytes |
| ------------------------------ | -----------: | ---------------: | --------: | ------------------: | ------------------: | ----------------------: | ---------------------: |
| Rizin 0.9.1 / Homebrew 0.9.1_2 |       86.616 |         5827.294 |      1344 |             527.873 |              19.527 |                 550.994 |              241467392 |
| radare2 6.2.6 / ABI 174        |       92.378 |         5843.263 |      1195 |             121.479 |              16.134 |                  10.196 |              116342784 |
| Ghidra 12.2                    |     3539.765 |        40482.009 |      1196 |            5157.503 |            5227.726 |                   0.191 |             1478901760 |

Every engine completed its analysis and both function-query batches. Rizin's IR requests explicitly failed with `UnsupportedCapability: Rizin IL`; its disassembly, CFG and decompilation succeeded. radare2 returned real ESIL. Ghidra returned instruction and High P-code for both samples: 3459/19757 operations at `0x100003568` and 14861/5716 at `0x100074a70`, with 1267 and 4059 actual disassembly rows respectively. The same-function Ghidra batch increased `cacheHits` from 6 to 10 and measured 0.191 ms in process, excluding UI/IPC/serialization. Rizin/radare2 repeat times make no cache claim.

These query times are not matched-function comparisons: providers expose different function lists, counts and ordering. Rizin sampled `0x100003568`/`0x1000a2fbc`; radare2 sampled `0x1000b8f5c`/`0x1000b2384`; Ghidra sampled the addresses above. Small wrappers can appear even after excluding provider-marked thunks. All provenance completeness values remain `partial`. Ghidra logged two `VarnodeContext: out of address spaces` warnings at `0x10007e000`; they remain in the JSON. Successful operations therefore do not establish complete analysis or comparative correctness.

The complete final JSON is retained in [benchmarks/2026-12-01-xgettext.json](benchmarks/2026-12-01-xgettext.json). Raw final output and stderr were also written to `/tmp/binary-studio-large-xgettext-final-benchmark.json` and `/tmp/binary-studio-large-xgettext-final-benchmark.log` on the measurement host. An earlier first/last-function sample is retained separately as `/tmp/binary-studio-large-xgettext-benchmark.json`; its last Ghidra entry landed in EXTERNAL memory and returned zero listing rows, which motivated explicit thunk exclusion and first/middle sampling. An earlier 64,814,240-byte Node executable run with only 15000 ms budgets timed out on Rizin/radare2 analysis and Ghidra cold import; those failures remain in `/tmp/binary-studio-large-benchmark.json` and are not counted as successful latency measurements. No Windows/Linux run or end-to-end UI latency measurement was performed.

## V0.3.3 four-engine matched-entry observations

Two actual runs on 2026-12-01 used the same 13,751,632-byte ARM64 Mach-O `xgettext` and SHA256 `bfe6070f6e6800544427ffb20be074f5e157b23ac517e752e07d669e2056a2fb`. Both selected **unique function entry file offsets `0x3568` and `0x74a70`** in all four engines, with no missing/ambiguous selections and no substituted functions. Every provenance SHA256 agreed. The installed versions were Rizin 0.9.1, radare2 6.2.6, Ghidra 12.2/JDK 25.0.5.1 and angr/CLE/archinfo/PyVEX 10.0.7 with Capstone 5.0.9 and Python 3.12.16 arm64. Claripy and AIL are integrated in this installed angr version; their absence as standalone distributions was not treated as an installation failure.

Budgets were 120,000 ms per detection/open/analysis stage, 30,000 ms per query batch and 2,048 MiB per angr worker. The serial run lasted 91.606 s, from 13:41:23.084 to 13:42:54.690 UTC. The concurrency-2 run lasted 75.052 s, from 13:43:23.770 to 13:44:38.822 UTC. Serial means the harness scheduled one engine at a time; other development/test activity remained present on this shared host. These are one serial and one concurrent observation, without page-cache flushing or repeated independent trials.

Each engine has **two distinct-function samples per run**. Medians below describe those two batches; P95 is deliberately absent with this sample count. Batch 1/2 correspond to the listed file offsets in order. All times are milliseconds; RSS is sampled engine-process-tree bytes and excludes the Node supervisor.

| Scheduling    | Engine  |     Open |  Analysis | Functions |  Batch 1 |  Batch 2 | Batch median (n=2) | Repeat first | Peak RSS bytes |
| ------------- | ------- | -------: | --------: | --------: | -------: | -------: | -----------------: | -----------: | -------------: |
| Serial        | Rizin   |   48.491 |  4819.772 |      1344 |  446.728 |  395.027 |            420.878 |      413.252 |      252002304 |
| Serial        | radare2 |   54.274 |  6001.915 |      1195 | 1817.285 | 3137.329 |           2477.307 |     1858.137 |      207421440 |
| Serial        | Ghidra  | 4054.689 | 40399.433 |      1196 | 4986.074 | 4687.544 |           4836.809 |        0.098 |     1323220992 |
| Serial        | angr    |  658.833 |  9841.421 |      5811 | 2568.240 |   55.712 |           1311.976 |       11.925 |      535904256 |
| Concurrency 2 | Rizin   |   50.454 |  5659.190 |      1344 |  574.909 |  540.620 |            557.765 |      580.792 |      270696448 |
| Concurrency 2 | radare2 |   54.364 |  5536.266 |      1195 | 1999.752 | 3334.529 |           2667.141 |     2035.064 |      212598784 |
| Concurrency 2 | Ghidra  | 4546.548 | 47134.271 |      1196 | 5646.154 | 6392.896 |           6019.525 |        0.065 |     1378123776 |
| Concurrency 2 | angr    |  929.348 | 15634.802 |      5811 | 4390.566 |   82.937 |           2236.752 |       23.716 |      420003840 |

Every selected function returned real disassembly, CFG and C pseudocode. Rizin IL remained explicitly unsupported; radare2 returned ESIL; Ghidra returned instruction and High P-code; angr returned real VEX and Clinic AIL. Ghidra's actual `VarnodeContext: out of address spaces` warning at `0x10007e000` remains in the raw logs. CLE's actual Mach-O load-command warnings and angr decompiler diagnostics also remain recorded. Completion does not establish complete or equivalent recovery.

The entries match, but the recovered function bodies differ substantially. At file offset `0x3568`, the disassembly row counts were Rizin 842, radare2/Ghidra 1267 and angr 841. At `0x74a70`, Rizin/angr returned 30 rows while radare2/Ghidra returned 4059. angr's second pseudocode contained 667 characters, versus Ghidra's 87,370; these timings therefore do not compare equivalent recovered bodies. Differences in function boundaries, coverage, analysis mode and IR work prevent interpreting latency or function count as a correctness ranking.

angr's persistent worker reported these actual nested phase measurements:

| Worker phase                         | Serial ms | Concurrency 2 ms |
| ------------------------------------ | --------: | ---------------: |
| Python/import startup                |   534.370 |          783.346 |
| CLE file load                        |    78.072 |           92.031 |
| CFGFast                              |  9840.719 |        15632.816 |
| First function enumeration           |   195.185 |          368.179 |
| Native first-function decompilation  |  2507.435 |         4281.915 |
| Native second-function decompilation |    51.298 |           74.399 |

For the first entry, VEX and AIL each returned 250 real statements with continuation cursors, so their full IR was not serialized in these measurements. The second returned 164 VEX statements and 13 AIL statements without continuation. Worker `getIRPageMs` is the latest actual page operation, whereas Node `getIRPage` is cumulative transport time; neither is an independent cost to add to batch wall time. Per-operation queueing times and before/after provenance snapshots remain in JSON. The repeat batch reused the same Python session, cached decompiler graphs and bounded query cache; it did not reopen the file or repeat CFGFast. All eight engine runs reported successful cleanup. angr cleanup measured 8.063 ms serial and 13.629 ms concurrent, and sampled Python processes were explicitly attributed to their own Node worker trees.

Raw outputs and stderr are retained on the measurement host as `/tmp/binary-studio-033-xgettext-serial.json`, `/tmp/binary-studio-033-xgettext-serial.log`, `/tmp/binary-studio-033-xgettext-concurrent.json` and `/tmp/binary-studio-033-xgettext-concurrent.log`. The preliminary Rizin/radare2 unique-offset verification is `/tmp/binary-studio-033-offset-probe.json`. These measurements do not include Electron IPC/rendering, end-to-end UI latency, Windows/Linux execution, or a full-IR throughput benchmark.


The V0.3.3 raw JSON observations are also checked in as [serial](benchmarks/2026-12-01-angr-xgettext-serial.json) and [concurrent](benchmarks/2026-12-01-angr-xgettext-concurrent.json), so the measurements do not depend on temporary host paths. The actual small-format matrix is retained as [sample matrix](benchmarks/2026-12-01-angr-sample-matrix.json).
