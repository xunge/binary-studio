# Engine performance observations

Measured 2026-12-01 on the local macOS Apple Silicon host with Ghidra 12.2 and JDK 25.0.5.1. These are small generated fixtures, not a large-binary benchmark. Concurrent build/test load changes wall times.

The first real ARM64 O0 run measured approximately:

| Operation | Wall time |
| --- | ---: |
| Ghidra detection / Java Script probe | 2.4 s before the expanded native self-test |
| Cold import with no automatic analysis | 2.7 s |
| Automatic analysis of the existing Program | 3.8 s |
| First function batch (listing/CFG/decompiler/P-code) | 2.6 s |
| Same-function cache read | no JVM launch |

The complete initial successful matrix observed roughly 2.5–5.3 s import, 3.2–5.5 s automatic analysis and 2.6–5.6 s first function batch depending on sample/load. Typical native decompiler time within the batch was approximately 16–51 ms; JSON/token/graph/P-code export approximately 250–292 ms. Most end-to-end query latency is JVM/application startup and Program loading, not native decompilation. Logs contain exact per-sample measurements and counters during integration runs.

`getAnalysisProvenance` records cumulative `import`, `analysis`, `function`, `refs` and `linear` subprocess durations. `jvmStartup` is measured from Headless's explicit startup timing and is **nested** in those durations. `nativeDecompileMs` and `queryExportMs` are measured by the Java script; they are also nested in function duration. `cacheHits` and `cacheQueryMs` report reuse. Do not add nested timing fields to claim a larger total. SHA256/configuration identity and analysis revision accompany these measurements.

The backend batches metadata once and a function's related views together, uses bounded caches, serializes project access and defaults to a single JVM task. Repeated listing/CFG/decompile/P-code requests for the current function cause no additional import, analysis or JVM. Reanalysis invalidates those caches and reuses the Program.

The measured seconds-long latency is an explicit limitation for uncached navigation. A future, separately measured PyGhidra resident worker could reduce startup overhead. This version does not ship both backend designs. No large-file latency/RSS benchmark, Windows/Linux timing, or comparative correctness score was produced.


## Final 0.3.1 matrix measurements

The final release run recorded 18 Ghidra sample rows (16 Mach-O, two ELF objects). Values below are real measurements in milliseconds; test/build load was present.

| Field | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| Import subprocess | 2497.667 | 3111.063 | 4605.946 |
| Automatic-analysis subprocess | 3356.339 | 4184.168 | 6599.064 |
| First function subprocess | 2709.188 | 3189.204 | 5042.900 |
| Native decompilation within function | 14.989 | 24.474 | 37.569 |
| Function export within function | 249.172 | 273.855 | 305.828 |
| Cumulative cached promise reads in sample | 0.003 | 0.006 | 0.021 |

Cache timings exclude IPC, serialization and Monaco rendering, and are accumulated over the sample's cache hits. They are not an end-to-end UI response measurement. The current function batch is computed only for the requested function; other functions are not eagerly decompiled.
