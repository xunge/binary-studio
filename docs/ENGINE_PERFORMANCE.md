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

The measured seconds-long latency is an explicit limitation for uncached navigation. At that historical V0.3.1 measurement, a resident worker was a future optimization; that release shipped only Headless. The V0.3.4 A/B section below describes the newly implemented optional resident backend. That historical small-fixture run did not measure large-file RSS or Windows/Linux timing. V0.3.2 measurements follow below; no comparative correctness score is produced.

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

## V0.3.4 resident versus Headless reproduction

`scripts/benchmark-ghidra.mts` compares the two implementations of the **same Ghidra engine**, using installed Ghidra/JDK versions and static analysis only. It opens a fresh owned project for every backend and round, alternates backend order between rounds, and independently verifies the original file SHA256 and exact Ghidra/JDK version. No engine is installed or upgraded by this harness. Diagnostics go to stderr; JSON goes to stdout, with an optional checkpoint report after each session.

```sh
BINARY_STUDIO_BENCHMARK_PATH=/opt/homebrew/Cellar/gettext/1.0/bin/xgettext \
  FUNCTION_QUERY_LIMIT=30 BENCHMARK_ROUNDS=2 GHIDRA_ISOLATED_OPERATIONS=1 \
  ANALYSIS_TIMEOUT_MS=180000 QUERY_TIMEOUT_MS=60000 \
  GHIDRA_BENCHMARK_REPORT=/tmp/ghidra-ab-checkpoint.json \
  node --experimental-strip-types scripts/benchmark-ghidra.mts \
  > /tmp/ghidra-ab.json 2> /tmp/ghidra-ab.log
```

For a small run, use an absolute path to `tests/samples/generated/demo_arm64_O0` with `FUNCTION_QUERY_LIMIT=3`. The default is 30 functions and two rounds; an explicit smaller count is retained in the report and does not meet the large-sample requirement. The first Headless session selects evenly spaced, uniquely file-mapped, ordinary non-thunk/non-external function entries with recovered sizes from 32 to 512 bytes. Each subsequent session must recover exactly one entry at every selected file offset; no missing entry is replaced. `BINARY_STUDIO_BENCHMARK_OFFSETS` can supply the exact comma-separated hexadecimal offsets instead, with a count matching `FUNCTION_QUERY_LIMIT`. Each selected function's real name, address and complete ranges remain in the report. Both configurations set a 2,048 MiB JVM heap, matching the existing Headless launcher's actual `MAXMEM=2G`. Both use Ghidra's actual CPU limit of two (`-max-cpu 2` / `-Dcpu.core.limit=2`); the resident metrics retain the resulting thread pool size; the resident process-tree budget is 4,096 MiB and response bound is 32 MiB.

By default **each named operation invalidates the function's query and native decompiler result caches** before the actual query. Resident invalidation flushes reusable `DecompInterface` results while preserving the same Program, analysis revision and JVM. Queued cache invalidation work is included in isolated query wall time. This measures cold function results on a warm JVM/Program; it does not mean a fresh JVM for each query. Headless still computes its existing complete function bundle for every uncached operation. Consequently its isolated assembly/CFG timings include decompilation and High P-code: the difference is an architectural consequence, and the resident output is compared with the corresponding full Headless result. `GHIDRA_ISOLATED_OPERATIONS=0` instead measures normal navigation: Headless CFG/C/IR after assembly are explicitly identified as bundled cache reads and must not be described as uncached operations.

Every function also receives an immediate repeat of all four operations. These hot results are reported separately from isolated cold results; per-request provenance snapshots retain actual cache and JVM/import/analysis/decompiler counters. Resident native decompilation deltas are checked: zero for isolated assembly/CFG and hot reads, exactly one for each isolated C/High P-code query. Detection's separate native self-test worker/JVM counters are captured separately from the target session, so `jvmStarts=1` is not misreported as the combined detection-plus-session count. A further switch back to the first function tests bounded-cache eviction, and is explicitly not assumed hot. The complete recovered function list's addresses, address spaces, sizes and ranges are also compared by a canonical digest. Each operation's complete structured output is SHA256-digested, with backend/round mismatches retained as failures. These digests detect exact output differences; they are not a semantic equivalence proof. The separate real integration tests compare recovered ranges, instruction bytes/operands, CFG edges, C text, UTF-16 annotations and both P-code stages on Mach-O, ELF and PE fixtures.

Detection, open/import, automatic analysis and close have separate wall measurements. Resident `startupMs`/`importMs` and native decompiler timings are nested provider measurements, not independent durations to sum. Resident `nativeDecompileMs` is the latest native call; legacy Headless `nativeDecompileMs` accumulates function bundles. Their raw values are not comparable uniform totals and are never subtracted to derive a speedup. Primary comparisons use the per-query wall stopwatch and actual native-decompilation counter deltas. Process RSS is a 250 ms sample of the harness's live engine descendants, excluding the Node harness and sampling `ps`; peak is an observed sum, not unique physical memory or an OS high-water mark. Idle RSS is sampled after 750 ms without further engine requests. The report retains observed PIDs and checks for survivors after close. Short subprocesses can be missed. Cold application sessions retain the uncontrolled OS file cache; neither privileged cache flushing nor an assertion of cold disk IO is used.

The report includes median and nearest-rank P95 for successful cold operation samples and separate hot statistics. Output-digest hashing and provenance collection are outside each operation's wall timing. Individual errors, output mismatches and process survivors produce a nonzero exit status. This backend harness does **not** measure Main/Renderer IPC, Electron input-to-paint latency, Monaco rendering, or the GUI acceptance matrix; those need the separate actual Electron run. No 80% improvement is presumed.

The real resident parity/lifecycle matrix on this host passed **5/5 tests with zero skips**: Mach-O ARM64, ELF x86-64 and PE x86-64 output comparisons, cancellation during a pending import with PID/project cleanup, and backend configuration isolation in one engine instance. Every fixture compared complete recovered function ranges and up to five eligible functions' assembly, CFG, actual C, UTF-16 token annotations and instruction/High P-code. Assembly/CFG left native decompilation counters unchanged; immediate cached C did not decompile again; explicit invalidation caused exactly one additional native decompilation while JVM/import/analysis/decompiler-open counts stayed one. The initial tests detected a real ELF/PE computed-switch edge classification mismatch; the worker now reads Ghidra's persisted analyzer switch markers, and the unchanged strict CFG comparison passes. Raw TAP is retained as [resident parity and lifecycle](benchmarks/2026-12-03-ghidra-resident-parity.tap). These tests validate backend outputs, not Electron rendering or surrogate-pair coverage beyond the existing dedicated UTF-16 unit tests.

The first small A/B attempt is retained as [failed raw JSON](benchmarks/2026-12-03-ghidra-ab-small-attempt1-failed.json) and [stderr](benchmarks/2026-12-03-ghidra-ab-small-attempt1-failed.stderr.txt). Its 112 operations completed without query exceptions and all four sessions cleaned up, but the harness correctly exited **1** on eight exact-output mismatches: `main` at file offset `0x594` had different real C/High P-code in both resident rounds (cold and hot). Resident propagated constant array values while Headless retained global loads. Thus exception-free execution and fast timings alone did not pass correctness acceptance. Diagnostic work overlapped the latter part of this failed attempt; its timings are not used as the accepted performance comparison.

The mismatch's full C/IR results are preserved as [main output failure evidence](benchmarks/2026-12-03-ghidra-main-parity-failure.json). The cause was explicit `DecompileOptions` installation in the resident worker to restate a payload limit: Ghidra's Java option defaults enabled read-only constant propagation, whereas the existing Headless `DecompInterface` retained native defaults. The worker now uses the same native defaults and the existing native 50 MiB payload bound. No function was removed and no output normalization was introduced. The expanded real parity matrix includes `main` and passes all five tests after this change.

The corrected small run completed with exit **0**, 112 operation records, zero query errors, zero output/range mismatches and no observed PID survivors in any of its four sessions. It used the actual 34,128-byte ARM64 `demo_arm64_O0`, SHA256 `8234c2d81e2f9657a00aab85e45891d36fbf04b877a31d68c10a01b6eac97df0`, matched file offsets `0x4b0`, `0x554`, `0x594`, two rounds, Ghidra 12.2/JDK 25.0.5.1, 2 GiB heaps and Ghidra CPU limit two (observed resident analysis thread pool size **three**). Each cold row below contains six observations; these are repeated functions within two sessions, not six independent cold-start trials.

| Small fixture operation | Headless median / P95 ms | Resident median / P95 ms |
| --- | ---: | ---: |
| Cold assembly | 4691.932 / 7365.104 | 2.574 / 79.849 |
| Cold CFG | 3644.688 / 5545.799 | 2.960 / 10.583 |
| Cold C | 3649.741 / 4638.262 | 7.910 / 18.605 |
| Cold instruction + High P-code | 3871.288 / 5453.446 | 14.292 / 20.267 |

Immediate hot operation medians ranged from 0.009–0.015 ms Headless and 0.005–0.010 ms resident, strictly in process, excluding IPC and rendering. Headless executed 15 Java script invocations per session (one probe, import, analysis and twelve isolated cold queries); resident recorded one JVM per target worker and one separate JVM for each detection probe. Resident idle process-tree RSS was 430,096,384 / 493,633,536 bytes, with sampled peaks 430,096,384 / 585,629,696; Headless idle was zero after queries, with sampled peaks 407,781,376 / 392,396,800 bytes. Headless close took 2.645 / 4.183 ms and resident 26.680 / 27.734 ms. Raw [small JSON](benchmarks/2026-12-03-ghidra-ab-small.json) and [stderr](benchmarks/2026-12-03-ghidra-ab-small.stderr.txt) retain every operation, nested phase measurement, counter, PID and full configuration. These small-function observations alone do not establish large-file acceptance.


## V0.3.4 completed xgettext A/B — 2026-12-03

The actual 13,751,632-byte ARM64 xgettext (SHA256 `bfe6070f6e6800544427ffb20be074f5e157b23ac517e752e07d669e2056a2fb`) completed **976 operation measurements**, 30 identical uniquely mapped ordinary functions, two rounds/backend, four sessions, zero query errors, zero output/range mismatches and zero observed surviving PIDs. Complete range digests match across all 1,196 recognized functions. Selected functions preserve exact assembly, CFG, raw C, address annotations and instruction/High P-code; no output normalization or cohort replacement was used.

Each cold row below has 60 observations, with a fresh per-operation result/native-decompiler cache on a retained session. Headless still produces its existing full function bundle, whereas resident assembly/CFG are independent queries. These are not 60 independent cold JVM starts.

| Uncached function operation | Headless median / P95 ms | Resident median / P95 ms |
| --- | ---: | ---: |
| Assembly | 3062.018 / 5795.721 | 3.586 / 9.926 |
| CFG | 3113.040 / 5683.044 | 3.808 / 13.463 |
| C decompilation | 3087.459 / 5739.215 | 8.895 / 39.900 |
| Instruction + High P-code | 3085.080 / 5413.014 | 16.213 / 86.077 |

Immediate hot-cache query medians were 0.0086–0.0100 ms Headless and 0.0054–0.0078 ms resident, measured in-process without IPC/rendering. The reduction in uncached query medians exceeds the requested 80% target on this cohort. This does **not** imply faster automatic analysis.

| Backend / round | Detection ms | Import/open ms | Automatic analysis ms | Close ms | Peak tree RSS MiB | Idle tree RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| headless / 0 | 2844.494 | 8522.742 | 56372.939 | 5.297 | 1466.5 | 0.0 |
| resident / 0 | 4467.979 | 5262.189 | 84793.049 | 70.360 | 1287.2 | 668.4 |
| resident / 1 | 4855.654 | 9818.412 | 71740.134 | 68.871 | 1343.5 | 643.9 |
| headless / 1 | 2664.616 | 3360.161 | 30676.483 | 7.678 | 1749.1 | 0.0 |

Resident automatic analysis was slower in these runs (84.79 / 71.74 seconds versus Headless 56.37 / 30.68 seconds). Each resident target session recorded **one JVM, one import, one analysis, one Program and one DecompInterface**, plus a separate detection-probe JVM; 61 decompiler calls were made by the isolated C/IR operations and an evicted-function return. Headless executed **124 script/JVM invocations per session** (probe/import/analysis, isolated operations and the evicted-function return). Idle resident RSS was approximately 644–668 MiB, versus zero Headless after subprocess exit. RSS is sampled process-tree sum at 250 ms, not physical unique pages or an exact OS high-water mark.

The original run was interrupted after three complete sessions/732 records. The [immutable interrupted checkpoint](benchmarks/2026-12-03-ghidra-ab-xgettext-partial-interrupted.json) was SHA256-validated together with file/configuration/host/runtime/cohort/range/output identities; completed records were retained verbatim and only missing Headless round 1 was executed. The checkpoint ended at `2026-12-03T05:45:26.776Z`; resumption began at `2026-12-03T08:24:22.889Z`. This is a resumed experiment with a 2h39m gap, uncontrolled OS file cache and thermal conditions, not a continuous controlled trial. Resume validation has four regression tests. Failed/incomplete attempts are retained as evidence, never counted as passed runs.

Raw [final JSON](benchmarks/2026-12-03-ghidra-ab-xgettext.json) and [resumed stderr](benchmarks/2026-12-03-ghidra-ab-xgettext.stderr.txt) contain all records, fingerprints, counters, cache states, phase timings and cleanup. Backend A/B measurements exclude Electron presentation; the separate GUI harness measures real clicks, DOM readiness and two animation frames rather than treating RPC time as UI latency.


## Actual large-file Electron click-to-content latency

After the heavy regression finished, the same xgettext cohort was opened through Settings and the real Open button for each backend, in Headless-then-resident order. Each of the **same 30 exact function addresses/file offsets** was clicked twice (60 observations/backend). Duplicate function names were disambiguated by the displayed address. Filter preparation and provenance reads are outside the timer; rendering completion requires real instruction rows and two animation frames, with 10 ms polling. Cache classification uses actual native/adapter cache-hit counter deltas, not whether a name was clicked before. No C requests occurred during assembly-only browsing; real C was then explicitly opened and owned PIDs were checked after file close. Target resident JVM/import/analysis counts remained one.

| GUI observation | Samples | Median ms | P95 ms |
| --- | ---: | ---: | ---: |
| headless cold-function-cache | 60 | 3214.938 | 3340.333 |
| resident cold-function-cache | 30 | 40.188 | 56.627 |
| resident warm-function-cache | 30 | 31.571 | 43.561 |

Headless's 16-entry function-bundle cache evicted this ordered 30-function cohort before the second pass, so all 60 reads were genuinely uncached; there is **no hot Headless GUI sample** in this large run. Resident retained the 30 assembly results in its 32-entry query cache and recorded 30 cold/30 hot reads. Native in-process cache timings remain separately measured by the backend A/B harness above. These GUI values are two passes in one session/backend, not two independent cold-start trials, and they include IPC, Vue rendering and frame scheduling. OS cache was not flushed; brief lightweight typecheck/lint/unit work overlapped Headless startup. Full engine-heavy regressions did not run during these final GUI measurements.

Raw [GUI JSON](benchmarks/2026-12-03-ghidra-gui-xgettext.json) retains all 120 clicks, exact offsets/addresses, cache classifications, configuration provenance, native counters and observed PIDs. Both commands exited zero. Reproduce after a single completed build, without concurrent build-bearing scripts:

```sh
GHIDRA_GUI_COHORT=docs/benchmarks/2026-12-03-ghidra-ab-xgettext.json \
  GHIDRA_GUI_BACKEND=headless node_modules/.bin/electron scripts/check-ghidra-resident-window.mts
GHIDRA_GUI_COHORT=docs/benchmarks/2026-12-03-ghidra-ab-xgettext.json \
  GHIDRA_GUI_BACKEND=resident node_modules/.bin/electron scripts/check-ghidra-resident-window.mts
```
