# Binary Studio V0.3.4 implementation plan

**Goal:** Complete the user's V0.3.4 specification in the supplied attachment, preserving the four-engine workbench, security, brand and profiles.

**Architecture:** An opt-in PyGhidra resident session shares the existing bounded JSONL transport with angr and keeps one Program/JVM/decompiler alive. Keep Headless as the default and explicit backend/configuration provenance. Complete the existing analysis APIs with views and worker-backed bounded search/IR paging rather than replacing the workbench.

**Specification:** `/Users/xunge/.codex/attachments/7abff500-f3a4-43f9-a1c6-320e0785e456/已粘贴的文本.txt`.

## Constraints and ownership

- No engine upgrades/reinstallation, target execution, arbitrary frontend commands, identity/profile/security changes, automatic commits or unsupported performance claims.
- Root: shared JSONL process extraction, integration coordination, Electron acceptance, regression gates, final documentation/package/version decision.
- Resident Python task: `resources/engines/ghidra/{worker,protocol,analysis,decompiler,ir}.py`, requirements, Python-specific tests. Do not change existing Java headless script.
- Resident adapter task: Ghidra TypeScript backend/detector/protocol integration, shared engine configuration/provenance and Ghidra Settings UI; preserve Headless behavior and migration.
- Ghidra benchmark task: A/B benchmark/real output-consistency and lifecycle tests, raw reports and performance documentation; do not change engine/shared code.

## Stage A (complete and regress before B)

- [x] Inspect installed PyGhidra/Ghidra APIs and real startup. Establish protocol/data contract with existing schema validation.
- [x] Extract shared worker framing/queue/timeout/PID/resource handling without regressing angr; test protocol failure and bounded queues.
- [x] Implement one-JVM, one-Program, reusable decompiler resident worker and independent assembly/CFG/calls/xrefs/decompile/IR/linear queries. Record real counters/timings.
- [x] Add explicit Headless/Resident configuration, validated fields and provenance, session/config isolation and clean cancellation/lock release. Keep Headless default.
- [x] Real Mach-O/ELF/PE tests, output consistency, UTF-16 annotations, PID cleanup and GUI resident function-switch/lazy-query checks.
- [x] A/B same-file/config/file-offset benchmark on small sample and xgettext with >=30 functions/multiple rounds, raw timing/RSS/cache/JVM counts; measure GUI latency separately. No manufactured 80% improvement.
- [x] Run typecheck, lint, unit, integration, Python, Electron, identity and production build. Fix failures before Stage B.

## Stage B

- [x] Linear/Function view toggle with virtualized defined/code/data/undefined/unmapped rows, safe variable-length backward boundaries, real capability reporting and navigation.
- [x] Independent worker-backed global search (metadata/annotations/bytes/wildcards/assembly/sequences/immediates/cached C), range/section filtering, bounded pagination/cancel/validated regex and chunk overlap.
- [x] Verify real Rizin 0.9.1 RzIL commands and semantics; add true instruction/block/function RzIL with unsupported/partial status.
- [x] Uniform bounded cursor paging for RzIL/ESIL/low+high P-code/VEX/AIL and entire-function streaming IR export separate from loaded pages.
- [x] Move remaining Overview CPU work into worker and integrate bounded cancellable tasks without fake percentages or eager all-function decompilation.
- [x] Preserve all existing tests; add targeted regressions for new services/views/protocols. Final full regression, real packaged Worker resources and docs.
- [x] Only set version 0.3.4 if core acceptance actually passes; otherwise document exact incomplete/failed/unverified work and retain 0.3.3.

## Protocol agreement

Reuse the angr v1 envelope (`schemaVersion,requestId,sessionId,status,data,warnings,error`) with fixed controlled scripts. Ghidra successful `data` is `{result: <existing business schema>, metrics: <actual counters/timings>}`. Operations: probe, open, analyze, metadata, disassembly, cfg, callgraph, refs, decompile, ir, linear, stats, close. Init/probe params include installDirectory/javaHome/jvmMemoryLimit; open includes path/projectDirectory/analysisOptions. Address/count/timeout/stage validated on both sides. IR stage `instruction` avoids decompilation; `high` invokes reusable DecompInterface. No frontend arbitrary operation interface.


## Acceptance completed, 2026-12-03

Stage A completed its full regression before Stage B. Small and 30-function/two-round backend A/B runs passed with exact parity; failed and interrupted/resumed records remain as evidence. Both backend GUI runs measured the same 30 exact offsets twice. Stage B GUI, four-engine regression, review fixes and final quality gates passed: 199 unit, 92 integration, 15 angr + 9 PyGhidra Python tests, no skips. Actual unpacked and mounted-DMG resident/search/statistics/IR resource checks passed. Version promoted to 0.3.4. Signing/notarization, OS dialog/native UI visual acceptance and non-macOS execution remain explicitly unverified; see TEST_REPORT.
