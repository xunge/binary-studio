# Workspace performance observations — 2026-12-11

Run `npm run benchmark:workspace` on macOS. The script requires the existing generated and dependency samples plus an actual xgettext binary (override its location with `BSTUDIO_XGETTEXT_SAMPLE`). A missing prerequisite fails; it is not recorded as a passed benchmark. It generates private inert-tail ELF variants only if fewer than32 unique compiled fixture identities exist, labels their count, never executes inputs, and removes private files after completion.

[Raw service measurements](benchmarks/2026-12-11-v040-workspace.json) cover1/4/8/32 unique binaries and xgettext plus three files. Each case analyzes **one actual binary** with persistent Rizin, saves its actual functions/instructions, reads and compares the saved query, updates tab state, writes recovery, queries the saved FTS index, exports originals, reopens the project and checks actual PID release. Remaining files contain real inspected metadata; this is not a claim that all32 files or the full xgettext were analyzed.

[Electron observations](benchmarks/2026-12-11-v040-workspace-gui.json) separately measure one warm real tab switch through visible restored assembly, Main/Renderer RSS and the two Rizin processes' RSS. RSS comes from `ps` KiB converted to bytes. SQLite Worker is a thread sharing Main RSS: separate Worker RSS is **null / unavailable**, never invented zero. Service tab-state timings are not GUI paint latency. A single warm sample is not p95, a cold-cache comparison, a worst-case bound or a stable throughput guarantee; concurrent acceptance activity can influence timing and RSS.

The current document still uses whole-document validation/cloning and transactional save. Bounded references and one active DOM workspace avoid creating32 Monaco/graph trees. These small cached-observation measurements do not justify replacing the schema with incremental save. Larger fully observed projects may make document serialization the dominant cost; existing64 MiB/document,32-file,128-run, native frame and Worker memory limits remain enforced and should guide a separately measured future migration.

## Recorded service values

| Case | Import ms | Open ms | Save ms | Autosave ms | Cached query ms | Search ms | DB bytes | Archive bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1-binary | 3.46 | 18.50 | 23.30 | 0.60 | 0.068 | 1.30 | 217,088 | 214,909 |
| 4-binary | 1.29 | 15.98 | 18.66 | 0.50 | 0.055 | 0.93 | 229,376 | 322,203 |
| 8-binary | 1.23 | 16.30 | 19.51 | 0.59 | 0.021 | 1.01 | 249,856 | 471,417 |
| 32-binary | 4.79 | 15.99 | 18.94 | 1.12 | 0.021 | 1.02 | 327,680 | 720,282 |
| xgettext-with-3 | 8.25 | 14.86 | 17.34 | 0.41 | 0.017 | 0.91 | 221,184 | 14,002,264 |

The captured two-live-file GUI sample observed **319.95 ms** through restored assembly; Main **316,915,712 bytes**, Renderer **321,863,680 bytes**, and two Rizin processes **38,223,872 bytes** of RSS. This was one sample under concurrent acceptance activity, not an isolated performance guarantee.
