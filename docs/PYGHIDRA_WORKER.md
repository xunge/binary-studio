# Optional resident PyGhidra backend

Ghidra remains one engine ID (`ghidra`) and one decompiler algorithm. **Headless remains the default**. Settings → Analysis Engines → Ghidra → Backend selects Headless or Resident Worker (PyGhidra). Detection or query failure is reported, never silently replaced by another backend.

## Dependencies and configuration

The verified environment uses the existing Ghidra 12.2 distribution, JDK25.0.5.1, PyGhidra3.2.0/JPype1.5.2 and Python3.12.16 arm64. No package/engine installation or upgrade is performed. Use the PyGhidra package supplied for your Ghidra version; the local distribution's PyGhidra README/APIs were inspected. Upstream: [Ghidra PyGhidra documentation](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/PyGhidra/src/main/py/README.md).

Interpreter priority is explicit Python Path, `BINARY_STUDIO_PYGHIDRA_PYTHON`, then `~/.binary-studio/engines/pyghidra/bin/python` (Windows Scripts/python.exe). Explicit paths are authoritative; a broken selection does not silently fall back. Configure Ghidra Install Directory or existing Headless executable, Java Home, JVM memory limit, process-tree memory budget and startup/analysis/query/decompile deadlines. Existing configurations migrate to Headless and retain paths, defaults, enablement and timeouts.

The resident default JVM heap is1024MiB, with a4096MiB sampled process-tree RSS budget. The engine permits at most two resident sessions/probes and8192MiB reserved RSS budgets. Old Headless retains its existing2GiB heap and default one-JVM task semaphore. Benchmarks set the resident heap to2048MiB to match Headless. These are controlled resource limits, not claims of a particular measured footprint. RSS polling is sampled and cannot capture every instantaneous peak; Windows process-tree accounting still needs platform validation.

## Lifetime and ownership

Each resident session owns one Python process, initialized JVM, temporary project, retained Program consumer and reusable DecompInterface. Import and automatic analysis are explicit separate operations, each counted. Queries read the loaded Program. Configurations are snapshotted per session, and provenance records `backendType`. Changing backend settings affects new sessions; close/reopen to adopt the new backend. Projects are generated under unique owned directories, so two backends never write the same project. Source targets are never executed or modified.

Idle close sends a controlled close request to dispose the DecompInterface, release Program consumer and close Project, then reaps the worker/process group and removes the owned directory. A busy cancellation, timeout, malformed response, output or RSS budget violation invalidates the session and terminates its owned process group. Pending/queued requests reject; reopening creates a new session. Shutdown is bounded even when a JVM/native call does not return.

## Protocol and queries

Fixed resource: `resources/engines/ghidra/worker.py`, distributed to `engines/ghidra/worker.py` in packaged resources. The worker uses only its companion Binary Studio modules plus the selected external installation. It does not accept arbitrary scripts or commands. Main owns the worker and validates business schemas; Renderer has only the existing typed analysis API and owner-checked IPC.

JSONL schema1 request: `schemaVersion, requestId, sessionId, operation, params`. Response: `schemaVersion, requestId, sessionId, status, data, warnings, error`; successful data is `{result, metrics}`. Request identities/allowed parameters/types are checked on both sides. Unknown operations, cross-session messages, duplicate JSON keys, malformed or oversized frames fail. Requests are bounded to1MiB, responses configurable through32MiB; queue32, bounded stderr and request deadlines. Python, Java and native stdout are redirected to stderr before JVM startup; the original stdout descriptor is used only for JSON responses.

Operations are probe/open/analyze/metadata/disassembly/cfg/callgraph/refs/decompile/ir/linear/stats/invalidate/close. Disassembly/CFG/calls/refs and instruction P-code do not request C or High P-code serialization. Native C generation inherently uses Ghidra's decompiler; High P-code export is a distinct explicit request. Cache keys include session/configuration through session ownership, analysis revision, address, operation and stage. Serialized results and decompiler caches are bounded. Explicit invalidation flushes native cached function results without reinitializing the JVM or reimporting/reanalyzing the Program.

## Fidelity and verification

Addresses/offsets are hexadecimal strings with original address-space identities. Function bodies retain actual ranges. CFG uses BasicBlockModel and actual destinations; computed flow is a switch only when Ghidra's persisted ANALYSIS switch marker proves it, otherwise it remains indirect/unknown. This avoids forcing a High-function decompilation just to classify CFG edges. Raw C and display C are retained separately; markup ranges are UTF-16 end-exclusive with real variable/function/instruction annotations. P-code retains real operations, varnodes, sizes, spaces, sequence and block association.

Meaningful tests exercise real Mach-O/ELF/PE, output parity, counters for one JVM/import/analysis/decompiler, zero C on assembly/CFG/lowIR, cache invalidation, PID/project cleanup, backend config isolation and UTF-16 ranges. The Python runner uses the selected PyGhidra environment separately from angr, enabling the actual JVM test rather than reporting an interpreter-specific skip as success. Real Electron acceptance selects the backend in Settings and measures function-click → DOM readiness plus two animation frames, validates inactive decompiler requests and closes all observed owned PIDs.

```sh
npm run test:worker
npm run test:integration
npm run test:electron:resident
GHIDRA_GUI_BACKEND=headless node_modules/.bin/electron scripts/check-ghidra-resident-window.mts
```

Benchmarks and exact gate results belong in ENGINE_PERFORMANCE.md and TEST_REPORT.md. No speedup or resource figure is guaranteed before that measurement completes. StageB expands the existing linear and IR APIs; this document does not claim arbitrary-address re-decoding by Ghidra's defined-listing API.

The common transport now reserves each configured process-tree memory allowance before spawn in the shared `ResourceBudget`. Reservation rollback on spawn failure and release on actual child close prevent concurrent engines/probes from bypassing the aggregate worker limit. Search/statistics threads participate in the same reservation pool. This is conservative admission control plus per-process RSS enforcement, not an OS-wide physical memory limit.
