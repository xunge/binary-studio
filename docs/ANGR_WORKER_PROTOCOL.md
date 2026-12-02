# angr worker protocol, schema 1

Binary Studio starts the fixed `resources/engines/angr/worker.py` with the
selected Python and an argument array. Each process owns one persistent
Project, main CLE object, Knowledge Base, CFGFast result and analysis revision.
A session ID becomes bound on successful `open`; other session IDs are rejected.
No shell, network service, target execution, CFGEmulated or path exploration
is involved.

Each UTF-8 request is one newline-terminated JSON object:

```json
{"schemaVersion":1,"requestId":"request-1","sessionId":"session-1","operation":"open","params":{"path":"/absolute/example.elf"}}
```

Every response has exactly these envelope fields:

```json
{"schemaVersion":1,"requestId":"request-1","sessionId":"session-1","status":"success","data":{},"warnings":[],"error":null}
```

`status` is `success`, `partial`, `unsupported` or `failed`. Errors contain
`code` and `message`. Optional-capability errors retain their own response and
do not replace previous successful CFG/function data. Addresses and file
offsets are unsigned 64-bit hexadecimal strings. Public file/function/region
sizes are decimal strings; instruction lengths and string lengths are bounded
numbers. Expression constants inside IR details use strings to preserve bits.

The worker rejects malformed envelopes, protocol versions and address strings.
Input frames are limited to 1 MiB. An oversized input receives a controlled
error and the worker exits, avoiding ambiguous recovery from a split oversized
frame. Output frames default to 8 MiB and can be configured from 64 KiB to
32 MiB. Capacity errors use `ResponseTooLarge`. A partial final input frame is
invalid. stdout is a private duplicated protocol descriptor; descriptor 1 and
`sys.stdout` are redirected to stderr before third-party imports. Python
printing, native writes, logging and tracebacks therefore cannot contaminate
JSONL. Native and Python pollution are covered by a subprocess test.

| Operation | Parameters | Result |
| --- | --- | --- |
| `detect` | `{}` | Python version/architecture, metadata dependency versions, actual import paths, real controlled CFG/decompiler self-test |
| `open` | `path`, optional `cfgFastOptions`, `decompilerOptions`, `maxResponseBytes`, `maxWorkerMemory` | Shared BinaryInfo; loading only, no CFG |
| `analyze` | optional `mode: "fast"`, `cfgFastOptions` | Real CFGFast, new `analysisRevision` |
| `getBinaryInfo` | `{}` | Actual CLE metadata with mapped/linked bases |
| `getFunctions` | `{}` | Main-object CFG functions and actual discontiguous block ranges |
| `getDisassembly` | `address` | Actual function blocks/Capstone instructions |
| `getLinearDisassembly` | `address`, `count` 1–500 | Limited main-object Capstone instructions |
| `getBasicBlocks` | `address` | Real blocks and edge metadata |
| `getControlFlowGraph` | `address` | Actual function transition graph; raw angr edge kind retained |
| `getFunctionCallGraph` | `address` | Actual direct callers/callees and unresolved callsites |
| `getStrings` | `{}` | Partial: only recovered CFGFast string memory_data |
| `getSymbols`, `getImports`, `getExports` | `{}` | Actual CLE main-object tables |
| `getSections`, `getSegments` | `{}` | Real CLE mappings; ET_REL segments explicitly unsupported |
| `getXrefsTo`, `getXrefsFrom` | `address` | Partial: confirmed CFGFast Knowledge Base data xrefs |
| `decompileFunction` | `address` | Actual angr C pseudocode and genuine available codegen mappings |
| `getIRPage` | `address`, `language`, optional `cursor`, `limit` 1–500 | Bounded VEX or actual AIL page |
| `getProvenance` | `{}` | Hash, versions, revision, config hash, stages, timings and cache information |
| `close` | `{}` | Releases references and exits after responding |

CFGFast accepts only boolean `normalize`, `data_references`,
`resolve_indirect_jumps`, `force_complete_scan`, `function_prologues`, and
`start_at_entry`. Default normalization and data references are enabled.
Only `fast` is implemented; `full` returns `UnsupportedAnalysisMode`.
Decompiler options accept only `optimizationPreset: "default" | "fast"`
(actual installed angr presets), and `maxFunctionBytes` (64–16,777,216,
default 1,048,576), a pre-decompilation complexity guard.

IR pages contain `language`, empty legacy `instructions`, `sessionId`,
`analysisRevision`, `functionAddress`, actual `stage`, `statements`, `blocks`,
optional `nextCursor`, and `warnings`. Each statement includes a stable page
identity, block statement index, actual kind/text, block address, structured
`details`, and `mapped`; only genuine mappings include `address`. VEX uses
actual IMark linkage including `delta`, real temp types, next and jumpkind.
AIL uses the actual `clinic.cc_graph`, the simplified graph before region
identification, with stage `clinic-cc-graph`. It is not labelled raw or final
AIL. Expression nesting is bounded, with explicit truncation metadata. Raw
block text is page-local; the whole function is never serialized before a page.

Opaque HMAC-authenticated cursors bind session, revision, function, language,
stage and block/statement position. Reanalysis invalidates all cursors,
including when a new analysis fails. VEX lifts only the page's needed blocks;
AIL is available only after the actual decompiler/Clinic pipeline succeeds.
AIL failure does not invalidate CFG, disassembly or VEX.

The query LRU holds at most 16 responses and twice `maxResponseBytes` in
serialized payload size. The decompiler LRU retains at most eight function
graphs and evicts corresponding angr KB entries. Reanalysis/open/close clear
caches. Per-process RSS limits and request timeouts must also be enforced by
the Node parent, especially on macOS; Linux additionally applies RLIMIT_AS.
A queued JSON cancel cannot interrupt native analysis. The parent must
terminate the owning worker for an active cancellation/timeout, invalidate
that session, and reopen/reanalyze before reuse.
