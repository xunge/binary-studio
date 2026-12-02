# angr Engine and Four-engine Comparison Implementation Plan

> **For agentic workers:** Follow the supplied V0.3.3 specification and use test-first implementation with independent domain reviews.

**Goal:** Add a real isolated angr provider, paged VEX/AIL, four-engine comparisons and actual acceptance evidence without replacing existing providers.

**Architecture:** Retain EngineManager ownership/leases and global comparison bounds. A fixed Python Worker retains one Project/CFG per session over strictly validated JSONL. Shared descriptors drive version-3 settings, IPC and UI. Representations remain language-specific and page identities bind session/revision/function/type.

**Tech Stack:** Existing Electron/Vue/TypeScript/Node test runner; detected user Python venv; actual installed angr APIs.

**Spec:** User attachment `/Users/xunge/.codex/attachments/833dd66d-1428-4861-9664-1415c9fc88c2/已粘贴的文本.txt`.

## Global constraints

Keep contextIsolation=true, nodeIntegration=false, sandbox=true. Never execute targets, user Python/code/commands, CFGEmulated or path exploration. Do not install/upgrade user environments implicitly. Preserve existing tests and providers. Unsupported/partial/failure/missing results remain distinct; no borrowed/fake analysis. Keep ET_REL matching unsupported. Use real file mappings, exact address strings and Main-only safe export destinations.

## Review focus

- Source identity/rebasing/external objects: assert real ELF/PE mapped bytes and reject extern/zero-fill/ambiguous identities.
- Active versus queued cancellation: kill the owned worker on deadlines; preserve other leases and verify actual PID exit.
- Malformed/oversized/polluted JSONL: fail closed and reject all queued requests.
- IR serialization and stale cursors: bound pages before serialization, bind to revision and retain unmapped statements explicitly.
- Optional metadata failures and Unicode mapping: retain critical results, null unknown counts, avoid invented token positions.

## Tasks

- [x] 1. Add descriptor/config migration tests (preserve v1/v2 options/defaults, validate v3 budgets/options), implement shared descriptors/config and route all engine selection through them.
- [x] 2. Add Python protocol/analysis tests, inspect actual local angr APIs and implement fixed-script worker modules with load/CFG/query/decompile/VEX/AIL pagination. Test original fixtures and never run targets.
- [x] 3. Add Node framing/identity/deadline/PID tests, implement detector/process/adapter/session lifecycle. Register with existing EngineManager and secure IPC; preserve ownership and no shell.
- [x] 4. Extend discriminated IR models, paged Viewer scopes/text/structure, fourth-engine settings/layout and compatible old ESIL/P-code behavior. Verify formatting/Unicode/cursor invalidation.
- [x] 5. Separate optional field states, add representation-aware difference filters/export provenance, test partial failure and four-engine matching on exact file offsets.
- [x] 6. Run cross-format real integrations, Electron ELF four-engine workflows plus JSON/JSONL/CSV saves, cache/process reuse and PID cleanup. Extend actual benchmark with serial/concurrent angr and attributed RSS.
- [x] 7. Review changes, fix findings, run typecheck/lint/unit/integration/Electron/build and Python worker tests. Record exact counts, failures/skips, supported formats/versions/performance, document limits and update version only after core verification.

Execution is authorized directly by the user's detailed request; retain the current clean checkout. Domain implementation can run in parallel only on non-overlapping owned files, with coordinated protocol/types contracts.
