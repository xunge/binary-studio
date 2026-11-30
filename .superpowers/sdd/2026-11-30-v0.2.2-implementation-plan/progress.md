# SDD ledger — plan: docs/superpowers/plans/2026-11-30-v0.2.2-implementation-plan.md

Base: `64307c6a68fe9ea09c99b180e3bfe354279b4ee4` (same as `origin/main`).

Pre-flight: plan interfaces are sequential. Task 1 produces UTF-16/Monaco source ranges and revision-scoped async/cache contracts; Tasks 2–5 consume session state and typed IPC. Preserve `DecompileAnnotation.start/end` as raw UTF-8 byte offsets to avoid losing source fidelity. Task 3 consumes the same session revision and LRU utility. Task 4 consumes the interval index from Task 3. Task 5 consumes the typed task/cancel/channel patterns from Tasks 2–3.

Ruling: Run in the user's current checkout — the user explicitly requested direct changes to the current project and the checkout is `main` at the exact `origin/main` commit, so a separate worktree would prevent the requested local change delivery — cost if wrong: working-tree edits are immediately visible on the shared branch.

Ruling: Keep unknown code/data regions unclassified until Rizin evidence is available — arbitrary executable bytes are not sufficient proof of code — cost if wrong: some bytes that could be disassembled will require an explicit user action.

Initial observations: installed rz-ghidra `CodeXMLParse.cpp` sets annotation.start/end from `std::stringstream::tellp()`, then adds the annotation after `end` is set, so positions are UTF-8 byte offsets and end-exclusive. Real Rizin 0.9.1 `pdgj` sample includes `offset`, `syntax_highlight`, `function_name`, `function_parameter`, and `local_variable`; annotations expose top-level `name` and `offset` fields.
