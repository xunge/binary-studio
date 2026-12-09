# Saving, recovery and resource release

## Explicit save and recoverable edits

Explicit Save writes `saved_document`, rebuilds its relational/search views and removes the prior recovery document in one transaction. Autosave writes a separate `recovery_document`. An autosave therefore does not mean the user's explicit save point has advanced.

After a project has a database, changes schedule recovery autosave after a three-second debounce. In the application, untitled projects create a private draft database under Electron userData `project-recovery/<Project ID>.bstudio`; draft files appear with recent projects so they can be reopened and their recovery document applied. At most eight draft files are retained before further draft creation is refused. Explicit save removes the closed draft database after the chosen destination is saved; explicit discard closes and removes the draft. Main-only managers constructed without a userData directory have no on-disk untitled recovery. Opening loads the explicit save and reports whether a recovery document exists. Recover validates that document and matching Project ID, places it in memory and marks the project Dirty; it does not immediately replace the explicit save. Read-only projects cannot recover or write.

Save failures retain the in-memory document and return the project to Dirty. SQLite transaction rollback protects the prior saved document. I/O, busy/locked, constraint and version errors are returned to the caller rather than being reported as successful saves. Close confirmation belongs to project IPC and presents Save, Discard and Cancel. Discard passes an explicit close disposition: the manager writes the prior saved document back transactionally to clear recovery without preserving the discarded in-memory edits. Ordinary low-level closing can write a final recovery snapshot of Dirty data; closing a Worker does not imply a successful explicit save.

The `ProjectState` type reserves Closed, Opening, Ready, Dirty, Saving, Recovering, ReadOnly, Failed and Closing. The current manager primarily publishes Ready, Dirty, Saving and ReadOnly handles; the type declaration is not a claim that every reserved transitional state already has a separate observable lifecycle event.

## Integrity, concurrent writers and snapshots

Writable databases use WAL and `synchronous=FULL`; opening uses `quick_check(1)` and `foreign_key_check`. A 1,500 ms busy timeout bounds lock waiting. Save/autosave uses `BEGIN IMMEDIATE` plus an optimistic generation check. A second connection with a stale generation must reopen before saving; it cannot silently overwrite another window's newer document.

A database snapshot export uses Node's SQLite `backup()` API to an adjacent private temporary file, then publishes the completed file without replacing an existing destination. Temporary files are removed on failure. Copying an actively written database's main file alone is unsupported because committed content may still reside in its WAL. Keep WAL/SHM files with a live database and use the application's snapshot export for a standalone copy.

Save As writes the current validated document transactionally to the destination database and changes the active handle only after success. Snapshot export backs up the database's saved state, excluding recovery data in published saved-snapshot exports; it does not automatically save current in-memory changes. Corrupt or unrecognized databases are rejected, and newer schemas are not opened for writing or in a speculative compatibility mode. No automatic repair overwrites a rejected file.

## Engine sessions and idle resources

Public project recovery restores saved data. It never restores Ghidra's transient Program, Rizin/radare2's command process or angr Python objects. Resuming live work reopens the verified original binary and analyzes it again. Every native run is marked `Reanalysis Required`; historical snapshots remain separate records.

EngineManager already closes an engine immediately after its last named lease is released. Workbench and Compare leases retain shared sessions independently, including during overlapping comparisons. This eager last-lease release is the current idle-resource policy. There is no adapter inactivity timer that kills a leased session or discards a busy Program. Auto backend selection also enforces resident session and shared worker/memory budgets before launch.

A future delayed idle pool would need manager-owned activity tracking across queries, pending opens, analysis requests and queued native work, followed by an atomic check of all leases and unsaved native state before close. Adapter-local clocks do not have that information and must not evict sessions independently.

## Verified boundaries

`check-project-sqlite-runtime.mts` verifies real Electron Main/Worker SQLite save, recovery separation, close/reopen, read-only rejection and consistent backup. Unit tests exercise invalid/corrupt files, stale writers, rollback, address preservation and input limits. These checks do not by themselves prove operating-system power-loss durability, full application crash recovery, every GUI close path or packaged DMG behavior. Record those outcomes separately when executed.

The separate `check-project-window.mts` GUI acceptance passed on 2026-12-07 using two independent normal Electron processes. It exercised real four-engine queries and comparison, New/Save/Save As, a note added through Project Properties, offline assembly and saved Compare rendering, all 20 saved query entries, and Dirty-close Cancel/Discard. The second process recorded zero binary-open or analysis requests and no remaining native-engine descendants. Two uncached Hex requests returned Not Cached as intended. This is a real restart check, not a simulated power-loss test or proof of every GUI path.


## Final implementation notes

Explicit snapshot acquisition is implemented and reports Partial when its query/function/byte/deadline bounds prevent complete coverage. Export jobs are owner-scoped, cancellable and streamed; saved SQLite exports reconstruct a fresh database from the canonical saved document after a consistent backup, so unsaved recovery bytes cannot remain in published free pages. Internal low-level backup retains full database state for recovery tests and is not the saved-only export contract. Cache budgets count retained payload bytes; SQLite may retain allocated pages until a fresh Save As/export compacts the logical state. Cache clearing never removes annotations.

The public cache is implemented; durable native Ghidra/Rizin/radare2/angr session restoration is not. Native archives, embedded original files, newer-schema compatibility, OS power-loss guarantees and a multi-file parallel workbench remain outside this release. Schema v1 initial migration and future-version refusal are verified; there is no fabricated migration history from an earlier public schema. Search indexes rebuild transactionally on explicit saves; there is no separately exposed incremental index-rebuild cancellation control.
