# Crash recovery verification

Run the independent database/process reliability checks with:

```sh
npm run test:project:crash
npm run test:project:crash:electron
# macOS only; creates, mounts and detaches a private bounded 16 MiB image, without sudo:
npm run test:project:disk-full
```

The first command runs Node child processes. The second uses a Node test controller that starts **normal Electron Main child processes**, with `ELECTRON_RUN_AS_NODE` removed. The Electron children report their PID and runtime over IPC; the fixture asserts the database worker's Node and SQLite versions match its parent runtime. This exercises the application's actual `ProjectDatabase`, native `node:sqlite` worker, `ProjectManager`, save, autosave, close and backup operations. It does not launch analysis engines or execute analyzed files. These database fixtures contain explicitly synthetic functions, IR, decompilation text, annotations, bookmarks, comparisons and workspace data. They are reliability fixtures, not claimed engine analysis results or GUI acceptance.

## Process and data evidence

The 11 integration checks cover:

| Case                                              | Barrier and checked result                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SIGKILL during an open transaction                | A child holds `BEGIN IMMEDIATE`, has updated `saved_document` and relational records, and reports `isTransaction=true`. Killing that PID rolls back all uncommitted edits.                                                                                                                                                                                                                                        |
| Acknowledged save/autosave and uncheckpointed WAL | A separate read transaction pins the old WAL end mark. A production autosave acknowledges completion; the WAL is nonempty and a separate copy of the main file demonstrably lacks the new recovery row. A fresh process reads the exact committed save and recovery after SIGKILL.                                                                                                                                |
| Force termination during save and autosave        | An independent child owns a SQLite write lock. The production worker receives a save/autosave request, reports the IPC posting barrier, then its owning process is killed. The last committed save and recovery remain exact. This is a blocked pending write, not a claim that the kill landed inside the production SQL transaction.                                                                            |
| Normal close during a pending save                | Save and close are posted in order while another process holds a write lock. The lock is released, both operations finish, normal process exit is observed, and the new save is checked after reopen.                                                                                                                                                                                                             |
| Interrupted Save As                               | A production backup seeds an existing destination with the same project identity. A separate process locks that target; a test-only wrapper delegates unchanged to the actual production save and reports after the worker request is posted. SIGKILL preserves the exact source and destination commits. This case does not claim every possible instruction boundary or new-target publication has been tested. |
| Dirty normal project close                        | `ProjectManager.closeAll()` writes the changed workspace as recovery; a fresh connection verifies both saved and dirty documents.                                                                                                                                                                                                                                                                                 |
| Lock timeout and external modification            | A real held transaction causes a write failure. A different connection commits a newer revision; the stale writer rejects overwriting it.                                                                                                                                                                                                                                                                         |
| Corruption and backup restore                     | Header damage is rejected without modifying the damaged bytes. A real SQLite Backup API copy restores the full saved and recovery payloads. Multiple reopen/recovery/save cycles preserve data and schema version.                                                                                                                                                                                                |
| Foreign key integrity                             | Every verification runs full integrity and foreign key checks. An intentionally orphaned annotation is rejected on open; backup restore restores consistency.                                                                                                                                                                                                                                                     |
| Repeated project recovery and schema reopen       | `ProjectManager.recover()` is invoked repeatedly on a real recovery document, the recovered document is saved, three reopens preserve it, and schema migration version 1 appears exactly once.                                                                                                                                                                                                                    |
| Bounded SQLite quota failure                      | `max_page_count` forces real `SQLITE_FULL` in a transaction. Rollback preserves the known payload. This is a SQLite page quota fault, not physical filesystem ENOSPC.                                                                                                                                                                                                                                             |

The checks compare complete JSON documents, including known notes, cache entries, 64-bit addresses and layout data. A transaction rollback check additionally queries relational annotation/function rows. Reopening an application alone is never sufficient evidence. The suite uses IPC events, SQLite locks and completed operations to coordinate; timeout timers are failure deadlines, not timing-based crash triggers. Killed processes are awaited and checked for `ESRCH`; normal exits must report code 0 with no termination signal. Test cleanup kills remaining owned children and removes private temporary files.

Every reopen verifies:

```sql
PRAGMA integrity_check;
PRAGMA foreign_key_check;
```

Expected results are exactly `ok` and no foreign key violations.

## Filesystem space exhaustion

`test:project:disk-full` is a separate macOS test, not a skipped substitute on other platforms. It creates a **16 MiB maximum** HFS+ sparse image with `hdiutil`, mounts it at a private temporary directory, saves a real `.bstudio`, and fills only that mounted image until the kernel returns `ENOSPC`. A larger production save must fail with a disk-full error, retain the last committed document, pass integrity/foreign key checks, and permit a new save once the filler is removed. The image is detached and removed in cleanup. The test never attempts to exhaust the host filesystem. Unsupported hosts or mount restrictions produce a failure requiring an explicit environment limitation report.

The initial physical ENOSPC run exposed an unconditional rollback masking `SQLITE_FULL` after SQLite had already rolled back the transaction. The regression requires retaining the original disk-full failure and a usable database after space is released.

## Limits

SIGKILL and normal process termination are not physical power loss. No real power-off recovery is claimed. The Electron harness runs a real Main process and native database worker; it is not a renderer/UI recovery check or packaged-app acceptance. Cross-platform runtime recovery must be rerun on each target OS. Archive export cancellation and atomic publication are covered by the portable archive tests rather than this database harness. Native engine state restoration and real multi-engine result persistence have separate tests.

## Local verification on 2026-12-09

- Node 24.11.1 process suite: 11 passed, 0 failed, 0 skipped (3.90 s).
- Electron 44.11.6 / embedded Node 24.22.3 process suite: 11 passed, 0 failed, 0 skipped (5.90 s). Every database open asserts parent/worker SQLite version equality.
- Actual private mounted-image filesystem ENOSPC: 1 passed, 0 failed, 0 skipped (1.36 s); kernel ENOSPC was observed after 15,990,784 filler bytes, the last committed project was intact, and saving succeeded after releasing space.
- Scoped ESLint: passed. All owned test child processes were reaped; bounded test images were detached and deleted.

These are separate runs of the same process cases under two runtimes, not 22 distinct scenarios. The physical ENOSPC case is an additional scenario. The host emits experimental `node:sqlite` and deprecated `hdiutil` CLI notices; the latter is retained here for compatibility with macOS installations lacking the replacement `diskutil image` interface.
