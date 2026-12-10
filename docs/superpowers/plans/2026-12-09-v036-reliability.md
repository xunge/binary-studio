# V0.3.6 implementation plan

Goal: complete independent index management, portable .bstudiox archives, optional resources and abnormal-termination acceptance on the existing V0.3.5 checkout.
Spec: user attachment c84e85b1-336e-448e-b998-c58a07380265/已粘贴的文本.txt.
Architecture: reuse controlled SQLite Worker and project owner boundaries. Build indexes in cancellable batched worker transactions. Keep .bstudio unchanged; use a separate versioned, bounded streaming archive with SHA256 inventory, private staging and atomic publication. Native engine state remains explicitly separate from public snapshots.
Constraints: existing four engines/brand/profile/security/tests unchanged; no analyzed target execution, archive script execution, arbitrary SQL, signed-release claims or automatic commits. Work in current clean checkout. User supplied the architecture and explicitly requests direct implementation.

- [ ] Index service: red/green actual SQLite cancellation, incremental/category rebuild/status/recovery and fallback; expose typed IPC and compact Index Management UI, real background tasks.
- [ ] Archive service: saved-only consistent snapshot, bounded streaming manifest/inventory, optional verified binaries/native resources, preview then explicit import, atomic cancellation and all malformed-resource tests.
- [ ] Resources UI: measured category sizes, impact preview and explicit confirmation, cache/index/temp cleanup must preserve user records/history/configuration.
- [ ] Crash acceptance: deterministic subprocess/Electron termination barriers, WAL/transactions/backup/SaveAs/locking/integrity/FK checks; separate SIGKILL from physical power loss and injected from physical disk exhaustion.
- [ ] GUI/packaging: actual index/archive/import/export/cancel/cleanup with real samples; full original gates; ARM64 app and mounted DMG; cross-platform build CI only claim executed evidence.
- [ ] Documentation and release: record versions/timings/test status/native-resource limitations, unchanged .bstudio schema compatibility and archive format. Promote 0.3.6 only after core gates pass.

Review focus: archive size/path/hash/symlink races, recovery privacy, transaction rollback on cancel, readonly/owner checks, background task shutdown, source identity drift, accidental cache cleanup deleting user history.
