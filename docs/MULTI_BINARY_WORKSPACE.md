# Multi-binary workspace — V0.4.0

The project is extended in place. A workspace holds up to **32 content identities**, **128 saved runs**, and the existing **64 MiB validated document**. Import through Project Explorer's Add Binaries or a filesystem drop records actual ELF/PE/Mach-O/raw metadata and SHA256; it does not start analysis. SHA256 plus size deduplicates aliases. Display-name changes never change identity. Relocation requires the same SHA256 and size. Removing a record previews affected user records, runs and comparisons and leaves the original file intact.

## Sessions and active views

`WorkspaceSessionManager` sits above the existing EngineManager. Its binding includes window owner, project/epoch, Binary ID/SHA256, engine, analysis configuration/revision, resolved backend and request generation. Two files using Rizin own different sessions. Compatible Compare leases may reuse a binary's already analyzed backend; closing one lease does not close another retained owner. Explicit workspace queries carry their captured context and pass the original typed native handlers and parameter validation.

Startup/analysis concurrency is two, pending starts are bounded at32, live workspace sessions at8, and pending queries at16 per session. Global process/worker memory budgets remain unchanged. Under pressure, only inactive, exclusive, idle sessions can be released; recovery staging must succeed first. Active/shared/in-flight sessions are protected. Close, delete, timeout and window loss invalidate requests. Real native PID exit is asserted in integration and Electron tests.

Renderer keeps one active Workbench. `useBinaryWorkspace` holds shallow presentation references and native contexts; `useWorkspaceController` stages views/annotations before switching and uses a generation to reject late presentation changes. Closing a project suspends navigation and drains pending workspace saves before closing Main ownership. Tabs support pin, MRU, close/others/all and reopen; closing a tab does not remove the binary record.

Saved per-binary state includes engine/run identity, function/instruction and navigation history, Dockview layout, Function/Linear mode, Hex location, validated Monaco caret/scroll position, IR language/level/filter/block selection, search query/range, and Compare settings/results. Native session IDs are never restored as runnable sessions. Offline tabs consume only observed saved results and show **Not Cached** when a query was never captured. Unanalyzed files show metadata and require explicit Analyze.

## Explorer and user data

Explorer lists binaries, genuine observed runs, saved dependency names, comparison history, cross-file bookmarks and notes. Context actions include Open, Analyze/Resume Live, Saved Snapshot, verified Relocate, display-name rename, scoped Properties and confirmed removal. Bookmarks filter by content/group/file and navigate only after selecting the owning binary/run/address space. Independent project notes have no Binary ID. Binary-scoped records select their binary explicitly; the legacy one-binary default is retained only for unambiguous schema1 documents.

Project Search supports Current Binary, Open Binaries and Entire Project. Saved searches read the committed scoped index before applying the200-result cap; live searches query only existing owned sessions. Jobs are bounded at2 concurrent/8 retained with50-row pages, virtualized rendering, cancellation and revision invalidation. Live pseudocode search uses observed cache and never decompiles the project. Results carry binary/run/engine/address-space/navigation/source/completeness evidence. See [dependencies](BINARY_DEPENDENCIES.md) and [schema](PROJECT_SCHEMA.md).

## Compatibility and verification scope

Schema2 is authoritative for multi-file tabs, independent workspaces and project notes. Existing single-file schema1 documents remain valid; migration makes a consistent backup and transactionally changes database tables, document version, user_version and migration marker. Readonly opens never migrate. Container-v1 archives carry schema1 or schema2 snapshots and selected/available verified originals.

Actual tests cover same-name x64/AArch64 ELF files, ARM64 Mach-O, independent Rizin sessions, one file's four-engine Compare, bookmarks, pin/close/reopen, save and a second Electron process restoring offline views without native startup. Changed-file detection and exact-SHA relocation affect only the selected binary. A separate equal-VA ELF integration uses an explicitly labeled inert-tail identity variant; both real native analyses keep distinct results and PIDs.

A full native-engine project/database restore is not implemented: public saved results survive, native sessions remain **Reanalysis Required**. Workspace performance numbers are warm observations rather than cold-cache/percentile guarantees. Windows/Linux runtime, physical power loss, exhaustive hostile-file fuzzing, code signing and notarization are not claimed. Current test and packaging evidence is in [TEST_REPORT](TEST_REPORT.md).
