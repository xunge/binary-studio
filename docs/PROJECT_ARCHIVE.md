# Portable project archives (.bstudiox)

## Multi-file archives — V0.4.0

Container version remains1; canonical project snapshots can be schema1 or2. Include available originals or select Binary IDs explicitly. Selected identities are validated; SHA/size mismatch always fails. Only explicit missing-file mode skips ENOENT and records a warning. UUID resource paths isolate identical filenames, manifest originalFilename preserves the filename, and import verifies every embedded SHA before publishing. Nonembedded references remain external; files and native sessions are never executed/restored.


Binary Studio 0.3.6 keeps `.bstudio` as the directly openable SQLite project format. A `.bstudiox` file is a separate, versioned portable container. It is **not ZIP** and must be imported before opening its project database. Version 1 deliberately uses no compression or archive-library dependency.

## Container layout

All byte counts below are byte counts, not character counts.

| Offset | Length | Contents |
| --- | --- | --- |
| 0 | 9 | ASCII `BSTUDIOX` followed by LF (`42 53 54 55 44 49 4f 58 0a`) |
| 9 | 4 | Unsigned big-endian manifest JSON length |
| 13 | Manifest length | UTF-8 JSON manifest |
| Following manifest | Inventory sizes summed | File bodies concatenated in `files` order |

There are no per-file headers, padding, trailing bytes, executable entry points, directory entries, or compression streams. `manifest.json` is a logical manifest, represented by the JSON header rather than a separate payload file. A parser must validate the complete inventory and exact container length before trusting offsets.

The strict manifest contains:

- `format: "Binary Studio Portable"`, `version: 1`, `compression: "none"`.
- `projectId` and `projectSchemaVersion: 1`.
- `binaries`: binary UUID, SHA256, decimal byte-size string, original filename, binary format, and architecture.
- `runs`: analysis run UUID, binary UUID, engine ID, engine version, backend type (or `unknown`), and `nativeState: "Reanalysis Required"`.
- `includedResources`: exactly the paths in `files`, in the same order.
- `missingDependencies`: omitted binary identities, unavailable native resources, and reanalysis requirements.
- `files`: inventory entries containing `path`, `kind`, integer byte `size`, lowercase SHA256, and the applicable `binaryId` or `runId`.

Only these payload paths are accepted:

| Kind | Path | Association |
| --- | --- | --- |
| `database` | `project/project.bstudio` | Exactly one database; no binary/run fields |
| `binary` | `binaries/<binary-uuid>.bin` | A declared binary, with the same SHA256 and size |
| `engine` | `engine-projects/<run-uuid>/<decimal-index>.resource` | A declared analysis run |

Original filenames are informational metadata; they do not determine extraction paths. Paths use fixed ASCII grammar and `/` separators. Version 1 does not include a `snapshots/` payload class or accept arbitrary extra files. Extending the format requires an explicit compatibility decision.

## Resource budgets and validation

| Budget | Limit |
| --- | --- |
| Manifest JSON | 1 MiB |
| Inventory files | 1,024 |
| Individual payload | 8 GiB |
| Total extracted payload | 16 GiB |
| Transfer buffer | 256 KiB |
| Retained task records | 64 |
| Retained preview approvals | 32 |
| Preview approval lifetime | 15 minutes; single use |

Project documents remain subject to the existing project schema and its 64 MiB serialized-document limit. These container limits are ceilings, not promises that a machine has enough disk or memory for every valid container. Large binary/resource payloads are streamed; the service does not load a whole binary into memory.

Parsing rejects unsupported archive/schema versions, unknown manifest fields, unsupported compression, absolute paths, `..`, Windows paths/alternate streams, invalid UUID associations, duplicate paths, case collisions, symbolic-link metadata, oversized/count-exceeding inventories, truncation, extra trailing data, and SHA256 mismatches. ZIP and other compressed inputs are rejected rather than decompressed; version 1 has expansion ratio 1 and cannot contain a supported compression bomb. The archive itself and export resources must open as regular files; symbolic-link leaf files are rejected.

Every file body is SHA256 verified during preview. Import verifies the container again, binds the exact header/manifest fingerprint to the approval token, and verifies each resource again while copying from the same open file descriptor. This detects changes between preview and import and changes while copying. SHA256 provides integrity checking, not a publisher signature or proof that the project is trustworthy. No archived resource or original binary is executed.

## Saved-only export

Export requires an explicitly saved project and defaults to **Project Database Only**. Unsaved edits and recovery snapshots are not included.

The service creates a private staging directory adjacent to the destination, obtains a SQLite Backup API snapshot through the existing project service, reads its explicit saved document, and writes that validated document into a fresh canonical `.bstudio` database. Rebuilding the database excludes recovery rows and their residual free-page bytes. It does not copy a live main database file while ignoring WAL.

Selected original binaries must match the saved binary SHA256 and byte size. A verified relocation available when the export starts may supply the source path even when that relocation has not been saved yet. Its bytes are still checked against the saved identity. Source paths are captured for the operation, and every resource is checked again while writing the container; a changed resource fails the export.

After writing, syncing, closing and verifying the private output, the service publishes it with an exclusive hard link. The private output is on the same filesystem as the destination. An existing destination is never replaced. Temporary snapshots and partial output are removed during cleanup.

## Preview and import

Preview does not extract payload files or open the archived SQLite database. It reports database, binary, engine-resource, and total payload sizes, manifest metadata, missing dependencies and completed SHA256 verification. Local engine availability remains unknown until the application checks its local engine configuration/detection; the archive does not contain private global settings or install engines.

Import requires approval of a current preview. The Main IPC layer must bind the selected path/token to its owning window; Renderer never supplies an unrestricted extraction path, SQL, or native-resource path. Service task lookup and cancellation also enforce owner IDs.

After approval, import verifies and extracts into a private sibling staging directory. It opens the extracted database read-only using the existing SQLite integrity/foreign-key validation, validates its saved document, and requires project/binary/run metadata to match the manifest. It then constructs a fresh canonical database, so imported recovery rows, freelist contents and custom database objects are not retained.

Only an embedded binary whose SHA256 and size match its saved identity gets a normalized absolute path and a project-relative path. Project, binary, run, cache and annotation IDs remain stable. A mismatching binary fails import; it is not associated by filename and does not reuse old caches. Importing changed bytes as an independent binary remains a separate analysis action. When no binary is embedded, existing references remain and normal project opening reports whether a matching external binary is available.

Import publishes the complete directory by rename. On POSIX it first exclusively reserves a previously absent destination directory, then replaces that own empty reservation. On Windows it renames to an absent destination without creating an empty reservation: [Windows MoveFileEx rejects an existing destination directory](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw), so creating a reservation there would prevent import itself. The Windows path follows that documented platform behavior; it has not been runtime verified on Windows in the macOS development environment. The destination parent is trusted local storage selected by Main. It never overwrites an existing project/directory. This is not a defense against another actor who can replace entries in that trusted parent during publication. Filesystem errors abort publication and trigger staging cleanup.

## Cancellation and shutdown

Export/import return owner-bound background task records. `completedBytes` counts actual payload bytes written/copied and `totalBytes` is their inventory total. Snapshot creation and verification passes also take time; the byte counter is not an estimate of the entire operation's wall-clock percentage.

`cancel(owner, id)` requests cancellation. Transfer loops check between bounded reads, and SQLite snapshot/canonicalization boundaries also check cancellation before publication. An in-flight SQLite operation completes before its resources can be closed; cancellation does not kill a database worker mid-transaction. Cancellation before publication removes partial private output and leaves no imported destination or exported archive.

`await close(owner)` requests cancellation of that owner's active archive tasks and waits for them to finish cleanup. Main must await it before closing the project database. Preview supports `AbortSignal`; its caller owns aborting previews on window closure or user cancellation. Completed publication remains completed if cancellation arrives after publication.

## Native engine resources and limitations

The current engines do not expose tracked durable native project resources. The UI must present that limitation and must not accept arbitrary filesystem resource paths from Renderer. The internal Main-only `engineResources` option can carry explicitly provided regular resource files, associated with known run IDs, for providers that may be added later.

Copied engine resources are opaque data. They are never imported as scripts or automatically opened in an engine. All runs retain **Reanalysis Required** even when resources are present. Saved public caches support offline browsing; that is not restoration of a native Rizin, radare2, Ghidra or angr session.

Version 1 does not provide compression, encryption, digital signatures, automatic native-session restoration, or arbitrary embedded scripts. Publication/cancellation tests cover process-level behavior; directory durability after physical power loss has not been verified. Original paths/names in a saved project are user data and may reveal local filesystem naming.

## Verification

`tests/unit/project-archive.test.ts` covers canonical saved-only export and recovery-byte exclusion, preview without extraction, import identity, real host executable embedding, an explicitly labeled opaque engine-resource fixture, payload tampering, owner checks, malicious path/type inventories, compression rejection, size/count/total budgets, binary manifest identity, preview/import cancellation, no overwrite, and awaited shutdown cleanup.

`tests/integration/project-archive-formats.test.ts` reads the repository's real compiler-generated ARM64 Mach-O, x86-64 ELF and x86-64 PE samples, checks their format/machine headers, archives their exact bytes, imports them, verifies SHA256 and user records, deletes external originals, and reopens the imported project with its embedded binary verified. It also exercises an unsaved relocation before export. These binaries are never executed. Database records in this test are controlled archive fixtures; the test does not claim new native analysis or native-session restoration.

Run with the existing unit/integration commands, or run this focused check:

```sh
node --experimental-strip-types --test tests/unit/project-archive.test.ts tests/integration/project-archive-formats.test.ts
```

Generate missing real sample binaries using the repository's `scripts/generate-samples.sh` and `scripts/generate-cross-samples.sh` toolchain setup. Archive format tests fail when required fixtures are missing; they do not silently skip formats.
