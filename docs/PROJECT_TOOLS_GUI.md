# Project tools GUI acceptance

Run after building the application:

```sh
npm run build
npx electron scripts/check-project-tools-window.mts
```

The harness loads the actual production Renderer and Main process. It opens Project Settings without a project, then parses and analyzes a genuine generated ARM64 Mach-O using Rizin. An inert 64 MiB tail gives the portable archive enough real bytes to exercise cancellation and streamed transfer; the file is never executed. Functions and instructions are checked against actual Rizin responses. Only native dialog choices are substituted.

The test clicks visible controls to rebuild the index, perform an incremental update, view completed background tasks, preview and confirm temporary-resource cleanup, cancel portable export, export with the original binary, verify the archive, import it, and open the imported project. A DOM mutation observer clicks the real cancellation control immediately when it becomes enabled; a cancelled task and absent destination are both required. IPC observation records actual responses without replacing services or APIs.

The imported document must retain the actual function records and verify its extracted binary identity. The harness then observes an actual committed autosave row, invokes recovery through the public API, and checks the known workspace marker. Full native PID exit is checked after Rizin closes; reopening the imported cache must not start native analysis.

Successful runs print measured full/incremental index time, export/import time, archive bytes, actual function/instruction counts, and reaped native process count. They also write `/tmp/binary-studio-project-tools-report.json` and `/tmp/binary-studio-project-tools.png`. A failure retains its private fixture directory and exits nonzero. The report is produced by the run; this document does not assert that an unexecuted harness has passed.

This complements the subprocess crash suite, native four-engine roundtrip tests and packaged-app checks. It does not claim physical power-loss recovery, full native engine session restoration, or target-OS runtime coverage beyond the host used for the run.

## Verified local run (2026-12-09)

Normal Electron 44.11.6 / embedded Node 24.22.3 completed the harness successfully on macOS ARM64. The actual Rizin sample yielded 5 functions and 41 instructions for the selected named function; the native Rizin PID was reaped. Actual cached assembly rendered after archive import.

| Measurement                   |     Result |
| ----------------------------- | ---------: |
| Full index GUI roundtrip      |   34.63 ms |
| Incremental index worker time |   0.641 ms |
| Indexed records               |          5 |
| Portable export               |  416.95 ms |
| Portable import               |  344.38 ms |
| Archive bytes                 | 67,361,352 |

Export cancellation was accepted through the rendered button and published no destination. Preview/import verified the embedded binary SHA256; the imported document retained the actual function records. The committed autosave marker was recovered. These small-sample measurements include the stated fixture scope and are not large-project performance claims. Optional offline panels emitted explicit `Not Cached` errors for unobserved queries; cached assembly, project tools, import and recovery succeeded, and the test does not claim all engine queries were cached.

## Packaged or mounted production application

```sh
node --experimental-strip-types scripts/check-packaged-project-tools.mts \
  '/Volumes/<mounted release>/Binary Studio.app' \
  '/absolute/path/to/genuine-four-engine.bstudio'
```

This separate Node controller launches the actual app executable with a private profile and working directory outside the repository. It requires an explicit genuine existing project containing all four engine runs, annotations and saved comparison records. A production SQLite backup makes a private working copy; the source file must remain byte-identical. Packaged Main, preload and database worker bytes must match the tested build.

The test launch enables loopback-only Renderer CDP and Main inspector endpoints. The Main inspector substitutes native dialog selections and requests normal application quit; it does not substitute project services, analysis results, or Renderer APIs. No production test flags or security changes are installed. If the packaged Main inspector cannot be reached, this acceptance fails with the actual startup diagnostics rather than claiming GUI coverage.

The Renderer clicks project open, index rebuild and portable archive controls. Cancellation must leave no archive; export must include the original binary; preview must display verified SHA256 digests; import must open actual cached assembly and retain every cached payload, annotation and comparison. Descendant-process monitoring must observe zero native analysis processes throughout offline use. The real application must quit normally with exit code 0, and its PID must be gone. Successful runs write `/tmp/binary-studio-packaged-tools-report.json`; passing the development GUI harness alone does not establish this packaged result.

## Final mounted production acceptance (2026-12-10)

The actual readonly-mounted V0.3.6 ARM64 DMG passed both packaged controllers. The tools controller rebuilt the index, cancelled an export without publication, embedded and SHA256-verified the original ELF, imported it into a new directory, and continued through the real dirty-project Discard prompt to the imported offline assembly. All 20 genuine saved queries across four engines, one annotation and one historical comparison remained exact. No native engine PID was observed and the application exited normally. Main-inspector substitution was limited to native chooser/message-box choices and normal Quit; application/analysis results remained real. See [packaged evidence](benchmarks/2026-12-10-v036-packaged.json).
