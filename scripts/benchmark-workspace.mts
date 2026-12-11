import assert from 'node:assert/strict'
import { appendFile, copyFile, mkdtemp, readdir, rm, stat } from 'node:fs/promises'
import { tmpdir, release, cpus } from 'node:os'
import { join, resolve } from 'node:path'
import { execFileSync } from 'node:child_process'
import { binaryIdentities } from '../src/main/analysis/BinaryIdentity.ts'
import { EngineManager } from '../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../src/main/engines/RizinEngine.ts'
import { ProjectManager } from '../src/main/project/ProjectManager.ts'
import { ProjectArchive } from '../src/main/project/archive/ProjectArchive.ts'

const directory = await mkdtemp(join(tmpdir(), 'bstudio-workspace-benchmark-'))
const rows: Record<string, unknown>[] = []
const paths: string[] = [],
  seen = new Set<string>()
const controlled: string[] = []
async function measured<T>(work: () => Promise<T>): Promise<{ value: T; ms: number }> {
  const start = performance.now()
  const value = await work()
  return { value, ms: performance.now() - start }
}
try {
  for (const folder of ['tests/samples/generated', 'tests/samples/dependencies/fixtures']) {
    for (const entry of (await readdir(folder, { withFileTypes: true })).toSorted((a, b) =>
      a.name.localeCompare(b.name)
    )) {
      if (!entry.isFile() || /\.(?:o|obj)$/.test(entry.name)) continue
      const path = resolve(folder, entry.name),
        identity = await binaryIdentities.capture(path)
      if (seen.has(identity.binarySha256)) continue
      seen.add(identity.binarySha256)
      paths.push(path)
    }
  }
  while (paths.length < 32) {
    const path = join(directory, `capacity-variant-${paths.length}.elf`)
    await copyFile(resolve('tests/samples/generated/demo_x86_64.elf'), path)
    await appendFile(path, `\nControlled capacity-only inert ELF tail ${paths.length}\n`)
    controlled.push(path)
    paths.push(path)
  }
  const large =
    process.env.BSTUDIO_XGETTEXT_SAMPLE ?? '/opt/homebrew/Cellar/gettext/1.0/bin/xgettext'
  await stat(large) // A missing large-file prerequisite is an error, never a passed benchmark.
  for (const [label, selected] of [
    ...[1, 4, 8, 32].map((count) => [`${count}-binary`, paths.slice(0, count)] as const),
    [
      'xgettext-with-3',
      [resolve('tests/samples/generated/demo_x86_64.elf'), large, ...paths.slice(0, 2)]
    ] as const
  ]) {
    const engines = new EngineManager(),
      engine = new RizinEngine()
    engines.register(engine)
    const projects = new ProjectManager(engines),
      archive = new ProjectArchive(projects)
    const projectPath = join(directory, `${label}.bstudio`)
    try {
      const created = await projects.create(1, label)
      const imported = await measured(() =>
        projects.addBinaries(1, created.document.id, [...selected])
      )
      const document = imported.value.document
      const binary = document.binaries[0]
      const opened = await engines.openBinary(
        binary.originalPath,
        'rizin',
        'benchmark',
        'workbench',
        'fast'
      )
      await engines.ensureAnalyzed(opened.sessionId, 'fast')
      projects.bindObservation(1, document.id, binary.id, opened.sessionId)
      const functions = await engine.getFunctions(opened.sessionId)
      assert.ok(functions.length)
      const instructions = await engine.getDisassembly(opened.sessionId, functions[0].address)
      assert.ok(instructions.length)
      await projects.observe(1, opened.sessionId, 'getBinaryInfo', [], opened.info)
      await projects.observe(1, opened.sessionId, 'getFunctions', [], functions)
      await projects.observe(
        1,
        opened.sessionId,
        'getDisassembly',
        [functions[0].address],
        instructions
      )
      const nativePid = engine['get'](opened.sessionId).proc.pid!
      const nativeRssBytes =
        Number(
          execFileSync('/bin/ps', ['-o', 'rss=', '-p', String(nativePid)], {
            encoding: 'utf8'
          }).trim()
        ) * 1024
      const mainRssBytes = process.memoryUsage().rss
      const saved = await measured(() => projects.save(1, projectPath))
      const run = saved.value.document.runs.find((r) => r.binaryId === binary.id)!
      const cached = await measured(() =>
        projects.read(1, run.id, 'getDisassembly', [functions[0].address])
      )
      assert.deepEqual(cached.value, JSON.parse(JSON.stringify(instructions)))
      const tabs = document.binaries.map((b) => ({ binaryId: b.id, pinned: false }))
      const switches: number[] = []
      for (const b of document.binaries) {
        const switched = await measured(async () =>
          projects.setTabs(1, document.id, {
            version: 1,
            tabs,
            activeBinaryId: b.id,
            mru: document.binaries.map((r) => r.id),
            closed: []
          })
        )
        switches.push(switched.ms)
      }
      const autosave = await measured(() => projects.flushRecovery(1))
      const database = projects.database(1)
      const search = await measured(() =>
        database.searchWorkspaceIndex(functions[0].name, [binary.id], ['functions'])
      )
      assert.ok(search.value.results.some((r) => r.address === functions[0].address))
      const destination = join(directory, `${label}.bstudiox`)
      const task = archive.startExport(1, destination, { includeOriginalBinary: true })
      let current = archive.get(1, task.id)
      const deadline = performance.now() + 60000
      while (current.state === 'running' && performance.now() < deadline) {
        await new Promise((done) => setTimeout(done, 2))
        current = archive.get(1, task.id)
      }
      assert.equal(current.state, 'completed', current.error)
      const verifiedArchive = await archive.preview(destination)
      assert.equal(
        verifiedArchive.manifest.files.filter((file) => file.kind === 'binary').length,
        document.binaries.length
      )
      await engines.closeAll()
      assert.throws(() => process.kill(nativePid, 0), { code: 'ESRCH' })
      await projects.close(1, true)
      const reopened = await measured(() => projects.open(1, projectPath))
      assert.equal(reopened.value.document.binaries.length, document.binaries.length)
      rows.push({
        label,
        binaryCount: document.binaries.length,
        inputBytes: selected
          .reduce(
            (n, p) =>
              n +
              BigInt(
                imported.value.document.binaries.find((b) => b.originalPath === p)?.size ?? '0'
              ),
            0n
          )
          .toString(),
        importMs: imported.ms,
        openMs: reopened.ms,
        cachedQueryMs: cached.ms,
        explicitSaveMs: saved.ms,
        autosaveMs: autosave.ms,
        fts5SearchMs: search.ms,
        tabStateUpdateMs: switches,
        rendererTabSwitchMs: null,
        rendererRssBytes: null,
        mainRssBytes,
        analysisProcessRssBytes: nativeRssBytes,
        workerRssBytes: null,
        databaseBytes: (await stat(projectPath)).size,
        archiveBytes: (await stat(destination)).size,
        cachedFunctions: functions.length,
        cachedInstructions: instructions.length,
        nativePidReaped: true,
        analyzedBinaries: 1,
        controlledCapacityVariants: selected.filter((p) => controlled.includes(p)).length,
        notes: [
          'Host Node service measurement; Main RSS includes SQLite Worker thread. Thread RSS cannot be separately attributed.',
          'Tab timing measures validated Main state update, not Renderer paint. Renderer measurements are recorded by the separate Electron workspace check.',
          'Only the first binary is actually analyzed; other records contain verified file metadata. xgettext is imported without exhaustive analysis.'
        ]
      })
    } finally {
      await archive.close(1)
      await projects.closeAll()
      await engines.closeAll()
    }
  }
  console.log(
    JSON.stringify(
      {
        timestamp: new Date().toISOString(),
        platform: `${process.platform}/${process.arch}`,
        os: release(),
        cpu: cpus()[0]?.model,
        node: process.version,
        methodology:
          'One warm sequential observation per size; no cold-cache or percentile claim. No target execution.',
        rows
      },
      null,
      2
    )
  )
} finally {
  await rm(directory, { recursive: true, force: true })
}
