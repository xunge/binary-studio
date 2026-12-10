import assert from 'node:assert/strict'
import { mkdtemp, open, rm, stat } from 'node:fs/promises'
import { tmpdir, release, cpus } from 'node:os'
import { join } from 'node:path'
import { randomUUID, createHash } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { ProjectManager } from '../src/main/project/ProjectManager.ts'
import { ProjectDatabase } from '../src/main/project/ProjectDatabase.ts'
import { ProjectArchive } from '../src/main/project/archive/ProjectArchive.ts'

// Fixed 64 MiB synthetic RAW data; never launch engines or execute input bytes.
// JSON is printed only after private fixture cleanup succeeds. Warnings use stderr.
const BINARY_BYTES = 64 * 1024 * 1024
const OWNER = 4
const directory = await mkdtemp(join(tmpdir(), 'bstudio-archive-benchmark-'))
const projects = new ProjectManager()
const archives = new ProjectArchive(projects)
let rssTimer: ReturnType<typeof setInterval> | undefined
let report: Record<string, unknown> | undefined

async function finished(id: string): Promise<ReturnType<ProjectArchive['get']>> {
  const deadline = performance.now() + 60000
  for (;;) {
    const task = archives.get(OWNER, id)
    if (task.state !== 'running') {
      assert.equal(task.state, 'completed', task.error)
      return task
    }
    if (performance.now() >= deadline) {
      archives.cancel(OWNER, id)
      throw Error('Archive benchmark operation exceeded 60 seconds')
    }
    await new Promise((resolve) => setTimeout(resolve, 2))
  }
}

try {
  const binaryPath = join(directory, 'controlled-64MiB.bin')
  const output = await open(binaryPath, 'wx', 0o600)
  const chunk = Buffer.alloc(1024 * 1024)
  const hash = createHash('sha256')
  for (let i = 0; i < chunk.length; i++) chunk[i] = i % 251
  try {
    for (let count = 0; count < 64; count++) {
      await output.writeFile(chunk)
      hash.update(chunk)
    }
  } finally {
    await output.close()
  }
  assert.equal((await stat(binaryPath)).size, BINARY_BYTES)
  const sha256 = hash.digest('hex')
  const { document } = await projects.create(OWNER, '64 MiB streaming archive benchmark')
  await projects.close(OWNER)
  document.binaries = [
    {
      id: randomUUID(),
      sha256,
      size: String(BINARY_BYTES),
      originalPath: binaryPath,
      info: {
        path: binaryPath,
        name: 'controlled-64MiB.bin',
        format: 'raw',
        arch: 'unknown',
        bits: 0,
        entry: '0x0',
        size: String(BINARY_BYTES),
        engineVersion: 'Not analyzed; synthetic archive byte benchmark',
        decompilerAvailable: false
      },
      importedAt: new Date().toISOString()
    }
  ]
  const source = join(directory, 'source.bstudio')
  const database = await ProjectDatabase.open(source, { create: true })
  try {
    await database.save(document)
  } finally {
    await database.close()
  }
  await projects.open(OWNER, source)
  const baselineRss = process.memoryUsage().rss
  let sampledPeakRss = baselineRss
  rssTimer = setInterval(() => {
    sampledPeakRss = Math.max(sampledPeakRss, process.memoryUsage().rss)
  }, 5)
  const archivePath = join(directory, 'benchmark.bstudiox')
  const exportStarted = performance.now()
  await finished(archives.startExport(OWNER, archivePath, { includeOriginalBinary: true }).id)
  const exportMs = performance.now() - exportStarted
  const previewStarted = performance.now()
  const preview = await archives.preview(archivePath, AbortSignal.timeout(60000))
  const previewMs = performance.now() - previewStarted
  const importStarted = performance.now()
  const imported = await finished(
    archives.startImport(OWNER, archivePath, join(directory, 'restored'), preview.token).id
  )
  const importMs = performance.now() - importStarted
  sampledPeakRss = Math.max(sampledPeakRss, process.memoryUsage().rss)
  clearInterval(rssTimer)
  rssTimer = undefined
  await archives.close(OWNER)
  await projects.close(OWNER)
  // Remove the external source: the reopened project's verification must use imported bytes.
  await rm(binaryPath)
  const reopened = await projects.open(OWNER, imported.path!)
  assert.equal(reopened.binaryStatus, 'verified')
  assert.equal(reopened.document.id, document.id)
  assert.equal(reopened.document.binaries[0].sha256, sha256)
  assert.equal(reopened.document.binaries[0].id, document.binaries[0].id)
  report = {
    benchmark: 'syntheticRAWNode',
    measuredAt: new Date().toISOString(),
    platform: process.platform,
    architecture: process.arch,
    osRelease: release(),
    cpu: cpus()[0]?.model ?? 'unknown',
    node: process.version,
    archiveVersion: preview.manifest.version,
    projectSchemaVersion: preview.manifest.projectSchemaVersion,
    repetitions: 1,
    binaryBytes: BINARY_BYTES,
    binarySha256: sha256,
    databaseBytes: preview.databaseBytes,
    archiveBytes: (await stat(archivePath)).size,
    exportMs,
    previewMs,
    importMs,
    baselineRss,
    sampledPeakRss,
    sampledRssIncreaseBytes: sampledPeakRss - baselineRss,
    rssSampleIntervalMs: 5,
    importedBinaryVerified: true,
    externalOriginalRemovedBeforeVerification: true,
    privateFixtureRemoved: true,
    scope: [
      'Fixed deterministic synthetic RAW data, not an analyzed executable or native engine result',
      'Main-process archive service on host Node, not packaged Electron',
      'One local filesystem run without cold-cache preparation; no sustained throughput guarantee',
      'RSS sampled across export, SHA256 preview and import; sampling can miss short peaks',
      'No Windows/Linux runtime or physical power-loss validation'
    ]
  }
} finally {
  if (rssTimer) clearInterval(rssTimer)
  await archives.close(OWNER)
  await projects.closeAll()
  await rm(directory, { recursive: true, force: true })
}
console.log(JSON.stringify(report, null, 2))
