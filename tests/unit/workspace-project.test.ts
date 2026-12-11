import test from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID, createHash } from 'node:crypto'
import { mkdtemp, readFile, writeFile, rm, readdir } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { ProjectArchive } from '../../src/main/project/archive/ProjectArchive.ts'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import type { ProjectBinary, ProjectAnnotation } from '../../src/shared/project.ts'
async function binary(path: string): Promise<ProjectBinary> {
  const bytes = await readFile(path)
  assert.equal(bytes.subarray(0, 4).toString('hex'), '7f454c46')
  return {
    id: randomUUID(),
    sha256: createHash('sha256').update(bytes).digest('hex'),
    size: String(bytes.length),
    originalPath: path,
    importedAt: new Date().toISOString(),
    info: {
      path,
      name: path.split('/').at(-1)!,
      format: 'ELF',
      arch: bytes.readUInt16LE(18) === 183 ? 'arm' : 'x86',
      bits: 64,
      entry: `0x${bytes.readBigUInt64LE(24).toString(16)}`,
      size: String(bytes.length),
      engineVersion: 'Unanalyzed',
      decompilerAvailable: false
    }
  }
}
test('real ELF identities retain isolated same-address annotations, alias dedupe and v2 workspaces', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-multi-')),
    manager = new ProjectManager()
  try {
    const a = await binary(resolve('tests/samples/generated/demo_x86_64.elf')),
      b = await binary(resolve('tests/samples/generated/demo_aarch64.elf'))
    const h = await manager.create(1, 'Multi'),
      id = h.document.id
    await manager.addBinaryRecord(1, id, a)
    await manager.addBinaryRecord(1, id, b)
    const now = new Date().toISOString()
    const note = (binaryId: string, content: string): ProjectAnnotation => ({
      id: randomUUID(),
      binaryId,
      kind: 'instruction-comment',
      address: '0x1000',
      addressSpace: 'virtual',
      content,
      createdAt: now,
      updatedAt: now
    })
    manager.setBinaryWorkspace(
      1,
      id,
      { binaryId: a.id, view: { navigation: { address: '0x1000' } } },
      [note(a.id, 'A')]
    )
    manager.setBinaryWorkspace(
      1,
      id,
      { binaryId: b.id, view: { navigation: { address: '0x1000' } } },
      [note(b.id, 'B')]
    )
    const alias = join(dir, 'alias.elf')
    await writeFile(alias, await readFile(a.originalPath))
    await manager.addBinaryRecord(1, id, await binary(alias))
    assert.equal(manager.get(1)!.document.binaries.length, 2)
    assert.deepEqual(
      manager.get(1)!.document.annotations.map((a) => a.content),
      ['A', 'B']
    )
    assert.equal(manager.get(1)!.document.binaries[0].aliases?.[0], alias)
    manager.setTabs(1, id, {
      version: 1,
      tabs: [
        { binaryId: a.id, pinned: true },
        { binaryId: b.id, pinned: false }
      ],
      activeBinaryId: b.id,
      mru: [b.id, a.id],
      closed: []
    })
    const saved = await manager.save(1, join(dir, 'multi.bstudio'))
    assert.equal(saved.document.schemaVersion, 2)
    await manager.close(1)
    const restored = await manager.open(1, join(dir, 'multi.bstudio'))
    assert.equal(restored.document.tabs?.activeBinaryId, b.id)
    assert.deepEqual(
      restored.document.annotations.map((a) => a.content),
      ['A', 'B']
    )
    assert.equal((await manager.checkedBinary(1, id, b.id)).binary.id, b.id)
    await writeFile(alias, Buffer.from('changed'))
    assert.equal((await manager.checkedBinary(1, id, a.id)).path, a.originalPath)
    await assert.rejects(manager.relocate(1, alias), /Specify/)
    await assert.rejects(manager.addBinaryRecord(1, randomUUID(), b), /owner/)
    assert.ok((await readdir(dir)).includes('multi.bstudio'))
  } finally {
    await manager.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('schema2 multi-binary archive retains both verified originals without undeclared migration files', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-multi-archive-')),
    manager = new ProjectManager()
  const archives = new ProjectArchive(manager)
  const wait = async (id: string): Promise<import('../../src/shared/archive.ts').ArchiveTask> => {
    const end = Date.now() + 10000
    while (Date.now() < end) {
      const job = archives.get(1, id)
      if (job.state !== 'running') {
        assert.equal(job.state, 'completed', job.error)
        return job
      }
      await new Promise((r) => setTimeout(r, 5))
    }
    throw Error('Archive task timed out')
  }
  try {
    const h = await manager.create(1, 'Multi archive'),
      id = h.document.id
    const a = await binary(resolve('tests/samples/generated/demo_x86_64.elf')),
      b = await binary(resolve('tests/samples/generated/demo_aarch64.elf'))
    await manager.addBinaryRecord(1, id, a)
    await manager.addBinaryRecord(1, id, b)
    manager.setTabs(1, id, {
      version: 1,
      tabs: [
        { binaryId: a.id, pinned: true },
        { binaryId: b.id, pinned: false }
      ],
      activeBinaryId: b.id,
      mru: [b.id, a.id],
      closed: []
    })
    await manager.save(1, join(dir, 'source.bstudio'))
    const path = join(dir, 'multi.bstudiox')
    await wait(archives.startExport(1, path, { includeOriginalBinary: true }).id)
    const preview = await archives.preview(path)
    assert.equal(preview.manifest.projectSchemaVersion, 2)
    assert.equal(preview.manifest.files.filter((f) => f.kind === 'binary').length, 2)
    const destination = join(dir, 'imported')
    const imported = await wait(archives.startImport(1, path, destination, preview.token).id)
    assert.equal(
      (await readdir(destination)).some((p) => p.includes('before-v2')),
      false
    )
    await manager.close(1)
    const restored = await manager.open(1, imported.path!)
    assert.equal(restored.document.tabs?.activeBinaryId, b.id)
    for (const record of restored.document.binaries) {
      const verified = await manager.checkedBinary(1, id, record.id)
      assert.ok(verified.path.startsWith(destination))
      assert.equal(
        createHash('sha256')
          .update(await readFile(verified.path))
          .digest('hex'),
        record.sha256
      )
    }
  } finally {
    await archives.close(1)
    await manager.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('metadata import reads real ELF, PE and Mach-O entries without an analysis engine', async () => {
  const manager = new ProjectManager()
  try {
    const id = (await manager.create(1, 'Metadata')).document.id
    const fixtures = ['demo_x86_64.elf', 'demo_x86_64.exe', 'demo_arm64_O0']
    const { document } = await manager.addBinaries(
      1,
      id,
      fixtures.map((name) => resolve('tests/samples/generated', name))
    )
    assert.deepEqual(
      document.binaries.map(({ info }) => [info.format, info.arch, info.bits, info.entry]),
      [
        ['ELF', 'x86', 64, '0x201250'],
        ['PE', 'x86', 64, '0x1400010b0'],
        ['Mach-O', 'arm', 64, '0x100000594']
      ]
    )
    assert.deepEqual(document.runs, [])
  } finally {
    await manager.closeAll()
  }
})

test('a changed path gets a new identity and only matching bytes can relocate an offline record', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-changed-'))
  const manager = new ProjectManager()
  try {
    const first = await readFile(resolve('tests/samples/generated/demo_x86_64.elf'))
    const second = await readFile(resolve('tests/samples/generated/demo_aarch64.elf'))
    const path = join(dir, 'input.elf')
    await writeFile(path, first)
    const id = (await manager.create(1, 'Changed')).document.id
    const { document } = await manager.addBinaries(1, id, [path])
    const oldId = document.binaries[0].id
    await writeFile(path, second)
    assert.equal(
      (await manager.checkProjectBinary(1, id, oldId)).binaryStates?.[oldId].status,
      'changed'
    )
    const changed = await manager.addBinaries(1, id, [path])
    const newId = changed.document.binaries[1].id
    assert.notEqual(oldId, newId)
    assert.equal(changed.binaryStates?.[oldId].status, 'changed')
    assert.equal(changed.binaryStates?.[newId].status, 'verified')
    await assert.rejects(manager.relocateBinary(1, id, oldId, path), /SHA256/)
    await rm(path)
    assert.equal(
      (await manager.checkProjectBinary(1, id, oldId)).binaryStates?.[oldId].status,
      'missing'
    )
    const moved = join(dir, 'relocated.elf')
    await writeFile(moved, first)
    const relocated = await manager.relocateBinary(1, id, oldId, moved)
    assert.equal(relocated.binaryStates?.[oldId].resolvedPath, moved)
    assert.equal(relocated.document.binaries[0].id, oldId)
    const saved = join(dir, 'check.bstudio')
    await manager.save(1, saved)
    await manager.close(1)
    await manager.open(1, saved, true)
    assert.equal(
      (await manager.checkProjectBinary(1, id, oldId)).binaryStates?.[oldId].status,
      'verified'
    )
    assert.throws(() => manager.renameBinary(1, id, oldId, 'Forbidden'), /read-only/)
    await assert.rejects(manager.addBinaries(1, id, [moved]), /read-only/)
    assert.throws(() => manager.binaryRuns(2, id, oldId), /No project open/)
  } finally {
    await manager.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('confirmed removal clears binary-owned state and excludes a late query from the deleted identity', async () => {
  const path = resolve('tests/samples/generated/demo_x86_64.elf')
  const otherPath = resolve('tests/samples/generated/demo_aarch64.elf')
  const { binaryIdentities } = await import('../../src/main/analysis/BinaryIdentity.ts')
  const identities = [
    await binaryIdentities.capture(path),
    await binaryIdentities.capture(otherPath)
  ]
  let gate: Promise<void> | undefined
  const engines = {
    getSession: () => ({ analysisRevision: 1 }),
    getIdentity: (sid: string) => identities[sid === 'source' ? 0 : 1],
    getProvenance: async (sid: string) => {
      await gate
      return {
        binarySha256: identities[sid === 'source' ? 0 : 1].binarySha256,
        engineId: 'rizin',
        engineVersion: 'Test provenance',
        analysisConfigHash: 'config',
        analysisRevision: 1,
        elapsedMs: 1,
        cacheHit: false,
        completeness: 'complete',
        warnings: [],
        timings: {}
      }
    }
  } as unknown as import('../../src/main/engines/core/EngineManager.ts').EngineManager
  const manager = new ProjectManager(engines)
  try {
    const id = (await manager.create(1, 'Removal')).document.id
    const { document } = await manager.addBinaries(1, id, [path, otherPath])
    const [source, other] = document.binaries.map((record) => record.id)
    manager.setTabs(1, id, {
      version: 1,
      tabs: [
        { binaryId: source, pinned: true },
        { binaryId: other, pinned: false }
      ],
      activeBinaryId: source,
      mru: [source, other],
      closed: []
    })
    manager.bindObservation(1, id, source, 'source')
    manager.bindObservation(1, id, other, 'other')
    await manager.observe(1, 'source', 'getSections', [], [{ name: '.text' }])
    await manager.observe(1, 'other', 'getSections', [], [{ name: '.text' }])
    await manager.clearBinaryCache(1, id, other, { methods: ['getSections'] })
    assert.equal(manager.binaryRuns(1, id, source)[0].cache.length, 1)
    assert.equal(manager.binaryRuns(1, id, other)[0].cache.length, 0)
    const now = new Date().toISOString()
    const runId = manager.binaryRuns(1, id, source)[0].id
    manager.setNotes(1, id, [
      { id: randomUUID(), content: 'Project scope survives', updatedAt: now }
    ])
    manager.setBinaryWorkspace(1, id, { binaryId: source, runId, view: {} }, [
      {
        binaryId: source,
        id: randomUUID(),
        kind: 'bookmark',
        address: '0x201250',
        content: 'Source bookmark',
        createdAt: now,
        updatedAt: now,
        runId
      }
    ])
    await manager.update(1, {
      comparisons: [{ sourceBinaryId: source }, { sourceBinaryId: other }]
    })
    const impact = manager.removeImpact(1, id, source)
    assert.deepEqual([impact.annotations, impact.runs, impact.comparisons], [1, 1, 1])
    await assert.rejects(manager.removeBinary(1, id, other, impact.token), /confirm|token/i)
    await manager.observe(1, 'source', 'getBinaryInfo', [], {
      ...document.binaries[0].info,
      engineVersion: 'Engine-supplied metadata'
    })
    assert.equal(
      manager.get(1)?.document.binaries[0].info.engineVersion,
      'Engine-supplied metadata'
    )
    const pending = Promise.withResolvers<void>()
    gate = pending.promise
    const late = manager.observe(1, 'source', 'getImports', [], [])
    const removed = await manager.removeBinary(1, id, source, impact.token, () => {
      assert.equal(manager.get(1)?.document.binaries[0].id, source)
      assert.throws(() => manager.bindObservation(1, id, source, 'another'), /being removed/)
      manager.unbindObservation(1, 'source')
    })
    const reimported = await manager.addBinaries(1, id, [path])
    const replacement = reimported.document.binaries[1].id
    assert.notEqual(replacement, source)
    manager.bindObservation(1, id, replacement, 'source')
    pending.resolve()
    await late
    await manager.observeFailure(1, 'source', 'getImports', [], Error('Late error'))
    assert.deepEqual(
      removed.document.binaries.map((record) => record.id),
      [other]
    )
    assert.equal(removed.document.tabs?.activeBinaryId, other)
    assert.deepEqual(removed.document.annotations, [])
    assert.deepEqual(removed.document.comparisons, [{ sourceBinaryId: other }])
    assert.equal(removed.document.notes?.length, 1)
    assert.deepEqual(
      manager.get(1)?.document.runs.map((run) => run.binaryId),
      [other]
    )
    assert.deepEqual(manager.binaryRuns(1, id, replacement), [])
    assert.equal((await binaryIdentities.capture(path)).binarySha256, identities[0].binarySha256)
  } finally {
    await manager.closeAll()
  }
})

test('per-binary workspace staging preserves only comparison history bound to its identity', async () => {
  const manager = new ProjectManager()
  try {
    const id = (await manager.create(1, 'Comparison history')).document.id
    const { document } = await manager.addBinaries(1, id, [
      resolve('tests/samples/generated/demo_x86_64.elf'),
      resolve('tests/samples/generated/demo_aarch64.elf')
    ])
    const [a, b] = document.binaries
    const left = { sourceBinaryId: a.id, binarySha256: a.sha256, job: { id: randomUUID() } }
    const right = { sourceBinaryId: b.id, binarySha256: b.sha256, job: { id: randomUUID() } }
    const wrongHash = { ...left, binarySha256: b.sha256 }
    manager.setBinaryWorkspace(1, id, { binaryId: b.id, view: { comparison: right } })
    const next = manager.setBinaryWorkspace(1, id, {
      binaryId: a.id,
      view: { comparison: left, comparisons: [right, wrongHash, left] }
    })
    assert.deepEqual(next.document.comparisons, [right, left])
    assert.deepEqual(next.document.binaryWorkspaces?.find((w) => w.binaryId === a.id)?.view, {
      comparison: left
    })
    const forged = manager.setBinaryWorkspace(1, id, {
      binaryId: a.id,
      view: { comparison: wrongHash, comparisons: [right] }
    })
    assert.deepEqual(forged.document.comparisons, [right, left])
    assert.deepEqual(forged.document.binaryWorkspaces?.find((w) => w.binaryId === a.id)?.view, {})
  } finally {
    await manager.closeAll()
  }
})

test('metadata import represents an unknown entry as unavailable and rejects a truncated recognized image atomically', async () => {
  const manager = new ProjectManager()
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-metadata-'))
  try {
    const id = (await manager.create(1, 'Metadata')).document.id
    const raw = join(dir, 'raw.bin')
    const malformed = join(dir, 'truncated.elf')
    await writeFile(raw, Buffer.from([1, 2, 3, 4]))
    await writeFile(malformed, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]))
    await assert.rejects(manager.addBinaries(1, id, [raw, malformed]), /truncated/)
    assert.deepEqual(manager.get(1)?.document.binaries, [])
    const { document } = await manager.addBinaries(1, id, [raw])
    assert.equal(document.binaries[0].info.format, 'Unknown')
    assert.equal(document.binaries[0].info.entry, undefined)
    assert.match(
      document.binaries[0].info.metadataWarnings?.join(' ') ?? '',
      /Entry point is unavailable/
    )
  } finally {
    await manager.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('flushing recovery before releasing sessions persists current edits without saving the project', async () => {
  const manager = new ProjectManager()
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-recovery-flush-'))
  try {
    const id = (await manager.create(1, 'Recovery flush')).document.id
    await manager.addBinaries(1, id, [resolve('tests/samples/generated/demo_x86_64.elf')])
    const path = join(dir, 'flush.bstudio')
    await manager.save(1, path)
    const note = { id: randomUUID(), content: 'Dirty edit', updatedAt: new Date().toISOString() }
    manager.setNotes(1, id, [note])
    await Promise.all(Array.from({ length: 12 }, () => manager.flushRecovery(1)))
    const db = manager.database(1)
    const saved = (await db.load()) as import('../../src/shared/project.ts').ProjectDocument
    const recovery = (await db.recovery()) as import('../../src/shared/project.ts').ProjectDocument
    assert.deepEqual(saved.notes, [])
    assert.deepEqual(recovery.notes, [note])
    assert.equal(manager.get(1)?.state, 'Dirty')
    await manager.close(1)
    await manager.open(1, path, true)
    await manager.flushRecovery(1)
    assert.equal(manager.get(1)?.state, 'ReadOnly')
    const readonlyId = manager.get(1)!.document.id
    assert.equal(manager.workspaceReadEpoch(1, readonlyId), manager.epoch(1))
    assert.throws(() => manager.workspacePickerEpoch(1, readonlyId), /read.only/i)
    assert.equal(manager.get(1)?.recoveryAvailable, true)
  } finally {
    await manager.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('portable selection omits missing siblings and all-available warns without weakening changed-byte checks', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-selected-archive-')),
    manager = new ProjectManager(),
    archives = new ProjectArchive(manager)
  const finish = async (id: string): Promise<import('../../src/shared/archive.ts').ArchiveTask> => {
    const deadline = Date.now() + 10000
    while (Date.now() < deadline) {
      const task = archives.get(1, id)
      if (task.state !== 'running') return task
      await new Promise((r) => setTimeout(r, 5))
    }
    throw Error('Archive timed out')
  }
  try {
    const aPath = join(dir, 'a.elf'),
      bPath = join(dir, 'b.elf')
    await writeFile(aPath, await readFile(resolve('tests/samples/generated/demo_x86_64.elf')))
    await writeFile(bPath, await readFile(resolve('tests/samples/generated/demo_aarch64.elf')))
    const a = await binary(aPath),
      b = await binary(bPath),
      h = await manager.create(1, 'Selected')
    await manager.addBinaryRecord(1, h.document.id, a)
    await manager.addBinaryRecord(1, h.document.id, b)
    await manager.save(1, join(dir, 'source.bstudio'))
    await rm(bPath)
    const selected = join(dir, 'selected.bstudiox')
    assert.equal(
      (
        await finish(
          archives.startExport(1, selected, { includeOriginalBinary: true, binaryIds: [a.id] }).id
        )
      ).state,
      'completed'
    )
    const preview = await archives.preview(selected)
    assert.deepEqual(
      preview.manifest.files.filter((f) => f.kind === 'binary').map((f) => f.binaryId),
      [a.id]
    )
    assert.equal(preview.manifest.binaries.find((f) => f.id === a.id)?.originalFilename, 'a.elf')
    const available = join(dir, 'available.bstudiox'),
      task = await finish(
        archives.startExport(1, available, {
          includeOriginalBinary: true,
          skipMissingBinaries: true
        }).id
      )
    assert.equal(task.state, 'completed', task.error)
    assert.ok(task.warnings.some((w) => w.includes('missing') && w.includes(b.id)))
    assert.equal(
      (
        await finish(
          archives.startExport(1, join(dir, 'strict.bstudiox'), { includeOriginalBinary: true }).id
        )
      ).state,
      'failed'
    )
    await writeFile(aPath, Buffer.from('changed file'))
    assert.equal(
      (
        await finish(
          archives.startExport(1, join(dir, 'changed.bstudiox'), {
            includeOriginalBinary: true,
            skipMissingBinaries: true
          }).id
        )
      ).state,
      'failed'
    )
  } finally {
    await archives.close(1)
    await manager.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})
