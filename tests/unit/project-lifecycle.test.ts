import test from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID, createHash } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import type { ProjectDocument, ProjectAnnotation } from '../../src/shared/project.ts'
import type { EngineManager } from '../../src/main/engines/core/EngineManager.ts'

async function fixture(): Promise<{
  dir: string
  path: string
  doc: ProjectDocument
  cleanup: () => Promise<void>
}> {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-lifecycle-'))
  const manager = new ProjectManager()
  const { document: doc } = await manager.create(100, 'Lifecycle fixture')
  await manager.close(100)
  const binaryPath = join(dir, 'original.bin')
  await writeFile(binaryPath, Buffer.from([0, 1, 2, 255]))
  const sha256 = createHash('sha256')
    .update(Buffer.from([0, 1, 2, 255]))
    .digest('hex')
  const binaryId = randomUUID(),
    runId = randomUUID(),
    now = new Date().toISOString()
  doc.binaries.push({
    id: binaryId,
    sha256,
    size: '4',
    originalPath: binaryPath,
    importedAt: now,
    info: {
      path: binaryPath,
      name: 'original.bin',
      format: 'raw',
      arch: 'arm',
      bits: 64,
      entry: '0xfffffffffffffff0',
      size: '4',
      engineVersion: 'fixture',
      decompilerAvailable: false
    }
  })
  doc.runs.push({
    id: runId,
    binaryId,
    provenance: {
      binarySha256: sha256,
      engineId: 'rizin',
      engineVersion: 'fixture',
      sessionId: runId,
      analysisRevision: 1,
      analysisConfigHash: 'configuration-fixture',
      elapsedMs: 0,
      cacheHit: false,
      completeness: 'partial',
      warnings: [],
      timings: {}
    },
    functions: [
      {
        address: '0xfffffffffffffff0',
        name: 'fixture_function',
        size: '4',
        bits: 64,
        type: 'function'
      }
    ],
    cache: [
      {
        id: randomUUID(),
        method: 'getStrings',
        args: [],
        value: [{ value: 'fixture string' }],
        status: 'saved',
        warnings: [],
        createdAt: now
      }
    ],
    createdAt: now,
    nativeState: 'Reanalysis Required'
  })
  doc.annotations.push({
    id: randomUUID(),
    binaryId,
    kind: 'bookmark',
    address: '0xfffffffffffffff0',
    addressSpace: 'ram',
    content: 'retain this user bookmark',
    createdAt: now,
    updatedAt: now
  })
  doc.workspace = { position: 'saved-position' }
  const path = join(dir, 'original.bstudio')
  const db = await ProjectDatabase.open(path, { create: true })
  await db.save(doc)
  await db.close()
  return { dir, path, doc, cleanup: () => rm(dir, { recursive: true, force: true }) }
}

test('Save As preserves stable project/run/annotation identities and the prior saved file', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    await manager.open(1, f.path)
    await manager.update(1, { position: 'new-position' })
    const target = join(f.dir, 'copy.bstudio')
    const saved = await manager.save(1, target)
    assert.equal(saved.path, target)
    assert.equal(saved.state, 'Ready')
    assert.equal(saved.document.id, f.doc.id)
    assert.deepEqual(
      saved.document.runs.map((x) => x.id),
      f.doc.runs.map((x) => x.id)
    )
    await manager.close(1)
    const original = await manager.open(1, f.path)
    assert.deepEqual(original.document.workspace, f.doc.workspace)
    await manager.close(1)
    const copy = await manager.open(1, target)
    assert.equal(copy.document.workspace.position, 'new-position')
    assert.deepEqual(copy.document.annotations, f.doc.annotations)
    await manager.save(1)
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('dirty close offers recovery while explicit discard removes recoverable edits', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    await manager.open(1, f.path)
    await manager.update(1, { position: 'recoverable' })
    await manager.close(1)
    const reopened = await manager.open(1, f.path)
    assert.equal(reopened.recoveryAvailable, true)
    assert.equal(reopened.document.workspace.position, 'saved-position')
    assert.equal((await manager.recover(1)).document.workspace.position, 'recoverable')
    assert.equal(manager.get(1)?.state, 'Dirty')
    await manager.close(1, true)
    const discarded = await manager.open(1, f.path)
    assert.equal(discarded.recoveryAvailable, false)
    assert.equal(discarded.document.workspace.position, 'saved-position')
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('clearing persisted caches keeps user annotations and saved functions across reopen', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    await manager.open(1, f.path)
    await manager.clearCache(1, 'rizin')
    await manager.save(1)
    await manager.close(1)
    const reopened = await manager.open(1, f.path)
    assert.deepEqual(reopened.document.annotations, f.doc.annotations)
    assert.deepEqual(reopened.document.runs[0].functions, f.doc.runs[0].functions)
    assert.equal(reopened.document.runs[0].cache.length, 0)
    await assert.rejects(manager.read(1, f.doc.runs[0].id, 'getStrings', []), /Not Cached/)
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('read-only projects allow offline cached reads and reject user mutations', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    const opened = await manager.open(1, f.path, true)
    assert.equal(opened.state, 'ReadOnly')
    assert.deepEqual(await manager.read(1, f.doc.runs[0].id, 'getStrings', []), [
      { value: 'fixture string' }
    ])
    await assert.rejects(manager.update(1, { position: 'bad' }), /read-only/)
    await assert.rejects(manager.save(1), /read-only/)
    await assert.rejects(manager.clearCache(1), /read-only/)
    assert.deepEqual(manager.get(1)?.document.workspace, f.doc.workspace)
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('a rejected orphan annotation update leaves the valid document unchanged', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    const before = await manager.open(1, f.path)
    const bad: ProjectAnnotation = { ...f.doc.annotations[0], binaryId: randomUUID() }
    await assert.rejects(
      manager.update(1, { position: 'must-not-stick' }, [bad]),
      /Orphan annotation/
    )
    assert.deepEqual(manager.get(1), before)
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('updates made during an in-flight save remain in memory and can be saved', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    await manager.open(1, f.path)
    const saving = manager.save(1)
    await manager.update(1, { position: 'while-saving' })
    await saving
    assert.equal(manager.get(1)?.document.workspace.position, 'while-saving')
    assert.equal(manager.get(1)?.state, 'Dirty')
    await manager.save(1)
    await manager.close(1)
    assert.equal((await manager.open(1, f.path)).document.workspace.position, 'while-saving')
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('a replaced binary stays unverified and cannot be relocated by matching only its filename', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    await writeFile(f.doc.binaries[0].originalPath, Buffer.from([9, 8, 7, 6]))
    assert.equal((await manager.open(1, f.path)).binaryStatus, 'changed')
    await assert.rejects(manager.relocate(1, f.doc.binaries[0].originalPath), /mismatch/)
    assert.equal(manager.get(1)?.document.binaries[0].sha256, f.doc.binaries[0].sha256)
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('clearing observed caches survives the next save without deleting user work', async () => {
  const f = await fixture()
  const run = f.doc.runs[0],
    binary = f.doc.binaries[0]
  const engines = {
    getSession: () => ({ analysisRevision: 1 }),
    getIdentity: () => ({
      binarySha256: binary.sha256,
      size: binary.size,
      path: binary.originalPath
    }),
    getProvenance: async () => run.provenance,
    backend: () => ({ getBinaryInfo: async () => binary.info })
  } as unknown as EngineManager
  const manager = new ProjectManager(engines)
  try {
    await manager.open(1, f.path)
    await manager.observe(
      1,
      'live-test-session',
      'getStrings',
      [],
      [{ value: 'new observed fixture' }]
    )
    assert.equal(manager.get(1)?.document.runs.length, 2)
    await manager.clearCache(1)
    await manager.save(1)
    assert.ok(manager.get(1)?.document.runs.every((row) => row.cache.length === 0))
    assert.deepEqual(manager.get(1)?.document.annotations, f.doc.annotations)
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('a second save cannot start after a concurrent edit changes the visible state to Dirty', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    await manager.open(1, f.path)
    const saving = manager.save(1, join(f.dir, 'first.bstudio'))
    await manager.update(1, { position: 'edit during Save As' })
    try {
      await assert.rejects(manager.save(1, join(f.dir, 'second.bstudio')), /progress|busy|saving/i)
    } finally {
      await saving
    }
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('closing during Save As is refused until the durable save has finished', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    await manager.open(1, f.path)
    const saving = manager.save(1, join(f.dir, 'saving.bstudio'))
    try {
      await assert.rejects(manager.close(1), /progress|busy|saving/i)
    } finally {
      await saving
    }
    assert.ok(manager.get(1))
    await manager.close(1)
    assert.equal(manager.get(1), null)
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('a relocated project resolves a matching relative binary without trusting its old absolute path', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    const binary = f.doc.binaries[0]
    const existingPath = binary.originalPath
    binary.originalPath = join(f.dir, 'missing-old-directory', 'original.bin')
    binary.info.path = binary.originalPath
    binary.relativePath = 'original.bin'
    const db = await ProjectDatabase.open(f.path)
    await db.save(f.doc)
    await db.close()
    const opened = await manager.open(1, f.path)
    assert.equal(opened.binaryStatus, 'verified')
    assert.equal(opened.resolvedBinaryPath, existingPath)
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('Save As refuses to overwrite a different project and preserves both documents', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  const destination = join(f.dir, 'unrelated.bstudio')
  const unrelated = { ...f.doc, id: randomUUID(), name: 'Unrelated project' }
  const other = await ProjectDatabase.open(destination, { create: true })
  await other.save(unrelated)
  await other.close()
  try {
    await manager.open(1, f.path)
    await manager.update(1, { position: 'unsaved edits' })
    await assert.rejects(manager.save(1, destination), /identity/)
    assert.equal(manager.get(1)?.state, 'Dirty')
    assert.equal(manager.get(1)?.document.workspace.position, 'unsaved edits')
    const checked = await ProjectDatabase.open(destination, { readOnly: true })
    try {
      assert.deepEqual(await checked.load(), unrelated)
    } finally {
      await checked.close()
    }
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})

test('cache filters preserve other result types and user annotations', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    const db = await ProjectDatabase.open(f.path)
    f.doc.runs[0].cache.push({
      id: randomUUID(),
      method: 'getSymbols',
      args: [],
      value: [],
      status: 'saved',
      warnings: [],
      createdAt: new Date().toISOString()
    })
    await db.save(f.doc)
    await db.close()
    await manager.open(1, f.path)
    const result = await manager.clearCache(1, 'rizin', { methods: ['getStrings'] })
    assert.deepEqual(
      result.document.runs[0].cache.map((row) => row.method),
      ['getSymbols']
    )
    assert.deepEqual(result.document.annotations, f.doc.annotations)
    await manager.clearCache(1, 'rizin', { budgetBytes: 0 })
    assert.equal(manager.get(1)?.document.runs[0].cache.length, 0)
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})
test('readonly Save As creates writable independent project without modifying source', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  try {
    await manager.open(1, f.path, true)
    const copied = await manager.save(1, join(f.dir, 'readonly-copy.bstudio'))
    assert.equal(copied.readOnly, false)
    assert.equal(copied.state, 'Ready')
    const source = await ProjectDatabase.open(f.path, { readOnly: true })
    assert.deepEqual(await source.load(), f.doc)
    await source.close()
  } finally {
    await manager.closeAll()
    await f.cleanup()
  }
})
test('unsaved drafts expose recoverable edits after manager restart', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'bstudio-drafts-'))
  const first = new ProjectManager(undefined, directory),
    second = new ProjectManager(undefined, directory)
  try {
    const created = await first.create(1, 'Unsaved draft')
    await first.update(1, { address: '0xfffffffffffffff0', note: 'unsaved recovery' })
    await first.close(1)
    const [draft] = await second.recentProjects()
    assert.ok(draft)
    const reopened = await second.open(2, draft)
    assert.equal(reopened.document.id, created.document.id)
    assert.equal(reopened.recoveryAvailable, true)
    const recovered = await second.recover(2)
    assert.equal(recovered.document.workspace.note, 'unsaved recovery')
    assert.equal(
      recovered.path,
      '',
      'Recovered private drafts require choosing a real project destination'
    )
    await second.save(2, join(directory, 'recovered.bstudio'))
    const recent = await second.recentProjects()
    assert.ok(
      !recent.includes(draft),
      'Saving a recovered draft must remove its private draft file'
    )
  } finally {
    await first.closeAll()
    await second.closeAll()
    await rm(directory, { recursive: true, force: true })
  }
})

test('owner release during Save As drains the write, reopens exact data and releases the database', async () => {
  const f = await fixture(),
    manager = new ProjectManager()
  const target = join(f.dir, 'released.bstudio')
  let saving: Promise<unknown> | undefined
  try {
    await manager.open(1, f.path)
    await manager.update(1, { releaseDuringSave: 'committed' })
    saving = manager.save(1, target)
    await Promise.all([saving, manager.closeAll()])
    assert.equal(manager.get(1), null)
    const reopened = await ProjectDatabase.open(target)
    try {
      assert.equal(
        ((await reopened.load()) as ProjectDocument).workspace.releaseDuringSave,
        'committed'
      )
    } finally {
      await reopened.close()
    }
  } finally {
    await saving?.catch(() => {})
    await manager.closeAll()
    await f.cleanup()
  }
})
