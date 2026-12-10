import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, readFile, readdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import { ProjectArchive } from '../../src/main/project/archive/ProjectArchive.ts'

async function done(
  service: ProjectArchive,
  id: string
): Promise<ReturnType<ProjectArchive['get']>> {
  for (let i = 0; i < 2000; i++) {
    const task = service.get(4, id)
    if (task.state !== 'running') return task
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
  throw Error('Archive task timed out')
}
test('portable archive exports saved SQLite only and previews without extraction before atomic import', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-archive-'))
  const projects = new ProjectManager(),
    service = new ProjectArchive(projects)
  try {
    const handle = await projects.create(4, 'Portable')
    await projects.update(4, { saved: true })
    await projects.save(4, join(dir, 'source.bstudio'))
    await projects.update(4, { secret: 'PRIVATE_RECOVERY_BYTES'.repeat(100) })
    await projects.close(4)
    await projects.open(4, join(dir, 'source.bstudio'))
    const archive = join(dir, 'portable.bstudiox')
    assert.equal((await done(service, service.startExport(4, archive).id)).state, 'completed')
    assert.equal((await readFile(archive)).includes(Buffer.from('PRIVATE_RECOVERY_BYTES')), false)
    const before = await readdir(dir)
    const preview = await service.preview(archive)
    assert.equal(preview.manifest.projectId, handle.document.id)
    assert.equal(preview.verification, 'verified')
    assert.deepEqual(await readdir(dir), before)
    const task = await done(
      service,
      service.startImport(4, archive, join(dir, 'imported'), preview.token).id
    )
    assert.equal(task.state, 'completed', task.error)
    const db = await ProjectDatabase.open(task.path!, { readOnly: true })
    try {
      const document = (await db.load()) as typeof handle.document
      assert.equal(document.id, handle.document.id)
      assert.deepEqual(document.workspace, { saved: true })
      assert.equal(await db.recovery(), null)
    } finally {
      await db.close()
    }
    assert.throws(() => service.get(5, task.id), /owner/)
  } finally {
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})
test('archive rejects ZIP, malicious inventories, size budgets, duplicates and payload tampering', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-archive-hostile-'))
  const service = new ProjectArchive(new ProjectManager())
  const path = join(dir, 'bad.bstudiox')
  try {
    await writeFile(path, Buffer.from('PK\x03\x04malicious'))
    await assert.rejects(service.preview(path), /compressed|format|magic/i)
    for (const inventory of [
      [{ path: '../escape', size: 0, sha256: '0'.repeat(64), kind: 'database' }],
      [{ path: 'project/project.bstudio', size: 9e12, sha256: '0'.repeat(64), kind: 'database' }],
      [
        { path: 'project/project.bstudio', size: 0, sha256: '0'.repeat(64), kind: 'database' },
        { path: 'PROJECT/PROJECT.BSTUDIO', size: 0, sha256: '0'.repeat(64), kind: 'database' }
      ]
    ]) {
      const json = Buffer.from(
        JSON.stringify({
          format: 'Binary Studio Portable',
          version: 1,
          projectSchemaVersion: 1,
          projectId: '00000000-0000-4000-8000-000000000000',
          compression: 'none',
          includedResources: [],
          binaries: [],
          runs: [],
          missingDependencies: [],
          files: inventory
        })
      )
      const length = Buffer.alloc(4)
      length.writeUInt32BE(json.length)
      await writeFile(path, Buffer.concat([Buffer.from('BSTUDIOX\n'), length, json]))
      await assert.rejects(service.preview(path))
    }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
test('cancelling an archive task cleans private files without publication', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-archive-cancel-'))
  const projects = new ProjectManager(),
    service = new ProjectArchive(projects)
  try {
    await projects.create(4, 'Cancel')
    await projects.save(4, join(dir, 'source.bstudio'))
    const task = service.startExport(4, join(dir, 'cancelled.bstudiox'))
    service.cancel(4, task.id)
    assert.equal((await done(service, task.id)).state, 'cancelled')
    assert.deepEqual(
      (await readdir(dir)).filter((x) => x.includes('archive') || x.endsWith('bstudiox')),
      []
    )
  } finally {
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('embedded real host executable and explicit opaque engine resource retain identities after relocation', async () => {
  // Actual host executable bytes; public cache records are a controlled database fixture,
  // not a claim that any native engine session was restored.
  const { randomUUID, createHash } = await import('node:crypto')
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-archive-binary-'))
  const projects = new ProjectManager(),
    service = new ProjectArchive(projects)
  try {
    const { document } = await projects.create(4, 'Binary fixture')
    await projects.close(4)
    const binaryPath = process.execPath,
      bytes = await readFile(binaryPath),
      binaryId = randomUUID(),
      runId = randomUUID()
    const sha = createHash('sha256').update(bytes).digest('hex'),
      now = new Date().toISOString()
    document.binaries = [
      {
        id: binaryId,
        sha256: sha,
        size: String(bytes.length),
        originalPath: binaryPath,
        info: {
          path: binaryPath,
          name: 'node',
          format: process.platform === 'darwin' ? 'mach0' : 'elf',
          arch: process.arch,
          bits: 64,
          entry: '0x0',
          size: String(bytes.length),
          engineVersion: 'database fixture',
          decompilerAvailable: false
        },
        importedAt: now
      }
    ]
    document.runs = [
      {
        id: runId,
        binaryId,
        provenance: {
          binarySha256: sha,
          engineId: 'rizin',
          engineVersion: 'fixture',
          sessionId: runId,
          analysisRevision: 1,
          analysisConfigHash: 'fixture',
          elapsedMs: 0,
          cacheHit: false,
          completeness: 'partial',
          warnings: [],
          timings: {}
        },
        functions: [],
        cache: [
          {
            id: randomUUID(),
            method: 'getStrings',
            args: [],
            value: [{ value: 'saved fixture' }],
            status: 'saved',
            warnings: [],
            createdAt: now
          }
        ],
        createdAt: now,
        nativeState: 'Reanalysis Required'
      }
    ]
    const source = join(dir, 'source.bstudio'),
      db = await ProjectDatabase.open(source, { create: true })
    try {
      await db.save(document)
    } finally {
      await db.close()
    }
    await projects.open(4, source)
    const resource = join(dir, 'native-resource.fixture')
    await writeFile(resource, 'opaque resource fixture, never executed')
    const archive = join(dir, 'embedded.bstudiox')
    const exported = await done(
      service,
      service.startExport(4, archive, {
        includeOriginalBinary: true,
        includeEngineResources: true,
        engineResources: [{ path: resource, runId }]
      }).id
    )
    assert.equal(exported.state, 'completed', exported.error)
    const preview = await service.preview(archive)
    assert.equal(preview.binaryBytes, bytes.length)
    assert.ok(preview.engineBytes > 0)
    const imported = await done(
      service,
      service.startImport(4, archive, join(dir, 'restored'), preview.token).id
    )
    assert.equal(imported.state, 'completed', imported.error)
    const result = await ProjectDatabase.open(imported.path!, { readOnly: true })
    try {
      const restored = (await result.load()) as typeof document
      assert.equal(restored.binaries[0].id, binaryId)
      assert.deepEqual(restored.runs, document.runs)
      assert.ok(restored.binaries[0].originalPath.startsWith(join(dir, 'restored')))
      assert.deepEqual(await readFile(restored.binaries[0].originalPath), bytes)
    } finally {
      await result.close()
    }
    const modified = await readFile(archive)
    modified[modified.length - 1] ^= 1
    await writeFile(archive, modified)
    await assert.rejects(service.preview(archive), /SHA256/)
    assert.throws(
      () => service.startImport(4, archive, join(dir, 'changed'), preview.token),
      /preview/
    )
  } finally {
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('valid manifest rejects hostile paths, symlink types, duplicate paths and decompression budgets', async () => {
  const { randomUUID } = await import('node:crypto')
  const { validateManifest, LIMITS } = await import('../../src/main/project/archive/container.ts')
  const base = {
    format: 'Binary Studio Portable',
    version: 1,
    compression: 'none',
    projectId: randomUUID(),
    projectSchemaVersion: 1,
    binaries: [],
    runs: [],
    includedResources: ['project/project.bstudio'],
    missingDependencies: []
  }
  const database = {
    path: 'project/project.bstudio',
    kind: 'database',
    size: 0,
    sha256: '0'.repeat(64)
  }
  assert.equal(validateManifest({ ...base, files: [database] }).version, 1)
  for (const path of [
    '../outside',
    '/absolute',
    'project/../project.bstudio',
    'project\\project.bstudio',
    'C:/evil',
    'project/project.bstudio:stream',
    'project/CON',
    'project/\u0000bad'
  ]) {
    assert.throws(() => validateManifest({ ...base, files: [{ ...database, path }] }), /Unsafe/)
  }
  assert.throws(() => validateManifest({ ...base, files: [database, database] }), /duplicate/)
  assert.throws(
    () =>
      validateManifest({
        ...base,
        files: [database, { ...database, path: 'PROJECT/PROJECT.BSTUDIO' }]
      }),
    /Unsafe/
  )
  assert.throws(() =>
    validateManifest({ ...base, files: [{ ...database, type: 'symlink', target: '/outside' }] })
  )
  assert.throws(() => validateManifest({ ...base, compression: 'deflate', files: [database] }))
  assert.throws(() =>
    validateManifest({ ...base, files: [{ ...database, size: LIMITS.file + 1 }] })
  )
  assert.throws(() => validateManifest({ ...base, files: Array(LIMITS.files + 1).fill(database) }))
  const binaries = Array.from({ length: 3 }, () => ({
    id: randomUUID(),
    sha256: '0'.repeat(64),
    size: String(LIMITS.file),
    originalFilename: 'large.bin',
    format: 'raw',
    architecture: 'unknown'
  }))
  assert.throws(
    () =>
      validateManifest({
        ...base,
        binaries,
        files: [
          database,
          ...binaries.map((b) => ({
            path: `binaries/${b.id}.bin`,
            kind: 'binary',
            binaryId: b.id,
            size: LIMITS.file,
            sha256: b.sha256
          }))
        ]
      }),
    /total size budget/
  )
})

test('preview cancellation, changed approval, import cancellation and no overwrite leave no published output', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-archive-importcancel-'))
  const projects = new ProjectManager(),
    service = new ProjectArchive(projects)
  try {
    await projects.create(4, 'Import cancellation')
    await projects.save(4, join(dir, 'source.bstudio'))
    const archive = join(dir, 'portable.bstudiox')
    assert.equal((await done(service, service.startExport(4, archive).id)).state, 'completed')
    await assert.rejects(service.preview(archive, AbortSignal.abort()), /cancelled/)
    let preview = await service.preview(archive)
    service.onUpdate = (task) => {
      if (task.kind === 'archive-import' && task.completedBytes && !task.cancelRequested)
        service.cancel(4, task.id)
    }
    const cancelled = await done(
      service,
      service.startImport(4, archive, join(dir, 'cancelled'), preview.token).id
    )
    assert.equal(cancelled.state, 'cancelled', cancelled.error)
    service.onUpdate = undefined
    assert.ok(!(await readdir(dir)).includes('cancelled'))
    preview = await service.preview(archive)
    await writeFile(join(dir, 'existing'), 'retained')
    const existing = await done(
      service,
      service.startImport(4, archive, join(dir, 'existing'), preview.token).id
    )
    assert.equal(existing.state, 'failed')
    assert.equal(await readFile(join(dir, 'existing'), 'utf8'), 'retained')
    preview = await service.preview(archive)
    const bytes = await readFile(archive)
    bytes[bytes.length - 1] ^= 1
    await writeFile(archive, bytes)
    const changed = await done(
      service,
      service.startImport(4, archive, join(dir, 'changed'), preview.token).id
    )
    assert.equal(changed.state, 'failed')
    assert.match(changed.error!, /SHA256/)
    assert.ok((await readdir(dir)).every((name) => !name.startsWith('.binary-studio-archive-')))
  } finally {
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('inventory cannot misrepresent included resources or binary identity during preview', async () => {
  const { randomUUID } = await import('node:crypto')
  const { validateManifest } = await import('../../src/main/project/archive/container.ts')
  const binary = {
    id: randomUUID(),
    sha256: '1'.repeat(64),
    size: '3',
    originalFilename: 'source',
    format: 'raw',
    architecture: 'unknown'
  }
  const database = {
    path: 'project/project.bstudio',
    kind: 'database',
    size: 0,
    sha256: '0'.repeat(64)
  }
  const bin = {
    path: `binaries/${binary.id}.bin`,
    kind: 'binary',
    size: 3,
    sha256: binary.sha256,
    binaryId: binary.id
  }
  const manifest = {
    format: 'Binary Studio Portable',
    version: 1,
    compression: 'none',
    projectId: randomUUID(),
    projectSchemaVersion: 1,
    binaries: [binary],
    runs: [],
    includedResources: [database.path, bin.path],
    missingDependencies: [],
    files: [database, bin]
  }
  assert.equal(validateManifest(manifest).files.length, 2)
  assert.throws(
    () => validateManifest({ ...manifest, includedResources: [] }),
    /included resource/i
  )
  assert.throws(
    () => validateManifest({ ...manifest, files: [database, { ...bin, sha256: '2'.repeat(64) }] }),
    /binary identity/i
  )
  assert.throws(
    () => validateManifest({ ...manifest, files: [database, { ...bin, size: 4 }] }),
    /binary identity/i
  )
})

test('close awaits active backup and cancellation cleanup before project database closes', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-archive-close-'))
  const projects = new ProjectManager(),
    service = new ProjectArchive(projects)
  let release = (): void => {},
    entered = (): void => {}
  const gate = new Promise<void>((resolve) => {
      release = resolve
    }),
    started = new Promise<void>((resolve) => {
      entered = resolve
    })
  const backup = projects.backup.bind(projects)
  projects.backup = async (owner, path): Promise<void> => {
    await backup(owner, path)
    entered()
    await gate
  }
  try {
    await projects.create(4, 'Await cleanup')
    await projects.save(4, join(dir, 'source.bstudio'))
    const task = service.startExport(4, join(dir, 'cancelled.bstudiox'))
    await started
    let closed = false
    const closing = service.close(4).then(() => {
      closed = true
    })
    await new Promise((resolve) => setTimeout(resolve, 10))
    assert.equal(closed, false, 'close must await the active backup and cleanup')
    release()
    await closing
    assert.equal(service.get(4, task.id).state, 'cancelled')
    assert.ok(
      (await readdir(dir)).every(
        (name) => !name.startsWith('.binary-studio-archive-') && !name.endsWith('.bstudiox')
      )
    )
    await projects.close(4)
  } finally {
    release()
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})
