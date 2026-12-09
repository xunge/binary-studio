import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, readFile, readdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID, createHash } from 'node:crypto'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import { ProjectExport } from '../../src/main/project/ProjectExport.ts'

async function done(service: ProjectExport, id: string): Promise<ReturnType<ProjectExport['get']>> {
  for (let i = 0; i < 200; i++) {
    const result = service.get(4, id)
    if (result.state !== 'running') return result
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
  throw Error('Export did not finish')
}

test('saved SQLite snapshot export preserves saved workspace and project identity', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-export-')),
    projects = new ProjectManager()
  const service = new ProjectExport(projects)
  try {
    const created = await projects.create(4, 'Export test')
    await projects.update(4, { position: 'saved' })
    await projects.save(4, join(dir, 'original.bstudio'))
    await projects.update(4, { position: 'DO_NOT_EXPORT_RECOVERY_'.repeat(1000) })
    await projects.close(4)
    await projects.open(4, join(dir, 'original.bstudio'))
    assert.equal(projects.get(4)?.recoveryAvailable, true)
    const task = service.start(4, 'snapshot', join(dir, 'copy.bstudio'))
    assert.equal((await done(service, task.id)).state, 'completed')
    const db = await ProjectDatabase.open(join(dir, 'copy.bstudio'), { readOnly: true })
    try {
      const doc = (await db.load()) as typeof created.document
      assert.equal(doc.id, created.document.id)
      assert.equal(doc.workspace.position, 'saved')
      assert.equal(await db.recovery(), null)
    } finally {
      await db.close()
    }
    assert.equal(
      (await readFile(join(dir, 'copy.bstudio'))).includes(Buffer.from('DO_NOT_EXPORT_RECOVERY_')),
      false,
      'exported SQLite must not retain unsaved recovery bytes in free pages'
    )
    const json = service.start(4, 'cache', join(dir, 'cache.json'))
    assert.equal((await done(service, json.id)).state, 'completed')
    const exported = JSON.parse(await readFile(join(dir, 'cache.json'), 'utf8'))
    assert.equal(exported.projectId, created.document.id)
    assert.equal(exported.kind, 'cache')
    assert.deepEqual(exported.data, [])
    assert.throws(() => service.get(5, json.id), /owner|Unknown/)
  } finally {
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('export refuses protected paths and existing destinations without changing their contents', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-export-protected-')),
    projects = new ProjectManager()
  const service = new ProjectExport(projects)
  try {
    await projects.create(4, 'Protected')
    const path = join(dir, 'original.bstudio')
    await projects.save(4, path)
    const original = await readFile(path)
    const task = service.start(4, 'annotations', path)
    assert.equal((await done(service, task.id)).state, 'failed')
    assert.deepEqual(await readFile(path), original)
    const existing = join(dir, 'existing.json')
    await writeFile(existing, 'retained existing data')
    const second = service.start(4, 'annotations', existing)
    assert.equal((await done(service, second.id)).state, 'failed')
    assert.equal(await readFile(existing, 'utf8'), 'retained existing data')
  } finally {
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('cancellation during backup removes the private output and leaves no published destination', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-export-cancel-'))
  let entered = false,
    release: () => void = () => {}
  const projects = {
    get: () => ({
      path: join(dir, 'source.bstudio'),
      document: { id: 'project', binaries: [], annotations: [], runs: [] }
    }),
    backup: async (_owner: number, path: string) => {
      entered = true
      await new Promise<void>((resolve) => {
        release = resolve
      })
      await writeFile(path, 'private snapshot')
    }
  } as unknown as ProjectManager
  const service = new ProjectExport(projects)
  try {
    const task = service.start(4, 'snapshot', join(dir, 'cancelled.bstudio'))
    for (let i = 0; i < 50 && !entered; i++) await new Promise((resolve) => setTimeout(resolve, 2))
    assert.ok(entered)
    assert.throws(
      () => new ProjectExport(projects).start(4, 'snapshot', join(dir, 'other.bstudio')),
      /active|running|one/i
    )
    service.cancel(4, task.id)
    release()
    assert.equal((await done(service, task.id)).state, 'cancelled')
    assert.deepEqual(await readdir(dir), [])
  } finally {
    release()
    await rm(dir, { recursive: true, force: true })
  }
})

test('project replacement before publication cancels export and cleans private files', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-export-owner-'))
  let projectId = 'original'
  const projects = {
    get: () => ({
      path: join(dir, 'source.bstudio'),
      document: { id: projectId, binaries: [], annotations: [], runs: [] }
    }),
    backup: async (_owner: number, path: string) => {
      await writeFile(path, 'private snapshot')
      projectId = 'replacement'
    }
  } as unknown as ProjectManager
  const service = new ProjectExport(projects)
  try {
    const task = service.start(4, 'snapshot', join(dir, 'replaced.bstudio'))
    assert.equal((await done(service, task.id)).state, 'cancelled')
    assert.deepEqual(await readdir(dir), [])
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('annotation JSON exports current user records while the saved database remains unchanged', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-export-records-'))
  const projects = new ProjectManager(),
    service = new ProjectExport(projects)
  try {
    const { document } = await projects.create(4, 'User records')
    await projects.close(4)
    const binaryPath = join(dir, 'original.bin'),
      bytes = Buffer.from([0, 255, 12])
    await writeFile(binaryPath, bytes)
    const binaryId = randomUUID(),
      now = new Date().toISOString()
    document.binaries = [
      {
        id: binaryId,
        sha256: createHash('sha256').update(bytes).digest('hex'),
        size: '3',
        originalPath: binaryPath,
        info: {
          path: binaryPath,
          name: 'original.bin',
          format: 'raw',
          arch: 'arm',
          bits: 64,
          entry: '0xffffffffffffffff',
          size: '3',
          engineVersion: 'test fixture',
          decompilerAvailable: false
        },
        importedAt: now
      }
    ]
    document.annotations = [
      {
        id: randomUUID(),
        binaryId,
        kind: 'bookmark',
        address: '0xffffffffffffffff',
        content: 'saved user record',
        createdAt: now,
        updatedAt: now
      }
    ]
    const original = join(dir, 'records.bstudio'),
      db = await ProjectDatabase.open(original, { create: true })
    await db.save(document)
    await db.close()
    await projects.open(4, original)
    const changed = { ...document.annotations[0], content: '未保存的分析笔记 🟠' }
    await projects.update(4, {}, [changed])
    const output = join(dir, 'annotations.json'),
      task = service.start(4, 'annotations', output)
    assert.equal((await done(service, task.id)).state, 'completed')
    const exported = JSON.parse(await readFile(output, 'utf8'))
    assert.deepEqual(exported.data, [changed])
    assert.equal(exported.projectId, document.id)
    const saved = await ProjectDatabase.open(original, { readOnly: true })
    try {
      assert.equal(
        ((await saved.load()) as typeof document).annotations[0].content,
        'saved user record'
      )
    } finally {
      await saved.close()
    }
    assert.deepEqual(await readFile(binaryPath), bytes)
    assert.ok((await readdir(dir)).every((name) => !name.startsWith('.binary-studio-export-')))
  } finally {
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
})

test('backup failure cleans private files and releases global export admission', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-export-failure-'))
  let failed = true
  const projects = {
    get: () => ({
      path: join(dir, 'source.bstudio'),
      document: { id: 'project', binaries: [], annotations: [], runs: [] }
    }),
    backup: async (_owner: number, path: string) => {
      await writeFile(path, 'incomplete')
      if (failed) throw Error('Disk failure')
    }
  } as unknown as ProjectManager
  const service = new ProjectExport(projects)
  try {
    const first = service.start(4, 'snapshot', join(dir, 'first.bstudio'))
    const result = await done(service, first.id)
    assert.equal(result.state, 'failed')
    assert.match(result.error!, /Disk failure/)
    assert.deepEqual(await readdir(dir), [])
    failed = false
    const second = service.start(4, 'annotations', join(dir, 'second.json'))
    assert.equal((await done(service, second.id)).state, 'completed')
    assert.deepEqual(await readdir(dir), ['second.json'])
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('streaming JSON preserves surrogate pairs and escape sequences across token boundaries', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-export-unicode-'))
  const content = 'a'.repeat(8191) + '🟠' + '\u0000\n"\\'
  const annotations = [{ content }]
  const projects = {
    get: () => ({ path: '', document: { id: 'project', binaries: [], annotations, runs: [] } })
  } as unknown as ProjectManager
  const service = new ProjectExport(projects)
  try {
    const destination = join(dir, 'unicode.json'),
      task = service.start(4, 'annotations', destination)
    assert.equal((await done(service, task.id)).state, 'completed')
    const exported = JSON.parse(await readFile(destination, 'utf8'))
    assert.deepEqual(exported.data, annotations)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('streaming JSON refuses output beyond 128 MiB and removes partial private data', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-export-budget-'))
  const annotations = Array(17).fill('x'.repeat(8 * 1024 * 1024))
  const projects = {
    get: () => ({ path: '', document: { id: 'project', binaries: [], annotations, runs: [] } })
  } as unknown as ProjectManager
  const service = new ProjectExport(projects)
  try {
    const task = service.start(4, 'annotations', join(dir, 'oversized.json'))
    let result = service.get(4, task.id)
    for (let i = 0; i < 2000 && result.state === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 5))
      result = service.get(4, task.id)
    }
    assert.equal(result.state, 'failed')
    assert.match(result.error!, /128 MiB/)
    assert.deepEqual(await readdir(dir), [])
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
