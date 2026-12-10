import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'

function document(count = 10): Record<string, unknown> {
  return {
    id: 'p',
    binaries: [{ id: 'b', sha256: 'a'.repeat(64) }],
    runs: [
      {
        id: 'r',
        binaryId: 'b',
        functions: Array.from({ length: count }, (_, i) => ({
          name: `function_${i}`,
          address: String(i)
        })),
        cache: [
          { id: 's', method: 'getStrings', status: 'saved', value: [{ value: 'hello index' }] },
          { id: 'c', method: 'decompile', status: 'saved', value: 'int observed() {}' }
        ]
      }
    ],
    annotations: [{ id: 'a', binaryId: 'b', kind: 'bookmark', content: 'keep bookmark' }],
    workspace: { zoom: 2 },
    comparisons: []
  }
}
async function fixture(run: (db: ProjectDatabase, path: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-index-'))
  const path = join(dir, 'p.bstudio')
  const db = await ProjectDatabase.open(path, { create: true })
  try {
    await run(db, path)
  } finally {
    await db.close()
    await rm(dir, { recursive: true, force: true })
  }
}
test('full and incremental index use saved data and preserve protected tables', async () =>
  fixture(async (db, path) => {
    const doc = document()
    await db.save(doc)
    const native = new DatabaseSync(path)
    const history = native.prepare('SELECT * FROM edit_history').all()
    const generation = native.prepare('SELECT * FROM project_meta').all()
    const progress: number[] = []
    const first = await db.startIndex({ mode: 'full' }, (p) => progress.push(p.completed))
    assert.equal(first.state, 'completed')
    const status = await db.indexStatus()
    assert.equal(status.state, 'ready')
    assert.equal(status.categories.functions.count, 10)
    assert.equal(status.categories.strings.count, 1)
    assert.equal(status.categories.pseudocode.count, 1)
    assert.ok(status.updatedAt)
    assert.ok(progress.at(-1)! > 0)
    assert.equal((await db.startIndex({ mode: 'incremental' })).changed, 0)
    assert.deepEqual(native.prepare('SELECT * FROM edit_history').all(), history)
    assert.deepEqual(native.prepare('SELECT * FROM project_meta').all(), generation)
    assert.deepEqual(await db.load(), doc)
    native.close()
  }))
test('category cleanup and rebuild retain other categories', async () =>
  fixture(async (db) => {
    await db.save(document())
    await db.startIndex({ mode: 'full' })
    await db.startIndex({ mode: 'cleanup', categories: ['strings'] })
    let status = await db.indexStatus()
    assert.equal(status.categories.strings.count, 0)
    assert.equal(status.categories.functions.count, 10)
    await db.startIndex({ mode: 'category', categories: ['strings'] })
    status = await db.indexStatus()
    assert.equal(status.state, 'ready')
    assert.equal(status.categories.strings.count, 1)
  }))
test('cancellation during real SQLite batches rolls back and leaves shared worker usable', async () =>
  fixture(async (db) => {
    const doc = document(15000)
    await db.save(doc)
    await db.startIndex({ mode: 'full' })
    const before = await db.indexStatus()
    let cancellation: Promise<void> | undefined
    const result = await db.startIndex({ mode: 'full' }, (p) => {
      if (p.completed > 0 && !cancellation) cancellation = db.cancelIndex()
    })
    await cancellation
    assert.equal(result.state, 'cancelled')
    assert.ok(result.completed < result.total)
    assert.equal((await db.indexStatus()).updatedAt, before.updatedAt)
    assert.deepEqual(await db.load(), doc)
    await db.autosave(doc)
  }))
test('malformed index tables recover without changing saved data; readonly and external writers reject', async () =>
  fixture(async (db, path) => {
    const doc = document()
    await db.save(doc)
    const native = new DatabaseSync(path)
    native.exec(
      'DROP TABLE search_fts; DROP TABLE search_index; CREATE TABLE search_index(bad TEXT)'
    )
    native.close()
    assert.equal((await db.indexStatus()).state, 'invalid')
    await db.startIndex({ mode: 'recover' })
    assert.equal((await db.indexStatus()).state, 'ready')
    assert.deepEqual(await db.load(), doc)
    const readonly = await ProjectDatabase.open(path, { readOnly: true })
    try {
      await assert.rejects(readonly.startIndex({ mode: 'full' }), /read.only/i)
    } finally {
      await readonly.close()
    }
    const other = await ProjectDatabase.open(path)
    try {
      await other.save(document(11))
      await assert.rejects(db.startIndex({ mode: 'full' }), /another window/i)
      assert.deepEqual(await db.load(), document(11))
    } finally {
      await other.close()
    }
  }))

test('failed category write rolls back index, metadata, and all protected data', async () =>
  fixture(async (db, path) => {
    const doc = document()
    await db.save(doc)
    await db.startIndex({ mode: 'full' })
    const before = await db.indexStatus()
    const native = new DatabaseSync(path)
    const original = native.prepare('SELECT * FROM search_index ORDER BY kind,id').all()
    native.exec(
      "CREATE TRIGGER fail_index BEFORE INSERT ON search_index BEGIN SELECT RAISE(ABORT,'index failure injected'); END"
    )
    await assert.rejects(
      db.startIndex({ mode: 'category', categories: ['functions'] }),
      /index failure injected/
    )
    assert.deepEqual(native.prepare('SELECT * FROM search_index ORDER BY kind,id').all(), original)
    assert.equal((await db.indexStatus()).updatedAt, before.updatedAt)
    assert.deepEqual(await db.load(), doc)
    native.exec('DROP TRIGGER fail_index')
    native.close()
    assert.equal(
      (await db.startIndex({ mode: 'category', categories: ['functions'] })).state,
      'completed'
    )
  }))

test('FTS absence falls back to LIKE and malformed FTS is recoverable', async () =>
  fixture(async (db, path) => {
    await db.save(document())
    await db.startIndex({ mode: 'full' })
    const native = new DatabaseSync(path)
    native.exec('DROP TABLE search_fts')
    assert.equal((await db.indexStatus()).fts5, false)
    assert.equal((await db.search('function_1'))[0]?.kind, 'function')
    native.exec('CREATE TABLE search_fts(bad TEXT)')
    assert.equal((await db.indexStatus()).state, 'invalid')
    assert.equal((await db.search('function_1'))[0]?.kind, 'function')
    native.close()
    await db.startIndex({ mode: 'recover' })
    assert.equal((await db.indexStatus()).fts5, true)
  }))

test('stale index writers reject and category rebuild cannot declare unrelated stale categories valid', async () =>
  fixture(async (db, path) => {
    await db.save(document())
    await db.startIndex({ mode: 'full' })
    const other = await ProjectDatabase.open(path)
    try {
      await db.startIndex({ mode: 'full' })
      await assert.rejects(other.startIndex({ mode: 'incremental' }), /another window/i)
      await db.save(document(20))
      await db.startIndex({ mode: 'category', categories: ['strings'] })
      assert.equal((await db.indexStatus()).state, 'stale')
      await db.startIndex({ mode: 'incremental' })
      assert.equal((await db.indexStatus()).state, 'ready')
      assert.equal((await db.indexStatus()).categories.functions.count, 20)
    } finally {
      await other.close()
    }
  }))

test('owner-scoped index manager rejects cross-window access and awaits cancellation on close', async () =>
  fixture(async (db) => {
    const { ProjectIndexManager } = await import('../../src/main/project/ProjectIndex.ts')
    await db.save(document(15000))
    const manager = new ProjectIndexManager((owner) => {
      assert.equal(owner, 1)
      return db
    })
    const task = manager.start(1, { mode: 'full' })
    assert.throws(() => manager.get(2, task.id), /not found/)
    assert.throws(() => manager.cancel(2, task.id), /not found/)
    assert.throws(() => manager.start(1, { mode: 'full' }), /already running/)
    manager.cancel(1, task.id)
    await manager.close(1)
    assert.throws(() => manager.get(1, task.id), /not found/)
    assert.deepEqual(await db.load(), document(15000))
    await db.autosave(document())
  }))
