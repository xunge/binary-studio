import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'

const snapshot = (
  revision = 0
): {
  id: string
  name: string
  revision: number
  binaries: { id: string; sha256: string }[]
  runs: unknown[]
  annotations: { id: string; binaryId: string; kind: string; content: string; address: string }[]
  comparisons: unknown[]
  workspace: Record<string, unknown>
} => ({
  id: 'p1',
  name: 'Real project',
  revision,
  binaries: [{ id: 'b1', sha256: 'a'.repeat(64) }],
  runs: [],
  annotations: [
    {
      id: 'a1',
      binaryId: 'b1',
      kind: 'instruction-comment',
      content: 'instruction note',
      address: '0xffffffffffffffff'
    }
  ],
  comparisons: [],
  workspace: {}
})

test('SQLite worker preserves explicit save separately from recovery and makes consistent backups', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-db-'))
  const path = join(dir, 'project.bstudio')
  const db = await ProjectDatabase.open(path, { create: true })
  try {
    await db.save(snapshot())
    await db.autosave(snapshot(1))
    assert.deepEqual(await db.load(), snapshot())
    assert.deepEqual(await db.recovery(), snapshot(1))
    assert.equal((await db.runtime()).fts5, true)
    assert.equal((await db.search('note'))[0]?.id, 'a1')
    const backup = join(dir, 'backup.bstudio')
    await db.backup(backup)
    const copy = await ProjectDatabase.open(backup, { readOnly: true })
    try {
      assert.deepEqual(await copy.load(), snapshot())
      await assert.rejects(copy.save(snapshot(2)), /read.only/i)
    } finally {
      await copy.close()
    }
    await db.save(snapshot(1))
    assert.equal(await db.recovery(), null)
  } finally {
    await db.close()
    await rm(dir, { recursive: true, force: true })
  }
})

test('rejects corrupt databases without replacing their data and rejects unsafe JSON', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-bad-'))
  try {
    const path = join(dir, 'bad.bstudio')
    await writeFile(path, 'not sqlite')
    await assert.rejects(ProjectDatabase.open(path))
    const db = await ProjectDatabase.open(join(dir, 'good.bstudio'), { create: true })
    try {
      await db.save(snapshot())
      await assert.rejects(db.save({ value: Infinity }), /finite|JSON|invalid/i)
      assert.deepEqual(await db.load(), snapshot())
    } finally {
      await db.close()
    }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('stale connections reject overwrite, foreign key failures roll back, and the worker remains usable', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-conflict-'))
  const path = join(dir, 'project.bstudio')
  const first = await ProjectDatabase.open(path, { create: true })
  await first.save(snapshot())
  const second = await ProjectDatabase.open(path)
  try {
    const broken = snapshot(1)
    broken.annotations[0].binaryId = 'missing'
    await assert.rejects(first.save(broken), /foreign key/i)
    assert.deepEqual(await first.load(), snapshot())
    await first.save(snapshot(2))
    await assert.rejects(second.save(snapshot(3)), /another window/i)
    assert.deepEqual(await second.load(), snapshot(2))
    await assert.rejects(first.backup(path), /Invalid backup/)
  } finally {
    await second.close()
    await first.close()
    await rm(dir, { recursive: true, force: true })
  }
})

test('64-bit function identities survive reopen and a newer schema is refused', async () => {
  const { DatabaseSync } = await import('node:sqlite')
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-version-'))
  const path = join(dir, 'project.bstudio')
  const db = await ProjectDatabase.open(path, { create: true })
  const doc = {
    ...snapshot(),
    runs: [
      {
        id: 'r1',
        binaryId: 'b1',
        functions: [
          {
            address: '0xffffffffffffffff',
            name: 'large_address',
            ranges: [{ start: '0xfffffffffffffff0', end: '0xffffffffffffffff' }]
          }
        ],
        cache: []
      }
    ]
  }
  await db.save(doc)
  await db.close()
  try {
    const reopened = await ProjectDatabase.open(path)
    assert.deepEqual(await reopened.load(), doc)
    assert.equal((await reopened.search('0xffffffffffffffff'))[0]?.kind, 'function')
    await reopened.close()
    const native = new DatabaseSync(path)
    assert.equal(
      native.prepare('SELECT address FROM functions').get()?.address,
      '0xffffffffffffffff'
    )
    native.exec('PRAGMA user_version=99')
    native.close()
    await assert.rejects(ProjectDatabase.open(path), /Newer project schema/)
    const unchanged = new DatabaseSync(path, { readOnly: true })
    assert.equal(unchanged.prepare('PRAGMA user_version').get()?.user_version, 99)
    unchanged.close()
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('rejects excessive depth, unsafe addresses and oversized search without losing saved data', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-bounds-'))
  const db = await ProjectDatabase.open(join(dir, 'project.bstudio'), { create: true })
  try {
    await db.save(snapshot())
    let nested: unknown = 'deep'
    for (let i = 0; i < 60; i++) nested = [nested]
    await assert.rejects(db.autosave(nested), /depth/)
    await assert.rejects(
      db.save({
        ...snapshot(),
        runs: [
          {
            id: 'r1',
            binaryId: 'b1',
            functions: [{ address: Number(0xffffffffffffffffn), name: 'bad' }]
          }
        ]
      }),
      /unsafe/i
    )
    await assert.rejects(db.search('a'.repeat(513)), /Invalid search/)
    assert.deepEqual(await db.load(), snapshot())
  } finally {
    await db.close()
    await rm(dir, { recursive: true, force: true })
  }
})

test('SQLite write locks reject within the busy timeout and do not corrupt an existing save', async () => {
  const { DatabaseSync } = await import('node:sqlite')
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-lock-'))
  const path = join(dir, 'project.bstudio')
  const db = await ProjectDatabase.open(path, { create: true })
  const locker = new DatabaseSync(path)
  try {
    await db.save(snapshot())
    locker.exec('BEGIN IMMEDIATE')
    await assert.rejects(db.save(snapshot(1)), /locked|busy/i)
    assert.deepEqual(await db.load(), snapshot())
    locker.exec('ROLLBACK')
    await db.autosave(snapshot(2))
    await db.close()
    const reopened = await ProjectDatabase.open(path, { readOnly: true })
    try {
      assert.deepEqual(await reopened.recovery(), snapshot(2))
      assert.deepEqual(await reopened.load(), snapshot())
    } finally {
      await reopened.close()
    }
  } finally {
    locker.close()
    await db.close()
    await rm(dir, { recursive: true, force: true })
  }
})
