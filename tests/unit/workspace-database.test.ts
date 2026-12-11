import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readdir, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import { DatabaseSync } from 'node:sqlite'

test('first multi-file autosave backs up the saved V1 and recovery together before transactional migration', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ws-migration-'))
  const path = join(dir, 'project.bstudio')
  const db = await ProjectDatabase.open(path, { create: true })
  try {
    const original = { id: 'p', schemaVersion: 1, binaries: [], workspace: {} }
    const recovery = { ...original, workspace: { selected: 'old' } }
    await db.save(original)
    await db.autosave(recovery)
    const multi = {
      ...original,
      schemaVersion: 2,
      tabs: { version: 1, activeBinaryId: null, tabs: [], closed: [], mru: [] }
    }
    await db.autosave(multi)
    assert.equal((await db.runtime()).schemaVersion, 2)
    const backups = (await readdir(dir)).filter(
      (p) => p.includes('before-v2') && p.endsWith('.bstudio')
    )
    assert.equal(backups.length, 1)
    const copy = await ProjectDatabase.open(join(dir, backups[0]), { readOnly: true })
    try {
      assert.deepEqual(await copy.load(), original)
      assert.deepEqual(await copy.recovery(), recovery)
      assert.equal((await copy.runtime()).schemaVersion, 1)
    } finally {
      await copy.close()
    }
    assert.deepEqual(await db.load(), original)
    assert.deepEqual(await db.recovery(), multi)
    await db.save(multi)
    const probe = new DatabaseSync(path, { readOnly: true })
    try {
      assert.equal(
        probe.prepare('SELECT COUNT(*) n FROM schema_migrations WHERE version=2').get()?.n,
        1
      )
    } finally {
      probe.close()
    }
  } finally {
    await db.close()
    await rm(dir, { recursive: true, force: true })
  }
})

test('failed structural migration rolls back version and data while keeping the consistent backup', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ws-migration-fail-')),
    path = join(dir, 'project.bstudio')
  const db = await ProjectDatabase.open(path, { create: true })
  try {
    const original = { id: 'p', schemaVersion: 1, binaries: [], workspace: { marker: 'saved' } }
    await db.save(original)
    const external = new DatabaseSync(path)
    external.exec('CREATE TABLE project_notes(unexpected TEXT)')
    external.close()
    await assert.rejects(db.autosave({ ...original, schemaVersion: 2 }), /already exists/)
    assert.equal((await db.runtime()).schemaVersion, 1)
    assert.deepEqual(await db.load(), original)
    assert.equal(await db.recovery(), null)
    const check = new DatabaseSync(path, { readOnly: true })
    try {
      assert.equal(check.prepare('PRAGMA integrity_check').get()?.integrity_check, 'ok')
      assert.deepEqual(check.prepare('PRAGMA foreign_key_check').all(), [])
      assert.equal(
        check.prepare('SELECT COUNT(*) n FROM schema_migrations WHERE version=2').get()?.n,
        0
      )
    } finally {
      check.close()
    }
    assert.equal(
      (await readdir(dir)).filter((p) => p.includes('before-v2') && p.endsWith('.bstudio')).length,
      1
    )
  } finally {
    await db.close()
    await rm(dir, { recursive: true, force: true })
  }
})

test('readonly legacy open does not migrate and cannot create a migration backup', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ws-readonly-')),
    path = join(dir, 'project.bstudio')
  const initial = await ProjectDatabase.open(path, { create: true })
  await initial.save({ id: 'p', schemaVersion: 1, binaries: [], workspace: {} })
  await initial.close()
  const db = await ProjectDatabase.open(path, { readOnly: true })
  try {
    await assert.rejects(
      db.save({ id: 'p', schemaVersion: 2, binaries: [], workspace: {} }),
      /read.only/i
    )
    assert.equal((await db.runtime()).schemaVersion, 1)
    assert.equal(
      (await readdir(dir)).some((p) => p.includes('before-v2')),
      false
    )
  } finally {
    await db.close()
    await rm(dir, { recursive: true, force: true })
  }
})
