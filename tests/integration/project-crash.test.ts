import test, { type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, readFile, writeFile, stat, copyFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import { CrashProcess } from '../crash/process.ts'
import { payload } from '../crash/fixture.ts'

async function setup(
  t: TestContext
): Promise<{ directory: string; path: string; child: () => Promise<CrashProcess> }> {
  const directory = await mkdtemp(join(tmpdir(), 'bstudio-crash-'))
  const children: CrashProcess[] = []
  t.after(async () => {
    await Promise.all(children.map((child) => child.dispose()))
    await rm(directory, { recursive: true, force: true })
  })
  const child = async (): Promise<CrashProcess> => {
    const process = new CrashProcess()
    children.push(process)
    await process.ready()
    t.diagnostic(JSON.stringify({ lifecycle: 'owned-child-ready', ...process.runtime }))
    return process
  }
  return { directory, path: join(directory, 'project.bstudio'), child }
}
function integrity(path: string): void {
  const db = new DatabaseSync(path, { readOnly: true })
  try {
    assert.deepEqual(
      db
        .prepare('PRAGMA integrity_check')
        .all()
        .map((row) => row.integrity_check),
      ['ok']
    )
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), [])
    assert.equal(db.prepare('PRAGMA user_version').get()?.user_version, 1)
  } finally {
    db.close()
  }
}
async function verify(path: string, saved: unknown, recovery: unknown = null): Promise<void> {
  integrity(path)
  const db = await ProjectDatabase.open(path, { readOnly: true })
  try {
    assert.deepEqual(await db.load(), saved)
    assert.deepEqual(await db.recovery(), recovery)
  } finally {
    await db.close()
  }
}

// A removed COMMIT/ROLLBACK, close queue flush, WAL read, or generation check must fail these tests.
test(
  'SIGKILL inside a real open SQLite write transaction rolls back payload and relational edits',
  { timeout: 30000 },
  async (t) => {
    const { path, child } = await setup(t)
    const writer = await child()
    await writer.call('open', { path })
    await writer.call('save', { revision: 0 })
    await writer.normalExit()
    const transaction = await child()
    assert.deepEqual(await transaction.call('transaction', { path, revision: 99 }), {
      transactionOpen: true
    })
    await transaction.kill()
    await verify(path, payload(0))
    const sql = new DatabaseSync(path, { readOnly: true })
    try {
      assert.equal(sql.prepare('SELECT content FROM annotations').get()?.content, 'known note 0')
      assert.equal(sql.prepare('SELECT count(*) n FROM functions').get()?.n, 1)
    } finally {
      sql.close()
    }
  }
)

test(
  'acknowledged save and autosave survive owned-process SIGKILL with non-checkpointed WAL',
  { timeout: 30000 },
  async (t) => {
    const { path, directory, child } = await setup(t)
    const writer = await child()
    await writer.call('open', { path })
    await writer.call('save', { revision: 0 })
    // A read transaction pins the pre-autosave WAL end mark; no checkpoint may absorb the new commit.
    const reader = new DatabaseSync(path, { readOnly: true })
    try {
      reader.exec('BEGIN')
      reader.prepare('SELECT * FROM saved_document').all()
      await writer.call('autosave', { revision: 1 })
      assert.ok((await stat(`${path}-wal`)).size > 32)
      const mainOnly = join(directory, 'main-only.bstudio')
      await copyFile(path, mainOnly)
      const raw = new DatabaseSync(mainOnly, { readOnly: true })
      try {
        // Main file alone provably lacks the committed autosave (and may lack schema).
        const table = raw
          .prepare("SELECT name FROM sqlite_master WHERE name='recovery_document'")
          .get()
        assert.ok(!table || raw.prepare('SELECT count(*) n FROM recovery_document').get()?.n === 0)
      } finally {
        raw.close()
      }
      await writer.kill()
      const reopened = await child()
      await reopened.call('open', { path })
      assert.deepEqual(await reopened.call('load'), { saved: payload(0), recovery: payload(1) })
      await reopened.normalExit()
      await verify(path, payload(0), payload(1))
    } finally {
      reader.exec('ROLLBACK')
      reader.close()
    }
  }
)

for (const operation of ['pending-save', 'pending-autosave']) {
  test(
    `force termination while ${operation} is posted behind a real SQLite writer lock preserves last committed data`,
    { timeout: 30000 },
    async (t) => {
      const { path, child } = await setup(t)
      const writer = await child()
      await writer.call('open', { path })
      await writer.call('save', { revision: 0 })
      await writer.call('autosave', { revision: 1 })
      const locker = await child()
      await locker.call('lock', { path })
      const id = writer.post(operation, { revision: 2 })
      await writer.wait((message) => message.id === id && message.barrier === 'save-posted')
      await writer.kill()
      await locker.call('unlock')
      await locker.normalExit()
      await verify(path, payload(0), payload(1))
    }
  )
}

test(
  'normal process exit waits for an already-posted save and close while a write lock is released',
  { timeout: 30000 },
  async (t) => {
    const { path, child } = await setup(t)
    const writer = await child()
    await writer.call('open', { path })
    await writer.call('save', { revision: 0 })
    const locker = await child()
    await locker.call('lock', { path })
    const id = writer.post('close-pending', { revision: 3 })
    await writer.wait((message) => message.id === id && message.barrier === 'save-posted')
    await locker.call('unlock')
    await locker.normalExit()
    await writer.result(id)
    await writer.normalExit()
    await verify(path, payload(3))
  }
)

test(
  'Save As force termination after target save is posted preserves source and last committed destination',
  { timeout: 30000 },
  async (t) => {
    const { path, directory, child } = await setup(t)
    const target = join(directory, 'save-as.bstudio')
    const writer = await child()
    const original = (await writer.call('manager-create', { path })) as { document: unknown }
    // Use the production backup API to seed an existing valid destination of the same identity.
    const source = await ProjectDatabase.open(path)
    try {
      await source.backup(target)
    } finally {
      await source.close()
    }
    await writer.call('manager-update', { revision: 7 })
    const locker = await child()
    await locker.call('lock', { path: target })
    const id = writer.post('manager-save-as', { target })
    await writer.wait((message) => message.id === id && message.barrier === 'save-as-posted')
    await writer.kill()
    await locker.call('unlock')
    await locker.normalExit()
    await verify(path, original.document)
    await verify(target, original.document)
  }
)

test(
  'normal ProjectManager close persists dirty workspace as recovery in a different process',
  { timeout: 30000 },
  async (t) => {
    const { path, child } = await setup(t)
    const writer = await child()
    const original = (await writer.call('manager-create', { path })) as { document: unknown }
    const dirty = (await writer.call('manager-update', { revision: 8 })) as { document: unknown }
    await writer.call('manager-close')
    await writer.normalExit()
    await verify(path, original.document, dirty.document)
  }
)

test(
  'real lock timeout and external connection generation conflict reject writes without losing committed data',
  { timeout: 30000 },
  async (t) => {
    const { path, child } = await setup(t)
    const writer = await child()
    await writer.call('open', { path })
    await writer.call('save', { revision: 0 })
    const stale = await child()
    await stale.call('open', { path })
    const locker = await child()
    await locker.call('lock', { path })
    await assert.rejects(writer.call('save', { revision: 1 }), /locked|busy/i)
    await locker.call('unlock')
    await locker.normalExit()
    await writer.call('save', { revision: 2 })
    await assert.rejects(stale.call('save', { revision: 3 }), /another window/i)
    await stale.normalExit()
    await writer.normalExit()
    await verify(path, payload(2))
  }
)

test(
  'backup restores known payload after corruption and repeated recovery remains idempotent with intact foreign keys',
  { timeout: 30000 },
  async (t) => {
    const { path, directory, child } = await setup(t)
    const backup = join(directory, 'backup.bstudio')
    const writer = await child()
    await writer.call('open', { path })
    await writer.call('save', { revision: 0 })
    await writer.call('autosave', { revision: 1 })
    await writer.call('backup', { target: backup })
    await writer.normalExit()
    const bad = Buffer.from('CORRUPTED DATABASE HEADER')
    const bytes = await readFile(path)
    bad.copy(bytes)
    await writeFile(path, bytes)
    await assert.rejects(ProjectDatabase.open(path), /database|sqlite|file/i)
    assert.deepEqual(await readFile(path), bytes)
    await copyFile(backup, path)
    for (let attempt = 0; attempt < 3; attempt++) await verify(path, payload(0), payload(1))
    const db = await ProjectDatabase.open(path)
    try {
      await db.save(await db.recovery())
    } finally {
      await db.close()
    }
    for (let attempt = 0; attempt < 3; attempt++) await verify(path, payload(1))
    const foreign = new DatabaseSync(path)
    try {
      foreign.exec("PRAGMA foreign_keys=OFF; UPDATE annotations SET binary_id='missing'")
    } finally {
      foreign.close()
    }
    await assert.rejects(ProjectDatabase.open(path), /foreign key integrity/i)
    await copyFile(backup, path)
    await verify(path, payload(0), payload(1))
  }
)

test('bounded SQLite page-quota SQLITE_FULL fault rolls back real database changes (not physical ENOSPC)', async (t) => {
  const { path } = await setup(t)
  const db = await ProjectDatabase.open(path, { create: true })
  try {
    await db.save(payload(0))
  } finally {
    await db.close()
  }
  const sql = new DatabaseSync(path)
  try {
    const pages = sql.prepare('PRAGMA page_count').get()!.page_count
    sql.exec(`PRAGMA max_page_count=${pages}; BEGIN IMMEDIATE`)
    assert.throws(
      () => sql.exec("UPDATE saved_document SET payload=printf('%.*c', 8388608, 'x')"),
      /full/i
    )
    if (sql.isTransaction) sql.exec('ROLLBACK')
  } finally {
    sql.close()
  }
  await verify(path, payload(0))
})

test(
  'ProjectManager recovery and repeated schema migration reopen preserve the exact recovered workspace',
  { timeout: 30000 },
  async (t) => {
    const { path, child } = await setup(t)
    const writer = await child()
    await writer.call('manager-create', { path })
    const dirty = (await writer.call('manager-update', { revision: 19 })) as { document: unknown }
    await writer.call('manager-close')
    await writer.normalExit()
    const recovery = await child()
    const opened = (await recovery.call('manager-open', { path })) as { recoveryAvailable: boolean }
    assert.equal(opened.recoveryAvailable, true)
    for (let attempt = 0; attempt < 3; attempt++) {
      const recovered = (await recovery.call('manager-recover')) as { document: unknown }
      assert.deepEqual(recovered.document, dirty.document)
    }
    const saved = (await recovery.call('manager-save')) as { document: unknown }
    await recovery.normalExit()
    for (let attempt = 0; attempt < 3; attempt++) await verify(path, saved.document)
    const sql = new DatabaseSync(path, { readOnly: true })
    try {
      assert.equal(
        sql.prepare('SELECT count(*) n FROM schema_migrations WHERE version=1').get()?.n,
        1
      )
    } finally {
      sql.close()
    }
  }
)
