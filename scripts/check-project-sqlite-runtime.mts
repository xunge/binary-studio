import { app } from 'electron'
import assert from 'node:assert/strict'
import { mkdtemp, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { ProjectDatabase } from '../src/main/project/ProjectDatabase.ts'

// Run with `electron scripts/check-project-sqlite-runtime.mts`, never ELECTRON_RUN_AS_NODE.
// This is a database/runtime fixture, not a substitute for native engine or GUI acceptance.
const deadline = setTimeout(() => app.exit(1), 30000)
void app.whenReady().then(async () => {
  let directory: string | undefined
  let db: ProjectDatabase | undefined
  try {
    assert.ok(process.versions.electron, 'Must run inside normal Electron Main')
    assert.notEqual(process.env.ELECTRON_RUN_AS_NODE, '1')
    const { DatabaseSync } = await import('node:sqlite')
    const native = new DatabaseSync(':memory:', { allowExtension: false })
    let mainSqlite: unknown
    try {
      mainSqlite = native.prepare('SELECT sqlite_version() AS version').get()?.version
      native.exec('CREATE VIRTUAL TABLE runtime_fts USING fts5(text)')
      native.prepare('INSERT INTO runtime_fts VALUES(?)').run('binary studio runtime')
      assert.equal(
        native
          .prepare('SELECT count(*) AS count FROM runtime_fts WHERE runtime_fts MATCH ?')
          .get('runtime')?.count,
        1
      )
    } finally {
      native.close()
    }
    directory = await mkdtemp(join(tmpdir(), 'binary-studio-electron-sqlite-'))
    const path = join(directory, 'runtime.bstudio')
    const binaryId = randomUUID(),
      now = new Date().toISOString()
    const snapshot = {
      format: 'Binary Studio',
      schemaVersion: 1,
      id: randomUUID(),
      name: 'SQLite runtime fixture',
      createdAt: now,
      updatedAt: now,
      binaries: [
        {
          id: binaryId,
          sha256: 'a'.repeat(64),
          size: '0',
          originalPath: '/runtime-fixture-only',
          importedAt: now,
          info: {
            path: '/runtime-fixture-only',
            name: 'runtime-fixture-only',
            format: 'fixture',
            arch: 'fixture',
            bits: 64,
            entry: '0xffffffffffffffff',
            size: '0',
            engineVersion: 'fixture',
            decompilerAvailable: false
          }
        }
      ],
      runs: [],
      annotations: [
        {
          id: randomUUID(),
          binaryId,
          kind: 'note',
          address: '0xffffffffffffffff',
          content: 'SQLite runtime searchable note',
          createdAt: now,
          updatedAt: now
        }
      ],
      comparisons: [],
      workspace: {},
      migrationIds: []
    }
    db = await ProjectDatabase.open(path, { create: true })
    const runtime = await db.runtime()
    assert.equal(runtime.node, process.versions.node)
    assert.equal(runtime.sqlite, mainSqlite)
    assert.equal(runtime.fts5, true)
    const startedSave = performance.now()
    await db.save(snapshot)
    const saveMs = performance.now() - startedSave
    const recovery = { ...snapshot, name: 'Unsaved recovery fixture' }
    await db.autosave(recovery)
    assert.deepEqual(await db.load(), snapshot)
    assert.deepEqual(await db.recovery(), recovery)
    assert.equal((await db.search('searchable'))[0]?.id, snapshot.annotations[0]?.id)
    const backupPath = join(directory, 'snapshot.bstudio')
    await db.backup(backupPath)
    await db.close()
    db = undefined
    const fileBytes = (await stat(path)).size
    const startedOpen = performance.now()
    db = await ProjectDatabase.open(path, { readOnly: true })
    assert.deepEqual(await db.load(), snapshot)
    assert.deepEqual(await db.recovery(), recovery)
    const reopenLoadMs = performance.now() - startedOpen
    await assert.rejects(db.save(snapshot), /read.only/i)
    await db.close()
    db = await ProjectDatabase.open(backupPath, { readOnly: true })
    assert.deepEqual(await db.load(), snapshot)
    await db.close()
    db = undefined
    console.log(
      JSON.stringify({
        electron: process.versions.electron,
        chrome: process.versions.chrome,
        node: process.versions.node,
        mainSqlite,
        mainFts5: true,
        worker: runtime,
        mode: 'normal-electron-main-and-node-worker-thread',
        fixtureFileBytes: fileBytes,
        fixtureSaveMs: saveMs,
        fixtureReopenLoadMs: reopenLoadMs,
        explicitSaveRecoverySeparated: true,
        readOnlyEnforced: true,
        consistentBackupReopened: true
      })
    )
    clearTimeout(deadline)
    await rm(directory, { recursive: true, force: true })
    app.exit(0)
  } catch (error) {
    console.error(error)
    await db?.close().catch(() => {})
    if (directory) await rm(directory, { recursive: true, force: true })
    clearTimeout(deadline)
    app.exit(1)
  }
})
