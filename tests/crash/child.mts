import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import { payload } from './fixture.ts'

const electron = process.versions.electron ? (await import('electron')).app : undefined
function start(): void {
  const send = (value: object): void => {
    process.send!(value)
  }
  let db: ProjectDatabase | undefined
  let sql: DatabaseSync | undefined
  let manager: ProjectManager | undefined
  let chain = Promise.resolve()
  process.on(
    'message',
    (message: { id: number; op: string; path?: string; target?: string; revision?: number }) => {
      chain = chain.then(async () => {
        const { id, op, path, target, revision } = message
        try {
          let value: unknown
          if (op === 'open') {
            db = await ProjectDatabase.open(path!, { create: true })
            const runtime = await db.runtime()
            assert.equal(runtime.node, process.versions.node)
            const native = new DatabaseSync(':memory:')
            try {
              assert.equal(runtime.sqlite, native.prepare('SELECT sqlite_version() v').get()?.v)
            } finally {
              native.close()
            }
            value = runtime
          } else if (op === 'save') await db!.save(payload(revision))
          else if (op === 'autosave') await db!.autosave(payload(revision))
          else if (op === 'load')
            value = { saved: await db!.load(), recovery: await db!.recovery() }
          else if (op === 'backup') await db!.backup(target!)
          else if (op === 'lock' || op === 'transaction') {
            sql = new DatabaseSync(path!)
            sql.exec('PRAGMA foreign_keys=ON; BEGIN IMMEDIATE')
            if (op === 'transaction') {
              sql
                .prepare('UPDATE saved_document SET payload=? WHERE singleton=1')
                .run(JSON.stringify(payload(revision)))
              sql.exec("UPDATE annotations SET content='UNCOMMITTED'; DELETE FROM functions")
            }
            value = { transactionOpen: sql.isTransaction }
          } else if (op === 'unlock') {
            sql!.exec('ROLLBACK')
            sql!.close()
            sql = undefined
          } else if (op === 'pending-save' || op === 'pending-autosave' || op === 'close-pending') {
            const saving =
              op === 'pending-autosave'
                ? db!.autosave(payload(revision))
                : db!.save(payload(revision))
            // request() has posted the actual save to the worker before this IPC barrier.
            const closing = op === 'close-pending' ? db!.close() : undefined
            send({ id, barrier: 'save-posted', closing: !!closing })
            await saving
            await closing
          } else if (op === 'manager-create') {
            manager = new ProjectManager()
            await manager.create(1, 'Save As crash fixture')
            value = await manager.save(1, path)
          } else if (op === 'manager-open') {
            manager = new ProjectManager()
            value = await manager.open(1, path!)
          } else if (op === 'manager-recover') {
            value = await manager!.recover(1)
          } else if (op === 'manager-save') {
            value = await manager!.save(1)
          } else if (op === 'manager-update') {
            value = await manager!.update(1, { marker: `known workspace ${revision}` })
          } else if (op === 'manager-save-as') {
            const original = ProjectDatabase.prototype.save
            ProjectDatabase.prototype.save = function (document: unknown): Promise<void> {
              const saving = original.call(this, document)
              send({ id, barrier: 'save-as-posted' })
              return saving
            }
            try {
              value = await manager!.save(1, target)
            } finally {
              ProjectDatabase.prototype.save = original
            }
          } else if (op === 'manager-close') {
            await manager!.closeAll()
          } else if (op === 'close') {
            await db?.close()
            await manager?.closeAll()
            sql?.close()
          } else throw Error(`Unknown child operation ${op}`)
          send({ id, value })
        } catch (error) {
          send({ id, error: String(error) })
        }
      })
    }
  )
  send({
    ready: true,
    pid: process.pid,
    electron: process.versions.electron ?? null,
    node: process.versions.node
  })
  process.on('disconnect', () => {
    void chain.finally(() => {
      if (electron) electron.exit(0)
      else process.exit(0)
    })
  })
}
if (electron) void electron.whenReady().then(start)
else start()
