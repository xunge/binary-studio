import test from 'node:test'
import assert from 'node:assert/strict'
import type { IpcMain, IpcMainInvokeEvent } from 'electron'
import { mkdtemp, readdir, rm, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { registerIRExportIpc } from '../../src/main/ipc/ir-export.ts'
import { makeIRPage } from '../../src/main/engines/core/IRPaging.ts'
import type { BinaryAnalysisEngine } from '../../src/main/engines/core/BinaryAnalysisEngine.ts'
const context = {
  sessionId: 'session',
  analysisRevision: 1,
  functionAddress: '0x1000',
  language: 'pcode' as const
}
for (const cancel of [false, true])
  test(`IR native-dialog export ${cancel ? 'cancel waits cleanup' : 'publishes atomic complete file'}`, async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ir-export-test-'))
    const target = join(directory, 'all.json')
    let handler: Parameters<IpcMain['handle']>[1] | undefined
    let release: () => void = () => {}
    let started: () => void = () => {}
    const pending = new Promise<void>((resolve) => {
      release = resolve
    })
    const queried = new Promise<void>((resolve) => {
      started = resolve
    })
    const finished: unknown[] = []
    let ownerCalls = 0
    const engine = {
      getIRPage: async () => {
        started()
        await pending
        return makeIRPage(context, [])
      }
    } as BinaryAnalysisEngine
    const exported = registerIRExportIpc({
      ipcMain: {
        handle(_channel, listener) {
          handler = listener
        }
      },
      dialog: { showSaveDialog: async () => ({ canceled: false, filePath: target }) },
      owner: () => {
        ownerCalls++
      },
      engine: () => engine,
      verify: async () => {},
      onStart: () => 1,
      onFinish: (token, error) => finished.push({ token, error })
    })
    try {
      assert.ok(handler)
      const running = Promise.resolve(
        handler({} as IpcMainInvokeEvent, context.sessionId, context.functionAddress, 'pcode')
      )
      await queried
      if (cancel) {
        const closing = exported.closeAll()
        let cleaned = false
        void closing.then(() => {
          cleaned = true
        })
        await new Promise((resolve) => setImmediate(resolve))
        assert.equal(cleaned, false)
        release()
        await assert.rejects(running, /closed/)
        await closing
        assert.deepEqual(await readdir(directory), [])
      } else {
        release()
        await running
        const saved = JSON.parse(await readFile(target, 'utf8'))
        assert.equal(saved.exportCompleteness, 'complete')
        assert.deepEqual(await readdir(directory), ['all.json'])
        assert.equal(ownerCalls, 3)
      }
      assert.equal(finished.length, 1)
    } finally {
      release()
      await exported.closeAll()
      await rm(directory, { force: true, recursive: true })
    }
  })

test('IR task budget rejection leaves no pending export or shutdown waiter', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ir-task-budget-'))
  let handler: Parameters<IpcMain['handle']>[1] | undefined
  const exporter = registerIRExportIpc({
    ipcMain: {
      handle(_channel, listener) {
        handler = listener
      }
    },
    dialog: {
      showSaveDialog: async () => ({ canceled: false, filePath: join(directory, 'ir.json') })
    },
    owner: () => {},
    engine: () => ({}) as BinaryAnalysisEngine,
    verify: async () => {},
    onStart: () => {
      throw Error('Background task capacity exceeded')
    }
  })
  try {
    assert.ok(handler)
    await assert.rejects(
      Promise.resolve(handler({} as IpcMainInvokeEvent, 'session', '0x1000', 'pcode')),
      /capacity/
    )
    const closed = await Promise.race([
      exporter.closeAll().then(() => true),
      new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 50))
    ])
    assert.equal(closed, true, 'Rejected registration must not leave an unresolved cleanup promise')
    assert.deepEqual(await readdir(directory), [])
  } finally {
    await rm(directory, { force: true, recursive: true })
  }
})

test('IR export refuses publication when source identity changes while native pages are read', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ir-export-identity-'))
  let handler: Parameters<IpcMain['handle']>[1] | undefined
  let identityChanged = false
  let verifications = 0
  const exporter = registerIRExportIpc({
    ipcMain: {
      handle(_channel, listener) {
        handler = listener
      }
    },
    dialog: {
      showSaveDialog: async () => ({ canceled: false, filePath: join(directory, 'ir.json') })
    },
    owner: () => {},
    verify: async () => {
      verifications++
      if (identityChanged) throw Error('Source binary changed')
    },
    engine: () =>
      ({
        getIRPage: async () => {
          identityChanged = true
          return makeIRPage(context, [])
        }
      }) as BinaryAnalysisEngine
  })
  try {
    assert.ok(handler)
    await assert.rejects(
      Promise.resolve(handler({} as IpcMainInvokeEvent, 'session', '0x1000', 'pcode')),
      /binary changed/
    )
    assert.equal(verifications, 3)
    assert.deepEqual(await readdir(directory), [])
  } finally {
    await exporter.closeAll()
    await rm(directory, { recursive: true, force: true })
  }
})
