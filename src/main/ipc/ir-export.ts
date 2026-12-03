import type { IpcMain, IpcMainInvokeEvent, Dialog } from 'electron'
import type { BinaryAnalysisEngine } from '../engines/core/BinaryAnalysisEngine.ts'
import type { IRFilter, IRLanguage } from '../../shared/ir.ts'
import { createWriteStream } from 'node:fs'
import { rename, rm } from 'node:fs/promises'
import { randomUUID } from 'node:crypto'
import { finished } from 'node:stream/promises'
import { streamIRExport } from '../engines/core/IRExport.ts'
import { validateIRRequest } from '../engines/core/IRPaging.ts'
const languages = new Set(['rizin-il', 'esil', 'pcode', 'high-pcode', 'vex', 'ail'])
export function registerIRExportIpc(dependencies: {
  ipcMain: Pick<IpcMain, 'handle'>
  dialog: Pick<Dialog, 'showSaveDialog'>
  owner: (event: IpcMainInvokeEvent, id: string) => void
  engine: (id: string) => BinaryAnalysisEngine
  verify: (id: string) => Promise<void>
  onStart?: (sessionId: string, label: string, cancel: () => void) => unknown
  onFinish?: (token: unknown, error?: unknown) => void
}): { cancelSession: (id: string) => Promise<void>; closeAll: () => Promise<void> } {
  const active = new Map<string, Set<AbortController>>()
  const completions = new Map<AbortController, Promise<void>>()
  dependencies.ipcMain.handle(
    'ir:export-function',
    async (event, id: unknown, address: unknown, language: unknown, filter: IRFilter = {}) => {
      if (
        typeof id !== 'string' ||
        typeof address !== 'string' ||
        typeof language !== 'string' ||
        !languages.has(language) ||
        !filter ||
        typeof filter !== 'object' ||
        Array.isArray(filter)
      )
        throw new Error('Invalid IR export request')
      dependencies.owner(event, id)
      await dependencies.verify(id)
      validateIRRequest(address, 250, filter)
      const engine = dependencies.engine(id)
      const selection = await dependencies.dialog.showSaveDialog({
        title: 'Export complete function IR',
        defaultPath: `${language}-${address}.json`,
        filters: [{ name: 'JSON', extensions: ['json'] }]
      })
      if (selection.canceled || !selection.filePath) return { canceled: true }
      dependencies.owner(event, id)
      await dependencies.verify(id)
      const temporary = `${selection.filePath}.${randomUUID()}.partial`
      const controller = new AbortController()
      const controllers = active.get(id) ?? new Set<AbortController>()
      const token = dependencies.onStart?.(id, `Export complete ${language} function IR`, () =>
        controller.abort(new Error('IR export canceled'))
      )
      let finishCleanup: () => void = () => {}
      completions.set(
        controller,
        new Promise<void>((resolve) => {
          finishCleanup = resolve
        })
      )
      controllers.add(controller)
      active.set(id, controllers)
      const output = createWriteStream(temporary, { flags: 'wx', mode: 0o600 })
      // Observe stream failures immediately, including errors between awaited writes.
      const done = finished(output)
      void done.catch(() => {})
      try {
        const stats = await streamIRExport(
          engine,
          id,
          address,
          language as IRLanguage,
          output,
          filter,
          controller.signal
        )
        output.end()
        await done
        dependencies.owner(event, id)
        await dependencies.verify(id)
        controller.signal.throwIfAborted()
        await rename(temporary, selection.filePath)
        dependencies.onFinish?.(token)
        return { canceled: false, path: selection.filePath, ...stats }
      } catch (cause) {
        output.destroy()
        await done.catch(() => {})
        await rm(temporary, { force: true })
        dependencies.onFinish?.(token, cause)
        throw cause
      } finally {
        controllers.delete(controller)
        finishCleanup()
        completions.delete(controller)
        if (!controllers.size) active.delete(id)
      }
    }
  )
  return {
    cancelSession: async (id) => {
      const controllers = [...(active.get(id) ?? [])]
      for (const controller of controllers) controller.abort(new Error('IR export session closed'))
      await Promise.all(controllers.map((controller) => completions.get(controller)))
    },
    closeAll: async () => {
      for (const controllers of active.values())
        for (const controller of controllers) controller.abort(new Error('IR exports closed'))
      await Promise.all([...completions.values()])
    }
  }
}
