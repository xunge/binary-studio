import { ipcMain, type IpcMainInvokeEvent } from 'electron'
import type { EngineManager } from '../engines/core/EngineManager.ts'
import { LinearDisassemblyService } from '../analysis/LinearDisassemblyService.ts'
import { validateLinearRequest, type LinearPageOptions } from '../../shared/linear.ts'

export function registerLinearIpc(
  manager: EngineManager,
  trusted: (event: IpcMainInvokeEvent) => boolean,
  owns: (contentsId: number, sessionId: string) => void
): void {
  const service = new LinearDisassemblyService()
  const active = new Map<
    number,
    { sessionId: string; requestId?: string; controller: AbortController }
  >()
  function authorize(event: IpcMainInvokeEvent, sessionId: unknown): asserts sessionId is string {
    if (!trusted(event)) throw new Error('Untrusted IPC sender')
    if (typeof sessionId !== 'string' || !/^[\w-]{36}$/.test(sessionId))
      throw new Error('Invalid session ID')
    owns(event.sender.id, sessionId)
  }
  ipcMain.handle(
    'analysis:getLinearPage',
    async (event, sessionId: unknown, address: unknown, options: unknown = {}) => {
      authorize(event, sessionId)
      validateLinearRequest(address, options)
      const contentsId = event.sender.id
      const request = options as LinearPageOptions
      active.get(contentsId)?.controller.abort()
      const controller = new AbortController()
      const entry = { sessionId, requestId: request.requestId, controller }
      active.set(contentsId, entry)
      const onDestroyed = (): void => {
        controller.abort()
        if (active.get(contentsId) === entry) active.delete(contentsId)
      }
      event.sender.once('destroyed', onDestroyed)
      const revision = manager.getSession(sessionId).analysisRevision
      try {
        const result = await service.getPage(
          manager.backend(sessionId),
          sessionId,
          address as string,
          request,
          controller.signal,
          revision
        )
        if (controller.signal.aborted) throw new Error('Linear query cancelled')
        authorize(event, sessionId)
        if (manager.getSession(sessionId).analysisRevision !== revision)
          throw new Error('Linear analysis revision changed; retry the query')
        if (controller.signal.aborted) throw new Error('Linear query cancelled')
        return result
      } finally {
        event.sender.removeListener('destroyed', onDestroyed)
        if (active.get(contentsId) === entry) active.delete(contentsId)
      }
    }
  )
  ipcMain.handle(
    'analysis:cancelLinearPage',
    async (event, sessionId: unknown, requestId: unknown) => {
      authorize(event, sessionId)
      validateLinearRequest('0x0', { requestId })
      if (typeof requestId !== 'string') throw new Error('Invalid linear request ID')
      const contentsId = event.sender.id
      const entry = active.get(contentsId)
      if (entry?.sessionId === sessionId && entry.requestId === requestId) entry.controller.abort()
    }
  )
}
