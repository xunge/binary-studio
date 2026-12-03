import { ipcMain, type IpcMainInvokeEvent } from 'electron'
import { z } from 'zod'
import type { EngineManager } from '../engines/core/EngineManager.ts'
import { SearchService } from '../search/SearchService.ts'
import {
  searchQuerySchema,
  searchAnnotationsSchema,
  cIndexOptionsSchema
} from '../search/validation.ts'
export function registerSearchIpc(
  manager: EngineManager,
  trusted: (event: IpcMainInvokeEvent) => boolean,
  owns: (contents: number, session: string) => void
): SearchService {
  const service = new SearchService(manager),
    uuid = z.string().uuid()
  for (const method of [
    'startSearch',
    'getSearchPage',
    'cancelSearch',
    'startCIndex',
    'getCIndex',
    'cancelCIndex'
  ] as const) {
    ipcMain.handle(`analysis:${method}`, async (event, ...args: unknown[]): Promise<unknown> => {
      if (!trusted(event)) throw new Error('Untrusted IPC sender')
      const session = uuid.parse(args[0])
      owns(event.sender.id, session)
      await manager.verifySession(session)
      switch (method) {
        case 'startSearch':
          return service.startSearch(
            session,
            searchQuerySchema.parse(args[1]),
            searchAnnotationsSchema.default([]).parse(args[2])
          )
        case 'getSearchPage':
          return service.getSearchPage(
            session,
            uuid.parse(args[1]),
            z.number().int().min(0).max(10000).default(0).parse(args[2]),
            z.number().int().min(1).max(100).default(100).parse(args[3])
          )
        case 'cancelSearch':
          return service.cancelSearch(session, uuid.parse(args[1]))
        case 'startCIndex':
          return service.startCIndex(session, cIndexOptionsSchema.default({}).parse(args[1]))
        case 'getCIndex':
          return service.getCIndex(session, uuid.parse(args[1]))
        case 'cancelCIndex':
          return service.cancelCIndex(session, uuid.parse(args[1]))
      }
    })
  }
  return service
}
