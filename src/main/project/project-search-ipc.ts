import type { LiveProjectSearch } from '../workspace/WorkspaceLiveSearch'
import { ipcMain, type IpcMainInvokeEvent } from 'electron'
import { z } from 'zod'
import { ProjectSearch } from './ProjectSearch'
import type { ProjectManager } from './ProjectManager'
import type { ProjectSearchApi } from '../../shared/project-search'

export function registerProjectSearchIpc(
  projects: ProjectManager,
  trusted: (event: IpcMainInvokeEvent) => boolean,
  live?: LiveProjectSearch
): { close: (owner: number) => void; dispose: () => void } {
  const search = new ProjectSearch(projects, live)
  const id = z.string().uuid()
  const handlers = {
    projectSearchStart(owner, args) {
      const [projectId, request] = z.tuple([id, z.unknown()]).parse(args)
      return search.start(owner, projectId, request)
    },
    projectSearchPage(owner, args) {
      const [projectId, jobId, offset, limit] = z
        .tuple([
          id,
          id,
          z.number().int().min(0).max(200).optional(),
          z.number().int().min(1).max(50).optional()
        ])
        .parse(args)
      return search.page(owner, projectId, jobId, offset, limit)
    },
    projectSearchCancel(owner, args) {
      const [projectId, jobId] = z.tuple([id, id]).parse(args)
      return search.cancel(owner, projectId, jobId)
    }
  } satisfies Record<keyof ProjectSearchApi, (owner: number, args: unknown[]) => unknown>
  const channels = Object.entries(handlers).map(([method, handler]) => {
    const channel = `analysis:${method}`
    ipcMain.handle(channel, (event, ...args: unknown[]) => {
      if (!trusted(event)) throw Error('Untrusted project search sender')
      return handler(event.sender.id, args)
    })
    return channel
  })
  return {
    close: (owner) => search.close(owner),
    dispose: () => {
      for (const channel of channels) ipcMain.removeHandler(channel)
    }
  }
}
