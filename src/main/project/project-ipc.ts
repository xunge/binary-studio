import { workspaceLiveSearch } from '../workspace/WorkspaceLiveSearch'
import type { WorkspaceSessionManager } from '../workspace/WorkspaceSessionManager'
import { registerProjectSearchIpc } from './project-search-ipc'
import { registerProjectDependencyIpc } from '../dependencies/project-dependencies-ipc'
import { registerWorkspaceProjectIpc } from './workspace-project-ipc'
import { registerProjectTools } from './project-tools-ipc'
import { ProjectSnapshot } from './ProjectSnapshot'
import { app, dialog, ipcMain, type IpcMainInvokeEvent } from 'electron'
import { randomUUID } from 'node:crypto'
import { BrowserWindow } from 'electron'
import { ProjectExport } from './ProjectExport'
import { z } from 'zod'
import { ProjectManager } from './ProjectManager'
import { workspaceSchema, projectAnnotationSchema } from '../../shared/project-schema'
import type { EngineManager } from '../engines/core/EngineManager'
export function registerProjectIpc(
  engines: EngineManager,
  trusted: (event: IpcMainInvokeEvent) => boolean,
  owns: (owner: number, sid: string) => void,
  lifecycle?: {
    sessions?: () => WorkspaceSessionManager | undefined
    closeOwner: (owner: number) => Promise<void>
    beforeRemove: (owner: number, projectId: string, binaryId: string) => Promise<void>
  }
): { manager: ProjectManager; confirmClose: (owner: number) => Promise<boolean> } {
  const manager = new ProjectManager(engines, app.getPath('userData'))
  registerWorkspaceProjectIpc(manager, trusted, lifecycle?.beforeRemove)
  const projectSearch = registerProjectSearchIpc(
    manager,
    trusted,
    lifecycle?.sessions ? workspaceLiveSearch(manager, engines, lifecycle.sessions) : undefined
  )
  const dependencies = registerProjectDependencyIpc(manager, trusted)
  const snapshots = new ProjectSnapshot(engines, manager)
  const exports = new ProjectExport(manager)
  const closingOwners = new Set<number>()
  const closeRequests = new Map<number, Promise<boolean>>()
  const tools = registerProjectTools(
    manager,
    engines,
    (event) => trusted(event) && !closingOwners.has(event.sender.id)
  )
  const pending = new Map<
    string,
    {
      owner: number
      resolve: () => void
      reject: (error: Error) => void
      timer: ReturnType<typeof setTimeout>
    }
  >()
  ipcMain.on('project:prepared', (event, id: unknown, error: unknown) => {
    if (!trusted(event) || typeof id !== 'string') return
    const task = pending.get(id)
    if (!task || task.owner !== event.sender.id) return
    pending.delete(id)
    clearTimeout(task.timer)
    if (error) task.reject(Error(String(error).slice(0, 4096)))
    else task.resolve()
  })
  const prepare = async (owner: number): Promise<void> => {
    const window = BrowserWindow.getAllWindows().find(
      (row) => !row.isDestroyed() && row.webContents.id === owner
    )
    if (!window) throw Error('Project window is unavailable')
    await new Promise<void>((resolve, reject) => {
      const id = randomUUID()
      const timer = setTimeout(() => {
        pending.delete(id)
        reject(Error('The workspace could not stage its edits; close cancelled'))
      }, 5000)
      pending.set(id, { owner, resolve, reject, timer })
      window.webContents.send('project:prepare-close', id)
    })
  }
  const destination = async (title: string): Promise<string | undefined> => {
    const chosen = await dialog.showSaveDialog({
      title,
      defaultPath: 'Analysis.bstudio',
      filters: [{ name: 'Binary Studio Project', extensions: ['bstudio'] }]
    })
    return chosen.canceled ? undefined : chosen.filePath
  }
  const save = async (owner: number, as = false): Promise<ReturnType<ProjectManager['get']>> => {
    const handle = manager.get(owner)
    if (!handle) throw Error('No project open')
    const path =
      as || !handle.path ? await destination(as ? 'Save Project As' : 'Save Project') : undefined
    if ((as || !handle.path) && !path) return null
    return manager.save(owner, path)
  }
  const performClose = async (owner: number): Promise<boolean> => {
    if (!manager.get(owner)) {
      closingOwners.add(owner)
      await lifecycle?.closeOwner(owner)
      projectSearch.close(owner)
      dependencies.close(owner)
      await tools.close(owner)
      return true
    }
    await prepare(owner)
    const handle = manager.get(owner)
    if (!handle) return true
    let discard = false
    if (handle.state === 'Dirty') {
      const choice = await dialog.showMessageBox({
        type: 'question',
        message: `Save changes to ${handle.document.name}?`,
        buttons: ['Save', 'Discard', 'Cancel'],
        defaultId: 0,
        cancelId: 2,
        noLink: true
      })
      if (choice.response === 2) return false
      discard = choice.response === 1
      if (choice.response === 0) {
        closingOwners.add(owner)
        await lifecycle?.closeOwner(owner)
        projectSearch.close(owner)
        dependencies.close(owner)
        await tools.close(owner)
        const saved = await save(owner)
        if (!saved || saved.state === 'Dirty') return false
      }
    }
    closingOwners.add(owner)
    snapshots.close(owner)
    exports.close(owner)
    await lifecycle?.closeOwner(owner)
    await tools.close(owner)
    await manager.close(owner, discard)
    return true
  }
  const confirmClose = (owner: number): Promise<boolean> => {
    const pending = closeRequests.get(owner)
    if (pending) return pending
    const request = performClose(owner).finally(() => {
      closeRequests.delete(owner)
      closingOwners.delete(owner)
    })
    closeRequests.set(owner, request)
    return request
  }
  const methods = [
    'projectSnapshot',
    'projectSnapshotGet',
    'projectSnapshotCancel',
    'projectExportStart',
    'projectExportGet',
    'projectExportCancel',
    'projectCreate',
    'projectOpen',
    'projectSave',
    'projectSaveAs',
    'projectClose',
    'projectGet',
    'projectUpdate',
    'projectRecover',
    'projectRelocate',
    'projectRecent',
    'projectRead',
    'projectSearch',
    'projectExport',
    'projectClearCache'
  ] as const
  for (const method of methods)
    ipcMain.handle(`analysis:${method}`, async (event, ...args: unknown[]): Promise<unknown> => {
      if (!trusted(event)) throw Error('Untrusted IPC sender')
      const owner = event.sender.id
      if (method === 'projectSnapshot') {
        const sid = z.string().uuid().parse(args[0])
        owns(owner, sid)
        return snapshots.start(
          owner,
          sid,
          z
            .object({
              maxFunctions: z.number().int().min(1).max(1000).optional(),
              decompile: z.boolean().optional(),
              ir: z.boolean().optional()
            })
            .strict()
            .default({})
            .parse(args[1])
        )
      }
      if (method === 'projectSnapshotGet')
        return snapshots.get(owner, z.string().uuid().parse(args[0]))
      if (method === 'projectSnapshotCancel')
        return snapshots.cancel(owner, z.string().uuid().parse(args[0]))
      if (method === 'projectGet') return manager.get(owner)
      if (method === 'projectRecent') return manager.recentProjects()
      if (method === 'projectCreate') {
        const name = z.string().min(1).max(256).parse(args[0])
        if (!(await confirmClose(owner))) return manager.get(owner)
        return manager.create(owner, name)
      }
      if (method === 'projectOpen') {
        let path = z.string().max(4096).optional().parse(args[0])
        const readOnly = z.boolean().default(false).parse(args[1])
        if (!path) {
          const picked = await dialog.showOpenDialog({
            properties: ['openFile'],
            filters: [{ name: 'Binary Studio Project', extensions: ['bstudio'] }]
          })
          if (picked.canceled) return null
          path = picked.filePaths[0]
        }
        if (!path) return null
        if (!(await confirmClose(owner))) return null
        return manager.open(owner, path, readOnly)
      }
      if (method === 'projectSave') {
        if (args[0] !== undefined) await manager.update(owner, workspaceSchema.parse(args[0]))
        return save(owner)
      }
      if (method === 'projectSaveAs') return save(owner, true)
      if (method === 'projectClose') {
        const disposition = z.enum(['save', 'discard', 'cancel']).optional().parse(args[0])
        if (disposition === 'cancel') return false
        if (disposition === 'discard') {
          closingOwners.add(owner)
          try {
            snapshots.close(owner)
            exports.close(owner)
            await lifecycle?.closeOwner(owner)
            projectSearch.close(owner)
            dependencies.close(owner)
            await tools.close(owner)
            await manager.close(owner, true)
            return true
          } finally {
            closingOwners.delete(owner)
          }
        }
        if (disposition === 'save') {
          closingOwners.add(owner)
          try {
            await lifecycle?.closeOwner(owner)
            projectSearch.close(owner)
            dependencies.close(owner)
            await tools.close(owner)
            if (!(await save(owner))) return false
            return await confirmClose(owner)
          } finally {
            closingOwners.delete(owner)
          }
        }
        return confirmClose(owner)
      }
      if (method === 'projectUpdate')
        return manager.update(
          owner,
          workspaceSchema.parse(args[0]),
          z.array(projectAnnotationSchema).max(100000).optional().parse(args[1])
        )
      if (method === 'projectRecover') {
        const recovered = await manager.recover(owner)
        await lifecycle?.closeOwner(owner)
        return recovered
      }
      if (method === 'projectRelocate') {
        let path = z.string().max(4096).optional().parse(args[0])
        if (!path) {
          const picked = await dialog.showOpenDialog({
            title: 'Locate original binary (SHA256 must match)',
            properties: ['openFile']
          })
          if (picked.canceled) return manager.get(owner)
          path = picked.filePaths[0]
        }
        if (!path) throw Error('No binary selected')
        return manager.relocate(owner, path)
      }
      if (method === 'projectRead')
        return manager.read(
          owner,
          z.string().uuid().parse(args[0]),
          z.string().max(128).parse(args[1]),
          z
            .array(z.unknown())
            .max(8)
            .transform((value) => JSON.parse(JSON.stringify(value)))
            .parse(args[2])
        )
      if (method === 'projectSearch')
        return manager.search(owner, z.string().max(1024).parse(args[0]))
      if (method === 'projectClearCache')
        return manager.clearCache(
          owner,
          z.enum(['rizin', 'radare2', 'ghidra', 'angr']).optional().parse(args[0]),
          z
            .object({
              methods: z.array(z.string().max(128)).max(32).optional(),
              before: z.string().datetime().optional(),
              budgetBytes: z.number().int().min(0).max(67108864).optional()
            })
            .strict()
            .default({})
            .parse(args[1])
        )
      if (method === 'projectExportGet') return exports.get(owner, z.string().uuid().parse(args[0]))
      if (method === 'projectExportCancel')
        return exports.cancel(owner, z.string().uuid().parse(args[0]))
      if (method === 'projectExport' || method === 'projectExportStart') {
        const kind = z.enum(['snapshot', 'annotations', 'cache']).parse(args[0])
        const handle = manager.get(owner)
        if (!handle) throw Error('No project open')
        const picked = await dialog.showSaveDialog({
          title:
            kind === 'snapshot'
              ? 'Export explicitly saved project version'
              : 'Export user-selected project records',
          defaultPath: kind === 'snapshot' ? 'Snapshot.bstudio' : `${kind}.json`,
          filters: [
            {
              name: kind === 'snapshot' ? 'Binary Studio' : 'JSON',
              extensions: [kind === 'snapshot' ? 'bstudio' : 'json']
            }
          ]
        })
        if (picked.canceled || !picked.filePath) return null
        const job = exports.start(owner, kind, picked.filePath)
        if (method === 'projectExportStart') return job
        let current = job
        while (current.state === 'running') {
          await new Promise((resolve) => setTimeout(resolve, 20))
          current = exports.get(owner, job.id)
        }
        if (current.state === 'failed') throw Error(current.error)
        return current.state === 'completed' ? current.path : null
      }
      throw Error('Unknown project operation')
    })
  app.on('browser-window-created', (_, window) => {
    const ownerId = window.webContents.id
    window.webContents.once('destroyed', () => {
      projectSearch.close(ownerId)
      dependencies.close(ownerId)
      snapshots.close(ownerId)
      exports.close(ownerId)
      void Promise.all([tools.close(ownerId), lifecycle?.closeOwner(ownerId)])
        .then(() => manager.release(ownerId))
        .catch(() => {})
    })
    let approved = false
    window.on('close', (event) => {
      if (approved || !manager.get(window.webContents.id)) return
      event.preventDefault()
      const owner = window.webContents.id
      void confirmClose(owner)
        .then((ok) => {
          if (ok && !window.isDestroyed()) {
            approved = true
            window.close()
          }
        })
        .catch((error) => dialog.showErrorBox('Project save failed', String(error)))
    })
  })
  return { manager, confirmClose }
}
