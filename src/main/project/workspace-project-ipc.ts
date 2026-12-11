import { BrowserWindow, dialog, ipcMain, type IpcMainInvokeEvent } from 'electron'
import { isAbsolute } from 'node:path'
import { z } from 'zod'
import { type BeforeRemoveBinary, type ProjectManager } from './ProjectManager'
import type { WorkspaceProjectApi } from '../../shared/workspace'
import { projectAnnotationSchema, workspaceSchema } from '../../shared/project-schema'

const id = z.string().uuid()
const path = z
  .string()
  .min(1)
  .max(4096)
  .refine((value) => isAbsolute(value) && !value.includes('\0'))
const tab = z.object({ binaryId: id, pinned: z.boolean() }).strict()
const tabs = z
  .object({
    version: z.literal(1),
    tabs: z.array(tab).max(32),
    activeBinaryId: id.nullable(),
    mru: z.array(id).max(32),
    closed: z.array(tab).max(32)
  })
  .strict()
const binaryWorkspace = z
  .object({
    binaryId: id,
    engineId: z.enum(['rizin', 'radare2', 'ghidra', 'angr']).optional(),
    runId: id.optional(),
    view: workspaceSchema
  })
  .strict()
const notes = z
  .array(
    z
      .object({
        id,
        content: z.string().max(1048576),
        updatedAt: z.string().datetime()
      })
      .strict()
  )
  .max(100000)
const filter = z
  .object({
    methods: z
      .array(
        z
          .string()
          .regex(/^get[A-Za-z]+$|^decompileFunction$/)
          .max(128)
      )
      .max(32)
      .optional(),
    before: z.string().datetime().optional(),
    budgetBytes: z
      .number()
      .int()
      .min(0)
      .max(64 * 1024 * 1024)
      .optional()
  })
  .strict()

export function registerWorkspaceProjectIpc(
  manager: ProjectManager,
  trusted: (event: IpcMainInvokeEvent) => boolean,
  beforeRemove?: BeforeRemoveBinary
): () => void {
  const pickers = new Set<number>()
  async function pick(event: IpcMainInvokeEvent, multiple: boolean): Promise<string[]> {
    const window = BrowserWindow.fromWebContents(event.sender)
    if (!window || window.isDestroyed()) throw Error('Project window is unavailable')
    const owner = event.sender.id
    if (pickers.has(owner)) throw Error('A binary file picker is already open')
    pickers.add(owner)
    try {
      const result = await dialog.showOpenDialog(window, {
        title: multiple ? 'Add Binaries to Project' : 'Locate original binary (SHA256 must match)',
        properties: multiple ? ['openFile', 'multiSelections'] : ['openFile']
      })
      if (!trusted(event)) throw Error('Untrusted IPC sender')
      return result.canceled
        ? []
        : z
            .array(path)
            .max(multiple ? 32 : 1)
            .parse(result.filePaths)
    } finally {
      pickers.delete(owner)
    }
  }

  const handlers = {
    async projectAddBinaries(event, args) {
      const [projectId, paths] = z.tuple([id, z.array(path).max(32).optional()]).parse(args)
      const owner = event.sender.id
      if (paths) return manager.addBinaries(owner, projectId, paths)
      const epoch = manager.workspacePickerEpoch(owner, projectId)
      const selected = await pick(event, true)
      if (epoch !== manager.workspacePickerEpoch(owner, projectId))
        throw Error('Project changed during file selection')
      return selected.length ? manager.addBinaries(owner, projectId, selected) : manager.get(owner)!
    },
    projectCheckBinary(event, args) {
      const [projectId, binaryId] = z.tuple([id, id]).parse(args)
      return manager.checkProjectBinary(event.sender.id, projectId, binaryId)
    },
    async projectRelocateBinary(event, args) {
      const [projectId, binaryId, input] = z.tuple([id, id, path.optional()]).parse(args)
      const owner = event.sender.id
      if (input) return manager.relocateBinary(owner, projectId, binaryId, input)
      const epoch = manager.workspacePickerEpoch(owner, projectId, binaryId)
      const [selected] = await pick(event, false)
      if (epoch !== manager.workspacePickerEpoch(owner, projectId, binaryId))
        throw Error('Project changed during file selection')
      return selected
        ? manager.relocateBinary(owner, projectId, binaryId, selected)
        : manager.get(owner)!
    },
    projectRenameBinary(event, args) {
      const [projectId, binaryId, name] = z
        .tuple([id, id, z.string().trim().min(1).max(256)])
        .parse(args)
      return manager.renameBinary(event.sender.id, projectId, binaryId, name)
    },
    projectRemoveImpact(event, args) {
      const [projectId, binaryId] = z.tuple([id, id]).parse(args)
      return manager.removeImpact(event.sender.id, projectId, binaryId)
    },
    projectRemoveBinary(event, args) {
      const [projectId, binaryId, token] = z.tuple([id, id, id]).parse(args)
      return manager.removeBinary(event.sender.id, projectId, binaryId, token, beforeRemove)
    },
    projectSetTabs(event, args) {
      const [projectId, state] = z.tuple([id, tabs]).parse(args)
      return manager.setTabs(event.sender.id, projectId, state)
    },
    projectSetBinaryWorkspace(event, args) {
      const [projectId, state, annotations] = z
        .tuple([id, binaryWorkspace, z.array(projectAnnotationSchema).max(100000).optional()])
        .parse(args)
      return manager.setBinaryWorkspace(event.sender.id, projectId, state, annotations)
    },
    projectSetNotes(event, args) {
      const [projectId, records] = z.tuple([id, notes]).parse(args)
      return manager.setNotes(event.sender.id, projectId, records)
    },
    projectBinaryRuns(event, args) {
      const [projectId, binaryId] = z.tuple([id, id]).parse(args)
      return manager.binaryRuns(event.sender.id, projectId, binaryId)
    },
    projectClearBinaryCache(event, args) {
      const [projectId, binaryId, options] = z.tuple([id, id, filter.optional()]).parse(args)
      return manager.clearBinaryCache(event.sender.id, projectId, binaryId, options)
    }
  } satisfies Record<
    keyof WorkspaceProjectApi,
    (event: IpcMainInvokeEvent, args: unknown[]) => unknown
  >

  const channels = Object.entries(handlers).map(([method, handler]) => {
    const channel = `analysis:${method}`
    ipcMain.handle(channel, (event, ...args: unknown[]) => {
      if (!trusted(event)) throw Error('Untrusted IPC sender')
      return handler(event, args)
    })
    return channel
  })
  return () => {
    for (const channel of channels) ipcMain.removeHandler(channel)
  }
}
