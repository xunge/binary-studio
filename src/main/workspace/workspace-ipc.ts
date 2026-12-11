import { ipcMain, type IpcMainInvokeEvent } from 'electron'
import { z } from 'zod'
import type { ProjectManager } from '../project/ProjectManager'
import type { WorkspaceSessionManager } from './WorkspaceSessionManager'
import type { WorkspaceContext } from '../../shared/workspace-session'
import type { AnalysisChannel } from '../ipc/validation'
const operations = [
  'getIRPage',
  'getIRStatementDetail',
  'getIntermediateRepresentation',
  'getAnalysisProvenance',
  'getBinaryInfo',
  'getFunctions',
  'getDisassembly',
  'getBasicBlocks',
  'getControlFlowGraph',
  'getFunctionCallGraph',
  'getStrings',
  'getSymbols',
  'getImports',
  'getExports',
  'getSections',
  'getSegments',
  'getBinaryOverview',
  'getXrefsTo',
  'getXrefsFrom',
  'getHexBytes',
  'getHexData',
  'decompileFunction'
] as const
const uuid = z.string().uuid()
const contextSchema = z
  .object({
    owner: z.number().int().nonnegative(),
    projectId: uuid,
    projectEpoch: z.number().int().nonnegative(),
    binaryId: uuid,
    binarySha256: z.string().regex(/^[a-f0-9]{64}$/),
    sessionId: uuid,
    engineId: z.enum(['rizin', 'radare2', 'ghidra', 'angr']),
    analysisConfigHash: z.string().max(256),
    analysisRevision: z.number().int().nonnegative(),
    backend: z.enum(['rizin', 'radare2', 'angr', 'headless', 'resident']),
    requestGeneration: z.number().int().nonnegative()
  })
  .strict()
export function registerWorkspaceSessionIpc(
  projects: ProjectManager,
  sessions: WorkspaceSessionManager,
  trusted: (event: IpcMainInvokeEvent) => boolean,
  execute: (
    event: IpcMainInvokeEvent,
    method: AnalysisChannel,
    args: unknown[]
  ) => Promise<unknown>,
  lifecycle?: {
    closeBinary: (owner: number, sha256: string) => Promise<void>
    closeProject: (owner: number) => Promise<void>
  }
): void {
  const methods = [
    'workspaceOpen',
    'workspaceActivate',
    'workspaceQuery',
    'workspaceReanalyze',
    'workspaceCloseSession',
    'workspaceCloseBinary',
    'workspaceCloseProject',
    'workspaceSessions'
  ] as const
  for (const method of methods)
    ipcMain.handle(`analysis:${method}`, async (event, ...args: unknown[]): Promise<unknown> => {
      if (!trusted(event)) throw Error('Untrusted workspace sender')
      const owner = event.sender.id
      if (['workspaceQuery', 'workspaceReanalyze', 'workspaceCloseSession'].includes(method)) {
        const context: WorkspaceContext = contextSchema.parse(args[0])
        if (context.owner !== owner) throw Error('Workspace belongs to another window')
        if (method === 'workspaceCloseSession') return sessions.closeSession(owner, context)
        if (method === 'workspaceReanalyze')
          return sessions.reanalyze(owner, context, z.enum(['fast', 'full']).parse(args[1]))
        const query = z.enum(operations).parse(args[1]),
          parameters = z.array(z.unknown()).max(8).parse(args[2])
        if (Buffer.byteLength(JSON.stringify(parameters)) > 8 * 1024 * 1024)
          throw Error('Workspace query exceeds payload budget')
        return sessions.withQuery(owner, context, (sid) =>
          execute(event, query, [sid, ...parameters])
        )
      }
      const projectId = uuid.parse(args[0]),
        h = projects.get(owner)
      if (!h || h.document.id !== projectId)
        throw Error('Workspace project belongs to another window')
      if (method === 'workspaceSessions') return sessions.list(owner, projectId)
      if (method === 'workspaceCloseProject') {
        await lifecycle?.closeProject(owner)
        return sessions.closeProject(owner, projectId)
      }
      const binaryId =
        method === 'workspaceActivate' ? uuid.nullable().parse(args[1]) : uuid.parse(args[1])
      if (binaryId && !h.document.binaries.some((b) => b.id === binaryId))
        throw Error('Unknown workspace binary')
      if (method === 'workspaceActivate') return sessions.activate(owner, projectId, binaryId)
      if (method === 'workspaceCloseBinary') {
        await lifecycle?.closeBinary(
          owner,
          h.document.binaries.find((b) => b.id === binaryId)!.sha256
        )
        return sessions.closeBinary(owner, projectId, binaryId!)
      }
      const engine = z.enum(['rizin', 'radare2', 'ghidra', 'angr']).parse(args[2]),
        mode = z.enum(['fast', 'full']).optional().parse(args[3])
      const epoch = projects.epoch(owner),
        verified = await projects.checkedBinary(owner, projectId, binaryId!)
      if (projects.epoch(owner) !== epoch || event.sender.isDestroyed())
        throw Error('Project changed while opening binary')
      const result = await sessions.open(
        owner,
        {
          projectId,
          projectEpoch: epoch,
          binaryId: binaryId!,
          binarySha256: verified.binary.sha256
        },
        verified.path,
        engine,
        mode
      )
      if (event.sender.isDestroyed()) {
        await sessions.closeOwner(owner)
        throw Error('Workspace window was destroyed')
      }
      await sessions.withQuery(owner, result.context, (sid) =>
        projects.observe(owner, sid, 'getBinaryInfo', [], result.info, epoch)
      )
      return result
    })
}
