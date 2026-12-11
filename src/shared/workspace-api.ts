import type { EngineId } from './engines'
import type { JsonValue } from './types'
import type { WorkspaceContext, WorkspaceOpenResult } from './workspace-session'
export interface WorkspaceSessionApi {
  workspaceOpen(
    projectId: string,
    binaryId: string,
    engineId: EngineId,
    mode?: 'fast' | 'full'
  ): Promise<WorkspaceOpenResult>
  workspaceActivate(projectId: string, binaryId: string | null): Promise<void>
  workspaceQuery(context: WorkspaceContext, method: string, args: JsonValue[]): Promise<unknown>
  workspaceReanalyze(context: WorkspaceContext, mode: 'fast' | 'full'): Promise<WorkspaceOpenResult>
  workspaceCloseSession(context: WorkspaceContext): Promise<void>
  workspaceCloseBinary(projectId: string, binaryId: string): Promise<void>
  workspaceCloseProject(projectId: string): Promise<void>
  workspaceSessions(projectId: string): Promise<WorkspaceContext[]>
}
