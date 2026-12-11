import type { JsonValue } from './types'
import type { ProjectAnnotation, ProjectCacheFilter, ProjectHandle, ProjectRun } from './project'
import type { EngineId } from './engines'

export interface WorkspaceTab {
  binaryId: string
  pinned: boolean
}
export interface WorkspaceState {
  version: 1
  tabs: WorkspaceTab[]
  activeBinaryId: string | null
  mru: string[]
  closed: WorkspaceTab[]
}
export interface BinaryWorkspaceState {
  binaryId: string
  engineId?: EngineId
  runId?: string
  view: Record<string, JsonValue>
}
export interface ProjectBinaryState {
  binaryId: string
  status: 'unchecked' | 'missing' | 'changed' | 'verified'
  resolvedPath?: string
}
export interface ProjectNote {
  id: string
  content: string
  updatedAt: string
}
export interface RemoveImpact {
  token: string
  annotations: number
  runs: number
  comparisons: number
}
export interface WorkspaceProjectApi {
  projectAddBinaries(projectId: string, paths?: string[]): Promise<ProjectHandle>
  projectCheckBinary(projectId: string, binaryId: string): Promise<ProjectHandle>
  projectRelocateBinary(projectId: string, binaryId: string, path?: string): Promise<ProjectHandle>
  projectRenameBinary(
    projectId: string,
    binaryId: string,
    displayName: string
  ): Promise<ProjectHandle>
  projectRemoveImpact(projectId: string, binaryId: string): Promise<RemoveImpact>
  projectRemoveBinary(projectId: string, binaryId: string, token: string): Promise<ProjectHandle>
  projectSetTabs(projectId: string, state: WorkspaceState): Promise<ProjectHandle>
  projectSetBinaryWorkspace(
    projectId: string,
    state: BinaryWorkspaceState,
    annotations?: ProjectAnnotation[]
  ): Promise<ProjectHandle>
  projectSetNotes(projectId: string, notes: ProjectNote[]): Promise<ProjectHandle>
  projectBinaryRuns(projectId: string, binaryId: string): Promise<ProjectRun[]>
  projectClearBinaryCache(
    projectId: string,
    binaryId: string,
    filter?: ProjectCacheFilter
  ): Promise<ProjectHandle>
}
