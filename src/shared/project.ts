import type {
  WorkspaceState,
  BinaryWorkspaceState,
  ProjectBinaryState,
  ProjectNote
} from './workspace'
import type { ProjectToolsApi } from './project-tools'
import type { BinaryInfo, BinaryFunction, JsonValue } from './types'
import type { AnalysisProvenance, EngineId } from './engines'
export type ProjectState =
  | 'Closed'
  | 'Opening'
  | 'Ready'
  | 'Dirty'
  | 'Saving'
  | 'Recovering'
  | 'ReadOnly'
  | 'Failed'
  | 'Closing'
export interface ProjectBinary {
  id: string
  sha256: string
  size: string
  originalPath: string
  relativePath?: string
  originalFilename?: string
  displayName?: string
  aliases?: string[]
  info: Omit<BinaryInfo, 'entry'> & { entry?: string; metadataWarnings?: string[] }
  importedAt: string
}
export interface ProjectCacheEntry {
  id: string
  method: string
  args: JsonValue[]
  value?: JsonValue
  status: 'saved' | 'partial' | 'complete' | 'invalid' | 'unsupported' | 'failed'
  warnings: string[]
  createdAt: string
}
export interface ProjectRun {
  id: string
  binaryId: string
  provenance: AnalysisProvenance
  functions: BinaryFunction[]
  cache: ProjectCacheEntry[]
  createdAt: string
  nativeState: 'Reanalysis Required'
}
export interface ProjectAnnotation {
  id: string
  binaryId: string
  kind: 'function-comment' | 'instruction-comment' | 'function-name' | 'bookmark' | 'note' | 'tag'
  address?: string
  addressSpace?: string
  runId?: string
  instructionMode?: string
  architectureSlice?: string
  fileOffset?: string
  functionAddress?: string
  content: string
  group?: string
  createdAt: string
  updatedAt: string
}
export interface ProjectDocument {
  format: 'Binary Studio'
  schemaVersion: 1 | 2
  id: string
  name: string
  createdAt: string
  updatedAt: string
  binaries: ProjectBinary[]
  runs: ProjectRun[]
  annotations: ProjectAnnotation[]
  comparisons: JsonValue[]
  workspace: Record<string, JsonValue>
  migrationIds: string[]
  tabs?: WorkspaceState
  binaryWorkspaces?: BinaryWorkspaceState[]
  notes?: ProjectNote[]
}
export interface ProjectHandle {
  projectEpoch?: number
  binaryStates?: Record<string, ProjectBinaryState>
  resolvedBinaryPath?: string
  path: string
  state: ProjectState
  document: ProjectDocument
  recoveryAvailable: boolean
  binaryStatus: 'verified' | 'missing' | 'changed' | 'unchecked'
  readOnly: boolean
}
export interface ProjectSnapshotTask {
  id: string
  state: 'running' | 'completed' | 'partial' | 'cancelled' | 'failed'
  functionsTotal: number
  functionsSelected: number
  functionsCompleted: number
  queriesCompleted: number
  bytesSaved: number
  warnings: string[]
  cancelRequested: boolean
}
export interface ProjectExportTask {
  id: string
  kind: 'snapshot' | 'annotations' | 'cache'
  state: 'running' | 'completed' | 'cancelled' | 'failed'
  path?: string
  bytes?: number
  error?: string
  warnings: string[]
  cancelRequested: boolean
  startedAt: string
  finishedAt?: string
}
export interface ProjectCacheFilter {
  methods?: string[]
  before?: string
  budgetBytes?: number
}
export interface ProjectApi extends ProjectToolsApi {
  onProjectPrepareClose?(listener: () => Promise<void>): () => void
  projectExportStart(kind: 'snapshot' | 'annotations' | 'cache'): Promise<ProjectExportTask | null>
  projectExportGet(id: string): Promise<ProjectExportTask>
  projectExportCancel(id: string): Promise<ProjectExportTask>
  projectSnapshot(
    sessionId: string,
    options?: { maxFunctions?: number; decompile?: boolean; ir?: boolean }
  ): Promise<ProjectSnapshotTask>
  projectSnapshotGet(id: string): Promise<ProjectSnapshotTask>
  projectSnapshotCancel(id: string): Promise<ProjectSnapshotTask>
  projectCreate(name: string): Promise<ProjectHandle>
  projectOpen(path?: string, readOnly?: boolean): Promise<ProjectHandle | null>
  projectSave(workspace?: Record<string, JsonValue>): Promise<ProjectHandle | null>
  projectSaveAs(): Promise<ProjectHandle | null>
  projectClose(disposition?: 'save' | 'discard' | 'cancel'): Promise<boolean>
  projectGet(): Promise<ProjectHandle | null>
  projectUpdate(
    workspace: Record<string, JsonValue>,
    annotations?: ProjectAnnotation[]
  ): Promise<ProjectHandle>
  projectRecover(): Promise<ProjectHandle>
  projectRelocate(path?: string): Promise<ProjectHandle>
  projectRecent(): Promise<string[]>
  projectRead(runId: string, method: string, args: JsonValue[]): Promise<JsonValue>
  projectSearch(text: string): Promise<Array<{ kind: string; id: string; text: string }>>
  projectExport(kind: 'snapshot' | 'annotations' | 'cache'): Promise<string | null>
  projectClearCache(engine?: EngineId, filter?: ProjectCacheFilter): Promise<ProjectHandle>
}
