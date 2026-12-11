import type { ArchivePreview, ArchiveTask } from './archive'
import type { ProjectIndexRequest, ProjectIndexStatus, ProjectIndexTask } from './project-index'
import type { BackgroundTask } from './tasks'
export type ResourceAction = 'cache' | 'index' | 'temporary'
export interface ProjectResources {
  categories: {
    userData: number | null
    analysisCache: number | null
    searchIndex: number | null
    workspace: number | null
  }
  databaseBytes: number
  walBytes: number
  shmBytes: number
  bytesMethod: 'dbstat' | 'unavailable'
  snapshots: number
  nativeResources: number
  temporary: number
  notes: string[]
}
export interface ResourceImpact {
  token: string
  action: ResourceAction
  count: number
  bytes: number | null
  effects: string[]
}
export interface ProjectToolsApi {
  projectIndexStatus(): Promise<ProjectIndexStatus>
  projectIndexStart(request: ProjectIndexRequest): Promise<ProjectIndexTask>
  projectIndexGet(id: string): Promise<ProjectIndexTask>
  projectIndexCancel(id: string): Promise<ProjectIndexTask>
  projectTasks(): Promise<BackgroundTask[]>
  projectTaskCancel(id: string): Promise<void>
  projectTaskRetry(id: string): Promise<void>
  projectArchiveExport(options: {
    includeOriginalBinary: boolean
    binaryIds?: string[]
    skipMissingBinaries?: boolean
    includeEngineResources: boolean
  }): Promise<ArchiveTask | null>
  projectArchivePreview(): Promise<ArchivePreview | null>
  projectArchiveCancelPreview(): Promise<void>
  projectArchiveImport(token: string): Promise<ArchiveTask | null>
  projectArchiveGet(id: string): Promise<ArchiveTask>
  projectArchiveCancel(id: string): Promise<ArchiveTask>
  projectResources(): Promise<ProjectResources>
  projectResourcePreview(action: ResourceAction): Promise<ResourceImpact>
  projectResourceClean(token: string): Promise<void>
}
