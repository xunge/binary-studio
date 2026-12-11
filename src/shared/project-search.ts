import type { EngineId } from './engines'
import type { ProjectIndexCategory } from './project-index'

export type ProjectSearchScope =
  | { kind: 'current'; binaryId: string }
  | { kind: 'open'; binaryIds: string[] }
  | { kind: 'project' }
export type ProjectSearchSource = 'saved-index' | 'live'

export interface ProjectSearchRequest {
  text: string
  scope: ProjectSearchScope
  kinds?: ProjectIndexCategory[]
  source?: ProjectSearchSource
}
export interface ProjectSearchResult {
  id: string
  kind: ProjectIndexCategory
  binaryId: string
  binaryName: string
  runId?: string
  engineId?: EngineId
  addressSpace?: string
  instructionMode?: string
  architectureSlice?: string
  address?: string
  fileOffset?: string
  navigation: 'virtual' | 'offset' | 'none'
  text: string
  source: ProjectSearchSource
  completeness: 'complete' | 'partial' | 'unknown'
  previewTruncated?: boolean
}
export interface ProjectSearchJob {
  id: string
  projectId: string
  source: ProjectSearchSource
  state: 'running' | 'completed' | 'cancelled' | 'failed'
  count: number
  truncated: boolean
  warnings: string[]
  elapsedMs: number
  error?: string
}
export interface ProjectSearchPage extends ProjectSearchJob {
  results: ProjectSearchResult[]
  nextOffset?: number
}
export interface ProjectSearchApi {
  projectSearchStart(projectId: string, request: ProjectSearchRequest): Promise<ProjectSearchJob>
  projectSearchPage(
    projectId: string,
    jobId: string,
    offset?: number,
    limit?: number
  ): Promise<ProjectSearchPage>
  projectSearchCancel(projectId: string, jobId: string): Promise<void>
}
