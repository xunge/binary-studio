export const PROJECT_INDEX_CATEGORIES = [
  'functions',
  'strings',
  'symbols',
  'comments',
  'bookmarks',
  'pseudocode',
  'imports',
  'exports'
] as const
export type ProjectIndexCategory = (typeof PROJECT_INDEX_CATEGORIES)[number]
export interface ProjectIndexRequest {
  mode: 'full' | 'incremental' | 'category' | 'cleanup' | 'recover'
  categories?: ProjectIndexCategory[]
}
export interface ProjectIndexProgress {
  completed: number
  total: number
  changed: number
}
export interface ProjectIndexResult extends ProjectIndexProgress {
  state: 'completed' | 'cancelled'
  durationMs: number
}
export interface ProjectIndexStatus {
  version: number
  updatedAt: string | null
  state: 'ready' | 'stale' | 'missing' | 'invalid'
  reasons: string[]
  fts5: boolean
  count: number
  bytes: number | null
  bytesMethod: 'dbstat' | 'unavailable'
  categories: Record<ProjectIndexCategory, { count: number; updatedAt: string | null }>
}
export interface ProjectIndexTask extends ProjectIndexProgress {
  id: string
  request: ProjectIndexRequest
  state: 'running' | 'completed' | 'cancelled' | 'failed'
  cancelRequested: boolean
  startedAt: string
  finishedAt?: string
  durationMs?: number
  error?: string
}
