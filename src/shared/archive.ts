export interface ArchiveFile {
  path: string
  kind: 'database' | 'binary' | 'engine'
  size: number
  sha256: string
  binaryId?: string
  runId?: string
}
export interface ArchiveManifest {
  format: 'Binary Studio Portable'
  version: 1
  compression: 'none'
  projectId: string
  projectSchemaVersion: 1 | 2
  binaries: Array<{
    id: string
    sha256: string
    size: string
    originalFilename: string
    format: string
    architecture: string
  }>
  runs: Array<{
    id: string
    binaryId: string
    engineId: string
    engineVersion: string
    backendType: string
    nativeState: 'Reanalysis Required'
  }>
  includedResources: string[]
  missingDependencies: string[]
  files: ArchiveFile[]
}
export interface ArchiveOptions {
  includeOriginalBinary?: boolean
  binaryIds?: string[]
  skipMissingBinaries?: boolean
  includeEngineResources?: boolean
  /** Main-process resource provider only. Never accept these paths from Renderer. */
  engineResources?: Array<{ path: string; runId: string }>
}
export interface ArchivePreview {
  token: string
  manifest: ArchiveManifest
  totalBytes: number
  databaseBytes: number
  binaryBytes: number
  engineBytes: number
  verification: 'verified'
  warnings: string[]
}
export interface ArchiveTask {
  id: string
  owner: number
  kind: 'archive-export' | 'archive-import'
  state: 'running' | 'completed' | 'cancelled' | 'failed'
  completedBytes: number
  totalBytes: number
  cancelRequested: boolean
  path?: string
  error?: string
  warnings: string[]
  startedAt: string
  finishedAt?: string
}
