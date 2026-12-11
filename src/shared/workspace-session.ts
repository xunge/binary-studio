import type { EngineId } from './engines'
import type { BinaryInfo } from './types'

export type AnalysisMode = 'fast' | 'full'
export type EngineBackend = Exclude<EngineId, 'ghidra'> | 'headless' | 'resident'

export interface WorkspaceBinding {
  projectId: string
  projectEpoch: number
  binaryId: string
  binarySha256: string
}

export interface WorkspaceContext extends WorkspaceBinding {
  owner: number
  sessionId: string
  engineId: EngineId
  analysisConfigHash: string
  analysisRevision: number
  backend: EngineBackend
  requestGeneration: number
}

export interface WorkspaceOpenResult {
  context: WorkspaceContext
  info: BinaryInfo
}
