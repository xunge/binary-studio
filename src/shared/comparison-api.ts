import type { EngineId, AnalysisProvenance, IRResult, AnalysisFieldState } from './engines'
import type {
  BinaryInfo,
  BinaryFunction,
  BinarySegment,
  Instruction,
  ControlFlowGraph,
  DecompileResult
} from './types'
export type ComparisonStatus = 'queued' | 'loading' | 'analyzing' | 'ready' | 'failed' | 'cancelled'
export interface ComparisonEngineResult {
  engineId: EngineId
  sessionId: string
  info: BinaryInfo
  functions: BinaryFunction[]
  segments: BinarySegment[]
  provenance: AnalysisProvenance
  counts: { functions: number; strings: number | null; symbols: number | null }
  fieldStatus?: Record<'functions' | 'segments' | 'strings' | 'symbols', AnalysisFieldState>
  cacheHit: boolean
}
export interface ComparisonTask {
  engineId: EngineId
  status: ComparisonStatus
  mode: 'fast' | 'full'
  sessionId?: string
  error?: string
  logs: string[]
  result?: ComparisonEngineResult
}
export interface ComparisonJob {
  id: string
  path: string
  version: number
  tasks: ComparisonTask[]
  closed: boolean
}
export interface ComparisonFunctionData {
  engineId: EngineId
  sessionId: string
  address: string
  status: 'success' | 'failed' | 'unsupported'
  instructions?: Instruction[]
  graph?: ControlFlowGraph
  decompile?: DecompileResult
  ir?: IRResult
  errors: Partial<Record<'instructions' | 'graph' | 'decompile' | 'ir', string>>
  elapsedMs: number
  cacheHit: boolean
  provenance: AnalysisProvenance
  fieldStatus?: Partial<Record<'instructions' | 'graph' | 'decompile' | 'ir', AnalysisFieldState>>
}
export type DifferenceDimension =
  'function' | 'instructions' | 'cfg' | 'pseudocode' | 'ir' | 'missing' | 'unsupported'
export interface ComparisonExportRequest {
  format: 'json' | 'jsonl' | 'csv'
  scope: 'queried' | 'all'
  differencesOnly?: boolean
  dimensions?: DifferenceDimension[]
}
export interface ComparisonExportProgress {
  id: string
  status: 'running' | 'complete' | 'cancelled' | 'failed'
  completed: number
  total: number
  error?: string
  path?: string
}
