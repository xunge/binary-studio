import type { EngineId, IRResult } from '../../../../shared/engines'
import type {
  BinaryFunction,
  Instruction,
  ControlFlowGraph,
  DecompileResult
} from '../../../../shared/types'

export interface ComparisonPanel {
  engineId: EngineId
  engineName: string
  version: string
  decompiler?: string
  decompilerVersion?: string
  fn: BinaryFunction | null
  normalizedAddress?: string
  status: string
  error?: string
  instructions?: Instruction[]
  graph?: ControlFlowGraph
  decompile?: DecompileResult
  ir?: IRResult
  elapsedMs?: number
  cacheHit?: boolean
  sessionId?: string
}
