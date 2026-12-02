import type { EngineConfiguration, AnalysisFieldState } from '../../../shared/engines.ts'
import type { BinaryInfo } from '../../../shared/types/index.ts'
import type { BinaryIdentity } from '../../analysis/BinaryIdentity.ts'
import type { AngrInstallation } from './AngrDetector.ts'
import type { AngrProcess } from './AngrProcess.ts'
export interface AngrSession {
  id: string
  path: string
  config: EngineConfiguration
  process: AngrProcess
  installation: AngrInstallation
  identity: BinaryIdentity
  revision: number
  info?: BinaryInfo
  warnings: string[]
  timings: Record<string, number>
  fieldStatus: Record<string, AnalysisFieldState>
  irStage?: string
  closed: boolean
  abort: AbortController
}
