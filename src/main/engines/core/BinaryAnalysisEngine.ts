import type { AnalysisApi, EngineStatus } from '../../../shared/types/index.ts'
import type {
  EngineId,
  EngineInfo,
  IRResult,
  EngineConfiguration,
  AnalysisProvenance
} from '../../../shared/engines.ts'
export type EngineOperations = Pick<
  AnalysisApi,
  | 'closeBinary'
  | 'analyzeBinary'
  | 'cancelAnalysis'
  | 'getBinaryInfo'
  | 'getFunctions'
  | 'getDisassembly'
  | 'getBasicBlocks'
  | 'getControlFlowGraph'
  | 'getFunctionCallGraph'
  | 'getStrings'
  | 'getSymbols'
  | 'getImports'
  | 'getExports'
  | 'getSections'
  | 'getSegments'
  | 'getBinaryOverview'
  | 'getXrefsTo'
  | 'getXrefsFrom'
  | 'getHexBytes'
  | 'getHexData'
  | 'decompileFunction'
>
export interface BinaryAnalysisEngine extends EngineOperations {
  openBinary(
    path?: string,
    onCreated?: (sessionId: string) => void
  ): ReturnType<AnalysisApi['openBinary']>
  isSessionValid?(id: string): boolean
  invalidateFunction?(id: string, address: string): void
  getProvenance?(id: string): Promise<AnalysisProvenance>
  configure(config: EngineConfiguration): void
  readonly engineId: EngineId
  detect(): Promise<EngineInfo>
  getVersion(): Promise<string>
  getCapabilities(): Promise<EngineInfo['capabilities']>
  checkEngine(): Promise<EngineStatus>
  getLinearDisassembly(
    sessionId: string,
    address: string,
    count?: number
  ): ReturnType<AnalysisApi['getDisassembly']>
  getIRStatementDetail?(
    sessionId: string,
    address: string,
    language: import('../../../shared/ir.ts').IRLanguage,
    statementId: string,
    cursor?: string,
    limit?: number
  ): Promise<import('../../../shared/ir.ts').IRStatementDetail>
  getIRPage?(
    sessionId: string,
    address: string,
    language: import('../../../shared/ir.ts').IRLanguage,
    cursor?: string,
    limit?: number,
    filter?: import('../../../shared/ir.ts').IRFilter
  ): Promise<import('../../../shared/ir.ts').PagedIRResult>
  getIntermediateRepresentation(sessionId: string, address: string): Promise<IRResult>
  closeAll(): Promise<void>
  setLogger(callback: (sessionId: string, message: string) => void): void
}
export class UnsupportedCapability extends Error {
  readonly code = 'UnsupportedCapability'
  constructor(engineId: EngineId, capability: string) {
    super(`${engineId}: unsupported capability: ${capability}`)
    this.name = 'UnsupportedCapability'
  }
}
