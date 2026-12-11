import type { ProjectDependencyApi } from '../project-dependencies'
import type { ProjectSearchApi } from '../project-search'
import type { WorkspaceProjectApi } from '../workspace'
import type { WorkspaceSessionApi } from '../workspace-api'
import type { ProjectApi } from '../project'
import type { TasksApi } from '../tasks'
import type { SearchApi } from '../search'
import type { LinearApi } from '../linear'
import type {
  ComparisonJob,
  ComparisonFunctionData,
  ComparisonExportProgress,
  ComparisonExportRequest
} from '../comparison-api'
import type { EngineId, EngineInfo, EngineSettings, IRResult, AnalysisProvenance } from '../engines'
export type JsonValue =
  string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue }
export type Address = string
export interface BinaryInfo {
  linkedBase?: Address
  mappedBase?: Address
  loaderObject?: string
  engineId?: EngineId
  addressSpace?: string
  languageId?: string
  compilerSpec?: string
  path: string
  name: string
  format: string
  arch: string
  bits: number
  entry: Address
  base?: Address
  endian?: string
  size: string
  engineVersion: string
  decompilerAvailable: boolean
}
export interface BinaryFunction {
  byteAddress?: Address
  instructionMode?: string
  analysisSource?: string
  addressSpace?: string
  ranges?: { start: Address; end: Address; addressSpace: string }[]
  namespace?: string
  external?: boolean
  thunk?: boolean
  callingConvention?: string
  signature?: string
  name: string
  address: Address
  size: string
  bits: number
  type: string
}
export interface Instruction {
  byteAddress?: Address
  instructionMode?: string
  addressSpace?: string
  size?: number
  flowType?: string
  address: Address
  bytes: string
  mnemonic: string
  operands: string
  comment?: string
  functionName?: string
  jump?: Address
  fail?: Address
}
export interface BasicBlock {
  byteAddress?: Address
  instructionMode?: string
  addressSpace?: string
  ranges?: { start: Address; end: Address; addressSpace: string }[]
  address: Address
  size: string
  instructions: Instruction[]
  jump?: Address
  fail?: Address
  edges?: { target?: Address; kind: string }[]
}
export interface ControlFlowGraph {
  blocks: BasicBlock[]
  edges: { source: Address; target?: Address; kind: string }[]
}
export interface FunctionCallGraph {
  unresolved?: { source: Address; callSite?: Address; target?: Address }[]
  nodes: { address: Address; name: string; addressSpace?: string }[]
  edges: { source: Address; target: Address; sourceSpace?: string; targetSpace?: string }[]
}
export interface BinaryString {
  address: Address
  size: number
  length: number
  string: string
  type?: string
}
export interface BinarySymbol {
  addressSpace?: string
  name: string
  address: Address
  size?: string
  type?: string
  bind?: string
  ordinal?: number
}
export interface BinaryImport {
  addressSpace?: string
  name: string
  ordinal?: number
  plt?: Address
  bind?: string
  type?: string
  library?: string
}
export interface BinaryExport {
  name: string
  address: Address
  size?: string
  type?: string
  ordinal?: number
}
export interface BinarySection {
  addressSpace?: string
  source?: string
  name: string
  address: Address
  offset: Address
  size: string
  vsize?: string
  permissions?: string
  type?: string
}
export interface BinarySegment extends BinarySection {
  fileSize: string
  virtualSize: string
  mapping: 'file-backed' | 'zero-fill' | 'unmapped'
}
export interface HexByte {
  address: Address
  value?: number
  kind: 'file' | 'zero-fill' | 'unmapped'
  fileOffset?: Address
}
export interface BinaryOverview {
  info: BinaryInfo
  hashes: { md5: string; sha1: string; sha256: string }
  counts: { functions: number; strings: number; symbols: number; imports: number; exports: number }
  sections: BinarySection[]
  segments: BinarySegment[]
  entropy: { file: number | null; sections: { name: string; value: number | null }[] }
  protections: {
    nx: 'enabled' | 'disabled' | 'unknown'
    pie: 'enabled' | 'disabled' | 'unknown'
    canary: 'enabled' | 'disabled' | 'unknown'
    relro: 'enabled' | 'disabled' | 'unknown'
  }
}
export interface DecompileAnnotation {
  /** UTF-8 byte offset in the generated C source (rz-ghidra stream position). */
  start: number
  /** Exclusive UTF-8 byte offset in the generated C source. */
  end: number
  type: string
  offset?: Address
  name?: string
  syntaxHighlight?: string
  addressSpace?: string
  coordinateEncoding?: 'utf8' | 'utf16'
}
export interface DecompileSourceRange {
  annotation: DecompileAnnotation
  startOffset: number
  endOffset: number
  startLine: number
  startColumn: number
  endLine: number
  endColumn: number
}
export interface CrossReference {
  fromSpace?: string
  toSpace?: string
  from: Address
  to: Address
  type: string
  flag?: string
}
export interface DecompileResult {
  rawCode?: string
  code: string
  annotations: DecompileAnnotation[]
  addressMap: Record<string, Address>
}
export interface EngineCapabilities {
  available: boolean
  rizinAvailable: boolean
  rizinPath?: string
  version: string
  pluginLoaded: boolean
  sleighSupported?: boolean
  decompileAvailable: boolean
  diagnostic?: string
  error?: string
}
export type EngineStatus = EngineCapabilities
export interface AnalysisApi
  extends
    SearchApi,
    LinearApi,
    TasksApi,
    ProjectApi,
    WorkspaceProjectApi,
    WorkspaceSessionApi,
    ProjectSearchApi,
    ProjectDependencyApi {
  createComparison(
    sessionId: string,
    engines: EngineId[],
    concurrency?: number
  ): Promise<ComparisonJob>
  getComparison(id: string, sinceVersion?: number): Promise<ComparisonJob>
  cancelComparisonTask(id: string, engine: EngineId): Promise<void>
  retryComparisonTask(id: string, engine: EngineId): Promise<void>
  closeComparison(id: string): Promise<void>
  queryComparison(
    id: string,
    engine: EngineId,
    address: string,
    fields?: ('instructions' | 'graph' | 'decompile' | 'ir')[],
    refresh?: boolean
  ): Promise<ComparisonFunctionData>
  exportComparison(
    id: string,
    request: ComparisonExportRequest
  ): Promise<ComparisonExportProgress | null>
  getComparisonExport(id: string, exportId: string): Promise<ComparisonExportProgress>
  cancelComparisonExport(id: string, exportId: string): Promise<void>
  saveAnalysisData(data: unknown, format: 'json' | 'jsonl' | 'csv'): Promise<string | null>
  getDroppedFilePath(file: File): string
  detectEngines(): Promise<EngineInfo[]>
  getEngineSettings(): Promise<EngineSettings>
  saveEngineSettings(settings: EngineSettings): Promise<EngineSettings>
  browseEngineExecutable(): Promise<string | null>
  getAnalysisProvenance(sessionId: string): Promise<AnalysisProvenance>
  exportFunctionIR(
    sessionId: string,
    address: string,
    language: import('../ir').IRLanguage,
    filter?: import('../ir').IRFilter
  ): Promise<{ canceled: boolean; path?: string; pages?: number; statements?: number }>
  getIRStatementDetail(
    sessionId: string,
    address: string,
    language: import('../ir').IRLanguage,
    statementId: string,
    cursor?: string,
    limit?: number
  ): Promise<import('../ir').IRStatementDetail>
  getIRPage(
    sessionId: string,
    address: string,
    language: import('../ir').IRLanguage,
    cursor?: string,
    limit?: number,
    filter?: import('../ir').IRFilter
  ): Promise<import('../ir').PagedIRResult>
  getIntermediateRepresentation(sessionId: string, address: string): Promise<IRResult>
  checkEngine(engineId?: EngineId): Promise<EngineStatus>
  openBinary(
    path?: string,
    engineId?: EngineId,
    mode?: 'fast' | 'full'
  ): Promise<{ sessionId: string; info: BinaryInfo }>
  closeBinary(sessionId: string): Promise<void>
  analyzeBinary(sessionId: string, mode?: 'fast' | 'full'): Promise<void>
  cancelAnalysis(sessionId: string): Promise<void>
  getBinaryInfo(sessionId: string): Promise<BinaryInfo>
  getFunctions(sessionId: string): Promise<BinaryFunction[]>
  getDisassembly(sessionId: string, address: string): Promise<Instruction[]>
  getBasicBlocks(sessionId: string, address: string): Promise<BasicBlock[]>
  getControlFlowGraph(sessionId: string, address: string): Promise<ControlFlowGraph>
  getFunctionCallGraph(sessionId: string, address: string): Promise<FunctionCallGraph>
  getStrings(sessionId: string): Promise<BinaryString[]>
  getSymbols(sessionId: string): Promise<BinarySymbol[]>
  getImports(sessionId: string): Promise<BinaryImport[]>
  getExports(sessionId: string): Promise<BinaryExport[]>
  getSections(sessionId: string): Promise<BinarySection[]>
  getSegments(sessionId: string): Promise<BinarySegment[]>
  getBinaryOverview(sessionId: string): Promise<BinaryOverview>
  getXrefsTo(sessionId: string, address: string): Promise<CrossReference[]>
  getXrefsFrom(sessionId: string, address: string): Promise<CrossReference[]>
  getHexBytes(
    sessionId: string,
    address: string,
    length: number,
    mode?: 'virtual' | 'offset'
  ): Promise<number[]>
  getHexData(
    sessionId: string,
    address: string,
    length: number,
    mode?: 'virtual' | 'offset'
  ): Promise<HexByte[]>
  decompileFunction(sessionId: string, address: string): Promise<DecompileResult>
  onLog(callback: (event: { sessionId: string; message: string }) => void): () => void
  onAppCommand(callback: (command: string) => void): () => void
}
