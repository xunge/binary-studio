export interface BinaryInfo {
  path: string
  name: string
  format: string
  arch: string
  bits: number
  entry: string
  size: string
  engineVersion: string
  decompilerAvailable: boolean
}
export interface BinaryFunction {
  name: string
  address: string
  size: string
  bits: number
  type: string
}
export interface Instruction {
  address: string
  bytes: string
  mnemonic: string
  operands: string
  comment?: string
  functionName?: string
  jump?: string
  fail?: string
}
export interface BasicBlock {
  address: string
  size: string
  instructions: Instruction[]
  jump?: string
  fail?: string
}
export interface ControlFlowGraph {
  blocks: BasicBlock[]
  edges: { source: string; target: string; kind: 'jump' | 'fail' | 'flow' }[]
}
export interface CrossReference {
  from: string
  to: string
  type: string
  flag?: string
}
export interface DecompileResult {
  code: string
  annotations: unknown[]
  addressMap: Record<string, number>
}
export interface EngineStatus {
  available: boolean
  version: string
  decompilerAvailable: boolean
  path?: string
  error?: string
}
export interface AnalysisApi {
  checkEngine(): Promise<EngineStatus>
  openBinary(path?: string): Promise<{ sessionId: string; info: BinaryInfo }>
  closeBinary(sessionId: string): Promise<void>
  analyzeBinary(sessionId: string): Promise<void>
  cancelAnalysis(sessionId: string): Promise<void>
  getBinaryInfo(sessionId: string): Promise<BinaryInfo>
  getFunctions(sessionId: string): Promise<BinaryFunction[]>
  getDisassembly(sessionId: string, address: string): Promise<Instruction[]>
  getBasicBlocks(sessionId: string, address: string): Promise<BasicBlock[]>
  getControlFlowGraph(sessionId: string, address: string): Promise<ControlFlowGraph>
  getStrings(sessionId: string): Promise<any[]>
  getSymbols(sessionId: string): Promise<any[]>
  getImports(sessionId: string): Promise<any[]>
  getExports(sessionId: string): Promise<any[]>
  getSections(sessionId: string): Promise<any[]>
  getXrefsTo(sessionId: string, address: string): Promise<CrossReference[]>
  getXrefsFrom(sessionId: string, address: string): Promise<CrossReference[]>
  getHexBytes(sessionId: string, address: string, length: number): Promise<string>
  decompileFunction(sessionId: string, address: string): Promise<DecompileResult>
  onLog(callback: (event: { sessionId: string; message: string }) => void): () => void
}
