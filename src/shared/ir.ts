import type { PcodeOperation } from './engines'

interface LegacyIRFields {
  instructions: { address: string; text: string }[]
  /** Compatibility fields for existing ESIL/P-code consumers. */
  high?: PcodeOperation[]
  highError?: string
  pcode?: PcodeOperation[]
}
export interface EsilIRResult extends LegacyIRFields {
  language: 'esil'
}
export interface RizinILResult extends LegacyIRFields {
  language: 'rizin-il'
}
export interface PcodeIRResult extends LegacyIRFields {
  language: 'pcode'
}

/** A backend statement is not a machine instruction. Missing mappings stay missing. */
export interface AngrIRStatement {
  id: string
  index: number
  kind: string
  text: string
  blockAddress: string
  address?: string
  addressSpace?: string
  opcode?: string
  type?: string
  details?: Record<string, unknown>
  mapped: boolean
}
export interface AngrIRBlock {
  address: string
  addressSpace?: string
  next?: string
  jumpkind?: string
  rawText?: string
}
interface AngrIRPage extends LegacyIRFields {
  sessionId: string
  analysisRevision: number
  functionAddress: string
  /** Engine-provided stage; raw Clinic AIL and optimized AIL remain distinct. */
  stage: string
  statements: AngrIRStatement[]
  blocks: AngrIRBlock[]
  nextCursor?: string
  warnings: string[]
}
export interface VexIRResult extends AngrIRPage {
  language: 'vex'
}
export interface AilIRResult extends AngrIRPage {
  language: 'ail'
}
export type PagedIRResult = VexIRResult | AilIRResult
export type IRResult = EsilIRResult | RizinILResult | PcodeIRResult | PagedIRResult
