import { z } from 'zod'
import type {
  BinaryInfo,
  BinaryFunction,
  Instruction,
  BasicBlock,
  ControlFlowGraph,
  FunctionCallGraph,
  DecompileResult,
  BinaryString,
  BinarySymbol,
  BinaryImport,
  BinaryExport,
  BinarySection,
  BinarySegment,
  CrossReference
} from '../../../shared/types/index.ts'
import type { IRResult } from '../../../shared/engines.ts'
export const addressSchema = z.string().regex(/^0x[\da-f]+$/i)
const info: z.ZodType<BinaryInfo> = z.object({
  path: z.string(),
  name: z.string(),
  format: z.string(),
  arch: z.string(),
  bits: z.number().int(),
  entry: addressSchema,
  size: z.string(),
  engineVersion: z.string(),
  decompilerAvailable: z.boolean(),
  base: addressSchema.optional(),
  engineId: z.literal('ghidra'),
  addressSpace: z.string(),
  languageId: z.string(),
  compilerSpec: z.string(),
  endian: z.string()
})
const ranges = z.array(
  z.object({ start: addressSchema, end: addressSchema, addressSpace: z.string() })
)
const fn: z.ZodType<BinaryFunction> = z.object({
  name: z.string(),
  address: addressSchema,
  size: z.string(),
  bits: z.number(),
  type: z.string(),
  ranges,
  addressSpace: z.string(),
  namespace: z.string(),
  external: z.boolean(),
  thunk: z.boolean(),
  callingConvention: z
    .string()
    .nullish()
    .transform((v) => v ?? undefined),
  signature: z.string()
})
const instruction: z.ZodType<Instruction> = z.object({
  address: addressSchema,
  bytes: z.string(),
  mnemonic: z.string(),
  operands: z.string(),
  addressSpace: z.string(),
  size: z.number(),
  flowType: z.string(),
  jump: addressSchema.nullish().transform((v) => v ?? undefined),
  fail: addressSchema.nullish().transform((v) => v ?? undefined),
  comment: z
    .string()
    .nullish()
    .transform((v) => v ?? undefined)
})
const edge = z.object({ target: addressSchema.optional(), kind: z.string() })
const block: z.ZodType<BasicBlock> = z.object({
  address: addressSchema,
  size: z.string(),
  instructions: z.array(instruction),
  edges: z.array(edge),
  ranges
})
const section: z.ZodType<BinarySection> = z.object({
  name: z.string(),
  address: addressSchema,
  offset: addressSchema,
  size: z.string(),
  vsize: z.string(),
  permissions: z.string(),
  type: z.string(),
  source: z.string(),
  addressSpace: z.string()
})
const segment: z.ZodType<BinarySegment> = z.object({
  name: z.string(),
  address: addressSchema,
  offset: addressSchema,
  size: z.string(),
  vsize: z.string(),
  fileSize: z.string(),
  virtualSize: z.string(),
  permissions: z.string(),
  type: z.string(),
  source: z.string(),
  addressSpace: z.string(),
  mapping: z.enum(['file-backed', 'zero-fill', 'unmapped'])
})
const symbol: z.ZodType<BinarySymbol> = z.object({
  name: z.string(),
  address: addressSchema,
  type: z.string(),
  addressSpace: z.string()
})
const imp: z.ZodType<BinaryImport> = z.object({
  name: z.string(),
  type: z.string(),
  addressSpace: z.string()
})
const exp: z.ZodType<BinaryExport> = symbol
const string: z.ZodType<BinaryString> = z.object({
  address: addressSchema,
  size: z.number(),
  length: z.number(),
  string: z.string(),
  type: z.string()
})
export const metadataSchema = z.object({
  info,
  functions: z.array(fn),
  strings: z.array(string),
  symbols: z.array(symbol),
  imports: z.array(imp),
  exports: z.array(exp),
  sections: z.array(section),
  segments: z.array(segment)
})
export type GhidraMetadata = z.infer<typeof metadataSchema>
export const instructionsSchema = z.array(instruction)
const reference: z.ZodType<CrossReference> = z
  .object({ from: addressSchema, to: addressSchema, type: z.string() })
  .passthrough()
export const refsSchema = z.object({ to: z.array(reference), from: z.array(reference) })
const decompile: z.ZodType<DecompileResult> = z.object({
  code: z.string(),
  rawCode: z.string(),
  annotations: z.array(
    z.object({
      start: z.number().int().nonnegative(),
      end: z.number().int().nonnegative(),
      type: z.string(),
      coordinateEncoding: z.literal('utf16'),
      name: z.string().optional(),
      syntaxHighlight: z.string().optional(),
      offset: addressSchema.optional(),
      addressSpace: z.string().optional()
    })
  ),
  addressMap: z.record(z.string(), addressSchema)
})
const cfg: z.ZodType<ControlFlowGraph> = z.object({
  blocks: z.array(block),
  edges: z.array(
    z.object({ source: addressSchema, target: addressSchema.optional(), kind: z.string() })
  )
})
const callGraph: z.ZodType<FunctionCallGraph> = z.object({
  nodes: z.array(z.object({ address: addressSchema, name: z.string(), addressSpace: z.string() })),
  edges: z.array(
    z.object({
      source: addressSchema,
      target: addressSchema,
      sourceSpace: z.string().optional(),
      targetSpace: z.string().optional()
    })
  ),
  unresolved: z.array(z.object({ source: addressSchema, callSite: addressSchema }))
})
const varnode = z.object({
  addressSpace: z.string(),
  offset: addressSchema,
  size: z.number(),
  kind: z.string()
})
const pcode = z.object({
  opcode: z.string(),
  sequence: z.number(),
  address: addressSchema,
  addressSpace: z.string(),
  basicBlock: addressSchema.optional(),
  inputs: z.array(varnode),
  output: varnode.optional()
})
const ir: z.ZodType<IRResult> = z.object({
  language: z.literal('pcode'),
  instructions: z.array(z.object({ address: addressSchema, text: z.string() })),
  pcode: z.array(pcode),
  high: z.array(pcode),
  highError: z.string().optional()
})
export const bundleSchema = z.object({
  timings: z.object({ nativeDecompileMs: z.number(), queryExportMs: z.number() }).optional(),
  instructions: instructionsSchema,
  graph: cfg,
  callGraph,
  decompile: z.union([decompile, z.object({ error: z.string() })]),
  ir,
  xrefsTo: z.array(reference),
  xrefsFrom: z.array(reference)
})
export type FunctionBundle = z.infer<typeof bundleSchema>
export const probeSchema = z.object({
  pythonVersion: z.string().optional(),
  dependencies: z.record(z.string(), z.string().nullable()).optional(),
  nativeDecompilerVerified: z.literal(true),
  languages: z.array(
    z.object({ id: z.string(), processor: z.string(), compilers: z.array(z.string()) })
  ),
  javaVersion: z.string(),
  javaHome: z.string()
})
export function parseGhidraEnvelope(
  text: string,
  expected: { requestId: string; sessionId: string; operation: string }
): unknown {
  const packet = z
    .object({
      schemaVersion: z.literal(1),
      requestId: z.literal(expected.requestId),
      sessionId: z.literal(expected.sessionId),
      operation: z.literal(expected.operation),
      engineId: z.literal('ghidra'),
      engineVersion: z.string(),
      status: z.enum(['success', 'failed']),
      warnings: z.array(z.string()),
      errors: z.array(z.string()),
      data: z.unknown().optional()
    })
    .parse(JSON.parse(text))
  if (packet.status !== 'success')
    throw new Error(packet.errors.join('\n') || 'Ghidra script failed')
  return packet.data
}

// Resident queries validate only the requested business result.
export {
  decompile as decompileSchema,
  cfg as cfgSchema,
  callGraph as callGraphSchema,
  ir as irSchema
}
