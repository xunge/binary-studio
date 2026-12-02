import { z } from 'zod'
import { addressSchema as a } from './AngrProtocol.ts'
const text = z.string()
const integer = z.number().int().nonnegative()
const optionalAddress = a.optional()
const instructionMode = z.string().min(1).max(64).optional()
const ranges = z.array(z.object({ start: a, end: a, addressSpace: text }).passthrough())
export const binaryInfoSchema = z
  .object({
    path: text,
    name: text,
    format: text,
    arch: text,
    bits: integer,
    entry: a,
    base: optionalAddress,
    linkedBase: optionalAddress,
    mappedBase: optionalAddress,
    endian: text.optional(),
    size: text,
    engineVersion: text,
    decompilerAvailable: z.boolean(),
    engineId: z.literal('angr'),
    addressSpace: text.optional()
  })
  .passthrough()
export const functionSchema = z
  .object({
    name: text,
    address: a,
    byteAddress: optionalAddress,
    instructionMode,
    size: text,
    bits: integer,
    type: text,
    ranges: ranges.optional(),
    addressSpace: text.optional(),
    external: z.boolean().optional(),
    thunk: z.boolean().optional(),
    namespace: text.optional(),
    signature: text.optional(),
    callingConvention: text.optional()
  })
  .passthrough()
export const instructionSchema = z
  .object({
    address: a,
    byteAddress: optionalAddress,
    instructionMode,
    bytes: text,
    mnemonic: text,
    operands: text,
    size: integer.optional(),
    addressSpace: text.optional(),
    flowType: text.optional(),
    jump: optionalAddress,
    fail: optionalAddress,
    comment: text.optional(),
    functionName: text.optional()
  })
  .passthrough()
const edge = z.object({ target: optionalAddress, kind: text }).passthrough()
export const blockSchema = z
  .object({
    address: a,
    byteAddress: optionalAddress,
    instructionMode,
    size: text,
    instructions: z.array(instructionSchema),
    ranges: ranges.optional(),
    addressSpace: text.optional(),
    edges: z.array(edge).optional(),
    jump: optionalAddress,
    fail: optionalAddress
  })
  .passthrough()
export const cfgSchema = z
  .object({
    blocks: z.array(blockSchema),
    edges: z.array(z.object({ source: a, target: optionalAddress, kind: text }).passthrough())
  })
  .passthrough()
export const callGraphSchema = z
  .object({
    nodes: z.array(
      z.object({ address: a, name: text, addressSpace: text.optional() }).passthrough()
    ),
    edges: z.array(
      z
        .object({
          source: a,
          target: a,
          sourceSpace: text.optional(),
          targetSpace: text.optional()
        })
        .passthrough()
    ),
    unresolved: z
      .array(
        z.object({ source: a, callSite: optionalAddress, target: optionalAddress }).passthrough()
      )
      .optional()
  })
  .passthrough()
export const stringSchema = z
  .object({ address: a, size: integer, length: integer, string: text, type: text.optional() })
  .passthrough()
export const symbolSchema = z
  .object({
    name: text,
    address: a,
    size: text.optional(),
    type: text.optional(),
    bind: text.optional(),
    ordinal: integer.optional(),
    addressSpace: text.optional()
  })
  .passthrough()
export const importSchema = z
  .object({
    name: text,
    ordinal: integer.optional(),
    plt: optionalAddress,
    bind: text.optional(),
    type: text.optional(),
    library: text.optional(),
    addressSpace: text.optional()
  })
  .passthrough()
export const exportSchema = symbolSchema
export const sectionSchema = z
  .object({
    name: text,
    address: a,
    offset: a,
    size: text,
    vsize: text.optional(),
    permissions: text.optional(),
    type: text.optional(),
    source: text.optional(),
    addressSpace: text.optional()
  })
  .passthrough()
export const segmentSchema = sectionSchema.extend({
  fileSize: text,
  virtualSize: text,
  mapping: z.enum(['file-backed', 'zero-fill', 'unmapped'])
})
export const referenceSchema = z
  .object({
    from: a,
    to: a,
    type: text,
    fromSpace: text.optional(),
    toSpace: text.optional(),
    flag: text.optional()
  })
  .passthrough()
export const decompileSchema = z
  .object({
    code: text.min(1),
    rawCode: text.optional(),
    annotations: z.array(
      z
        .object({
          start: integer,
          end: integer,
          type: text,
          offset: optionalAddress,
          name: text.optional(),
          syntaxHighlight: text.optional(),
          addressSpace: text.optional(),
          coordinateEncoding: z.enum(['utf8', 'utf16']).optional()
        })
        .passthrough()
    ),
    addressMap: z.record(text, a)
  })
  .passthrough()
export const irPageSchema = z
  .object({
    language: z.enum(['vex', 'ail']),
    instructions: z.array(z.object({ address: a, text })),
    sessionId: text,
    analysisRevision: integer,
    functionAddress: a,
    stage: text,
    statements: z.array(
      z
        .object({
          id: text,
          index: integer,
          kind: text,
          text,
          blockAddress: a,
          address: optionalAddress,
          addressSpace: text.optional(),
          opcode: text.optional(),
          type: text.optional(),
          details: z.record(text, z.unknown()).optional(),
          mapped: z.boolean()
        })
        .passthrough()
    ),
    blocks: z.array(
      z
        .object({
          address: a,
          addressSpace: text.optional(),
          next: text.optional(),
          jumpkind: text.optional(),
          rawText: text.optional()
        })
        .passthrough()
    ),
    nextCursor: text.optional(),
    warnings: z.array(text)
  })
  .passthrough()
export const detectionSchema = z
  .object({
    pythonVersion: text,
    pythonArchitecture: text,
    versions: z.record(text, text),
    verified: z.object({ cfg: z.boolean(), decompiler: z.boolean() }),
    architectures: z.array(text),
    formats: z.array(text),
    diagnostic: text.optional()
  })
  .passthrough()
export const provenanceSchema = z
  .object({
    pythonVersion: z.string().optional(),
    versions: z.record(z.string(), z.string()).optional(),
    cfgFastOptions: z
      .partialRecord(
        z.enum([
          'normalize',
          'data_references',
          'resolve_indirect_jumps',
          'force_complete_scan',
          'function_prologues',
          'start_at_entry'
        ]),
        z.boolean()
      )
      .optional(),
    decompilerOptions: z
      .object({
        optimizationPreset: z.enum(['default', 'fast']).optional(),
        maxFunctionBytes: z.number().int().min(64).max(16777216).optional()
      })
      .optional(),
    binarySha256: text.regex(/^[\da-f]{64}$/i),
    engineId: z.literal('angr'),
    engineVersion: text,
    sessionId: text,
    analysisRevision: integer,
    analysisConfigHash: text,
    elapsedMs: z.number().nonnegative(),
    cacheHit: z.boolean(),
    completeness: z.enum(['complete', 'partial']),
    warnings: z.array(text),
    timings: z.record(text, z.number()),
    decompilerId: text.optional(),
    decompilerVersion: text.optional(),
    fileSize: text.optional(),
    binaryFormat: text.optional(),
    architecture: text.optional(),
    addressSpace: text.optional(),
    binaryType: z
      .enum(['elf-executable', 'elf-shared', 'elf-relocatable', 'pe', 'mach-o', 'unknown'])
      .optional(),
    analysisMode: z.enum(['fast', 'full']).optional()
  })
  .passthrough()
