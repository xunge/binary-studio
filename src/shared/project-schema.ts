import { z } from 'zod'
import type { ProjectDocument } from './project'
import type { JsonValue } from './types'
const address = z.string().regex(/^0x[\da-f]{1,16}$/i)
const text = z.string().max(1048576)
const id = z.string().uuid()
const timestamp = z.string().datetime()
const json: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([
    z.string().max(8388608),
    z.number().finite(),
    z.boolean(),
    z.null(),
    z.array(json).max(500000),
    z.record(z.string().max(512), json)
  ])
)
export const workspaceSchema = z.record(z.string().max(256), json)
export const projectAnnotationSchema = z
  .object({
    id,
    binaryId: id,
    kind: z.enum([
      'function-comment',
      'instruction-comment',
      'function-name',
      'bookmark',
      'note',
      'tag'
    ]),
    address: address.optional(),
    addressSpace: z.string().max(256).optional(),
    fileOffset: address.optional(),
    functionAddress: address.optional(),
    content: text,
    group: z.string().max(256).optional(),
    createdAt: timestamp,
    updatedAt: timestamp
  })
  .strict()
const info = z
  .object({
    path: text,
    name: text,
    format: text,
    arch: text,
    bits: z.number().int().min(0).max(256),
    entry: address,
    base: address.optional(),
    endian: z.string().max(32).optional(),
    size: z.string().regex(/^\d+$/),
    engineVersion: text,
    decompilerAvailable: z.boolean(),
    addressSpace: z.string().max(256).optional()
  })
  .passthrough()
const fn = z
  .object({
    address,
    name: text,
    size: z.string().regex(/^(?:\d+|0x[\da-f]+)$/i),
    bits: z.number().int(),
    type: text,
    byteAddress: address.optional(),
    addressSpace: z.string().max(256).optional(),
    instructionMode: z.string().max(128).optional(),
    ranges: z
      .array(
        z.object({ start: address, end: address, addressSpace: z.string().max(256) }).passthrough()
      )
      .max(100000)
      .optional()
  })
  .passthrough()
const provenance = z
  .object({
    binarySha256: z.string().regex(/^[a-f0-9]{64}$/),
    engineId: z.enum(['rizin', 'radare2', 'ghidra', 'angr']),
    engineVersion: text,
    sessionId: z.string().max(256),
    analysisRevision: z.number().int().nonnegative(),
    analysisConfigHash: text,
    elapsedMs: z.number().nonnegative(),
    cacheHit: z.boolean(),
    completeness: z.enum(['complete', 'partial']),
    warnings: z.array(text).max(1000),
    timings: z.record(z.string(), z.number().finite()),
    backendType: z.enum(['headless', 'resident']).optional()
  })
  .passthrough()
const documentSchema = z
  .object({
    format: z.literal('Binary Studio'),
    schemaVersion: z.literal(1),
    id,
    name: z.string().min(1).max(256),
    createdAt: timestamp,
    updatedAt: timestamp,
    binaries: z
      .array(
        z
          .object({
            id,
            sha256: z.string().regex(/^[a-f0-9]{64}$/),
            size: z.string().regex(/^\d+$/),
            originalPath: text,
            relativePath: text.optional(),
            info,
            importedAt: timestamp
          })
          .strict()
      )
      .max(32),
    runs: z
      .array(
        z
          .object({
            id,
            binaryId: id,
            provenance,
            functions: z.array(fn).max(500000),
            cache: z
              .array(
                z
                  .object({
                    id,
                    method: z.string().regex(/^get[A-Za-z]+$|^decompileFunction$/),
                    args: z.array(json).max(8),
                    value: json.optional(),
                    status: z.enum([
                      'saved',
                      'partial',
                      'complete',
                      'invalid',
                      'unsupported',
                      'failed'
                    ]),
                    warnings: z.array(text).max(1000),
                    createdAt: timestamp
                  })
                  .strict()
              )
              .max(10000),
            createdAt: timestamp,
            nativeState: z.literal('Reanalysis Required')
          })
          .strict()
      )
      .max(128),
    annotations: z.array(projectAnnotationSchema).max(100000),
    comparisons: z.array(json).max(128),
    workspace: workspaceSchema,
    migrationIds: z.array(z.string().max(256)).max(10000)
  })
  .strict()
export function parseProjectDocument(value: unknown): ProjectDocument {
  const encoded = JSON.stringify(value)
  if (!encoded || new TextEncoder().encode(encoded).length > 64 * 1024 * 1024)
    throw Error('Project snapshot exceeds 64 MiB budget')
  const result = documentSchema.parse(value)
  const ids = new Set(result.binaries.map((binary) => binary.id))
  if (ids.size !== result.binaries.length) throw Error('Duplicate binary identity')
  for (const run of result.runs) {
    if (!ids.has(run.binaryId)) throw Error('Orphan analysis run')
    const binary = result.binaries.find((row) => row.id === run.binaryId)!
    if (binary.sha256 !== run.provenance.binarySha256)
      throw Error('Analysis binary identity mismatch')
  }
  for (const annotation of result.annotations)
    if (!ids.has(annotation.binaryId)) throw Error('Orphan annotation')
  return result as ProjectDocument
}
