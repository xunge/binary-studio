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
    runId: id.optional(),
    instructionMode: z.string().max(128).optional(),
    architectureSlice: z.string().max(256).optional(),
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
    entry: address.optional(),
    metadataWarnings: z.array(z.string().max(4096)).max(128).optional(),
    base: address.optional(),
    endian: z.string().max(32).optional(),
    size: z.string().regex(/^\d+$/),
    engineVersion: text,
    decompilerAvailable: z.boolean(),
    addressSpace: z.string().max(256).optional()
  })
  .passthrough()
export const fn = z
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
export const provenance = z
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
    schemaVersion: z.union([z.literal(1), z.literal(2)]),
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
            originalFilename: z.string().min(1).max(4096).optional(),
            displayName: z.string().min(1).max(256).optional(),
            aliases: z.array(z.string().max(4096)).max(64).optional(),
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
    migrationIds: z.array(z.string().max(256)).max(10000),
    tabs: z
      .object({
        version: z.literal(1),
        tabs: z.array(z.object({ binaryId: id, pinned: z.boolean() }).strict()).max(32),
        activeBinaryId: id.nullable(),
        mru: z.array(id).max(32),
        closed: z.array(z.object({ binaryId: id, pinned: z.boolean() }).strict()).max(32)
      })
      .strict()
      .optional(),
    binaryWorkspaces: z
      .array(
        z
          .object({
            binaryId: id,
            engineId: z.enum(['rizin', 'radare2', 'ghidra', 'angr']).optional(),
            runId: id.optional(),
            view: workspaceSchema
          })
          .strict()
      )
      .max(32)
      .optional(),
    notes: z
      .array(z.object({ id, content: text, updatedAt: timestamp }).strict())
      .max(100000)
      .optional()
  })
  .strict()
export function parseProjectDocument(value: unknown): ProjectDocument {
  const encoded = JSON.stringify(value)
  if (!encoded || new TextEncoder().encode(encoded).length > 64 * 1024 * 1024)
    throw Error('Project snapshot exceeds 64 MiB budget')
  const result = documentSchema.parse(value)
  if (
    result.schemaVersion === 1 &&
    (result.tabs ||
      result.binaryWorkspaces ||
      result.notes ||
      result.binaries.some((b) => b.aliases || b.displayName || b.originalFilename))
  )
    throw Error('Multi-binary authority requires schema version 2')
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
  const runIds = new Set(result.runs.map((r) => r.id))
  if (runIds.size !== result.runs.length) throw Error('Duplicate analysis run identity')
  for (const row of result.binaryWorkspaces ?? []) {
    if (!ids.has(row.binaryId)) throw Error('Orphan binary workspace')
    if (row.runId && !result.runs.some((r) => r.id === row.runId && r.binaryId === row.binaryId))
      throw Error('Workspace run belongs to another binary')
  }
  if (
    new Set((result.binaryWorkspaces ?? []).map((r) => r.binaryId)).size !==
    (result.binaryWorkspaces ?? []).length
  )
    throw Error('Duplicate binary workspace')
  if (result.tabs) {
    const tabs = result.tabs
    for (const row of [...tabs.tabs, ...tabs.closed])
      if (!ids.has(row.binaryId)) throw Error('Orphan workspace tab')
    const open = new Set(tabs.tabs.map((t) => t.binaryId))
    if (open.size !== tabs.tabs.length || new Set(tabs.mru).size !== tabs.mru.length)
      throw Error('Duplicate workspace tab')
    if (tabs.activeBinaryId && !open.has(tabs.activeBinaryId))
      throw Error('Active binary has no open tab')
    if (tabs.mru.some((b) => !open.has(b))) throw Error('MRU binary has no open tab')
  }
  for (const annotation of result.annotations)
    if (
      annotation.runId &&
      !result.runs.some((r) => r.id === annotation.runId && r.binaryId === annotation.binaryId)
    )
      throw Error('Annotation run belongs to another binary')
  if (new Set((result.notes ?? []).map((n) => n.id)).size !== (result.notes ?? []).length)
    throw Error('Duplicate project note')
  return result as ProjectDocument
}
