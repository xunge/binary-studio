import { z } from 'zod'
import { matchFunctions, type FunctionMatch } from '../../../shared/comparison.ts'
import type { ComparisonJob, ComparisonFunctionData } from '../../../shared/comparison-api.ts'
import { schema as binaryInfo } from '../../../shared/binary-info.ts'
import { fn as binaryFunction, provenance } from '../../../shared/project-schema.ts'
const text = z.string().max(8388608),
  a = z.string().regex(/^0x[\da-f]{1,16}$/i),
  n = z.number().int().nonnegative()
const engine = z.enum(['rizin', 'radare2', 'ghidra', 'angr'])
const field = z.object({
  status: z.enum(['fetched', 'partial', 'failed', 'unsupported', 'not-fetched']),
  error: text.optional(),
  warnings: z.array(text).optional()
})
const p = provenance.extend({
  queryType: text.optional(),
  addressSpace: text.optional(),
  architectureSlice: text.optional(),
  backendType: z.enum(['headless', 'resident']).optional(),
  decompilerId: text.optional(),
  decompilerVersion: text.optional(),
  fieldStatus: z.record(text, field).optional()
})
const segment = z.object({
  name: text,
  address: a,
  offset: a,
  size: text,
  vsize: text.optional(),
  permissions: text.optional(),
  addressSpace: text.optional(),
  fileSize: text,
  virtualSize: text,
  mapping: z.enum(['file-backed', 'zero-fill', 'unmapped'])
})
const result = z.object({
  engineId: engine,
  sessionId: text,
  info: binaryInfo,
  functions: z.array(binaryFunction),
  segments: z.array(segment),
  provenance: p,
  counts: z.object({ functions: n, strings: n.nullable(), symbols: n.nullable() }),
  cacheHit: z.boolean(),
  fieldStatus: z
    .object({ functions: field, segments: field, strings: field, symbols: field })
    .optional()
})
const jobSchema = z.object({
  id: text,
  path: text,
  version: n,
  closed: z.boolean(),
  tasks: z
    .array(
      z.object({
        engineId: engine,
        status: z.enum(['queued', 'loading', 'analyzing', 'ready', 'failed', 'cancelled']),
        mode: z.enum(['fast', 'full']),
        sessionId: text.optional(),
        error: text.optional(),
        logs: z.array(text),
        result: result.optional()
      })
    )
    .max(4)
})
const instruction = z.object({
  address: a,
  bytes: text,
  mnemonic: text,
  operands: text,
  comment: text.optional(),
  functionName: text.optional(),
  jump: a.optional(),
  fail: a.optional(),
  addressSpace: text.optional(),
  instructionMode: text.optional(),
  byteAddress: a.optional(),
  size: n.optional(),
  flowType: text.optional()
})
const block = z.object({
  address: a,
  size: text,
  instructions: z.array(instruction),
  jump: a.optional(),
  fail: a.optional(),
  addressSpace: text.optional(),
  edges: z.array(z.object({ target: a.optional(), kind: text })).optional()
})
const graph = z.object({
  blocks: z.array(block),
  edges: z.array(z.object({ source: a, target: a.optional(), kind: text }))
})
const decompile = z.object({
  code: text,
  rawCode: text.optional(),
  addressMap: z.record(text, a),
  annotations: z.array(
    z.object({
      start: n,
      end: n,
      type: text,
      offset: a.optional(),
      name: text.optional(),
      syntaxHighlight: text.optional(),
      addressSpace: text.optional(),
      coordinateEncoding: z.enum(['utf8', 'utf16']).optional()
    })
  )
})
const varnode = z.object({ addressSpace: text, offset: text, size: n, kind: text })
const operation = z.object({
  opcode: text,
  sequence: n,
  address: text,
  addressSpace: text,
  basicBlock: text.optional(),
  inputs: z.array(varnode),
  output: varnode.optional()
})
const legacyBase = z.object({
  language: z.enum(['esil', 'rizin-il', 'pcode']),
  instructions: z.array(z.object({ address: text, text })),
  high: z.array(operation).optional(),
  highError: text.optional(),
  pcode: z.array(operation).optional()
})
const pagedBase = z.object({
  language: z.enum(['esil', 'rizin-il', 'pcode', 'high-pcode', 'vex', 'ail']),
  instructions: z.array(z.object({ address: text, text })),
  high: z.array(operation).optional(),
  highError: text.optional(),
  pcode: z.array(operation).optional(),
  sessionId: text,
  analysisRevision: n,
  functionAddress: a,
  stage: text,
  statements: z.array(
    z.object({
      id: text,
      index: n,
      kind: text,
      text,
      blockAddress: text,
      address: text.optional(),
      addressSpace: text.optional(),
      opcode: text.optional(),
      type: text.optional(),
      details: z.record(text, z.unknown()).optional(),
      mapped: z.boolean()
    })
  ),
  blocks: z.array(
    z.object({
      address: text,
      addressSpace: text.optional(),
      next: text.optional(),
      jumpkind: text.optional(),
      rawText: text.optional()
    })
  ),
  nextCursor: text.optional(),
  warnings: z.array(text),
  status: z.enum(['success', 'partial', 'unsupported']).optional()
})
const legacyIR = z.union([
  legacyBase.extend({ language: z.literal('esil') }),
  legacyBase.extend({ language: z.literal('rizin-il') }),
  legacyBase.extend({ language: z.literal('pcode') })
])
const pagedIR = z.union([
  pagedBase.extend({ language: z.literal('vex') }),
  pagedBase.extend({ language: z.literal('ail') }),
  pagedBase.extend({ language: z.enum(['rizin-il', 'esil', 'pcode', 'high-pcode']) })
])
const querySchema = z.object({
  engineId: engine,
  sessionId: text,
  address: a,
  status: z.enum(['success', 'failed', 'unsupported']),
  instructions: z.array(instruction).optional(),
  graph: graph.optional(),
  decompile: decompile.optional(),
  ir: z.union([pagedIR, legacyIR]).optional(),
  errors: z.partialRecord(z.enum(['instructions', 'graph', 'decompile', 'ir']), text),
  elapsedMs: z.number().nonnegative(),
  cacheHit: z.boolean(),
  provenance: p,
  fieldStatus: z
    .partialRecord(z.enum(['instructions', 'graph', 'decompile', 'ir']), field)
    .optional()
})
const envelope = z.object({
  sourceBinaryId: z.string(),
  binarySha256: z.string(),
  job: jobSchema,
  selected: z.object({ id: text, fileOffset: a.optional() }).nullable().optional(),
  queried: z.record(text, z.unknown()).optional(),
  view: text.optional()
})
/** Restored comparison identities are cached snapshots, never runnable native jobs. */
export function comparisonSnapshot(
  value: unknown,
  binaryId: string,
  sha256: string
):
  | {
      job: ComparisonJob
      selected: FunctionMatch | null
      queried: Record<string, ComparisonFunctionData>
      view: string
    }
  | undefined {
  const parsed = envelope.safeParse(value)
  if (
    !parsed.success ||
    parsed.data.sourceBinaryId !== binaryId ||
    parsed.data.binarySha256 !== sha256
  )
    return undefined
  const saved = parsed.data
  if (
    saved.job.tasks.some(
      (task) =>
        task.result &&
        (task.result.provenance.binarySha256 !== sha256 || task.result.engineId !== task.engineId)
    )
  )
    return undefined
  const job: ComparisonJob = { ...saved.job, closed: true }
  const matches = matchFunctions(
    job.tasks.flatMap((task) => (task.result && task.status === 'ready' ? [task.result] : []))
  )
  const selected =
    matches.find(
      (row) =>
        row.id === saved.selected?.id ||
        (saved.selected?.fileOffset && row.fileOffset === saved.selected.fileOffset)
    ) ?? null
  const queried: Record<string, ComparisonFunctionData> = {}
  for (const raw of Object.values(saved.queried ?? {})) {
    const query = querySchema.safeParse(raw)
    if (!query.success || query.data.provenance.binarySha256 !== sha256) continue
    const task = job.tasks.find((task) => task.engineId === query.data.engineId)
    if (
      task?.result?.provenance.analysisRevision !== query.data.provenance.analysisRevision ||
      task.result.provenance.analysisConfigHash !== query.data.provenance.analysisConfigHash
    )
      continue
    queried[`${query.data.engineId}:${query.data.address}`] = query.data
  }
  return {
    job,
    selected,
    queried,
    view: ['overview', 'functions', 'disassembly', 'decompiler', 'cfg', 'ir'].includes(
      saved.view ?? ''
    )
      ? saved.view!
      : 'overview'
  }
}
