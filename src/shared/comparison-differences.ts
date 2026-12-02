import type { AnalysisProvenance, IRResult } from './engines.ts'
import type { ComparisonFunctionData, DifferenceDimension } from './comparison-api.ts'
import {
  compareInstructions,
  compareControlFlowGraphs,
  type FunctionMatch,
  type ComparisonInput
} from './comparison.ts'
export interface DifferenceObservation {
  status: 'same' | 'different' | 'unknown' | 'not-comparable'
  reasons: string[]
}
export function compareIRRepresentations(
  records: { ir?: IRResult; provenance: AnalysisProvenance }[]
): DifferenceObservation {
  const available = records.filter((record) => record.ir !== undefined)
  const types = available.map((record) => {
    const ir = record.ir!
    return [
      ir.language,
      'stage' in ir ? ir.stage : 'provider-native',
      ir.language === 'vex'
        ? (record.provenance.dependencies?.pyvex ?? record.provenance.engineVersion)
        : record.provenance.engineVersion
    ].join(':')
  })
  if (new Set(types).size > 1)
    return {
      status: 'not-comparable',
      reasons: ['IR languages, provider versions or analysis stages differ']
    }
  if (available.length < 2 || available.length !== records.length)
    return { status: 'unknown', reasons: ['IR results are missing'] }
  if (records.some((record) => record.ir && 'nextCursor' in record.ir && record.ir.nextCursor))
    return { status: 'unknown', reasons: ['IR continuation remains unread'] }
  const texts = records.map((record) => {
    const ir = record.ir!
    return JSON.stringify(
      ir.language === 'vex' || ir.language === 'ail'
        ? { stage: ir.stage, statements: ir.statements, blocks: ir.blocks }
        : { instructions: ir.instructions, pcode: ir.pcode, high: ir.high, highError: ir.highError }
    )
  })
  return {
    status: new Set(texts).size === 1 ? 'same' : 'different',
    reasons: ['Raw representation comparison only; no semantic correctness score']
  }
}
export function comparisonDifferences(
  match: FunctionMatch,
  sources: { input: ComparisonInput; data?: ComparisonFunctionData }[],
  expected: number
): Record<DifferenceDimension, DifferenceObservation> {
  const unknown = (): DifferenceObservation => ({
    status: 'unknown',
    reasons: ['Missing or partial results']
  })
  const flags = {
    function: unknown(),
    instructions: unknown(),
    cfg: unknown(),
    pseudocode: unknown(),
    ir: unknown(),
    missing: unknown(),
    unsupported: unknown()
  }
  const complete = sources.length === expected && expected > 1
  flags.function = {
    status:
      match.status === 'Exact Match' && !match.reasons.length && complete
        ? 'same'
        : ['Unsupported', 'Unmappable', 'Ambiguous'].includes(match.status)
          ? 'unknown'
          : 'different',
    reasons: [match.basis, ...match.reasons]
  }
  const records = sources.flatMap((source) => (source.data ? [source.data] : []))
  const missing =
    !complete ||
    records.length !== expected ||
    records.some((data) =>
      ['instructions', 'graph', 'decompile', 'ir'].some(
        (field) => data[field as keyof ComparisonFunctionData] === undefined
      )
    )
  flags.missing = {
    status: missing ? 'different' : 'same',
    reasons: missing ? ['Some fields were not fetched or failed'] : []
  }
  const unsupported = sources.some((source) =>
    Object.values(source.data?.errors ?? {}).some((error) => /unsupported/i.test(error ?? ''))
  )
  flags.unsupported = {
    status: unsupported ? 'different' : records.length === expected ? 'same' : 'unknown',
    reasons: unsupported ? ['Unsupported capability retained'] : []
  }
  if (
    complete &&
    sources.every((source) => source.data?.instructions && !source.data.errors.instructions)
  ) {
    const result = compareInstructions(
      sources.map((source) => ({ ...source.input, instructions: source.data!.instructions! }))
    )
    flags.instructions = {
      status: result.differences.length
        ? 'different'
        : result.unmappable.length
          ? 'unknown'
          : 'same',
      reasons: result.differences.map((item) => item.kind)
    }
  }
  if (complete && sources.every((source) => source.data?.graph && !source.data.errors.graph)) {
    const result = compareControlFlowGraphs(
      sources.map((source) => ({ ...source.input, graph: source.data!.graph! }))
    )
    flags.cfg = {
      status:
        result.blocks.some((block) => block.relation !== 'one-to-one') ||
        result.edges.some((edge) => edge.status === 'different')
          ? 'different'
          : result.unresolved.length
            ? 'unknown'
            : 'same',
      reasons: result.unresolved.map((edge) => edge.reason)
    }
  }
  if (
    complete &&
    records.length === expected &&
    records.every((record) => record.decompile && !record.errors.decompile)
  )
    flags.pseudocode = {
      status:
        new Set(records.map((record) => record.decompile!.rawCode ?? record.decompile!.code))
          .size === 1
          ? 'same'
          : 'different',
      reasons: ['Raw C text only; formatting and names are included']
    }
  flags.ir = complete
    ? compareIRRepresentations(
        sources.map((source) => ({
          ir: source.data?.ir,
          provenance: source.data?.provenance ?? source.input.provenance
        }))
      )
    : unknown()
  return flags
}
