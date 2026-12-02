import type { AnalysisProvenance, EngineId } from './engines.ts'
import type {
  BinaryInfo,
  BinaryFunction,
  BinarySegment,
  Instruction,
  BasicBlock,
  ControlFlowGraph
} from './types/index.ts'

export interface ComparisonInput {
  engineId: EngineId
  info: BinaryInfo
  provenance: AnalysisProvenance
  functions: BinaryFunction[]
  segments: BinarySegment[]
  binaryType?: string
  sliceId?: string
}
export type MatchStatus =
  'Exact Match' | 'Partial Match' | 'Unmatched' | 'Ambiguous' | 'Unmappable' | 'Unsupported'
/** Half-open file byte interval; strings retain full 64-bit precision. */
export interface FileInterval {
  start: string
  end: string
}
export interface FunctionCandidate {
  engineId: EngineId
  function: BinaryFunction
  addressSpace: string
  entryFileOffset?: string
  ranges: FileInterval[]
}
export interface FunctionMatch {
  id: string
  status: MatchStatus
  label: MatchStatus
  basis: 'file-offset-entry' | 'file-range-overlap' | 'none'
  fileOffset?: string
  candidates: Partial<Record<EngineId, FunctionCandidate[]>>
  reasons: string[]
}
const hex = (v: bigint): string => `0x${v.toString(16)}`
function integer(v: string): bigint | undefined {
  if (!/^(?:0x[\da-f]+|\d+)$/i.test(v)) return undefined
  try {
    const n = BigInt(v)
    return n >= 0n && n <= 0x10000000000000000n ? n : undefined
  } catch {
    return undefined
  }
}
function mergeRanges(ranges: FileInterval[]): FileInterval[] {
  const sorted = ranges.slice().sort((a, b) => (BigInt(a.start) < BigInt(b.start) ? -1 : 1))
  const result: FileInterval[] = []
  for (const range of sorted) {
    const last = result.at(-1)
    if (last && BigInt(last.end) >= BigInt(range.start))
      last.end = hex(BigInt(last.end) > BigInt(range.end) ? BigInt(last.end) : BigInt(range.end))
    else result.push({ ...range })
  }
  return result
}
export function rangesOverlap(a: readonly FileInterval[], b: readonly FileInterval[]): boolean {
  return a.some((x) =>
    b.some((y) => BigInt(x.start) < BigInt(y.end) && BigInt(y.start) < BigInt(x.end))
  )
}
interface Mapping {
  ranges: FileInterval[]
  ambiguous: boolean
  complete: boolean
}
/** Map only explicit, unique file-backed bytes. Zero-fill never becomes file identity. */
export function mapFileRanges(
  start: string,
  end: string,
  space: string,
  segments: readonly BinarySegment[]
): Mapping {
  const lo = integer(start),
    hi = integer(end)
  if (lo === undefined || hi === undefined || hi <= lo)
    return { ranges: [], ambiguous: false, complete: false }
  const maps: { lo: bigint; hi: bigint; delta: bigint }[] = []
  for (const s of segments) {
    if (
      s.mapping === 'unmapped' ||
      (s.addressSpace && space !== 'unknown' && s.addressSpace !== space)
    )
      continue
    const address = integer(s.address),
      offset = integer(s.offset),
      fs = integer(s.fileSize),
      vs = integer(s.virtualSize)
    if (address === undefined || offset === undefined || fs === undefined || vs === undefined)
      continue
    const limit = address + (fs < vs ? fs : vs),
      left = lo > address ? lo : address,
      right = hi < limit ? hi : limit
    if (left < right) maps.push({ lo: left, hi: right, delta: offset - address })
  }
  const points = [...new Set([lo, hi, ...maps.flatMap((m) => [m.lo, m.hi])])].sort((a, b) =>
    a < b ? -1 : 1
  )
  let ambiguous = false,
    complete = true
  const ranges: FileInterval[] = []
  for (let i = 0; i < points.length - 1; i++) {
    const a = points[i]!,
      b = points[i + 1]!,
      covers = maps.filter((m) => m.lo <= a && m.hi >= b)
    if (!covers.length) {
      complete = false
      continue
    }
    // Even duplicate mapping records are not silently resolved.
    if (covers.length !== 1) {
      ambiguous = true
      continue
    }
    const m = covers[0]!
    ranges.push({ start: hex(a + m.delta), end: hex(b + m.delta) })
  }
  return { ranges: mergeRanges(ranges), ambiguous, complete }
}
function mapPoint(address: string, space: string, segments: BinarySegment[]): Mapping {
  const n = integer(address)
  return n === undefined
    ? { ranges: [], ambiguous: false, complete: false }
    : mapFileRanges(hex(n), hex(n + 1n), space, segments)
}
function bodyRanges(
  item: BinaryFunction | BasicBlock,
  space: string,
  segments: BinarySegment[]
): Mapping {
  const start = integer(item.byteAddress ?? item.address),
    size = integer(item.size)
  const source = item.ranges?.length
    ? item.ranges
    : start !== undefined && size !== undefined && size > 0n
      ? [{ start: hex(start), end: hex(start + size), addressSpace: space }]
      : []
  const mapped = source.map((r) => mapFileRanges(r.start, r.end, r.addressSpace, segments))
  return {
    ranges: mergeRanges(mapped.flatMap((r) => r.ranges)),
    ambiguous: mapped.some((r) => r.ambiguous),
    complete: mapped.length > 0 && mapped.every((r) => r.complete)
  }
}
export function normalizedArchitecture(info: BinaryInfo): string | undefined {
  const arch = info.arch.toLowerCase().replace(/[-_ ]/g, '')
  if (
    (arch === 'x8664' || arch === 'amd64' || arch === 'aarch64' || arch === 'arm64') &&
    info.bits !== 64
  )
    return undefined
  if (/^i[3-6]86$/.test(arch) && info.bits !== 32) return undefined
  if (
    (arch === 'x86' || arch === 'x8664' || arch === 'amd64' || /^i[3-6]86$/.test(arch)) &&
    (info.bits === 32 || info.bits === 64)
  )
    return `x86:${info.bits}`
  if (
    (arch === 'arm' || arch === 'aarch64' || arch === 'arm64') &&
    (info.bits === 32 || info.bits === 64)
  )
    return `arm:${info.bits}`
  return undefined
}
function identityIssues(inputs: ComparisonInput[]): string[] {
  if (!inputs.length) return []
  const first = inputs[0]!,
    issues: string[] = []
  const sha = first.provenance.binarySha256.toLowerCase(),
    arch = normalizedArchitecture(first.info)
  if (
    !/^[a-f\d]{64}$/.test(sha) ||
    inputs.some((i) => i.provenance.binarySha256.toLowerCase() !== sha)
  )
    issues.push('A shared verified SHA-256 is required')
  if (!arch || inputs.some((i) => normalizedArchitecture(i.info) !== arch))
    issues.push('Unsupported or incompatible architecture')
  const knownEndian = (value: string | undefined): string | undefined => {
    const normalized = value?.toLowerCase()
    if (!normalized || normalized === 'unknown') return undefined
    return normalized === 'le' ? 'little' : normalized === 'be' ? 'big' : normalized
  }
  const endians = inputs
    .map((i) => knownEndian(i.info.endian))
    .filter((s): s is string => s !== undefined)
  if (new Set(endians).size > 1) issues.push('Incompatible endianness')
  // Explicit slice identities are authoritative, including a missing counterpart.
  // architectureSlice is derived arch:bits:endian metadata; an unknown endian
  // observation does not imply that an otherwise identical binary has a new slice.
  const explicitSlices = inputs.map(
    (i) =>
      i.sliceId ??
      (i.provenance as AnalysisProvenance & { identity?: { sliceId?: string } }).identity
        ?.sliceId ??
      ''
  )
  if (explicitSlices.some((slice) => slice !== explicitSlices[0]))
    issues.push('Binary slices differ or are unknown')
  const suffixes: string[] = []
  for (const input of inputs) {
    const raw = input.provenance.architectureSlice
    if (!raw) {
      suffixes.push('')
      continue
    }
    const parts = raw.split(':')
    if (parts.length < 3) {
      suffixes.push(raw)
      continue
    }
    const architecture = normalizedArchitecture({
      ...input.info,
      arch: parts[0]!,
      bits: Number(parts[1])
    })
    if (!architecture || architecture !== arch) issues.push('Incompatible architecture slice')
    const endian = knownEndian(parts[2])
    if (endian) endians.push(endian)
    suffixes.push(parts.slice(3).join(':'))
  }
  if (new Set(endians).size > 1) issues.push('Incompatible slice endianness')
  if (new Set(suffixes).size > 1) issues.push('Binary slices differ')
  for (const i of inputs) {
    const identity = (
      i.provenance as AnalysisProvenance & {
        identity?: { fileType?: string; type?: string; binaryType?: string }
      }
    ).identity
    const type =
      identity?.fileType ??
      identity?.binaryType ??
      identity?.type ??
      i.provenance.binaryType ??
      (i.info as BinaryInfo & { fileType?: string }).fileType ??
      i.binaryType ??
      i.info.format
    if (/\bET_REL\b|relocatable|\bobject\b/i.test(type))
      issues.push('Relocatable object address identity is unsupported')
    else if (
      /elf/i.test(i.info.format) &&
      !/executable|shared|ET_EXEC|ET_DYN|\bEXEC\b|\bDYN\b/i.test(type)
    )
      issues.push('ELF file type is unknown; relocatable objects cannot be excluded')
  }
  if (new Set(inputs.map((i) => i.engineId)).size !== inputs.length)
    issues.push('Duplicate engine input')
  return [...new Set(issues)]
}
export function matchFunctions(inputs: ComparisonInput[]): FunctionMatch[] {
  const issues = identityIssues(inputs)
  const items = inputs.flatMap((input) =>
    input.functions.map((func) => {
      const space = func.addressSpace ?? input.info.addressSpace ?? 'unknown',
        entry = mapPoint(func.byteAddress ?? func.address, space, input.segments),
        body = bodyRanges(func, space, input.segments)
      const candidate: FunctionCandidate = {
        engineId: input.engineId,
        function: func,
        addressSpace: space,
        ranges: body.ranges,
        entryFileOffset: entry.complete && !entry.ambiguous ? entry.ranges[0]?.start : undefined
      }
      return {
        candidate,
        ambiguous: entry.ambiguous || body.ambiguous,
        unmappable: !entry.complete || !candidate.entryFileOffset,
        used: false
      }
    })
  )
  const rows: FunctionMatch[] = []
  const add = (
    members: typeof items,
    status: MatchStatus,
    basis: FunctionMatch['basis'],
    reasons: string[] = []
  ): void => {
    const candidates: FunctionMatch['candidates'] = {}
    for (const m of members) {
      m.used = true
      ;(candidates[m.candidate.engineId] ??= []).push(m.candidate)
    }
    rows.push({
      id: `function-${rows.length}`,
      status,
      label: status,
      basis,
      candidates,
      reasons,
      fileOffset: basis === 'file-offset-entry' ? members[0]?.candidate.entryFileOffset : undefined
    })
  }
  if (issues.length) {
    for (const item of items) add([item], 'Unsupported', 'none', issues)
    return rows
  }
  for (const item of items)
    if (item.ambiguous || item.unmappable)
      add([item], item.ambiguous ? 'Ambiguous' : 'Unmappable', 'none', [
        item.ambiguous ? 'Multiple file mappings' : 'No unique file-backed entry'
      ])
  const groups = new Map<string, typeof items>()
  for (const item of items.filter((i) => !i.used)) {
    const key = item.candidate.entryFileOffset!
    const group = groups.get(key) ?? []
    group.push(item)
    groups.set(key, group)
  }
  for (const group of groups.values()) {
    const engines = new Set(group.map((i) => i.candidate.engineId))
    if (group.length > engines.size)
      add(group, 'Ambiguous', 'file-offset-entry', [
        'Multiple functions from one engine share this entry'
      ])
    else if (
      new Set(
        group.map((item) =>
          item.candidate.function.instructionMode === 'default'
            ? 'unknown'
            : (item.candidate.function.instructionMode ?? 'unknown')
        )
      ).size > 1
    )
      add(group, 'Unsupported', 'file-offset-entry', ['Instruction modes differ or are unknown'])
    else if (engines.size > 1)
      add(
        group,
        'Exact Match',
        'file-offset-entry',
        new Set(group.map((item) => JSON.stringify(item.candidate.ranges))).size > 1
          ? ['Function body file ranges differ']
          : []
      )
  }
  // Sweep real intervals so large unmatched function inventories do not require
  // comparing every function pair. Separate ranges never fill a body's holes.
  const pending = items.filter((i) => !i.used)
  const parents = pending.map((_, index) => index)
  const root = (index: number): number => {
    while (parents[index] !== index) {
      parents[index] = parents[parents[index]!]!
      index = parents[index]!
    }
    return index
  }
  const intervals = pending
    .flatMap((item, index) =>
      item.candidate.ranges.map((range) => ({
        index,
        start: BigInt(range.start),
        end: BigInt(range.end)
      }))
    )
    .sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : 0))
  let active: typeof intervals = []
  for (const interval of intervals) {
    active = active.filter((other) => other.end > interval.start)
    for (const other of active) {
      if (pending[other.index]!.candidate.engineId !== pending[interval.index]!.candidate.engineId)
        parents[root(other.index)] = root(interval.index)
    }
    active.push(interval)
  }
  const components = new Map<number, typeof pending>()
  for (let index = 0; index < pending.length; index++) {
    const key = root(index),
      component = components.get(key) ?? []
    component.push(pending[index]!)
    components.set(key, component)
  }
  for (const component of components.values())
    add(
      component,
      component.length > 1 ? 'Partial Match' : 'Unmatched',
      component.length > 1 ? 'file-range-overlap' : 'none'
    )
  return rows
}
export interface ComparisonStatistics {
  intersection: number
  union: number
  perEngine: Partial<Record<EngineId, number>>
  perEngineUnique: Partial<Record<EngineId, number>>
  excluded: number
  pairwiseJaccard: {
    left: EngineId
    right: EngineId
    intersection: number
    union: number
    jaccard: number | null
  }[]
}
/** Statistics count unique entry identities only; overlap components are not identity. */
export function comparisonStatistics(
  rows: FunctionMatch[],
  engineIds: EngineId[]
): ComparisonStatistics {
  const ids = [...new Set(engineIds)],
    sets = new Map(ids.map((id) => [id, new Set<string>()])),
    excluded = rows.filter((r) =>
      ['Unsupported', 'Unmappable', 'Ambiguous'].includes(r.status)
    ).length
  for (const row of rows)
    if (!['Unsupported', 'Unmappable', 'Ambiguous'].includes(row.status))
      for (const id of ids)
        for (const c of row.candidates[id] ?? [])
          if (c.entryFileOffset) sets.get(id)!.add(c.entryFileOffset)
  const all = new Set([...sets.values()].flatMap((s) => [...s])),
    perEngine: ComparisonStatistics['perEngine'] = {},
    perEngineUnique: ComparisonStatistics['perEngineUnique'] = {}
  for (const id of ids) {
    perEngine[id] = sets.get(id)!.size
    perEngineUnique[id] = [...sets.get(id)!].filter((v) =>
      ids.every((other) => other === id || !sets.get(other)!.has(v))
    ).length
  }
  const pairwiseJaccard: ComparisonStatistics['pairwiseJaccard'] = []
  for (let a = 0; a < ids.length; a++)
    for (let b = a + 1; b < ids.length; b++) {
      const left = ids[a]!,
        right = ids[b]!,
        l = sets.get(left)!,
        r = sets.get(right)!,
        intersection = [...l].filter((v) => r.has(v)).length,
        union = new Set([...l, ...r]).size
      pairwiseJaccard.push({
        left,
        right,
        intersection,
        union,
        jaccard: union ? intersection / union : null
      })
    }
  return {
    intersection: ids.length
      ? [...all].filter((v) => ids.every((id) => sets.get(id)!.has(v))).length
      : 0,
    union: all.size,
    perEngine,
    perEngineUnique,
    excluded,
    pairwiseJaccard
  }
}
export interface InstructionComparisonInput {
  engineId: EngineId
  instructions: Instruction[]
  segments: BinarySegment[]
  info: BinaryInfo
}
export interface InstructionCandidate {
  engineId: EngineId
  instruction: Instruction
  addressSpace: string
  ranges: FileInterval[]
}
export type InstructionDifferenceKind = 'boundary' | 'missing' | 'bytes' | 'text'
export interface InstructionDifference {
  kind: InstructionDifferenceKind
  range: FileInterval
  engines: EngineId[]
}
export interface InstructionComparisonRow {
  range: FileInterval
  candidates: Partial<Record<EngineId, InstructionCandidate[]>>
  differences: InstructionDifferenceKind[]
}
export interface InstructionComparison {
  rows: InstructionComparisonRow[]
  differences: InstructionDifference[]
  unmappable: InstructionCandidate[]
}
function decodedBytes(raw: string): string | undefined {
  const s = raw.replace(/\s/g, '').toLowerCase()
  return /^(?:[0-9a-f]{2})+$/.test(s) ? s : undefined
}
export function compareInstructions(inputs: InstructionComparisonInput[]): InstructionComparison {
  const mapped: InstructionCandidate[] = [],
    unmappable: InstructionCandidate[] = []
  for (const input of inputs)
    for (const instruction of input.instructions) {
      const bytes = decodedBytes(instruction.bytes),
        size = instruction.size ?? (bytes ? bytes.length / 2 : 0),
        start = integer(instruction.byteAddress ?? instruction.address),
        space = instruction.addressSpace ?? input.info.addressSpace ?? 'unknown'
      const mapping =
        start !== undefined && Number.isSafeInteger(size) && size > 0
          ? mapFileRanges(hex(start), hex(start + BigInt(size)), space, input.segments)
          : { ranges: [], complete: false, ambiguous: false }
      const candidate = {
        engineId: input.engineId,
        instruction,
        addressSpace: space,
        ranges: mapping.ranges
      }
      if (!mapping.complete || mapping.ambiguous || mapping.ranges.length !== 1)
        unmappable.push(candidate)
      else mapped.push(candidate)
    }
  const points = [
    ...new Set(mapped.flatMap((c) => c.ranges.flatMap((r) => [r.start, r.end])))
  ].sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1))
  const rows: InstructionComparisonRow[] = [],
    differences: InstructionDifference[] = []
  const ids = [...new Set(inputs.map((i) => i.engineId))]
  for (let i = 0; i < points.length - 1; i++) {
    const range = { start: points[i]!, end: points[i + 1]! },
      cover = mapped.filter((c) => rangesOverlap(c.ranges, [range]))
    if (!cover.length) continue
    const candidates: InstructionComparisonRow['candidates'] = {}
    for (const c of cover) (candidates[c.engineId] ??= []).push(c)
    const kinds: InstructionDifferenceKind[] = []
    if (ids.some((id) => !candidates[id]?.length)) kinds.push('missing')
    if (new Set(cover.map((c) => `${c.ranges[0]!.start}:${c.ranges[0]!.end}`)).size > 1)
      kinds.push('boundary')
    const byteSlices = cover.map((c) => {
      const bytes = decodedBytes(c.instruction.bytes)
      const start = Number(BigInt(range.start) - BigInt(c.ranges[0]!.start)) * 2
      const length = Number(BigInt(range.end) - BigInt(range.start)) * 2
      return bytes && bytes.length >= start + length
        ? bytes.slice(start, start + length)
        : undefined
    })
    if (byteSlices.every((b) => b !== undefined) && new Set(byteSlices).size > 1)
      kinds.push('bytes')
    // Text is compared only at identical instruction boundaries, and is never a semantic claim.
    const boundaries = new Map<string, InstructionCandidate[]>()
    for (const c of cover) {
      const key = `${c.ranges[0]!.start}:${c.ranges[0]!.end}`
      const group = boundaries.get(key) ?? []
      group.push(c)
      boundaries.set(key, group)
    }
    if (
      [...boundaries.values()].some(
        (group) =>
          new Set(group.map((c) => c.engineId)).size > 1 &&
          new Set(group.map((c) => `${c.instruction.mnemonic}\0${c.instruction.operands}`)).size > 1
      )
    )
      kinds.push('text')
    for (const kind of kinds) differences.push({ kind, range, engines: ids })
    rows.push({ range, candidates, differences: kinds })
  }
  return { rows, differences, unmappable }
}
export interface CFGComparisonInput {
  engineId: EngineId
  graph: ControlFlowGraph
  segments: BinarySegment[]
  info: BinaryInfo
}
export interface BlockCandidate {
  engineId: EngineId
  block: BasicBlock
  addressSpace: string
  ranges: FileInterval[]
}
export interface BlockComparison {
  id: string
  relation:
    'one-to-one' | 'one-to-many' | 'many-to-one' | 'many-to-many' | 'unmatched' | 'unmappable'
  candidates: Partial<Record<EngineId, BlockCandidate[]>>
}
export interface EdgeCandidate {
  engineId: EngineId
  edge: ControlFlowGraph['edges'][number]
  sourceFileOffset?: string
  targetFileOffset?: string
}
export interface EdgeComparison {
  sourceFileOffset: string
  targetFileOffset: string
  kind: string
  status: 'shared' | 'different'
  candidates: Partial<Record<EngineId, EdgeCandidate[]>>
}
export interface UnresolvedEdge extends EdgeCandidate {
  reason: string
}
export interface CFGComparison {
  blocks: BlockComparison[]
  edges: EdgeComparison[]
  unresolved: UnresolvedEdge[]
}
export function compareControlFlowGraphs(inputs: CFGComparisonInput[]): CFGComparison {
  const candidates: BlockCandidate[] = [],
    bad: BlockCandidate[] = []
  for (const input of inputs)
    for (const block of input.graph.blocks) {
      const space = block.addressSpace ?? input.info.addressSpace ?? 'unknown',
        m = bodyRanges(block, space, input.segments),
        candidate = { engineId: input.engineId, block, addressSpace: space, ranges: m.ranges }
      ;(m.complete && !m.ambiguous ? candidates : bad).push(candidate)
    }
  const blocks: BlockComparison[] = [],
    seen = new Set<BlockCandidate>()
  const add = (group: BlockCandidate[], unmappable = false): void => {
    const byEngine: BlockComparison['candidates'] = {}
    for (const c of group) {
      seen.add(c)
      ;(byEngine[c.engineId] ??= []).push(c)
    }
    const counts = Object.values(byEngine).map((v) => v!.length)
    const relation: BlockComparison['relation'] = unmappable
      ? 'unmappable'
      : counts.length === 1
        ? 'unmatched'
        : counts.every((n) => n === 1)
          ? 'one-to-one'
          : counts[0] === 1
            ? 'one-to-many'
            : counts.slice(1).every((n) => n === 1)
              ? 'many-to-one'
              : 'many-to-many'
    blocks.push({ id: `block-${blocks.length}`, relation, candidates: byEngine })
  }
  for (const c of bad) add([c], true)
  for (const c of candidates) {
    if (seen.has(c)) continue
    const group = [c],
      local = new Set([c])
    for (let n = 0; n < group.length; n++)
      for (const other of candidates)
        if (
          !seen.has(other) &&
          !local.has(other) &&
          other.engineId !== group[n]!.engineId &&
          rangesOverlap(group[n]!.ranges, other.ranges)
        ) {
          local.add(other)
          group.push(other)
        }
    add(group)
  }
  const edges: EdgeComparison[] = [],
    unresolved: UnresolvedEdge[] = [],
    groups = new Map<string, EdgeComparison>(),
    ids = [...new Set(inputs.map((i) => i.engineId))]
  for (const input of inputs)
    for (const edge of input.graph.edges) {
      const resolve = (address: string | undefined): string | undefined => {
        if (!address) return undefined
        const local = input.graph.blocks.filter((b) => integer(b.address) === integer(address)),
          spaces = [
            ...new Set(local.map((b) => b.addressSpace ?? input.info.addressSpace ?? 'unknown'))
          ]
        if (spaces.length > 1) return undefined
        const m = mapPoint(
          local[0]?.byteAddress ?? address,
          spaces[0] ?? input.info.addressSpace ?? 'unknown',
          input.segments
        )
        return m.complete && !m.ambiguous ? m.ranges[0]?.start : undefined
      }
      const sourceFileOffset = resolve(edge.source),
        targetFileOffset = resolve(edge.target),
        candidate = { engineId: input.engineId, edge, sourceFileOffset, targetFileOffset }
      if (!sourceFileOffset || !targetFileOffset) {
        unresolved.push({
          ...candidate,
          reason: edge.target ? 'Source or target has no unique file mapping' : 'Unresolved target'
        })
        continue
      }
      const key = `${sourceFileOffset}:${targetFileOffset}:${edge.kind}`
      let group = groups.get(key)
      if (!group) {
        group = {
          sourceFileOffset,
          targetFileOffset,
          kind: edge.kind,
          status: 'different',
          candidates: {}
        }
        groups.set(key, group)
      }
      ;(group.candidates[input.engineId] ??= []).push(candidate)
    }
  for (const group of groups.values()) {
    if (ids.every((id) => group.candidates[id]?.length)) group.status = 'shared'
    edges.push(group)
  }
  return { blocks, edges, unresolved }
}
