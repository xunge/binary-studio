import type { Address, BasicBlock, Instruction } from './types'

export interface AddressRange {
  address: string
  size: string
  jump?: string
  fail?: string
  edges?: { target?: string; kind: string }[]
}
export interface ControlFlowEdgeInput {
  jump?: unknown
  fail?: unknown
  indirect?: unknown
  switch_op?: unknown
  edges?: unknown
}

export function extractControlFlowEdges(
  block: ControlFlowEdgeInput
): { target?: string; kind: string }[] {
  const edges: { target?: string; kind: string }[] = []
  const address = (value: unknown): string | undefined => {
    if (typeof value !== 'number' && typeof value !== 'string') return undefined
    try {
      return `0x${BigInt(value).toString(16)}`
    } catch {
      return undefined
    }
  }
  const add = (target: unknown, kind: string): void => {
    const normalized = address(target)
    if (normalized) edges.push({ target: normalized, kind })
    else if (kind === 'indirect' || kind === 'unknown') edges.push({ kind })
  }
  add(block.jump, 'jump')
  add(block.fail, 'fail')
  if (
    typeof block.switch_op === 'object' &&
    block.switch_op !== null &&
    !Array.isArray(block.switch_op)
  ) {
    const cases = (block.switch_op as { cases?: unknown }).cases
    if (Array.isArray(cases))
      for (const value of cases) {
        if (!value || typeof value !== 'object' || Array.isArray(value)) continue
        const item = value as Record<string, unknown>
        add(item.jump ?? item.addr ?? item.target, 'switch')
      }
  }
  if (Array.isArray(block.edges))
    for (const value of block.edges) {
      if (!value || typeof value !== 'object' || Array.isArray(value)) continue
      const item = value as Record<string, unknown>
      add(
        item.target ?? item.addr ?? item.jump,
        typeof item.type === 'string' ? item.type.toLowerCase() : 'unknown'
      )
    }
  if (!edges.length && block.indirect === true) edges.push({ kind: 'indirect' })
  return edges.filter(
    (edge, index, all) =>
      all.findIndex(
        (candidate) => candidate.target === edge.target && candidate.kind === edge.kind
      ) === index
  )
}

export interface MappedRange {
  vaddr: string
  vsize: string
  paddr: string
  size: string
}

export type AddressMapping =
  { kind: 'file'; offset: bigint } | { kind: 'zero-fill' } | { kind: 'unmapped' }

export function assignInstructionsToBlocks(
  blocks: AddressRange[],
  instructions: Instruction[]
): BasicBlock[] {
  const indexed = blocks
    .map((block, index) => ({
      index,
      start: BigInt(block.address),
      end: BigInt(block.address) + BigInt(block.size)
    }))
    .sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : 0))
  const result: BasicBlock[] = blocks.map((block) => ({
    address: block.address,
    size: block.size,
    instructions: [],
    jump: block.jump,
    fail: block.fail,
    edges: block.edges
  }))
  const orderedInstructions = instructions
    .map((instruction) => ({ instruction, address: BigInt(instruction.address) }))
    .sort((a, b) => (a.address < b.address ? -1 : a.address > b.address ? 1 : 0))
  let blockIndex = 0
  for (const item of orderedInstructions) {
    while (blockIndex < indexed.length && item.address >= indexed[blockIndex]!.end) blockIndex++
    const block = indexed[blockIndex]
    if (block && item.address >= block.start && item.address < block.end)
      result[block.index]!.instructions.push(item.instruction)
  }
  return result
}

export function mapVirtualAddress(address: bigint, ranges: MappedRange[]): AddressMapping {
  for (const range of ranges) {
    const start = BigInt(range.vaddr)
    const virtualSize = BigInt(range.vsize)
    const fileSize = BigInt(range.size)
    const delta = address - start
    if (delta < 0n || delta >= virtualSize) continue
    if (delta < fileSize) return { kind: 'file', offset: BigInt(range.paddr) + delta }
    return { kind: 'zero-fill' }
  }
  return { kind: 'unmapped' }
}

export function createCallGraphIndex<
  T extends { id: number; offset: string | number; title?: string; out_nodes?: unknown[] }
>(
  rows: T[]
): {
  nodes: Map<number, { address: string; name: string }>
  outgoing: Map<number, Set<number>>
  incoming: Map<number, Set<number>>
} {
  const nodes = new Map<number, { address: string; name: string }>()
  const outgoing = new Map<number, Set<number>>()
  const incoming = new Map<number, Set<number>>()
  for (const row of rows) {
    const address =
      typeof row.offset === 'string' && /^0x/i.test(row.offset)
        ? `0x${row.offset.slice(2).toLowerCase()}`
        : `0x${BigInt(row.offset).toString(16)}`
    nodes.set(row.id, { address, name: row.title || address })
    outgoing.set(row.id, new Set())
    incoming.set(row.id, new Set())
  }
  for (const row of rows) {
    const targets = outgoing.get(row.id)!
    for (const target of row.out_nodes || []) {
      if (typeof target !== 'number' || !nodes.has(target)) continue
      targets.add(target)
      incoming.get(target)!.add(row.id)
    }
  }
  return { nodes, outgoing, incoming }
}

export async function loadCallGraphIndex<T>(
  cache: { value?: Promise<T> },
  loader: () => Promise<T>
): Promise<T> {
  if (!cache.value) {
    cache.value = loader().catch((error: unknown) => {
      cache.value = undefined
      throw error
    })
  }
  return cache.value
}

export function extractDecompileAddressMap(annotations: unknown): Record<string, Address> {
  const result: Record<string, Address> = {}
  if (!Array.isArray(annotations)) return result
  for (const item of annotations) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) continue
    const record = item as Record<string, unknown>
    if (
      record.type !== 'offset' ||
      !Number.isInteger(record.start) ||
      !Number.isInteger(record.end)
    )
      continue
    const offset = record.offset
    if (typeof offset !== 'number' && typeof offset !== 'string' && typeof offset !== 'bigint')
      continue
    const start = record.start as number
    const end = record.end as number
    if (start < 0 || end <= start) continue
    const address = typeof offset === 'bigint' ? offset : BigInt(offset)
    const normalized = `0x${address.toString(16)}`
    for (let line = start; line <= end; line++) result[String(line)] = normalized
  }
  return result
}
