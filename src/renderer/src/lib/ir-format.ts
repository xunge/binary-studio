import type { PcodeOperation, PcodeVarnode } from '../../../shared/engines'
import type { AngrIRStatement, IRResult, PagedIRResult } from '../../../shared/ir'
import type { Instruction } from '../../../shared/types'

export type IRLevel = 'instruction' | 'high'
export interface IRRow {
  id: string
  language: IRResult['language']
  address?: string
  mapped?: boolean
  kind?: string
  type?: string
  details?: Record<string, unknown>
  addressSpace?: string
  basicBlock?: string
  sequence?: number
  opcode?: string
  inputs: readonly PcodeVarnode[]
  output?: PcodeVarnode
  text: string
  assembly?: Instruction
  /** Original operation, including all engine-provided metadata. */
  raw?: PcodeOperation | AngrIRStatement
}

function isVarnode(value: unknown): value is PcodeVarnode {
  return (
    !!value &&
    typeof value === 'object' &&
    'addressSpace' in value &&
    typeof value.addressSpace === 'string' &&
    'offset' in value &&
    typeof value.offset === 'string' &&
    'size' in value &&
    typeof value.size === 'number' &&
    'kind' in value &&
    typeof value.kind === 'string'
  )
}
function addressKey(address: string): string {
  try {
    return /^(?:0x[\da-f]+|\d+)$/i.test(address) ? BigInt(address).toString(16) : address
  } catch {
    return address
  }
}
export function sameIRAddress(left: string, right: string): boolean {
  return addressKey(left) === addressKey(right)
}

export function formatVarnode(node: PcodeVarnode): string {
  return `${node.addressSpace}[${node.offset}]:${node.size} (${node.kind})`
}

export function formatIRRow(row: IRRow): string {
  if (row.language !== 'pcode') return row.text
  return `${row.output ? `${formatVarnode(row.output)} = ` : ''}${row.opcode ?? ''}${
    row.inputs.length ? ` ${row.inputs.map(formatVarnode).join(', ')}` : ''
  }`
}

/** Joins only real disassembly rows; an ambiguous address-space match stays unbound. */
export function normalizeIR(
  result: IRResult,
  assembly: readonly Instruction[] = [],
  level: IRLevel = 'instruction'
): IRRow[] {
  const byAddress = new Map<string, Instruction[]>()
  for (const instruction of assembly) {
    const key = addressKey(instruction.address)
    const entries = byAddress.get(key) ?? []
    entries.push(instruction)
    byAddress.set(key, entries)
  }
  function lookup(address: string, space?: string): Instruction | undefined {
    const candidates = byAddress.get(addressKey(address)) ?? []
    const exact = space ? candidates.filter((row) => row.addressSpace === space) : candidates
    if (exact.length === 1) return exact[0]
    if (space && !exact.length && candidates.length === 1 && !candidates[0].addressSpace)
      return candidates[0]
    return undefined
  }
  if ('statements' in result) {
    return result.statements.map((statement) => ({
      id: `${result.language}:${statement.id}`,
      language: result.language,
      address: statement.mapped ? statement.address : undefined,
      mapped: statement.mapped && statement.address !== undefined,
      addressSpace: statement.addressSpace,
      basicBlock: statement.blockAddress || undefined,
      sequence: statement.index,
      kind: statement.kind,
      opcode: statement.opcode,
      type: statement.type,
      details: statement.details,
      inputs:
        (result.language === 'pcode' || result.language === 'high-pcode') &&
        Array.isArray(statement.details?.inputs)
          ? statement.details.inputs.filter(isVarnode)
          : [],
      output: isVarnode(statement.details?.output) ? statement.details.output : undefined,
      text: statement.text,
      assembly:
        statement.mapped && statement.address
          ? lookup(statement.address, statement.addressSpace)
          : undefined,
      raw: statement
    }))
  }
  if (result.language !== 'pcode') {
    return result.instructions.map((instruction, index) => ({
      id: `text:${index}`,
      language: result.language,
      address: instruction.address,
      inputs: [],
      text: instruction.text,
      assembly: lookup(instruction.address)
    }))
  }
  return (level === 'high' ? (result.high ?? []) : (result.pcode ?? [])).map((operation, index) => {
    const row: IRRow = {
      id: `${level}:${index}`,
      language: 'pcode',
      address: operation.address,
      addressSpace: operation.addressSpace,
      basicBlock: operation.basicBlock,
      sequence: operation.sequence,
      opcode: operation.opcode,
      inputs: operation.inputs,
      output: operation.output,
      text: '',
      assembly: lookup(operation.address, operation.addressSpace),
      raw: operation
    }
    row.text = formatIRRow(row)
    return row
  })
}

export function filterIRRows(
  rows: readonly IRRow[],
  query: string,
  current?: { address: string; addressSpace?: string }
): IRRow[] {
  const needle = query.trim().toLowerCase()
  return rows.filter((row) => {
    if (
      current &&
      (!row.address ||
        !sameIRAddress(row.address, current.address) ||
        (current.addressSpace && row.addressSpace && current.addressSpace !== row.addressSpace))
    )
      return false
    return (
      !needle ||
      [
        row.address,
        row.addressSpace,
        row.basicBlock,
        row.sequence,
        row.kind,
        row.type,
        row.opcode,
        JSON.stringify(row.details ?? {}),
        row.text,
        row.assembly?.mnemonic,
        row.assembly?.operands
      ]
        .join(' ')
        .toLowerCase()
        .includes(needle)
    )
  })
}

export type IRScope = 'function' | 'block' | 'instruction'
export function scopeIRRows(
  rows: readonly IRRow[],
  scope: IRScope,
  selection?: { address: string; addressSpace?: string },
  blockAddress?: string
): IRRow[] {
  if (scope === 'function') return [...rows]
  if (scope === 'instruction') return selection ? filterIRRows(rows, '', selection) : []
  if (!blockAddress) return []
  return rows.filter(
    (row) => row.basicBlock !== undefined && sameIRAddress(row.basicBlock, blockAddress)
  )
}

/** Reject pages from stale sessions, revisions, functions, languages or analysis stages. */
export function appendIRPage(
  pages: readonly PagedIRResult[],
  page: PagedIRResult,
  maxPages = 8
): PagedIRResult[] {
  const first = pages[0]
  if (
    first &&
    (first.sessionId !== page.sessionId ||
      first.analysisRevision !== page.analysisRevision ||
      !sameIRAddress(first.functionAddress, page.functionAddress) ||
      first.language !== page.language ||
      first.stage !== page.stage)
  )
    throw new Error('IR cursor context changed; refresh the representation')
  return [...pages, page].slice(-Math.max(1, maxPages))
}
export function mergeIRPages(pages: readonly PagedIRResult[]): PagedIRResult | null {
  const last = pages.at(-1)
  if (!last) return null
  const statements = new Map<string, AngrIRStatement>()
  const blocks = new Map<string, PagedIRResult['blocks'][number]>()
  for (const page of pages) {
    for (const statement of page.statements) statements.set(statement.id, statement)
    for (const block of page.blocks) {
      const key = `${block.addressSpace ?? ''}:${block.address}`
      const previous = blocks.get(key)
      blocks.set(key, {
        ...previous,
        ...block,
        // Worker rawText is page-local, including when a block spans several pages.
        rawText: [previous?.rawText, block.rawText].filter(Boolean).join('\n') || undefined
      })
    }
  }
  return {
    ...last,
    statements: [...statements.values()],
    blocks: [...blocks.values()],
    warnings: [...new Set(pages.flatMap((page) => page.warnings))]
  }
}
