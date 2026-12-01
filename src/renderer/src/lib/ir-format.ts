import type { IRResult, PcodeOperation, PcodeVarnode } from '../../../shared/engines'
import type { Instruction } from '../../../shared/types'

export type IRLevel = 'instruction' | 'high'
export interface IRRow {
  id: string
  language: IRResult['language']
  address: string
  addressSpace?: string
  basicBlock?: string
  sequence?: number
  opcode?: string
  inputs: readonly PcodeVarnode[]
  output?: PcodeVarnode
  text: string
  assembly?: Instruction
  /** Original operation, including all engine-provided metadata. */
  raw?: PcodeOperation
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
      (!sameIRAddress(row.address, current.address) ||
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
