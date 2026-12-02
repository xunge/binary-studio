import test from 'node:test'
import assert from 'node:assert/strict'
import {
  matchFunctions,
  comparisonStatistics,
  compareInstructions,
  compareControlFlowGraphs
} from '../../src/shared/comparison.ts'
import type { ComparisonInput } from '../../src/shared/comparison.ts'
import type { BinaryFunction, Instruction } from '../../src/shared/types/index.ts'
// Synthetic fixtures exercise the computation layer; these are not analysis results.
function input(engineId: ComparisonInput['engineId'], base = '0x1000'): ComparisonInput {
  return {
    engineId,
    info: {
      path: '/synthetic',
      name: 'fixture',
      format: 'ELF executable',
      arch: 'x86',
      bits: 64,
      entry: base,
      size: '256',
      engineVersion: 'test',
      decompilerAvailable: false
    },
    provenance: {
      binarySha256: 'a'.repeat(64),
      engineId,
      engineVersion: 'test',
      sessionId: engineId,
      analysisRevision: 1,
      analysisConfigHash: '',
      elapsedMs: 1,
      cacheHit: false,
      completeness: 'complete',
      warnings: [],
      timings: {}
    },
    functions: [],
    segments: [
      {
        name: 'code',
        address: base,
        offset: '0x0',
        size: '256',
        fileSize: '256',
        virtualSize: '512',
        mapping: 'file-backed'
      }
    ]
  }
}
function fn(address: string, size = '8', name = 'name'): BinaryFunction {
  return { name, address, size, bits: 64, type: 'function' }
}
function ins(address: string, bytes: string, mnemonic = 'nop'): Instruction {
  return { address, bytes, mnemonic, operands: '' }
}
test('entry file bytes identify functions across bases and aliases; names never match', () => {
  const a = input('rizin'),
    b = input('ghidra', '0x8000')
  b.info.arch = 'x86_64'
  a.functions = [fn('0x1000'), fn('0x1020')]
  b.functions = [fn('0x8000', '4', 'different'), fn('0x8040')]
  const rows = matchFunctions([a, b])
  assert.equal(rows.filter((r) => r.status === 'Exact Match').length, 1)
  assert.equal(rows.filter((r) => r.status === 'Unmatched').length, 2)
  const stats = comparisonStatistics(rows, ['rizin', 'ghidra'])
  assert.equal(stats.intersection, 1)
  assert.equal(stats.union, 3)
  assert.equal(stats.pairwiseJaccard[0]?.jaccard, 1 / 3)
})
test('rejects differing identities, architecture, slices and relocatable ELF', () => {
  for (const mutate of [
    (b: ComparisonInput) => {
      b.provenance.binarySha256 = 'b'.repeat(64)
    },
    (b: ComparisonInput) => {
      b.info.arch = 'arm'
    },
    (b: ComparisonInput) => {
      b.sliceId = 'other'
    },
    (b: ComparisonInput) => {
      b.binaryType = 'ET_REL'
    }
  ]) {
    const a = input('rizin'),
      b = input('ghidra')
    a.functions = [fn('0x1000')]
    b.functions = [fn('0x1000')]
    mutate(b)
    assert.ok(matchFunctions([a, b]).every((r) => r.status === 'Unsupported'))
  }
})
test('duplicate entries and overlapping mappings are ambiguous, zero fill unmappable', () => {
  const a = input('rizin'),
    b = input('ghidra')
  a.functions = [fn('0x1000'), fn('0x1100')]
  b.functions = [fn('0x1000'), fn('0x1000')]
  const rows = matchFunctions([a, b])
  assert.ok(rows.some((r) => r.status === 'Ambiguous'))
  assert.ok(rows.some((r) => r.status === 'Unmappable'))
  a.segments.push({ ...a.segments[0]!, offset: '0x40' })
  assert.ok(matchFunctions([a, b]).some((r) => r.status === 'Ambiguous'))
})
test('non-contiguous range overlap is partial and never fills holes', () => {
  const a = input('rizin'),
    b = input('ghidra')
  a.functions = [
    {
      ...fn('0x1000'),
      ranges: [
        { start: '0x1000', end: '0x1004', addressSpace: 'ram' },
        { start: '0x1020', end: '0x1024', addressSpace: 'ram' }
      ]
    }
  ]
  b.functions = [fn('0x1020', '4'), fn('0x1010', '4')]
  const rows = matchFunctions([a, b])
  assert.equal(rows.filter((r) => r.status === 'Partial Match').length, 1)
  assert.equal(rows.filter((r) => r.status === 'Unmatched').length, 1)
})
test('instruction alignment separates boundary, missing, bytes and textual differences', () => {
  const a = input('rizin'),
    b = input('ghidra', '0x8000')
  const result = compareInstructions([
    { ...a, instructions: [ins('0x1000', '9090'), ins('0x1002', '90'), ins('0x1004', 'aa')] },
    { ...b, instructions: [ins('0x8000', '90'), ins('0x8001', '90'), ins('0x8002', '91', 'other')] }
  ])
  assert.ok(result.differences.some((d) => d.kind === 'boundary'))
  assert.ok(result.differences.some((d) => d.kind === 'missing'))
  assert.ok(result.differences.some((d) => d.kind === 'bytes'))
  assert.ok(result.differences.some((d) => d.kind === 'text'))
})
test('CFG keeps split blocks, actual edge differences and unresolved targets', () => {
  const a = input('rizin'),
    b = input('ghidra', '0x8000')
  const result = compareControlFlowGraphs([
    {
      ...a,
      graph: {
        blocks: [{ address: '0x1000', size: '8', instructions: [] }],
        edges: [
          { source: '0x1000', target: '0x1000', kind: 'jump' },
          { source: '0x1000', kind: 'indirect' }
        ]
      }
    },
    {
      ...b,
      graph: {
        blocks: [
          { address: '0x8000', size: '4', instructions: [] },
          { address: '0x8004', size: '4', instructions: [] }
        ],
        edges: [{ source: '0x8000', target: '0x8004', kind: 'fallthrough' }]
      }
    }
  ])
  assert.equal(result.blocks[0]?.relation, 'one-to-many')
  assert.ok(result.edges.some((e) => e.status === 'different'))
  assert.equal(result.unresolved.length, 1)
})

test('contradictory architecture aliases and endianness cannot establish identity', () => {
  const a = input('rizin'),
    b = input('ghidra')
  a.functions = [fn('0x1000')]
  b.functions = [fn('0x1000')]
  a.info.arch = 'aarch64'
  a.info.bits = 32
  b.info.arch = 'arm'
  b.info.bits = 32
  assert.ok(matchFunctions([a, b]).every((r) => r.status === 'Unsupported'))
  a.info.arch = 'arm'
  a.info.endian = 'little'
  b.info.endian = 'big'
  assert.ok(matchFunctions([a, b]).every((r) => r.status === 'Unsupported'))
})
test('untrusted ELF type fails closed; unique provenance type admits real executable mapping', () => {
  const a = input('rizin'),
    b = input('ghidra')
  a.functions = [fn('0x1000')]
  b.functions = [fn('0x1000')]
  a.info.format = b.info.format = 'ELF64'
  assert.ok(matchFunctions([a, b]).every((r) => r.status === 'Unsupported'))
  a.binaryType = b.binaryType = 'ET_DYN'
  assert.equal(matchFunctions([a, b])[0]?.status, 'Exact Match')
})
test('partial components do not inflate exact-entry set statistics', () => {
  const a = input('rizin'),
    b = input('ghidra')
  a.functions = [fn('0x1000', '8')]
  b.functions = [fn('0x1004', '4')]
  const stats = comparisonStatistics(matchFunctions([a, b]), ['rizin', 'ghidra'])
  assert.equal(stats.intersection, 0)
  assert.equal(stats.union, 2)
  assert.equal(stats.perEngineUnique.rizin, 1)
})
test('instructions never align by coincident virtual address or zero-fill mappings', () => {
  const a = input('rizin'),
    b = input('ghidra')
  b.segments = [{ ...b.segments[0]!, mapping: 'zero-fill', fileSize: '0' }]
  const result = compareInstructions([
    { ...a, instructions: [ins('0x1000', '90')] },
    { ...b, instructions: [ins('0x1000', '90')] }
  ])
  assert.equal(result.unmappable.length, 1)
  assert.deepEqual(result.rows[0]?.differences, ['missing'])
})

test('trusted provenance file type and normalized architecture slices control identity', () => {
  const a = input('rizin'),
    b = input('ghidra')
  a.functions = [fn('0x1000')]
  b.functions = [fn('0x1000')]
  a.info.format = b.info.format = 'ELF64'
  a.provenance.binaryType = b.provenance.binaryType = 'elf-executable'
  a.provenance.architectureSlice = 'x86:64:little'
  b.provenance.architectureSlice = 'x86_64:64:little'
  assert.equal(matchFunctions([a, b])[0]?.status, 'Exact Match')
  b.provenance.architectureSlice = 'x86:64:big'
  assert.ok(matchFunctions([a, b]).every((r) => r.status === 'Unsupported'))
  b.provenance.architectureSlice = 'x86:64:little'
  b.provenance.binaryType = 'elf-relocatable'
  assert.ok(matchFunctions([a, b]).every((r) => r.status === 'Unsupported'))
})

test('mixed zero-fill segments retain initialized prefixes and exclude unbacked tails', () => {
  const a = input('rizin'),
    b = input('ghidra', '0x8000')
  a.segments[0]!.mapping = 'zero-fill'
  a.segments[0]!.fileSize = '8'
  a.functions = [fn('0x1000', '4'), fn('0x1008', '4')]
  b.functions = [fn('0x8000', '4'), fn('0x8008', '4')]
  const rows = matchFunctions([a, b])
  assert.equal(rows.filter((r) => r.status === 'Exact Match').length, 1)
  assert.equal(rows.filter((r) => r.status === 'Unmappable').length, 1)
  const result = compareInstructions([
    { ...a, instructions: [ins('0x1000', '90'), ins('0x1008', '90')] },
    { ...b, instructions: [ins('0x8000', '90'), ins('0x8008', '90')] }
  ])
  assert.equal(result.unmappable.length, 1)
  assert.deepEqual(result.rows[0]?.differences, [])
})
test('derived architecture slices tolerate absent endian observations without hiding known contradictions', () => {
  const a = input('rizin'),
    b = input('ghidra')
  a.info.arch = 'arm'
  b.info.arch = 'AARCH64'
  b.info.endian = 'little'
  a.functions = [fn('0x1000')]
  b.functions = [fn('0x1000')]
  a.provenance.architectureSlice = 'arm:64:unknown'
  b.provenance.architectureSlice = 'aarch64:64:little'
  assert.equal(matchFunctions([a, b])[0]?.status, 'Exact Match')
  delete a.provenance.architectureSlice
  assert.equal(matchFunctions([a, b])[0]?.status, 'Exact Match')
  a.provenance.architectureSlice = 'arm:64:big'
  assert.ok(matchFunctions([a, b]).every((r) => r.status === 'Unsupported'))
  a.provenance.architectureSlice = 'arm:32:unknown'
  assert.ok(matchFunctions([a, b]).every((r) => r.status === 'Unsupported'))
})

test('explicit byte addresses preserve Thumb entry identity while incompatible modes remain unsupported', () => {
  const a = input('rizin'),
    b = input('angr', '0x8000')
  a.functions = [{ ...fn('0x1001'), byteAddress: '0x1000', instructionMode: 'thumb' }]
  b.functions = [{ ...fn('0x8001'), byteAddress: '0x8000', instructionMode: 'thumb' }]
  const matched = matchFunctions([a, b])[0]!
  assert.equal(matched.fileOffset, '0x0')
  assert.equal(matched.status, 'Exact Match')
  assert.equal(matched.candidates.angr?.[0].function.address, '0x8001')
  b.functions[0]!.instructionMode = 'arm'
  assert.equal(matchFunctions([a, b])[0]?.status, 'Unsupported')
})
