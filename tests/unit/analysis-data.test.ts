import test from 'node:test'
import assert from 'node:assert/strict'
import {
  assignInstructionsToBlocks,
  createVirtualAddressMapper,
  createCallGraphIndex,
  extractControlFlowEdges,
  buildDecompileSourceIndex,
  loadCallGraphIndex,
  mapVirtualAddress
} from '../../src/shared/analysis-data.ts'

test('assigns sorted instructions to block ranges with 64-bit addresses', () => {
  const blocks = assignInstructionsToBlocks(
    [
      { address: '0x100000000', size: '4' },
      { address: '0x100000010', size: '4' }
    ],
    [
      { address: '0x100000011', mnemonic: 'ret', bytes: '', operands: '' },
      { address: '0x100000001', mnemonic: 'mov', bytes: '', operands: '' },
      { address: '0x100000008', mnemonic: 'nop', bytes: '', operands: '' }
    ]
  )
  assert.deepEqual(
    blocks.map((block) => block.instructions.map((item) => item.mnemonic)),
    [['mov'], ['ret']]
  )
})

test('indexes call graph adjacency and reverse adjacency once', () => {
  const index = createCallGraphIndex([
    { id: 1, offset: '4294967296', title: 'main', out_nodes: [2, 3] },
    { id: 2, offset: '4294967400', title: 'work', out_nodes: [3] },
    { id: 3, offset: '4294967500', title: 'leaf', out_nodes: [] }
  ])
  assert.equal(index.nodes.get(1)?.address, '0x100000000')
  assert.deepEqual([...index.outgoing.get(1)], [2, 3])
  assert.deepEqual([...index.incoming.get(3)], [1, 2])
})

test('caches the global call graph load for repeated function lookups', async () => {
  const cache = {}
  let calls = 0
  const loader = async (): Promise<{ graph: number }> => ({ graph: ++calls })
  const [first, second] = await Promise.all([
    loadCallGraphIndex(cache, loader),
    loadCallGraphIndex(cache, loader)
  ])
  assert.equal(calls, 1)
  assert.equal(first, second)
})

test('maps virtual addresses to file, zero-fill, and unmapped ranges', () => {
  const ranges = [{ vaddr: '0x1000', vsize: '0x20', paddr: '0x40', size: '0x10' }]
  assert.deepEqual(mapVirtualAddress(0x100fn, ranges), { kind: 'file', offset: 0x4fn })
  assert.deepEqual(mapVirtualAddress(0x1010n, ranges), { kind: 'zero-fill' })
  assert.deepEqual(mapVirtualAddress(0x1020n, ranges), { kind: 'unmapped' })
})

test('indexes virtual ranges for repeated Hex byte mapping', () => {
  const mapper = createVirtualAddressMapper([
    { vaddr: '0x2000', vsize: '0x20', paddr: '0x80', size: '0x10' },
    { vaddr: '0x1000', vsize: '0x20', paddr: '0x40', size: '0x10' }
  ])
  assert.deepEqual(mapper(0x100fn), { kind: 'file', offset: 0x4fn })
  assert.deepEqual(mapper(0x1010n), { kind: 'zero-fill' })
  assert.deepEqual(mapper(0x3000n), { kind: 'unmapped' })
})

test('preserves switch, multi-branch, indirect, and unknown control-flow edges', () => {
  assert.deepEqual(
    extractControlFlowEdges({
      jump: 4096,
      fail: 4112,
      switch_op: { cases: [{ jump: 4128 }, { jump: 4144 }, { jump: 4128 }] },
      edges: [{ type: 'unknown' }]
    }),
    [
      { target: '0x1000', kind: 'jump' },
      { target: '0x1010', kind: 'fail' },
      { target: '0x1020', kind: 'switch' },
      { target: '0x1030', kind: 'switch' },
      { kind: 'unknown' }
    ]
  )
  assert.deepEqual(extractControlFlowEdges({ indirect: true }), [{ kind: 'indirect' }])
})

test('maps rz-ghidra UTF-8 byte annotations to Monaco UTF-16 positions', () => {
  const code = 'void café() {\n  call("🚀");\n}\n'
  const index = buildDecompileSourceIndex(code, [
    { start: 17, end: 21, type: 'function_name', name: 'target', offset: '0x100000000' },
    {
      start: 23,
      end: 27,
      type: 'syntax_highlight',
      syntaxHighlight: 'constant_variable',
      offset: '0x100000000'
    }
  ])
  assert.deepEqual(
    index.ranges.map((range) => [range.startOffset, range.endOffset]),
    [
      [16, 20],
      [22, 24]
    ]
  )
  assert.deepEqual(
    index.ranges.map((range) => [
      range.startLine,
      range.startColumn,
      range.endLine,
      range.endColumn
    ]),
    [
      [2, 3, 2, 7],
      [2, 9, 2, 11]
    ]
  )
  assert.equal(index.rangesForAddress('0x100000000').length, 2)
  assert.equal(index.annotationsAtOffset(20).length, 0, 'range end is exclusive')
  assert.equal(index.annotationsAtOffset(22)[0]?.annotation.type, 'syntax_highlight')
})

test('does not invent address mappings for annotations without real offsets', () => {
  const index = buildDecompileSourceIndex('x(); y();', [
    { start: 0, end: 1, type: 'function_name', name: 'x' },
    { start: 5, end: 6, type: 'function_name', name: 'y' }
  ])
  assert.equal(index.ranges.length, 2)
  assert.deepEqual([...index.byAddress.keys()], [])
  assert.equal(index.rangesForAddress('0x10').length, 0)
})

test('rejects UTF-8 annotation offsets that split a code point or exceed source', () => {
  const index = buildDecompileSourceIndex('é🚀', [
    { start: 1, end: 2, type: 'offset', offset: '0x1' },
    { start: 2, end: 6, type: 'offset', offset: '0x2' },
    { start: 6, end: 20, type: 'offset', offset: '0x3' }
  ])
  assert.equal(index.ranges.length, 1)
  assert.deepEqual(
    index.ranges[0] && [index.ranges[0].startOffset, index.ranges[0].endOffset],
    [1, 3]
  )
})
