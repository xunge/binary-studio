import test from 'node:test'
import assert from 'node:assert/strict'
import {
  assignInstructionsToBlocks,
  createCallGraphIndex,
  extractControlFlowEdges,
  extractDecompileAddressMap,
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

test('extracts real rz-ghidra offset annotations without losing address precision', () => {
  assert.deepEqual(
    extractDecompileAddressMap([
      { start: 1, end: 3, type: 'offset', offset: '18446744073709551600' },
      { start: 4, end: 5, type: 'variable', name: 'x' }
    ]),
    {
      1: '0xfffffffffffffff0',
      2: '0xfffffffffffffff0',
      3: '0xfffffffffffffff0'
    }
  )
})
