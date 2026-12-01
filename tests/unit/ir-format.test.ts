import test from 'node:test'
import assert from 'node:assert/strict'
import {
  normalizeIR,
  filterIRRows,
  formatVarnode,
  sameIRAddress
} from '../../src/renderer/src/lib/ir-format.ts'
import type { IRResult, PcodeOperation } from '../../src/shared/engines.ts'

const op: PcodeOperation = {
  address: '0xfffffffffffffff0',
  addressSpace: 'ram',
  sequence: 7,
  basicBlock: 'ram:entry',
  opcode: 'INT_ADD',
  inputs: [
    { addressSpace: 'register', offset: '0x10', size: 8, kind: 'register' },
    { addressSpace: 'const', offset: '0x4', size: 8, kind: 'constant' }
  ],
  output: { addressSpace: 'unique', offset: '0x120', size: 8, kind: 'unique' }
}
const result: IRResult = {
  language: 'pcode',
  instructions: [],
  pcode: [op],
  high: [{ ...op, opcode: 'MULTIEQUAL' }]
}

test('preserves actual P-code metadata and varnode widths without inventing SSA or LLVM', () => {
  const [row] = normalizeIR(result)
  assert.equal(row.raw, op)
  assert.equal(row.inputs, op.inputs)
  assert.equal(row.output, op.output)
  assert.equal(row.basicBlock, 'ram:entry')
  assert.equal(row.sequence, 7)
  assert.equal(
    row.text,
    'unique[0x120]:8 (unique) = INT_ADD register[0x10]:8 (register), const[0x4]:8 (constant)'
  )
  assert.equal(formatVarnode(op.inputs[1]), 'const[0x4]:8 (constant)')
  assert.equal(normalizeIR(result, [], 'high')[0].opcode, 'MULTIEQUAL')
})

test('joins assembly by 64-bit address and address space without false precision or aliases', () => {
  const assembly = [
    {
      address: '0xFFFFFFFFFFFFFFF0',
      addressSpace: 'ram',
      bytes: '01',
      mnemonic: 'add',
      operands: 'rax, 4'
    },
    { address: op.address, addressSpace: 'overlay', bytes: '00', mnemonic: 'nop', operands: '' }
  ]
  assert.equal(normalizeIR(result, assembly)[0].assembly, assembly[0])
  assert.equal(sameIRAddress(op.address, '18446744073709551600'), true)
  assert.equal(sameIRAddress(op.address, '0xfffffffffffffff1'), false)
  assert.equal(
    normalizeIR(
      { language: 'esil', instructions: [{ address: op.address, text: '4,rax,+=' }] },
      assembly
    )[0].assembly,
    undefined
  )
})

test('ESIL stays verbatim and assembly is sourced independently', () => {
  const ir: IRResult = {
    language: 'esil',
    instructions: [
      { address: '0x10', text: '4,rax,+=' },
      { address: '0x11', text: '' }
    ]
  }
  const assembly = [{ address: '0x0010', mnemonic: 'add', operands: 'rax, 4', bytes: '01' }]
  const rows = normalizeIR(ir, assembly)
  assert.equal(rows[0].text, '4,rax,+=')
  assert.equal(rows[0].assembly, assembly[0])
  assert.equal(rows[1].assembly, undefined)
  assert.equal(rows[1].text, '')
})

test('high failure never replaces instruction P-code; empty levels remain empty', () => {
  const failed = { ...result, high: undefined, highError: 'Decompiler timed out' }
  assert.equal(normalizeIR(failed).length, 1)
  assert.deepEqual(normalizeIR(failed, [], 'high'), [])
  assert.deepEqual(normalizeIR({ language: 'pcode', instructions: [] }), [])
})

test('search covers assembly and metadata and current instruction respects address space', () => {
  const rows = normalizeIR(result, [
    { address: op.address, mnemonic: 'add', operands: 'rax, 4', bytes: '' }
  ])
  assert.equal(filterIRRows(rows, 'rax').length, 1)
  assert.equal(filterIRRows(rows, 'ram:entry').length, 1)
  assert.equal(filterIRRows(rows, 'const[0x4]').length, 1)
  assert.equal(
    filterIRRows(rows, '', { address: '0xFFFFFFFFFFFFFFF0', addressSpace: 'ram' }).length,
    1
  )
  assert.equal(filterIRRows(rows, '', { address: op.address, addressSpace: 'overlay' }).length, 0)
  assert.equal(filterIRRows(rows, 'missing').length, 0)
})
