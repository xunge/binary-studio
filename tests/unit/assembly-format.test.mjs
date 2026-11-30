import test from 'node:test'
import assert from 'node:assert/strict'
import {
  formatInstructionLine,
  formatInstructionParts,
  parseAssemblyText
} from '../../src/shared/assembly.ts'

test('separate mnemonic from operands without altering operand syntax', () => {
  const examples = [
    ['push rbp', 'push', 'rbp'],
    ['mov rbp, rsp', 'mov', 'rbp, rsp'],
    ['ret', 'ret', ''],
    ['rep movsb', 'rep movsb', ''],
    ['lock add dword [rax], 1', 'lock add', 'dword [rax], 1'],
    ['b.eq 0x100003f00', 'b.eq', '0x100003f00'],
    ['stp x29, x30, [sp, #-0x10]!', 'stp', 'x29, x30, [sp, #-0x10]!']
  ]
  for (const [source, mnemonic, operands] of examples)
    assert.deepEqual(parseAssemblyText(source), { mnemonic, operands })
})

test('formats copied instruction text with one mnemonic separator', () => {
  assert.equal(formatInstructionLine('bl', '0x100003f00'), 'bl 0x100003f00')
  assert.equal(formatInstructionLine('ret', ''), 'ret')
  assert.deepEqual(formatInstructionParts('lock add', 'dword [rax], 1'), {
    mnemonic: 'lock add',
    operands: 'dword [rax], 1'
  })
})
