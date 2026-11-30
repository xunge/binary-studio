import test from 'node:test'
import assert from 'node:assert/strict'
import { findContainingFunction } from '../../src/renderer/src/lib/function-address.ts'

test('resolves interior addresses without losing 64-bit precision', () => {
  const functions = [
    { name: 'wide', address: '0x1000000000000000', size: '64' },
    { name: 'next', address: '0x1000000000000100', size: '32' }
  ]
  assert.equal(findContainingFunction(functions, '0x1000000000000010'), functions[0])
  assert.equal(findContainingFunction(functions, '0x1000000000000100'), functions[1])
  assert.equal(findContainingFunction(functions, '0x1000000000000200'), undefined)
})
