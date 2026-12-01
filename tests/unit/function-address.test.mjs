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

test('uses real non-contiguous function ranges without claiming holes', async () => {
  const { findContainingFunctions } = await import('../../src/renderer/src/lib/function-address.ts')
  const fn = {
    name: 'split',
    address: '0x1000',
    size: '16',
    bits: 64,
    type: 'function',
    addressSpace: 'ram',
    ranges: [
      { start: '0x1000', end: '0x1008', addressSpace: 'ram' },
      { start: '0x2000', end: '0x2008', addressSpace: 'ram' }
    ]
  }
  assert.equal(findContainingFunctions([fn], '0x2004', 'ram')[0], fn)
  assert.equal(findContainingFunctions([fn], '0x100c', 'ram').length, 0)
})
test('preserves overlapping function candidates and separates spaces', async () => {
  const { findContainingFunctions } = await import('../../src/renderer/src/lib/function-address.ts')
  const fn = {
    name: 'a',
    address: '0x1000',
    size: '8',
    bits: 64,
    type: 'function',
    addressSpace: 'ram',
    ranges: [{ start: '0x1000', end: '0x1008', addressSpace: 'ram' }]
  }
  assert.equal(findContainingFunctions([fn, { ...fn, name: 'b' }], '0x1004', 'ram').length, 2)
  assert.equal(findContainingFunctions([fn], '0x1004', 'EXTERNAL').length, 0)
})
