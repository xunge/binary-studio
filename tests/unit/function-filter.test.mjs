import test from 'node:test'
import assert from 'node:assert/strict'
import { filterFunctions } from '../../src/renderer/src/lib/function-filter.ts'

test('function search matches names and addresses without changing the source list', () => {
  const functions = [
    { name: 'entry_point', address: '0x1000' },
    { name: 'parseHeader', address: '0x2a00' },
    { name: 'render', address: '0x3f00' }
  ]

  assert.deepEqual(filterFunctions(functions, 'PARSE'), [functions[1]])
  assert.deepEqual(filterFunctions(functions, '0X3F'), [functions[2]])
  assert.deepEqual(filterFunctions(functions, ''), functions)
  assert.equal(functions.length, 3)
})
