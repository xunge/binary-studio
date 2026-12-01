import test from 'node:test'
import assert from 'node:assert/strict'
import { jsonLine, comparisonCsvRow, csvCell } from '../../src/shared/comparison-export.ts'
test('JSONL preserves failed and not-fetched data with lossless addresses', () => {
  const row = {
    status: 'failed',
    function_address: '0xfffffffffffffff0',
    assembly: null,
    error: 'real timeout',
    field_status: { assembly: 'not-fetched' }
  }
  assert.deepEqual(JSON.parse(jsonLine(row)), row)
  assert.equal(jsonLine(row).split('\n').length, 2)
})
test('CSV quotes embedded delimiters and represents unmeasured values as Unknown', () => {
  const row = comparisonCsvRow({ function_name: 'a,"b', status: 'failed' })
  assert.ok(row.includes('"a,""b"'))
  assert.ok(row.includes('"Unknown"'))
  assert.ok(csvCell(' \t=2+2').startsWith('"\''))
})
