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

test('CSV preserves session, revision, configuration and partial field provenance', () => {
  const row = comparisonCsvRow({
    engine: 'angr',
    session_id: 'session-real',
    analysis_revision: 42,
    configuration_hash: 'config-real',
    field_status: { ir: 'partial' },
    completeness: 'partial',
    ir_stage: 'clinic-cc-graph'
  })
  assert.ok(row.includes('"session-real"'))
  assert.ok(row.includes('"42"'))
  assert.ok(row.includes('"config-real"'))
  assert.ok(row.includes('"{""ir"":""partial""}"'))
  assert.ok(row.includes('"clinic-cc-graph"'))
})
