import test from 'node:test'
import assert from 'node:assert/strict'
import { validateAnalysisRequest } from '../../src/main/ipc/validation.ts'

test('IPC rejects malformed session IDs, addresses, paths, and byte ranges', () => {
  assert.throws(() => validateAnalysisRequest('getFunctions', ['bad']), /session ID/)
  assert.throws(
    () =>
      validateAnalysisRequest('getDisassembly', ['123e4567-e89b-12d3-a456-426614174000', 'main']),
    /address/
  )
  assert.throws(
    () =>
      validateAnalysisRequest('getFunctionCallGraph', [
        '123e4567-e89b-12d3-a456-426614174000',
        'main'
      ]),
    /address/
  )
  assert.throws(() => validateAnalysisRequest('openBinary', [42]), /file path/)
  assert.throws(
    () =>
      validateAnalysisRequest('analyzeBinary', ['123e4567-e89b-12d3-a456-426614174000', 'unsafe']),
    /analysis mode/
  )
  assert.throws(
    () =>
      validateAnalysisRequest('getHexBytes', [
        '123e4567-e89b-12d3-a456-426614174000',
        '0x10',
        5000
      ]),
    /byte length/
  )
  assert.doesNotThrow(() =>
    validateAnalysisRequest('getFunctions', ['123e4567-e89b-12d3-a456-426614174000'])
  )
})
