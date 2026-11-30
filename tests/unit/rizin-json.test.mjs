import test from 'node:test'
import assert from 'node:assert/strict'
import { parseRizinJson } from '../../src/main/engines/rizinJson.ts'
test('preserve 64-bit JSON integer tokens without precision loss', () => {
  const parsed = parseRizinJson('{"addr":18446744073709551615,"small":12}')
  assert.equal(parsed.addr, '18446744073709551615')
  assert.equal(parsed.small, 12)
})
