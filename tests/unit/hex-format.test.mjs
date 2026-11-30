import test from 'node:test'
import assert from 'node:assert/strict'
import { formatHexRows } from '../../src/renderer/src/lib/hex.ts'
test('formats rows and printable ASCII without losing 64-bit addresses', () => {
  const rows = formatHexRows([0x41, 0, 0x7e, 0xff, 0x42], 0x100000000n, 4)
  assert.deepEqual(rows[0], {
    address: '0x100000000',
    hex: ['41', '00', '7e', 'ff'],
    ascii: 'A.~.',
    offset: 0
  })
  assert.equal(rows[1].address, '0x100000004')
  assert.equal(rows[1].ascii, 'B')
})
