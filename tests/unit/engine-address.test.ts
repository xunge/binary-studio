import test from 'node:test'
import assert from 'node:assert/strict'
import { normalizeEngineAddress, restoreFileAddress } from '../../src/shared/engine-address.ts'
import type { BinarySegment } from '../../src/shared/types/index.ts'
const segment: BinarySegment = {
  name: 'code',
  address: '0xffff000000001000',
  offset: '0x100',
  size: '16',
  fileSize: '16',
  virtualSize: '32',
  mapping: 'file-backed'
}
test('normalizes exact 64-bit addresses by file bytes across different image bases', () => {
  const normalized = normalizeEngineAddress('0xffff000000001008', [segment], undefined, 'ram')
  assert.deepEqual(normalized, [{ kind: 'file-offset', address: '0x108', addressSpace: 'ram' }])
  assert.deepEqual(restoreFileAddress(normalized[0]!, [{ ...segment, address: '0x4000' }]), [
    '0x4008'
  ])
})
test('zero fill and unmapped spaces do not acquire invented file offsets', () => {
  assert.equal(normalizeEngineAddress('0xffff000000001010', [segment])[0]?.kind, 'virtual')
  const rva = normalizeEngineAddress('0x4010', [], '0x4000', 'code')[0]!
  assert.deepEqual(rva, { kind: 'rva', address: '0x10', addressSpace: 'code' })
  assert.deepEqual(restoreFileAddress(rva, [segment]), [])
  assert.throws(() => normalizeEngineAddress('0x10000000000000000', []), /64-bit/)
})
test('retains multiple mapping candidates instead of guessing matches', () => {
  assert.equal(
    normalizeEngineAddress('0xffff000000001008', [segment, { ...segment, offset: '0x200' }]).length,
    2
  )
})
