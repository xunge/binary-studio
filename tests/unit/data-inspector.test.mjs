import test from 'node:test'
import assert from 'node:assert/strict'
import { inspectData } from '../../src/renderer/src/lib/data-inspector.ts'

test('decodes integer widths with endian selection and lossless 64-bit values', () => {
  assert.equal(inspectData([0x34, 0x12], 'uint16', true), '4660')
  assert.equal(inspectData([0x12, 0x34], 'uint16', false), '4660')
  assert.equal(inspectData([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 'int64', true), '-1')
  assert.equal(
    inspectData([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 'uint64', false),
    '18446744073709551615'
  )
})

test('decodes floats and text with clear short-buffer behavior', () => {
  const float = new Uint8Array(4)
  new DataView(float.buffer).setFloat32(0, 1.5, true)
  assert.equal(inspectData([...float], 'float32', true), '1.5')
  assert.equal(inspectData([0x41, 0xff, 0x42], 'ascii', true), 'A·B')
  assert.equal(inspectData([0xe2, 0x98, 0x83], 'utf8', true), '☃')
  assert.equal(inspectData([1], 'uint32', true), 'Need 4 bytes')
})
