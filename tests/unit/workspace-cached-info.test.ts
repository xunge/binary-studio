import test from 'node:test'
import assert from 'node:assert/strict'
import { cachedBinaryInfo } from '../../src/shared/binary-info.ts'
test('cached binary metadata requires real entry and preserves lossless address and engine space', () => {
  const value = {
    path: '/input',
    name: '日本語🙂',
    format: 'ELF',
    arch: 'arm',
    bits: 64,
    entry: '0xfffffffffffffff0',
    base: '0x100000000',
    size: '18446744073709551615',
    engineVersion: 'actual',
    decompilerAvailable: true,
    addressSpace: 'arm:virtual',
    languageId: 'AARCH64:LE:64:v8A'
  }
  assert.deepEqual(cachedBinaryInfo(value), value)
  assert.equal(cachedBinaryInfo({ ...value, entry: undefined }), undefined)
  assert.equal(cachedBinaryInfo({ ...value, entry: Number.MAX_SAFE_INTEGER + 1 }), undefined)
  assert.equal(cachedBinaryInfo({ entry: '0x1' }), undefined)
})
