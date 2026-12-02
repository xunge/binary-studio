import test from 'node:test'
import assert from 'node:assert/strict'
import {
  JsonLineDecoder,
  parseAngrEnvelope,
  addressSchema
} from '../../src/main/engines/angr/AngrProtocol.ts'

test('angr JSONL decodes split UTF-8 and multiple frames without guessing boundaries', () => {
  const decoder = new JsonLineDecoder(1024)
  const bytes = Buffer.from('{"text":"🚀"}\n{"ok":true}\n')
  assert.deepEqual(decoder.push(bytes.subarray(0, 12)), [])
  assert.deepEqual(decoder.push(bytes.subarray(12)), ['{"text":"🚀"}', '{"ok":true}'])
})
test('angr JSONL bounds incomplete and complete frames and rejects invalid encoding', () => {
  assert.throws(() => new JsonLineDecoder(4).push(Buffer.from('12345')), /limit/)
  assert.throws(() => new JsonLineDecoder(4).push(Buffer.from('12345\n')), /limit/)
  assert.throws(() => new JsonLineDecoder(40).push(Buffer.from([0xff, 10])), /encoding/)
})
test('angr envelope rejects pollution, version, status and identity mismatches', () => {
  const expected = { requestId: 'r', sessionId: 's' }
  const packet = {
    schemaVersion: 1,
    ...expected,
    status: 'success',
    data: {},
    warnings: [],
    error: null
  }
  assert.deepEqual(parseAngrEnvelope(JSON.stringify(packet), expected).data, {})
  for (const change of [
    { schemaVersion: 2 },
    { requestId: 'x' },
    { sessionId: 'x' },
    { status: 'maybe' }
  ])
    assert.throws(() => parseAngrEnvelope(JSON.stringify({ ...packet, ...change }), expected))
  assert.throws(() => parseAngrEnvelope('warning {"x":1}', expected))
  assert.equal(addressSchema.parse('0xffffffffffffffff'), '0xffffffffffffffff')
  assert.throws(() => addressSchema.parse(9007199254740992))
})
