import test from 'node:test'
import assert from 'node:assert/strict'
import { NulFrameDecoder } from '../../src/main/engines/NulFrameDecoder.ts'

test('discard startup NUL handshake frame', () => {
  const decoder = new NulFrameDecoder()
  assert.deepEqual(decoder.push(Buffer.from('\0{"ok":true}\0')), ['{"ok":true}'])
})
test('reassemble a frame split across chunks', () => {
  const decoder = new NulFrameDecoder()
  decoder.push(Buffer.from('\0'))
  assert.deepEqual(decoder.push(Buffer.from('{"value":')), [])
  assert.deepEqual(decoder.push(Buffer.from('42}\0')), ['{"value":42}'])
})
test('emit multiple and empty frames from one chunk', () => {
  const decoder = new NulFrameDecoder()
  assert.deepEqual(decoder.push(Buffer.from('\0{}\0\0[]\0')), ['{}', '', '[]'])
})

test('reject oversized incomplete output frames', () => {
  const decoder = new NulFrameDecoder(4)
  decoder.push(Buffer.from([0]))
  assert.throws(() => decoder.push(Buffer.from('12345')), /exceeds 4 bytes/)
})
