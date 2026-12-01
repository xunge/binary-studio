import test from 'node:test'
import assert from 'node:assert/strict'
import { Radare2Engine } from '../../src/main/engines/radare2/Radare2Engine.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import type { JsonValue } from '../../src/shared/types/index.ts'
class Adapter extends Radare2Engine {
  normalize(value: JsonValue, command: string): JsonValue {
    return this.normalizeEngineJson(value, command)
  }
  plugin(output: string): boolean {
    return this.hasDecompilerCommand(output)
  }
}
class RizinProbe extends RizinEngine {
  normalize(value: JsonValue, command: string): JsonValue {
    return this.normalizeEngineJson(value, command)
  }
}
test('radare2 addr aliases retain 64-bit strings for functions and instructions', () => {
  const adapter = new Adapter()
  assert.deepEqual(adapter.normalize([{ addr: '18446744073709551600', name: 'f' }], 'aflj'), [
    { addr: '18446744073709551600', offset: '18446744073709551600', name: 'f' }
  ])
  assert.deepEqual(adapter.normalize([{ addr: '0x100000000', opcode: 'ret' }], 'pdj 1'), [
    { addr: '0x100000000', offset: '0x100000000', opcode: 'ret' }
  ])
})
test('radare2 detection accepts colon-formatted plugin help without pdc fallback', () => {
  assert.equal(new Adapter().plugin('pd:gj  Dump the current decompiled function as JSON'), true)
  assert.equal(new Adapter().plugin('pdc pseudo decompiler'), false)
})
test('incoming reference target uses the actual query address when omitted', () => {
  assert.deepEqual(
    new Adapter().normalize([{ from: '0xfffffffffffffff0', type: 'CALL' }], 'axtj @ 0x100000000'),
    [{ from: '0xfffffffffffffff0', to: '0x100000000', type: 'CALL' }]
  )
})
test('radare2 schema normalization leaves the Rizin data contract untouched', () => {
  const response = { ops: [{ offset: '0x100000000', comment: 'plain comment' }] }
  assert.equal(new RizinProbe().normalize(response, 'pdfj'), response)
  assert.deepEqual(
    new Adapter().normalize({ ops: [{ addr: '0x100000000', comment: 'Y2Fmw6k=' }] }, 'pdfj'),
    { ops: [{ addr: '0x100000000', offset: '0x100000000', comment: 'café' }] }
  )
})
