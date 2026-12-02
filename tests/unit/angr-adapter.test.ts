import test from 'node:test'
import assert from 'node:assert/strict'
import {
  functionSchema,
  binaryInfoSchema,
  blockSchema,
  irPageSchema,
  instructionSchema,
  segmentSchema,
  decompileSchema
} from '../../src/main/engines/angr/AngrAdapter.ts'

test('angr adapter preserves 64-bit addresses, noncontiguous ranges and instruction mode', () => {
  const fn = functionSchema.parse({
    name: 'f',
    address: '0xfffffffffffff001',
    size: '8',
    bits: 64,
    type: 'function',
    external: false,
    instructionMode: 'thumb',
    ranges: [
      { start: '0xfffffffffffff000', end: '0xfffffffffffff004', addressSpace: 'ram' },
      { start: '0xfffffffffffff010', end: '0xfffffffffffff014', addressSpace: 'ram' }
    ]
  })
  assert.equal(fn.address, '0xfffffffffffff001')
  assert.equal(fn.instructionMode, 'thumb')
  assert.equal(fn.ranges?.length, 2)
  assert.throws(() => functionSchema.parse({ ...fn, address: 18446744073709551600 }))
})
test('angr adapter rejects malformed instruction and memory mappings', () => {
  assert.throws(() =>
    instructionSchema.parse({
      address: '0x10',
      bytes: '90',
      mnemonic: 'nop',
      operands: '',
      size: -1
    })
  )
  assert.throws(() =>
    segmentSchema.parse({
      name: 'extern',
      address: '0x1000',
      offset: '0x0',
      size: '16',
      fileSize: '16',
      virtualSize: '16',
      mapping: 'synthetic'
    })
  )
})
test('angr structured IR retains unmapped statements and representation-specific details', () => {
  const page = {
    language: 'ail',
    instructions: [],
    sessionId: 's',
    analysisRevision: 2,
    functionAddress: '0x1000',
    stage: 'clinic-cc-graph',
    statements: [
      {
        id: 'one',
        index: 0,
        kind: 'Assignment',
        text: 'v1 = 2',
        blockAddress: '0x1000',
        mapped: false,
        details: { destination: { kind: 'VirtualVariable' } }
      }
    ],
    blocks: [{ address: '0x1000', rawText: 'AIL' }],
    warnings: []
  }
  assert.deepEqual(irPageSchema.parse(page).statements[0]?.details, page.statements[0].details)
  assert.equal(irPageSchema.parse(page).statements[0]?.address, undefined)
  assert.throws(() => irPageSchema.parse({ ...page, analysisRevision: '2' }))
  assert.throws(() => irPageSchema.parse({ ...page, language: 'llvm' }))
})
test('angr decompile validates real text and UTF-16 annotation data', () => {
  const data = {
    code: 'é🚀 f();',
    annotations: [
      { start: 4, end: 5, type: 'offset', offset: '0x1000', coordinateEncoding: 'utf16' }
    ],
    addressMap: {}
  }
  assert.equal(decompileSchema.parse(data).code.slice(4, 5), 'f')
  assert.throws(() => decompileSchema.parse({ ...data, code: '' }))
  assert.throws(() =>
    decompileSchema.parse({ ...data, annotations: [{ ...data.annotations[0], offset: 4096 }] })
  )
})

test('angr adapter validates optional byte identities and CLE bases', () => {
  const fn = {
    name: 'thumb',
    address: '0x1001',
    byteAddress: '0x1000',
    instructionMode: 'thumb',
    size: '4',
    bits: 32,
    type: 'recovered'
  }
  assert.equal(functionSchema.parse(fn).byteAddress, '0x1000')
  assert.throws(() => functionSchema.parse({ ...fn, byteAddress: 4096 }))
  assert.throws(() => functionSchema.parse({ ...fn, instructionMode: 'x'.repeat(65) }))
  assert.throws(() =>
    instructionSchema.parse({
      address: '0x1001',
      byteAddress: 'not-an-address',
      bytes: '00',
      mnemonic: 'nop',
      operands: ''
    })
  )
  assert.throws(() =>
    blockSchema.parse({
      address: '0x1001',
      byteAddress: '0x1000',
      instructionMode: 42,
      size: '4',
      instructions: []
    })
  )
  const info = {
    path: '/tmp/a',
    name: 'a',
    format: 'ELF',
    arch: 'ARM',
    bits: 32,
    entry: '0x1001',
    size: '4',
    engineVersion: '10.0.7',
    decompilerAvailable: true,
    engineId: 'angr',
    linkedBase: '0x0',
    mappedBase: '0x400000'
  }
  assert.equal(binaryInfoSchema.parse(info).mappedBase, '0x400000')
  assert.throws(() => binaryInfoSchema.parse({ ...info, linkedBase: 0 }))
})
