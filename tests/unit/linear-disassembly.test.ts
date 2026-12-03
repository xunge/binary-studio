import test from 'node:test'
import assert from 'node:assert/strict'
import { LinearDisassemblyService } from '../../src/main/analysis/LinearDisassemblyService.ts'
import { validateLinearRequest } from '../../src/shared/linear.ts'
import type { BinaryAnalysisEngine } from '../../src/main/engines/core/BinaryAnalysisEngine.ts'

function fixture(
  engineId = 'rizin',
  permissions = 'r-x'
): { engine: BinaryAnalysisEngine; calls: string[] } {
  const calls: string[] = []
  const engine = {
    engineId,
    getCapabilities: async () => ({ linearDisassembly: true }),
    getSegments: async () => [{ address: '0x100', virtualSize: '32', permissions }],
    getFunctions: async () => [{ address: '0x100', size: '2', name: 'entry' }],
    getStrings: async () => [{ address: '0x104', size: 4, string: 'hey' }],
    getBinaryInfo: async () => ({ arch: 'x86', bits: 64 }),
    getHexData: async (_: string, address: string, length: number) =>
      Array.from({ length }, (_, i) => ({
        address: `0x${(BigInt(address) + BigInt(i)).toString(16)}`,
        kind: i === 15 ? 'zero-fill' : 'file',
        value: 0x90
      })),
    getLinearDisassembly: async (_: string, address: string) => {
      calls.push(address)
      return [{ address, bytes: '9090', mnemonic: 'nop', operands: '', size: 2 }]
    }
  } as unknown as BinaryAnalysisEngine
  return { engine, calls }
}
test('linear validates addresses, bounded ranges and opaque request identifiers', () => {
  assert.throws(() => validateLinearRequest('main', {}), /address/)
  assert.throws(() => validateLinearRequest('0x1', { byteLength: 4097 }), /length/)
  assert.throws(() => validateLinearRequest('0x1', { direction: 'sideways' }), /direction/)
  assert.throws(() => validateLinearRequest('0x1', { requestId: ';bad' }), /request/)
})
test('linear page preserves real code, strings, boundaries and mapping kinds', async () => {
  const { engine } = fixture()
  const page = await new LinearDisassemblyService().getPage(engine, 'id', '0x100', {
    byteLength: 16
  })
  assert.equal(page.end, '0x110')
  assert.equal(page.rows[0].kind, 'decoded-code')
  assert.equal(page.rows[0].functionStart, 'entry')
  assert.ok(page.rows.some((row) => row.kind === 'string' && row.text === 'hey'))
  assert.equal(page.rows.at(-1)?.kind, 'zero-fill')
  assert.ok(
    page.rows.every(
      (row) => BigInt(row.address) >= 0x100n && BigInt(row.address) + BigInt(row.size) <= 0x110n
    )
  )
})
test('non executable regions never invoke arbitrary decoding', async () => {
  const { engine, calls } = fixture('rizin', 'rw-')
  const page = await new LinearDisassemblyService().getPage(engine, 'id', '0x100', {
    byteLength: 16
  })
  assert.equal(calls.length, 0)
  assert.equal(page.rows[0].kind, 'data')
})
test('defined-only engines and unsafe backward decoding are explicit', async () => {
  const { engine } = fixture('ghidra')
  const page = await new LinearDisassemblyService().getPage(engine, 'id', '0x100', {
    byteLength: 4
  })
  assert.equal(page.capability, 'defined-only')
  assert.equal(page.rows[0].kind, 'defined-code')
  const other = fixture().engine
  const back = await new LinearDisassemblyService().getPage(other, 'id', '0x110', {
    direction: 'backward',
    byteLength: 8
  })
  assert.equal(back.uncertainBoundary, true)
})
test('abort stops subsequent work and 64 bit addresses do not overflow', async () => {
  const { engine, calls } = fixture()
  const control = new AbortController()
  control.abort()
  await assert.rejects(
    new LinearDisassemblyService().getPage(engine, 'id', '0x100', {}, control.signal),
    /cancel/i
  )
  assert.equal(calls.length, 0)
  const page = await new LinearDisassemblyService().getPage(engine, 'id', '0xffffffffffffffff', {
    byteLength: 16
  })
  assert.equal(page.rows.length, 1)
  assert.equal(page.rows[0].kind, 'unmapped')
})

test('x86 code beyond a gap remains uncertain even when the page starts at a function', async () => {
  const { engine } = fixture()
  engine.getStrings = async () => []
  engine.getLinearDisassembly = async (_id, address) => [
    {
      address: `0x${(BigInt(address) + 2n).toString(16)}`,
      bytes: '90',
      mnemonic: 'nop',
      operands: ''
    }
  ]
  const page = await new LinearDisassemblyService().getPage(engine, 'gap', '0x100', {
    byteLength: 8
  })
  assert.ok(page.rows.filter((row) => row.kind === 'decoded-code').every((row) => row.uncertain))
  assert.equal(page.uncertainBoundary, true)
})

test('known continuous boundaries support safe replay and revisions isolate observations', async () => {
  const { engine } = fixture()
  engine.getStrings = async () => []
  const service = new LinearDisassemblyService()
  await service.getPage(engine, 'same', '0x100', { byteLength: 8 }, undefined, 1)
  const next = await service.getPage(engine, 'same', '0x108', { byteLength: 4 }, undefined, 1)
  assert.equal(next.rows[0].uncertain, false)
  const changed = await service.getPage(engine, 'same', '0x108', { byteLength: 4 }, undefined, 2)
  assert.equal(changed.rows[0].uncertain, true)
})
test('unsupported linear capability still returns real mapped bytes', async () => {
  const { engine, calls } = fixture()
  engine.getCapabilities = async () =>
    ({ linearDisassembly: false }) as Awaited<ReturnType<BinaryAnalysisEngine['getCapabilities']>>
  const page = await new LinearDisassemblyService().getPage(engine, 'unsupported', '0x100', {
    byteLength: 4
  })
  assert.equal(page.capability, 'unsupported')
  assert.ok(page.rows.every((row) => row.kind === 'undefined'))
  assert.equal(calls.length, 0)
  assert.ok(page.warnings.length)
})
test('cancellation after native instruction query suppresses subsequent batches', async () => {
  const { engine, calls } = fixture()
  const controller = new AbortController()
  const native = engine.getLinearDisassembly.bind(engine)
  engine.getLinearDisassembly = async (...args) => {
    const rows = await native(...args)
    controller.abort()
    return rows
  }
  await assert.rejects(
    new LinearDisassemblyService().getPage(
      engine,
      'cancel',
      '0x100',
      { byteLength: 16 },
      controller.signal
    ),
    /cancel/
  )
  assert.equal(calls.length, 1)
})

test('noncontiguous function ranges use exclusive ends without claiming gaps', async () => {
  const { engine } = fixture()
  engine.getFunctions = async () => [
    {
      address: '0x100',
      size: '4',
      name: 'split',
      bits: 64,
      type: 'fcn',
      ranges: [
        { start: '0x100', end: '0x102', addressSpace: 'ram' },
        { start: '0x108', end: '0x10a', addressSpace: 'ram' }
      ]
    }
  ]
  const page = await new LinearDisassemblyService().getPage(engine, 'ranges', '0x102', {
    byteLength: 1
  })
  assert.equal(page.rows[0].functionAddress, undefined)
})
