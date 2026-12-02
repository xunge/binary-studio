import test from 'node:test'
import assert from 'node:assert/strict'
import { prepareEngineSwitch } from '../../src/renderer/src/lib/prepare-engine-switch.ts'
import {
  metadataSchema,
  instructionsSchema,
  type GhidraMetadata
} from '../../src/main/engines/ghidra/GhidraJsonParser.ts'
import type {
  AnalysisApi,
  BinaryFunction,
  BinaryInfo,
  BinarySegment,
  Instruction
} from '../../src/shared/types/index.ts'

// Unit-only protocol fixtures, validated by the production JSON schemas. These are
// not engine output, integration measurements, or proof of Vue commit/race behavior.
function fixture(base: number): GhidraMetadata {
  const hex = (offset: number): string => `0x${(base + offset).toString(16)}`
  return metadataSchema.parse({
    info: {
      path: '/unit-only/sample',
      name: 'unit-only',
      format: 'ELF',
      arch: 'x86',
      bits: 64,
      entry: hex(0),
      size: '4096',
      engineVersion: 'unit-only',
      decompilerAvailable: true,
      base: hex(0),
      engineId: 'ghidra',
      addressSpace: 'ram',
      languageId: 'x86:LE:64:default',
      compilerSpec: 'gcc',
      endian: 'little'
    },
    functions: [
      { name: 'external', address: hex(0), external: true },
      { name: 'fallback', address: hex(32), external: false },
      { name: 'mapped', address: hex(16), external: false }
    ].map((fn) => ({
      ...fn,
      size: '8',
      bits: 64,
      type: 'function',
      ranges: [
        {
          start: fn.address,
          end: `0x${(BigInt(fn.address) + 7n).toString(16)}`,
          addressSpace: 'ram'
        }
      ],
      addressSpace: 'ram',
      namespace: 'Global',
      thunk: false,
      signature: `void ${fn.name}(void)`
    })),
    segments: [
      {
        name: 'text',
        address: hex(0),
        offset: '0x100',
        size: '128',
        vsize: '128',
        fileSize: '128',
        virtualSize: '128',
        permissions: 'r-x',
        type: 'LOAD',
        source: 'unit-only',
        addressSpace: 'ram',
        mapping: 'file-backed'
      }
    ],
    strings: [],
    symbols: [],
    imports: [],
    exports: [],
    sections: []
  })
}
function instructions(address: string): Instruction[] {
  return instructionsSchema.parse(
    [0n, 4n].map((offset) => ({
      address: `0x${(BigInt(address) + offset).toString(16)}`,
      addressSpace: 'ram',
      size: 4,
      bytes: '00000000',
      mnemonic: 'nop',
      operands: '',
      flowType: 'FALL_THROUGH'
    }))
  )
}
interface Snapshot {
  engineId: string
  sessionId: string
  info: BinaryInfo
  functions: BinaryFunction[]
  fn: BinaryFunction | undefined
  instructions: Instruction[]
  address: string
}
interface TestContext {
  api: AnalysisApi
  source: GhidraMetadata
  target: GhidraMetadata
  previous: Snapshot
  from: { sessionId: string; info: BinaryInfo; functionAddress: string; address: string }
  to: { sessionId: string; info: BinaryInfo }
  calls: { session: string; address: string }[]
}
function setup(
  overrides: Partial<Pick<AnalysisApi, 'getSegments' | 'getFunctions' | 'getDisassembly'>> = {}
): TestContext {
  const source = fixture(0x1000),
    target = fixture(0x4000)
  const sourceInfo: BinaryInfo = { ...source.info, engineId: 'rizin' }
  const calls: { session: string; address: string }[] = []
  const api = {
    getSegments: async (session: string): Promise<BinarySegment[]> =>
      session === 'source' ? source.segments : target.segments,
    getFunctions: async (): Promise<BinaryFunction[]> => target.functions,
    getDisassembly: async (session: string, address: string): Promise<Instruction[]> => {
      calls.push({ session, address })
      return instructions(address)
    },
    ...overrides
  } as AnalysisApi
  const previous = {
    engineId: 'rizin',
    sessionId: 'source',
    info: sourceInfo,
    functions: source.functions,
    fn: source.functions[2],
    instructions: instructions('0x1010'),
    address: '0x1014'
  }
  const from = {
    sessionId: 'source',
    info: sourceInfo,
    functionAddress: '0x1010',
    address: '0x1014'
  }
  const to = { sessionId: 'target', info: target.info }
  return { api, source, target, previous, from, to, calls }
}

test('prepares a complete target using real file-offset mappings without mutating the current snapshot', async () => {
  const context = setup()
  const before = structuredClone(context.previous)
  const prepared = await prepareEngineSwitch(context.api, context.from, context.to)
  assert.equal(prepared.info, context.target.info)
  assert.equal(prepared.functions, context.target.functions)
  assert.equal(prepared.fn?.name, 'mapped')
  assert.equal(prepared.address, '0x4014')
  assert.equal(prepared.restored, true)
  assert.deepEqual(context.calls, [{ session: 'target', address: '0x4010' }])
  assert.deepEqual(context.previous, before)
})

for (const operation of ['getFunctions', 'getDisassembly'] as const) {
  test(`${operation} failure rejects preparation and leaves the existing snapshot intact`, async () => {
    const failure = new Error(`unit-only ${operation} failure`)
    const context = setup({
      [operation]: async () => {
        throw failure
      }
    })
    const original = context.previous
    const before = structuredClone(original)
    let current: unknown = original
    await assert.rejects(
      async () => {
        // Same staged assignment as the caller: no target state is published before
        // every required preparation request succeeds.
        current = await prepareEngineSwitch(context.api, context.from, context.to)
      },
      (error) => error === failure
    )
    assert.equal(current, original)
    assert.deepEqual(original, before)
    assert.deepEqual(context.from.info, before.info)
    assert.equal(context.calls.length, 0)
  })
}

test('ambiguous source file mappings choose the first internal target function without restoring an instruction', async () => {
  const context = setup()
  context.source.segments.push({ ...context.source.segments[0], offset: '0x200' })
  const prepared = await prepareEngineSwitch(context.api, context.from, context.to)
  assert.equal(prepared.fn?.name, 'fallback')
  assert.equal(prepared.address, '0x4020')
  assert.equal(prepared.restored, false)
  assert.deepEqual(context.calls, [{ session: 'target', address: '0x4020' }])
})

test('ambiguous target file mappings do not guess an image address', async () => {
  const context = setup()
  context.target.segments.push({ ...context.target.segments[0], address: '0x8000' })
  const prepared = await prepareEngineSwitch(context.api, context.from, context.to)
  assert.equal(prepared.fn?.name, 'fallback')
  assert.equal(prepared.address, '0x4020')
  assert.equal(prepared.restored, false)
})

test('a point absent from real target instructions falls back to the mapped function entry', async () => {
  const context = setup({ getDisassembly: async () => instructions('0x4010').slice(0, 1) })
  const prepared = await prepareEngineSwitch(context.api, context.from, context.to)
  assert.equal(prepared.fn?.name, 'mapped')
  assert.equal(prepared.address, '0x4010')
  assert.equal(prepared.restored, false)
})

test('unmapped source addresses and empty function lists produce explicit fallback state', async () => {
  const context = setup({ getFunctions: async () => [] })
  context.source.segments = []
  const prepared = await prepareEngineSwitch(context.api, context.from, context.to)
  assert.equal(prepared.fn, null)
  assert.equal(prepared.address, undefined)
  assert.deepEqual(prepared.instructions, [])
  assert.equal(prepared.restored, false)
  assert.deepEqual(context.calls, [])
})

test('concurrent preparations retain independent targets when the older request resolves last', async () => {
  const context = setup()
  const newerTarget = fixture(0x8000)
  let releaseOlder!: (value: Instruction[]) => void
  let olderStarted!: () => void
  const started = new Promise<void>((resolve) => {
    olderStarted = resolve
  })
  const olderRows = new Promise<Instruction[]>((resolve) => {
    releaseOlder = resolve
  })
  const api = {
    ...context.api,
    getSegments: async (session: string) =>
      session === 'newer'
        ? newerTarget.segments
        : session === 'source'
          ? context.source.segments
          : context.target.segments,
    getFunctions: async (session: string) =>
      session === 'newer' ? newerTarget.functions : context.target.functions,
    getDisassembly: async (session: string, address: string) => {
      if (session === 'target') {
        olderStarted()
        return olderRows
      }
      return instructions(address)
    }
  } as AnalysisApi
  const older = prepareEngineSwitch(api, context.from, context.to)
  await started
  const newer = await prepareEngineSwitch(api, context.from, {
    sessionId: 'newer',
    info: newerTarget.info
  })
  assert.equal(newer.fn?.address, '0x8010')
  assert.equal(newer.address, '0x8014')
  releaseOlder(instructions('0x4010'))
  const oldPrepared = await older
  assert.equal(oldPrepared.fn?.address, '0x4010')
  assert.equal(oldPrepared.address, '0x4014')
  assert.equal(newer.fn?.address, '0x8010')
  assert.equal(context.previous.sessionId, 'source')
  // Caller generation guards are outside this pure helper and need separate UI QA.
})

test('mode-bearing entries and instructions restore through explicit byte mappings', async () => {
  const context = setup()
  context.target.functions[2] = {
    ...context.target.functions[2]!,
    address: '0x4011',
    byteAddress: '0x4010',
    instructionMode: 'thumb'
  }
  context.api.getDisassembly = async (): Promise<Instruction[]> =>
    instructions('0x4010').map((op) => ({
      ...op,
      address: `0x${(BigInt(op.address) | 1n).toString(16)}`,
      byteAddress: op.address,
      instructionMode: 'thumb'
    }))
  const prepared = await prepareEngineSwitch(
    context.api,
    {
      ...context.from,
      functionAddress: '0x1011',
      functionByteAddress: '0x1010',
      address: '0x1015',
      addressByteAddress: '0x1014'
    },
    context.to
  )
  assert.equal(prepared.fn?.address, '0x4011')
  assert.equal(prepared.address, '0x4015')
  assert.equal(prepared.restored, true)
})
