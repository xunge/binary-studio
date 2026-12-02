import test, { type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID, createHash } from 'node:crypto'
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { UnsupportedCapability } from '../../src/main/engines/core/BinaryAnalysisEngine.ts'
import { ComparisonExport } from '../../src/main/analysis/ComparisonExport.ts'
import { MultiEngineAnalysis } from '../../src/main/analysis/MultiEngineAnalysis.ts'
import type { EngineId, IRResult } from '../../src/shared/engines.ts'
import type { ComparisonJob } from '../../src/shared/comparison-api.ts'
import type {
  BinaryInfo,
  BinaryFunction,
  BinarySegment,
  BinaryString,
  BinarySymbol,
  Instruction,
  ControlFlowGraph,
  DecompileResult
} from '../../src/shared/types/index.ts'

interface Deferred {
  promise: Promise<void>
  resolve: () => void
}
function deferred(): Deferred {
  let resolve!: () => void
  const promise = new Promise<void>((done) => {
    resolve = done
  })
  return { promise, resolve }
}
interface Activity {
  active: number
  maximum: number
  started: EngineId[]
}
const sourceBytes = Buffer.from('Multi-engine orchestration unit fixture: actual identity bytes\n')
const fixtureFunction: BinaryFunction = {
  name: 'unit_fixture_entry',
  address: '0x1000',
  addressSpace: 'ram',
  size: '1',
  bits: 64,
  type: 'function'
}
const fixtureInstructions: Instruction[] = [
  { address: '0x1000', bytes: 'c3', mnemonic: 'ret', operands: '', size: 1 }
]

/** Controlled unit fixture only: no installed backend, subprocess, or E2E claims. */
class UnitFixtureEngine extends RizinEngine {
  readonly activity: Activity
  readonly started = deferred()
  gate?: Deferred
  analysisError?: Error
  stringsError?: Error
  decompileError?: Error
  irError?: Error
  openCalls = 0
  analysisCalls = 0
  disassemblyCalls = 0
  decompileCalls = 0
  readonly closed: string[] = []
  readonly opened = new Set<string>()
  constructor(id: EngineId, activity: Activity) {
    super(id)
    this.activity = activity
  }
  override async openBinary(path = ''): Promise<{ sessionId: string; info: BinaryInfo }> {
    this.openCalls++
    const sessionId = `${this.engineId}-${randomUUID()}`
    this.opened.add(sessionId)
    return {
      sessionId,
      info: {
        engineId: this.engineId,
        addressSpace: 'ram',
        path,
        name: 'unit-fixture.bin',
        format: 'unit-fixture',
        arch: 'x86',
        bits: 64,
        endian: 'little',
        entry: '0x1000',
        base: '0x1000',
        size: String(sourceBytes.length),
        engineVersion: 'unit-fixture-1',
        decompilerAvailable: true
      }
    }
  }
  override async analyzeBinary(): Promise<void> {
    this.analysisCalls++
    this.activity.active++
    this.activity.maximum = Math.max(this.activity.maximum, this.activity.active)
    this.activity.started.push(this.engineId)
    this.started.resolve()
    try {
      await this.gate?.promise
      if (this.analysisError) throw this.analysisError
    } finally {
      this.activity.active--
    }
  }
  override async closeBinary(sessionId: string): Promise<void> {
    this.closed.push(sessionId)
    this.opened.delete(sessionId)
  }
  override async closeAll(): Promise<void> {
    for (const id of [...this.opened]) await this.closeBinary(id)
  }
  override async getFunctions(): Promise<BinaryFunction[]> {
    return [fixtureFunction]
  }
  override async getSegments(): Promise<BinarySegment[]> {
    return [
      {
        name: 'fixture',
        address: '0x1000',
        offset: '0x0',
        size: '1',
        fileSize: '1',
        virtualSize: '1',
        permissions: 'r-x',
        mapping: 'file-backed',
        addressSpace: 'ram'
      }
    ]
  }
  override async getStrings(): Promise<BinaryString[]> {
    if (this.stringsError) throw this.stringsError
    return []
  }
  override async getSymbols(): Promise<BinarySymbol[]> {
    return []
  }
  override async getDisassembly(): Promise<Instruction[]> {
    this.disassemblyCalls++
    return fixtureInstructions
  }
  override async getControlFlowGraph(): Promise<ControlFlowGraph> {
    return {
      blocks: [{ address: '0x1000', size: '1', instructions: fixtureInstructions }],
      edges: []
    }
  }
  override async decompileFunction(): Promise<DecompileResult> {
    this.decompileCalls++
    if (this.decompileError) throw this.decompileError
    return { code: 'void unit_fixture_entry(void) {}', annotations: [], addressMap: {} }
  }
  override async getIntermediateRepresentation(): Promise<IRResult> {
    if (this.irError) throw this.irError
    return { language: 'esil', instructions: [{ address: '0x1000', text: 'unit_fixture' }] }
  }
}
async function waitFor(predicate: () => boolean, description: string): Promise<void> {
  const deadline = Date.now() + 2500
  while (!predicate()) {
    assert.ok(Date.now() < deadline, `Timed out waiting for ${description}`)
    await delay(2)
  }
}
interface FixtureState {
  manager: EngineManager
  service: MultiEngineAnalysis
  owner: string
  source: Awaited<ReturnType<EngineManager['openBinary']>>
  engines: Record<EngineId, UnitFixtureEngine>
  activity: Activity
  path: string
  snapshot: (id: string) => ComparisonJob
  settled: (id: string) => Promise<ComparisonJob>
}
async function fixture(t: TestContext): Promise<FixtureState> {
  const directory = await mkdtemp(join(tmpdir(), 'binary-studio-multiengine-unit-'))
  const path = join(directory, 'source.bin')
  await writeFile(path, sourceBytes)
  const activity: Activity = { active: 0, maximum: 0, started: [] }
  const engines = Object.fromEntries(
    (['rizin', 'radare2', 'ghidra'] as const).map((id) => [id, new UnitFixtureEngine(id, activity)])
  ) as Record<EngineId, UnitFixtureEngine>
  const manager = new EngineManager()
  for (const engine of Object.values(engines)) manager.register(engine)
  const owner = `unit-window-${randomUUID()}`
  const service = new MultiEngineAnalysis(manager)
  t.after(async () => {
    for (const engine of Object.values(engines)) engine.gate?.resolve()
    await service.closeWindow(owner)
    await manager.closeAll()
    await rm(directory, { recursive: true, force: true })
  })
  const source = await manager.openBinary(path, 'rizin', owner, 'workbench', 'full')
  const snapshot = (id: string): ComparisonJob => service.get(owner, id)
  const settled = async (id: string): Promise<ComparisonJob> => {
    await waitFor(
      () =>
        snapshot(id).tasks.every((task) => ['ready', 'failed', 'cancelled'].includes(task.status)),
      'terminal comparison statuses'
    )
    return snapshot(id)
  }
  return { manager, service, owner, source, engines, activity, path, snapshot, settled }
}

test(
  'comparison bounds active analyses at two and starts the queued engine when a slot frees',
  { timeout: 5000 },
  async (t) => {
    const f = await fixture(t)
    for (const engine of Object.values(f.engines)) engine.gate = deferred()
    const job = await f.service.create(
      f.owner,
      f.source.sessionId,
      ['rizin', 'radare2', 'ghidra'],
      2
    )
    await Promise.all([f.engines.rizin.started.promise, f.engines.radare2.started.promise])
    assert.equal(f.activity.active, 2)
    assert.equal(f.activity.maximum, 2)
    assert.equal(f.engines.ghidra.analysisCalls, 0)
    assert.equal(
      f.snapshot(job.id).tasks.find((task) => task.engineId === 'ghidra')?.status,
      'queued'
    )

    f.engines.rizin.gate!.resolve()
    await f.engines.ghidra.started.promise
    assert.equal(f.activity.active, 2)
    assert.equal(
      f.snapshot(job.id).tasks.find((task) => task.engineId === 'radare2')?.status,
      'analyzing'
    )
    assert.equal(f.activity.maximum, 2)
    f.engines.radare2.gate!.resolve()
    f.engines.ghidra.gate!.resolve()
    assert.deepEqual(
      (await f.settled(job.id)).tasks.map((task) => task.status),
      ['ready', 'ready', 'ready']
    )
    assert.deepEqual(new Set(f.activity.started.slice(0, 2)), new Set(['rizin', 'radare2']))
    assert.equal(f.activity.started[2], 'ghidra')
  }
)

test(
  'one engine failure leaves peers ready and a retry opens only the failed engine',
  { timeout: 5000 },
  async (t) => {
    const f = await fixture(t)
    f.engines.radare2.analysisError = new Error('unit fixture analysis failure')
    const job = await f.service.create(f.owner, f.source.sessionId, ['rizin', 'radare2', 'ghidra'])
    const finished = await f.settled(job.id)
    assert.deepEqual(
      finished.tasks.map((task) => task.status),
      ['ready', 'failed', 'ready']
    )
    const failed = finished.tasks.find((task) => task.engineId === 'radare2')!
    assert.match(failed.error!, /unit fixture analysis failure/)
    assert.equal(f.manager.leaseCount(failed.sessionId!), 0)
    assert.ok(f.engines.radare2.closed.includes(failed.sessionId!))
    assert.equal(f.manager.leaseCount(f.source.sessionId), 2)

    f.engines.radare2.analysisError = undefined
    await f.service.retry(f.owner, job.id, 'radare2')
    const retried = await f.settled(job.id)
    assert.deepEqual(
      retried.tasks.map((task) => task.status),
      ['ready', 'ready', 'ready']
    )
    assert.notEqual(
      retried.tasks.find((task) => task.engineId === 'radare2')!.sessionId,
      failed.sessionId
    )
    assert.equal(f.engines.radare2.analysisCalls, 2)
    assert.equal(f.engines.rizin.analysisCalls, 1)
    assert.equal(f.engines.ghidra.analysisCalls, 1)
  }
)

test(
  'cancelling one task preserves a workbench lease and lets another engine finish',
  { timeout: 5000 },
  async (t) => {
    const f = await fixture(t)
    f.engines.rizin.gate = deferred()
    f.engines.radare2.gate = deferred()
    const job = await f.service.create(f.owner, f.source.sessionId, ['rizin', 'radare2'])
    await Promise.all([f.engines.rizin.started.promise, f.engines.radare2.started.promise])
    assert.equal(f.manager.leaseCount(f.source.sessionId), 2)
    await f.service.cancel(f.owner, job.id, 'rizin')
    assert.equal(f.manager.leaseCount(f.source.sessionId), 1)
    assert.deepEqual(f.engines.rizin.closed, [])
    assert.equal(f.manager.backend(f.source.sessionId), f.engines.rizin)
    assert.equal(f.snapshot(job.id).tasks[0].status, 'cancelled')

    f.engines.radare2.gate.resolve()
    await waitFor(
      () => f.snapshot(job.id).tasks[1].status === 'ready',
      'uncancelled engine completion'
    )
    assert.equal(f.activity.active, 1, 'the retained workbench analysis is allowed to continue')
    f.engines.rizin.gate.resolve()
    await waitFor(() => f.activity.active === 0, 'retained analysis completion')
    await waitFor(
      () => f.manager.getSession(f.source.sessionId).state === 'ready',
      'workbench session ready'
    )
    assert.deepEqual(
      f.snapshot(job.id).tasks.map((task) => task.status),
      ['cancelled', 'ready']
    )
    assert.equal(f.manager.leaseCount(f.source.sessionId), 1)
    await f.service.close(f.owner, job.id)
    assert.equal(f.manager.leaseCount(f.source.sessionId), 1)
    assert.equal(f.manager.getSession(f.source.sessionId).state, 'ready')
    assert.deepEqual(f.engines.rizin.closed, [])
  }
)

test(
  'overlapping comparisons share one session and analysis while keeping independent leases',
  { timeout: 5000 },
  async (t) => {
    const f = await fixture(t)
    f.engines.rizin.gate = deferred()
    const first = await f.service.create(f.owner, f.source.sessionId, ['rizin'])
    const second = await f.service.create(f.owner, f.source.sessionId, ['rizin'])
    await f.engines.rizin.started.promise
    await waitFor(() => f.manager.leaseCount(f.source.sessionId) === 3, 'both comparison leases')
    f.engines.rizin.gate.resolve()
    const [a, b] = await Promise.all([f.settled(first.id), f.settled(second.id)])
    assert.equal(a.tasks[0].sessionId, f.source.sessionId)
    assert.equal(b.tasks[0].sessionId, f.source.sessionId)
    assert.equal(f.engines.rizin.openCalls, 1)
    assert.equal(f.engines.rizin.analysisCalls, 1)
    assert.deepEqual([a.tasks[0].result!.cacheHit, b.tasks[0].result!.cacheHit].sort(), [
      false,
      true
    ])
    await f.service.close(f.owner, first.id)
    assert.equal(f.manager.leaseCount(f.source.sessionId), 2)
    assert.equal(f.snapshot(second.id).tasks[0].status, 'ready')
    await f.service.close(f.owner, second.id)
    assert.equal(f.manager.leaseCount(f.source.sessionId), 1)

    const third = await f.service.create(f.owner, f.source.sessionId, ['rizin'])
    assert.equal((await f.settled(third.id)).tasks[0].result!.cacheHit, true)
    assert.equal(f.engines.rizin.analysisCalls, 1)
    assert.equal(f.manager.getSession(f.source.sessionId).analysisRevision, 1)
  }
)

test(
  'partial query errors retain successful fields and unsupported capability evidence with real provenance',
  { timeout: 5000 },
  async (t) => {
    const f = await fixture(t)
    f.engines.rizin.decompileError = new Error('unit fixture decompiler failure')
    f.engines.rizin.irError = new UnsupportedCapability('rizin', 'unit fixture IR')
    const job = await f.service.create(f.owner, f.source.sessionId, ['rizin'])
    await f.settled(job.id)
    const value = await f.service.query(f.owner, job.id, 'rizin', '0x1000')
    assert.equal(value.status, 'failed')
    assert.deepEqual(value.instructions, fixtureInstructions)
    assert.equal(value.graph?.blocks.length, 1)
    assert.equal(value.decompile, undefined)
    assert.equal(value.ir, undefined)
    assert.deepEqual(Object.keys(value.errors).sort(), ['decompile', 'ir'])
    assert.match(value.errors.decompile!, /unit fixture decompiler failure/)
    assert.match(value.errors.ir!, /unsupported capability/)
    assert.equal(
      value.provenance.binarySha256,
      createHash('sha256').update(sourceBytes).digest('hex')
    )
    assert.equal(value.provenance.sessionId, f.source.sessionId)
    assert.equal(value.provenance.analysisRevision, 1)
    assert.equal(value.cacheHit, false)
    assert.ok(value.elapsedMs >= 0)
    assert.equal(f.service.queried(job.id, 'rizin', '0x1000')?.instructions?.length, 1)

    const cached = await f.service.query(f.owner, job.id, 'rizin', '0x1000')
    assert.equal(cached.cacheHit, true)
    assert.equal(cached.provenance.cacheHit, true)
    assert.equal(f.engines.rizin.disassemblyCalls, 1)
    const unsupported = await f.service.query(f.owner, job.id, 'rizin', '0x1000', ['ir'])
    assert.equal(unsupported.status, 'unsupported')
    assert.deepEqual(Object.keys(unsupported.errors), ['ir'])

    f.engines.rizin.decompileError = undefined
    f.engines.rizin.irError = undefined
    const refreshed = await f.service.query(f.owner, job.id, 'rizin', '0x1000', undefined, true)
    assert.equal(refreshed.status, 'success')
    assert.deepEqual(refreshed.errors, {})
    assert.deepEqual(f.service.queried(job.id, 'rizin', '0x1000')?.errors, {})
    assert.ok(refreshed.decompile?.code.includes('unit_fixture_entry'))
    assert.equal(f.engines.rizin.disassemblyCalls, 2)
    await assert.rejects(
      f.service.query(f.owner, job.id, 'rizin', '0x9999'),
      /Function Not Matched/
    )
    assert.equal(f.engines.rizin.disassemblyCalls, 2)
  }
)

test(
  'a cached query is recorded for each comparison sharing its session',
  { timeout: 5000 },
  async (t) => {
    const f = await fixture(t)
    const first = await f.service.create(f.owner, f.source.sessionId, ['rizin'])
    const second = await f.service.create(f.owner, f.source.sessionId, ['rizin'])
    await Promise.all([f.settled(first.id), f.settled(second.id)])
    const original = await f.service.query(f.owner, first.id, 'rizin', '0x1000', ['instructions'])
    const reused = await f.service.query(f.owner, second.id, 'rizin', '0x1000', ['instructions'])
    assert.equal(original.cacheHit, false)
    assert.equal(reused.cacheHit, true)
    assert.equal(f.engines.rizin.disassemblyCalls, 1)
    const observed = f.service.queried(second.id, 'rizin', '0x1000')
    assert.ok(observed, 'queried exports must include cached observations in their own comparison')
    assert.deepEqual(observed.instructions, fixtureInstructions)
    assert.equal(observed.cacheHit, true)
  }
)

test('differences-only export preserves differing decompilation at exactly matched entries', async (t) => {
  const f = await fixture(t)
  const job = await f.service.create(f.owner, f.source.sessionId, ['rizin', 'radare2'])
  await f.settled(job.id)
  f.engines.radare2.decompileError = new Error('unit-only real failure evidence')
  await f.service.query(f.owner, job.id, 'rizin', '0x1000', ['instructions', 'decompile'])
  await f.service.query(f.owner, job.id, 'radare2', '0x1000', ['instructions', 'decompile'])
  const path = f.path + '.jsonl'
  const exporter = new ComparisonExport(f.service, f.manager)
  t.after(() => rm(path, { force: true }))
  const progress = exporter.start(f.owner, job.id, path, {
    format: 'jsonl',
    scope: 'queried',
    differencesOnly: true
  })
  await waitFor(
    () => exporter.get(f.owner, job.id, progress.id).status !== 'running',
    'export completion'
  )
  assert.equal(exporter.get(f.owner, job.id, progress.id).status, 'complete')
  const lines = (await readFile(path, 'utf8')).trim().split('\n').filter(Boolean)
  assert.equal(
    lines.length,
    2,
    'exact entry identity cannot suppress different or failed analysis evidence'
  )
})

test(
  'two comparison jobs share one global analysis limit and dispatch when a slot frees',
  { timeout: 5000 },
  async (t) => {
    const f = await fixture(t)
    for (const engine of Object.values(f.engines)) engine.gate = deferred()
    const first = await f.service.create(f.owner, f.source.sessionId, ['rizin', 'radare2'], 2)
    await Promise.all([f.engines.rizin.started.promise, f.engines.radare2.started.promise])
    assert.equal(f.activity.active, 2)
    const second = await f.service.create(f.owner, f.source.sessionId, ['ghidra', 'rizin'], 2)
    assert.deepEqual(
      f.snapshot(second.id).tasks.map((task) => task.status),
      ['queued', 'queued']
    )
    assert.equal(
      f.engines.ghidra.analysisCalls,
      0,
      'second job cannot start a third active analysis'
    )
    assert.equal(f.activity.maximum, 2)

    f.engines.radare2.gate!.resolve()
    await f.engines.ghidra.started.promise
    assert.equal(
      f.activity.active,
      2,
      'released global slot starts the next job while Rizin remains gated'
    )
    assert.equal(
      f.snapshot(second.id).tasks.find((task) => task.engineId === 'ghidra')?.status,
      'analyzing'
    )
    assert.equal(
      f.snapshot(second.id).tasks.find((task) => task.engineId === 'rizin')?.status,
      'queued'
    )
    assert.equal(f.engines.rizin.analysisCalls, 1)
    assert.equal(f.activity.maximum, 2)

    f.engines.rizin.gate!.resolve()
    f.engines.ghidra.gate!.resolve()
    const completed = await Promise.all([f.settled(first.id), f.settled(second.id)])
    assert.ok(completed.every((job) => job.tasks.every((task) => task.status === 'ready')))
    assert.equal(f.activity.maximum, 2, 'separate per-job limits never multiply the service limit')
    assert.equal(f.activity.active, 0)
    assert.equal(
      f.engines.rizin.analysisCalls,
      1,
      'queued reuse does not reanalyze the shared session'
    )
  }
)

test('optional strings failure preserves actual core function results and unknown counts', async (t) => {
  const f = await fixture(t)
  f.engines.rizin.stringsError = new UnsupportedCapability('rizin', 'unit strings')
  const job = await f.service.create(f.owner, f.source.sessionId, ['rizin'])
  const complete = await f.settled(job.id)
  assert.equal(complete.tasks[0].status, 'ready')
  assert.equal(complete.tasks[0].result?.functions.length, 1)
  assert.equal(complete.tasks[0].result?.counts.strings, null)
  assert.equal(complete.tasks[0].result?.fieldStatus?.strings.status, 'unsupported')
  assert.match(complete.tasks[0].result?.fieldStatus?.strings.error ?? '', /unit strings/)
})
