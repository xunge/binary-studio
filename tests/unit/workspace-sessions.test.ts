import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { randomUUID } from 'node:crypto'
import test, { type TestContext } from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { binaryIdentities } from '../../src/main/analysis/BinaryIdentity.ts'
import { ResourceBudget } from '../../src/main/analysis/ResourceBudget.ts'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { WorkspaceSessionManager } from '../../src/main/workspace/WorkspaceSessionManager.ts'
import type { WorkspaceBinding, WorkspaceOpenResult } from '../../src/shared/workspace-session.ts'
import type { BinaryInfo } from '../../src/shared/types/index.ts'

// Unit scheduler fixture. Core leases, fingerprint checks and budget reservations remain real.
class ControlledEngine extends RizinEngine {
  private readonly budget = new ResourceBudget(2, 1024)
  private readonly jobs = new Map<string, { name: string; release: () => void }>()
  readonly gates = new Map<
    string,
    { started: PromiseWithResolvers<void>; finish: PromiseWithResolvers<void> }
  >()
  readonly started: string[] = []

  override async openBinary(
    path = '',
    onCreated?: (id: string) => void
  ): Promise<{ sessionId: string; info: BinaryInfo }> {
    const name = basename(path)
    const release = this.budget.reserve(name, 256)
    const sessionId = randomUUID()
    this.jobs.set(sessionId, { name, release })
    onCreated?.(sessionId)
    return {
      sessionId,
      info: {
        name,
        path,
        format: 'test',
        arch: 'test',
        bits: 64,
        entry: '0x0',
        size: String(Buffer.byteLength(`fixture-${name}`)),
        engineVersion: 'test',
        decompilerAvailable: false
      }
    }
  }

  override isSessionValid(id: string): boolean {
    return this.jobs.has(id)
  }

  override async analyzeBinary(id: string): Promise<void> {
    const { name } = this.jobs.get(id)!
    this.started.push(name)
    const gate = this.gates.get(name)
    gate?.started.resolve()
    await gate?.finish.promise
  }

  override async closeBinary(id: string): Promise<void> {
    const job = this.jobs.get(id)
    if (!job) return
    this.jobs.delete(id)
    job.release()
    this.gates.get(job.name)?.finish.resolve()
  }

  override async closeAll(): Promise<void> {
    await Promise.all([...this.jobs.keys()].map((id) => this.closeBinary(id)))
  }
}

interface TestBinary {
  path: string
  binding: WorkspaceBinding
  open(): Promise<WorkspaceOpenResult>
}

interface Fixture {
  manager: WorkspaceSessionManager
  core: EngineManager
  engine: ControlledEngine
  file(binaryId: string): Promise<TestBinary>
  records: Map<string, WorkspaceBinding>
  staged: string[]
}

async function fixture(t: TestContext, beforeStage?: (binaryId: string) => void): Promise<Fixture> {
  const root = await mkdtemp(join(tmpdir(), 'workspace-session-test-'))
  const engine = new ControlledEngine()
  const core = new EngineManager()
  core.register(engine)
  const records = new Map<string, WorkspaceBinding>()
  const staged: string[] = []
  const manager = new WorkspaceSessionManager(core, {
    validate(owner, binding) {
      assert.equal(owner, 7)
      assert.deepEqual(binding, records.get(binding.binaryId))
    },
    async stage(_owner, context) {
      assert.ok(core.leaseCount(context.sessionId) > 0)
      beforeStage?.(context.binaryId)
      staged.push(context.binaryId)
    }
  })
  t.after(async () => {
    await manager.closeOwner(7)
    await core.closeAll()
    await rm(root, { recursive: true, force: true })
  })
  async function file(binaryId: string): Promise<TestBinary> {
    const path = join(root, binaryId)
    await writeFile(path, `fixture-${binaryId}`)
    const { binarySha256 } = await binaryIdentities.capture(path)
    const binding = { projectId: 'p', projectEpoch: 1, binaryId, binarySha256 }
    records.set(binaryId, binding)
    return { path, binding, open: () => manager.open(7, binding, path, 'rizin', 'fast') }
  }
  return { manager, core, engine, file, records, staged }
}

test('workspace scheduler bounds starts and cancels queued and running files independently (controlled backend)', async (t) => {
  const { manager, engine, file } = await fixture(t)
  const [a, b, c] = await Promise.all([file('a'), file('b'), file('c')])
  const gateA = { started: Promise.withResolvers<void>(), finish: Promise.withResolvers<void>() }
  const gateB = { started: Promise.withResolvers<void>(), finish: Promise.withResolvers<void>() }
  engine.gates.set('a', gateA)
  engine.gates.set('b', gateB)
  const canceledA = assert.rejects(a.open(), /closed|invalidated/i)
  const openingB = b.open()
  await Promise.all([gateA.started.promise, gateB.started.promise])
  const canceledC = assert.rejects(c.open(), /closed/)
  await setImmediate()
  await manager.closeBinary(7, 'p', 'c')
  await canceledC
  assert.deepEqual([...engine.started].sort(), ['a', 'b'])

  await manager.closeBinary(7, 'p', 'a')
  await canceledA
  gateB.finish.resolve()
  const resultB = await openingB
  assert.equal(resultB.context.binaryId, 'b')
  assert.equal(resultB.context.analysisRevision, 1)
  assert.ok(engine.isSessionValid(resultB.context.sessionId))
})

test('workspace pressure stages only an inactive exclusive session (controlled backend)', async (t) => {
  const { manager, core, engine, file, staged } = await fixture(t)
  const [a, b, c] = await Promise.all([file('a'), file('b'), file('c')])
  const { context: contextA } = await a.open()
  const { context: contextB } = await b.open()
  const compare = await core.openBinary(a.path, 'rizin', '7', 'comparison', 'fast')
  assert.equal(compare.sessionId, contextA.sessionId)
  manager.activate(7, 'p', 'b')
  await assert.rejects(c.open(), /resource limit/i)
  assert.deepEqual(staged, [])

  await core.releaseBinary(compare.sessionId, 'comparison')
  const { context: contextC } = await c.open()
  assert.deepEqual(staged, ['a'])
  assert.equal(engine.isSessionValid(contextA.sessionId), false)
  assert.equal(engine.isSessionValid(contextB.sessionId), true)
  assert.equal(engine.isSessionValid(contextC.sessionId), true)
  assert.deepEqual(
    manager.list(7, 'p').map((context) => context.binaryId),
    ['b', 'c']
  )
})

test('a query already in flight cannot return after its binary is deleted (controlled backend)', async (t) => {
  const { manager, file, records } = await fixture(t)
  const a = await file('a')
  const { context } = await a.open()
  const started = Promise.withResolvers<void>()
  const reply = Promise.withResolvers<string>()
  const query = manager.withQuery(7, context, async () => {
    started.resolve()
    return reply.promise
  })
  const invalid = assert.rejects(query, /stale/)
  await started.promise
  records.delete('a')
  await manager.closeBinary(7, 'p', 'a')
  reply.resolve('too late')
  await invalid
  assert.deepEqual(manager.list(7, 'p'), [])
})

test('workspace pressure preserves a live session whose snapshot staging fails (controlled backend)', async (t) => {
  const { manager, core, file } = await fixture(t, (binaryId) => {
    if (binaryId === 'a') throw Error('staging failed')
  })
  const [a, b, c] = await Promise.all([file('a'), file('b'), file('c')])
  const { context: contextA } = await a.open()
  await b.open()
  manager.activate(7, 'p', 'b')
  await assert.rejects(c.open(), (error: unknown) => {
    assert.ok(error instanceof Error && error.cause instanceof Error)
    assert.match(error.message, /resource limit/i)
    assert.equal(error.cause.message, 'staging failed')
    return true
  })
  assert.equal(core.leaseCount(contextA.sessionId), 1)
  assert.equal(await manager.withQuery(7, contextA, async (sid) => sid), contextA.sessionId)
})

test('changed bytes at the original path cannot reuse a workspace session (controlled backend)', async (t) => {
  const { manager, core, file } = await fixture(t)
  const a = await file('a')
  const { context } = await a.open()
  await writeFile(a.path, 'a new binary under the same path')
  await assert.rejects(
    manager.withQuery(7, context, async () => true),
    /stale/
  )
  await assert.rejects(a.open(), /recorded SHA256/)
  assert.equal(core.leaseCount(context.sessionId), 0)
  assert.deepEqual(manager.list(7, 'p'), [])
})
