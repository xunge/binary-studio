import test from 'node:test'
import assert from 'node:assert/strict'
import { ProjectSnapshot } from '../../src/main/project/ProjectSnapshot.ts'
import type { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import type { ProjectManager } from '../../src/main/project/ProjectManager.ts'

const tick = (): Promise<void> => new Promise((resolve) => setImmediate(resolve))
async function done(
  service: ProjectSnapshot,
  id: string
): Promise<ReturnType<ProjectSnapshot['get']>> {
  for (let i = 0; i < 200; i++) {
    const task = service.get(7, id)
    if (task.state !== 'running') return task
    await tick()
  }
  throw Error('Task did not finish')
}
function setup(
  count = 2,
  readOnly = false
): {
  service: ProjectSnapshot
  calls: string[]
  saved: string[]
  backend: Record<string, () => Promise<unknown>>
  manager: EngineManager
} {
  const calls: string[] = [],
    saved: string[] = []
  const functions = Array.from({ length: count }, (_, i) => ({
    address: `0x${i + 1}`,
    name: `f${i}`
  }))
  const backend: Record<string, () => Promise<unknown>> = {}
  for (const method of [
    'getFunctions',
    'getBinaryInfo',
    'getDisassembly',
    'getBasicBlocks',
    'getControlFlowGraph',
    'getFunctionCallGraph',
    'getXrefsTo',
    'getXrefsFrom',
    'getStrings',
    'getSymbols',
    'getSections',
    'getSegments',
    'getImports',
    'getExports',
    'decompileFunction'
  ])
    backend[method] = async () => {
      calls.push(method)
      return method === 'getFunctions' ? functions : []
    }
  const manager = {
    verifySession: async () => {
      calls.push('verify')
    },
    backend: () => backend,
    getSession: () => ({ engineId: 'rizin' }),
    getProvenance: async () => ({
      engineId: 'rizin',
      binarySha256: 'a'.repeat(64),
      analysisRevision: 1,
      analysisConfigHash: 'config'
    })
  } as unknown as EngineManager
  const cache: { id: string; method: string; args: unknown[] }[] = []
  const projects = {
    get: () => ({
      readOnly,
      document: { id: 'project-fixture', runs: [{ id: 'run-fixture', cache }] }
    }),
    observe: async (_owner: number, _sid: string, method: string, args: unknown[]) => {
      saved.push(method)
      cache.push({ id: String(cache.length), method, args })
    }
  } as unknown as ProjectManager
  return { service: new ProjectSnapshot(manager, projects), calls, saved, backend, manager }
}

test('explicit snapshot queries only selected functions and preserves actual counts', async () => {
  const { service, calls, saved } = setup(3)
  const task = service.start(7, 's', { maxFunctions: 2 })
  const result = await done(service, task.id)
  assert.equal(result.state, 'partial')
  assert.equal(result.functionsTotal, 3)
  assert.equal(result.functionsCompleted, 2)
  assert.equal(calls.filter((x) => x === 'getDisassembly').length, 2)
  assert.equal(calls.includes('decompileFunction'), false)
  assert.equal(saved.length, result.queriesCompleted)
  assert.ok(calls.filter((x) => x === 'verify').length >= saved.length)
  assert.throws(() => service.get(8, task.id), /owner|Unknown/)
})

test('cancel stops at a query boundary and retains previously observed results', async () => {
  const { service, saved, backend } = setup()
  let release: () => void = () => {}
  backend.getDisassembly = () =>
    new Promise((resolve) => {
      release = () => resolve([])
    })
  const task = service.start(7, 's', {})
  for (let i = 0; i < 20 && !saved.includes('getFunctions'); i++) await tick()
  await tick()
  service.cancel(7, task.id)
  release()
  const result = await done(service, task.id)
  assert.equal(result.state, 'cancelled')
  assert.ok(saved.includes('getFunctions'))
  assert.equal(saved.includes('getBasicBlocks'), false)
})

test('global admission, unsafe options and read-only projects are rejected', async () => {
  assert.throws(() => setup(2, true).service.start(7, 's', {}), /read-only/)
  const a = setup(),
    b = setup()
  assert.throws(() => a.service.start(7, 's', { maxFunctions: 1001 }), /limit|1000|Invalid/)
  const task = a.service.start(7, 's', {})
  assert.throws(() => b.service.start(7, 's', {}), /active|running|one/i)
  a.service.cancel(7, task.id)
  await done(a.service, task.id)
})

test('oversized query results stop with partial coverage and preserve earlier results', async () => {
  const { service, saved, backend } = setup()
  backend.getDisassembly = async () => 'x'.repeat(9 * 1024 * 1024)
  const task = service.start(7, 's', {})
  const result = await done(service, task.id)
  assert.equal(result.state, 'partial')
  assert.ok(result.warnings.some((x) => /budget|limit|MiB/.test(x)))
  assert.ok(saved.includes('getFunctions'))
  assert.equal(saved.includes('getDisassembly'), false)
})

test('explicit IR paging detects repeated cursors instead of hanging', async () => {
  const { service, backend } = setup(1)
  backend.getIRPage = async () => ({
    nextCursor: 'same',
    status: 'success',
    statements: [],
    warnings: []
  })
  const task = service.start(7, 's', { ir: true, decompile: true })
  const result = await done(service, task.id)
  assert.equal(result.state, 'partial')
  assert.ok(result.warnings.some((x) => /cursor/i.test(x)))
  assert.ok(result.queriesCompleted < 480)
})

test('a complete bounded traversal reports completed counts without claiming unrequested decompilation', async () => {
  const { service, saved } = setup(1)
  const task = service.start(7, 's', {})
  const result = await done(service, task.id)
  assert.equal(result.state, 'completed')
  assert.equal(result.functionsCompleted, 1)
  assert.equal(result.queriesCompleted, 14)
  assert.equal(result.queriesFailed, 0)
  assert.equal(saved.includes('decompileFunction'), false)
})

test('binary identity failure stops before any native query or cache observation', async () => {
  const { service, saved, calls, manager } = setup()
  manager.verifySession = async () => {
    throw Error('Binary file replaced')
  }
  const task = service.start(7, 's', {})
  const result = await done(service, task.id)
  assert.equal(result.state, 'failed')
  assert.equal(saved.length, 0)
  assert.equal(calls.length, 0)
  assert.ok(result.warnings.some((x) => /replaced/.test(x)))
})

test('total result bytes and cache entry count are bounded independently', async () => {
  const bytes = setup(10)
  bytes.backend.getDisassembly = async () => 'x'.repeat(7 * 1024 * 1024)
  const byteTask = bytes.service.start(7, 's', {})
  const byteResult = await done(bytes.service, byteTask.id)
  assert.equal(byteResult.state, 'partial')
  assert.ok(byteResult.bytesSaved <= 32 * 1024 * 1024)
  assert.ok(byteResult.warnings.some((x) => /32 MiB/.test(x)))
  const count = setup(1000)
  const countTask = count.service.start(7, 's', {})
  const countResult = await done(count.service, countTask.id)
  assert.equal(countResult.state, 'partial')
  assert.equal(countResult.queriesCompleted, 480)
  assert.ok(countResult.warnings.some((x) => /480/.test(x)))
})

test('deadline expiry stops subsequent queries without discarding completed observations', async (context) => {
  context.mock.timers.enable({ apis: ['Date'], now: Date.now() })
  const { service, saved, backend } = setup()
  backend.getBinaryInfo = async () => {
    context.mock.timers.tick(120001)
    return {}
  }
  const task = service.start(7, 's', {})
  const result = await done(service, task.id)
  assert.equal(result.state, 'partial')
  assert.ok(result.warnings.some((x) => /deadline/.test(x)))
  assert.deepEqual(saved, ['getFunctions'])
})

test('a failed capability keeps successful results and marks partial coverage', async () => {
  const { service, saved, backend } = setup(1)
  backend.getBasicBlocks = async () => {
    throw Error('Unsupported capability')
  }
  const task = service.start(7, 's', {})
  const result = await done(service, task.id)
  assert.equal(result.state, 'partial')
  assert.equal(result.queriesFailed, 1)
  assert.ok(saved.includes('getControlFlowGraph'))
  assert.ok(saved.includes('getFunctions'))
})

test('a silent observation rejection reports zero retained results rather than a complete snapshot', async () => {
  const { manager } = setup(1)
  const projects = {
    get: () => ({ readOnly: false, document: { id: 'project-fixture', runs: [] } }),
    observe: async () => {}
  } as unknown as ProjectManager
  const service = new ProjectSnapshot(manager, projects)
  const task = service.start(7, 's', {})
  const result = await done(service, task.id)
  assert.equal(result.state, 'partial')
  assert.equal(result.queriesCompleted, 14)
  assert.equal(result.queriesRetained, 0)
  assert.equal(result.bytesSaved, 0)
  assert.ok(result.warnings.some((x) => /not retained/.test(x)))
})
