import test from 'node:test'
import assert from 'node:assert/strict'
import { createProjectAnalysis, snapshotSession } from '../../src/renderer/src/lib/project-api.ts'
import type { AnalysisApi } from '../../src/shared/types/index.ts'
import type { ProjectApi, ProjectHandle } from '../../src/shared/project.ts'

function fixture(): { calls: unknown[][]; handle: ProjectHandle; live: AnalysisApi & ProjectApi } {
  const calls: unknown[][] = []
  const run = {
    id: 'run-a',
    cache: [],
    createdAt: '2026-12-07T00:00:00.000Z',
    binaryId: 'binary-a',
    functions: [{ address: '0xfffffffffffffff0', name: 'saved' }],
    provenance: { engineId: 'ghidra' }
  }
  const handle = {
    document: {
      runs: [run],
      annotations: [],
      binaries: [{ id: 'binary-a', info: { name: 'sample' } }]
    }
  } as unknown as ProjectHandle
  const live = {
    startSearch: async () => {
      throw Error('must not start engine search')
    },
    getSearchPage: async () => {
      throw Error('must not query engine search')
    },
    cancelSearch: async () => {
      throw Error('must not cancel engine search')
    },
    projectSearch: async (...args: unknown[]) => {
      calls.push(['projectSearch', ...args])
      return [
        {
          kind: 'function',
          id: 'run-a:["0xfffffffffffffff0","ram"]',
          text: 'saved 0xfffffffffffffff0'
        },
        {
          kind: 'function',
          id: 'different-run:["0xfffffffffffffff0","ram"]',
          text: 'saved other binary'
        }
      ]
    },
    getFunctions: async (...args: unknown[]) => {
      calls.push(['liveFunctions', ...args])
      return []
    },
    getIRPage: async (...args: unknown[]) => {
      calls.push(['liveIR', ...args])
      return {}
    },
    getDisassembly: async (...args: unknown[]) => {
      calls.push(['liveDisassembly', ...args])
      return []
    },
    openBinary: async (...args: unknown[]) => {
      calls.push(['openBinary', ...args])
      return {}
    },
    analyzeBinary: async (...args: unknown[]) => {
      calls.push(['analyzeBinary', ...args])
    },
    closeBinary: async (...args: unknown[]) => {
      calls.push(['closeBinary', ...args])
    },
    projectRead: async (...args: unknown[]) => {
      calls.push(['projectRead', ...args])
      if (args[1] === 'getDisassembly') throw new Error('Not Cached')
      return { statements: [] }
    }
  } as unknown as AnalysisApi & ProjectApi
  return { calls, handle, live }
}
test('snapshot functions preserve lossless addresses without starting an engine', async () => {
  const { calls, handle, live } = fixture()
  const api = createProjectAnalysis(
    live,
    () => handle,
    () => true
  )
  const result = await api.getFunctions(snapshotSession('run-a'))
  assert.equal(result[0]?.address, '0xfffffffffffffff0')
  await assert.rejects(api.analyzeBinary(snapshotSession('run-a')), /Not Cached/)
  await assert.rejects(api.openBinary('/tmp/binary'), /Resume Live/)
  await api.closeBinary(snapshotSession('run-a'))
  assert.deepEqual(calls, [])
})
test('offline cache reads isolate run and method and preserve optional argument positions', async () => {
  const { calls, handle, live } = fixture()
  const api = createProjectAnalysis(
    live,
    () => handle,
    () => true
  )
  await api.getIRPage(snapshotSession('run-a'), '0xfffffffffffffff0', 'pcode', undefined, 100)
  assert.deepEqual(calls, [
    ['projectRead', 'run-a', 'getIRPage', ['0xfffffffffffffff0', 'pcode', null, 100]]
  ])
  await assert.rejects(api.getDisassembly(snapshotSession('run-a'), '0x1000'), /Not Cached/)
  await assert.rejects(api.getIRPage('historic-runtime-id', '0x1000', 'pcode'), /Not Cached/)
  assert.equal(calls.length, 2)
})
test('unknown snapshot cannot fall through and live sessions retain existing behavior', async () => {
  const { calls, handle, live } = fixture()
  const api = createProjectAnalysis(live, () => handle)
  await assert.rejects(api.getFunctions(snapshotSession('unknown')), /no longer open/)
  await api.getFunctions('real-session')
  assert.deepEqual(calls, [['liveFunctions', 'real-session']])
})
test('offline global search reads persisted index and isolates active run without engine search', async () => {
  const { calls, handle, live } = fixture()
  const api = createProjectAnalysis(
    live,
    () => handle,
    () => true
  )
  const session = snapshotSession('run-a')
  const job = await api.startSearch(session, { kind: 'functions', text: 'saved' })
  const page = await api.getSearchPage(session, job.id)
  assert.equal(page.state, 'completed')
  assert.equal(page.results.length, 1)
  assert.equal(page.results[0]?.address, '0xfffffffffffffff0')
  assert.match(page.results[0]!.context, /Saved Snapshot/)
  assert.deepEqual(calls, [['projectSearch', 'saved']])
  await assert.rejects(api.startSearch(session, { kind: 'bytes', text: 'ff' }), /Not Cached/)
})
test('frozen contextBridge API methods can be wrapped without Proxy invariant violations', async () => {
  const { calls, handle, live } = fixture()
  let subscribed = false
  const frozen = Object.freeze({
    ...live,
    onLog: (): (() => void) => {
      subscribed = true
      return () => {
        subscribed = false
      }
    },
    projectCreate: async (): Promise<ProjectHandle> => handle
  })
  const api = createProjectAnalysis(
    frozen,
    () => handle,
    () => true
  )
  const unsubscribe = api.onLog(() => {})
  assert.equal(subscribed, true)
  assert.equal(await api.projectCreate('frozen bridge'), handle)
  assert.equal((await api.getFunctions(snapshotSession('run-a')))[0]?.address, '0xfffffffffffffff0')
  unsubscribe()
  assert.equal(subscribed, false)
  assert.deepEqual(calls, [])
})
