import test from 'node:test'
import assert from 'node:assert/strict'
import { SearchService } from '../../src/main/search/SearchService.ts'
function manager(): {
  backend: () => unknown
  getSession: () => { analysisRevision: number }
  getProvenance: () => Promise<{ analysisRevision: number; analysisConfigHash: string }>
  verifySession: () => Promise<void>
  getIdentity: () => { path: string }
  bump: () => number
} {
  let revision = 1
  return {
    backend: () => ({
      getFunctions: async () => [
        { name: 'alpha', address: '0x10' },
        { name: 'alpha2', address: '0x20' },
        { name: 'beta', address: '0x30' }
      ],
      decompileFunction: async (_, a) => ({
        code: 'real cached code ' + a,
        annotations: [],
        addressMap: {}
      })
    }),
    getSession: () => ({ analysisRevision: revision }),
    getProvenance: async () => ({ analysisRevision: revision, analysisConfigHash: 'x' }),
    verifySession: async () => {},
    getIdentity: () => ({ path: '/not-used' }),
    bump: () => revision++
  }
}
async function done(
  service: SearchService,
  id: string,
  sid = 's'
): Promise<import('../../src/shared/search.ts').SearchPage> {
  for (let n = 0; n < 200; n++) {
    const p = await service.getSearchPage(sid, id, 0, 1)
    if (p.state !== 'running') return p
    await new Promise((r) => setTimeout(r, 10))
  }
  throw Error('timeout')
}
test('service pages results, enforces session job ownership and rejects stale revision', async () => {
  const m = manager(),
    s = new SearchService(
      m as unknown as import('../../src/main/engines/core/EngineManager.ts').EngineManager
    )
  try {
    const job = await s.startSearch('s', { kind: 'functions', text: 'alpha' })
    const page = await done(s, job.id)
    assert.equal(page.count, 2)
    assert.equal(page.results.length, 1)
    assert.equal(page.nextOffset, 1)
    assert.equal((await s.getSearchPage('s', job.id, 1, 1)).results[0].address, '0x20')
    await assert.rejects(s.getSearchPage('other', job.id), /session/i)
    m.bump()
    await assert.rejects(s.getSearchPage('s', job.id), /revision/i)
  } finally {
    await s.closeAll()
  }
})
test('cached C is only observed cache unless explicit index requested', async () => {
  const m = manager(),
    s = new SearchService(
      m as unknown as import('../../src/main/engines/core/EngineManager.ts').EngineManager
    )
  try {
    let job = await s.startSearch('s', { kind: 'cached-c', text: 'cached' })
    assert.equal((await done(s, job.id)).count, 0)
    s.rememberDecompile('s', '0x10', { code: 'real cached code', annotations: [], addressMap: {} })
    job = await s.startSearch('s', { kind: 'cached-c', text: 'cached' })
    assert.equal((await done(s, job.id)).count, 1)
    const index = await s.startCIndex('s', {})
    let state = index
    while (state.state === 'running') {
      await new Promise((r) => setTimeout(r, 10))
      state = await s.getCIndex('s', index.id)
    }
    assert.equal(state.completedFunctions, 3)
    assert.equal(state.partial, false)
    job = await s.startSearch('s', { kind: 'cached-c', text: 'cached', cScope: 'indexed' })
    assert.equal((await done(s, job.id)).count, 3)
  } finally {
    await s.closeAll()
  }
})

test('C index cancellation reports waiting native call and prevents following decompiles', async () => {
  const m = manager()
  let finish: ((value: { code: string }) => void) | undefined
  let calls = 0
  const backend = {
    getFunctions: async () => [
      { name: 'a', address: '0x1' },
      { name: 'b', address: '0x2' }
    ],
    decompileFunction: async (): Promise<{ code: string }> => {
      calls++
      return new Promise((resolve) => {
        finish = resolve
      })
    }
  }
  m.backend = () => backend
  const s = new SearchService(
    m as unknown as import('../../src/main/engines/core/EngineManager.ts').EngineManager
  )
  try {
    const job = await s.startCIndex('s')
    while (!finish) await new Promise((resolve) => setTimeout(resolve, 5))
    await s.cancelCIndex('s', job.id)
    assert.equal((await s.getCIndex('s', job.id)).state, 'cancelling')
    finish({ code: 'real code' })
    for (let i = 0; i < 100; i++) {
      if ((await s.getCIndex('s', job.id)).state === 'cancelled') break
      await new Promise((resolve) => setTimeout(resolve, 5))
    }
    assert.equal((await s.getCIndex('s', job.id)).state, 'cancelled')
    assert.equal(calls, 1)
  } finally {
    await s.closeAll()
  }
})

test('Tasks retry uses retained validated snapshot and rejects revision changes', async () => {
  const m = manager(),
    s = new SearchService(
      m as unknown as import('../../src/main/engines/core/EngineManager.ts').EngineManager
    )
  try {
    const failed = await s.startSearch('s', { kind: 'functions', text: '[', regex: true })
    assert.equal((await done(s, failed.id)).state, 'failed')
    const retry = await s.retryTask('s', failed.id)
    assert.notEqual(retry.id, failed.id)
    assert.equal((await done(s, retry.id)).state, 'failed')
    const indexed = await s.startCIndex('s', { maxFunctions: 1 })
    await s.cancelCIndex('s', indexed.id)
    while ((await s.getCIndex('s', indexed.id)).state === 'cancelling')
      await new Promise((resolve) => setTimeout(resolve, 5))
    const indexedRetry = await s.retryTask('s', indexed.id)
    assert.equal(indexedRetry.taskType, 'indexing')
    while ((await s.getCIndex('s', indexedRetry.id)).state === 'running')
      await new Promise((resolve) => setTimeout(resolve, 5))
    assert.equal((await s.getCIndex('s', indexedRetry.id)).completedFunctions, 1)
    m.bump()
    await assert.rejects(s.retryTask('s', failed.id), /revision/i)
  } finally {
    await s.closeAll()
  }
})
