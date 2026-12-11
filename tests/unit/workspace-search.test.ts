import test from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import { ProjectDatabase } from '../../src/main/project/ProjectDatabase.ts'
import { binaryIdentities } from '../../src/main/analysis/BinaryIdentity.ts'
import type { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import type { ProjectSearchPage, ProjectSearchRequest } from '../../src/shared/project-search.ts'
import type { ProjectSearch } from '../../src/main/project/ProjectSearch.ts'

const paths = [
  resolve('tests/samples/generated/demo_x86_64.elf'),
  resolve('tests/samples/generated/demo_aarch64.elf')
]
async function completed(
  search: ProjectSearch,
  projectId: string,
  jobId: string,
  limit?: number
): Promise<ProjectSearchPage> {
  for (let attempt = 0; attempt < 100; attempt++) {
    const page = await search.page(1, projectId, jobId, 0, limit)
    if (page.state !== 'running') {
      assert.equal(page.state, 'completed', page.error)
      return page
    }
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
  throw Error('Timed out waiting for saved project search')
}
async function fixture(
  action: (f: {
    projects: ProjectManager
    projectId: string
    binaries: string[]
    path: string
  }) => Promise<void>
): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), 'bstudio-project-search-'))
  const identities = await Promise.all(paths.map((p) => binaryIdentities.capture(p)))
  const engines = {
    getSession: () => ({ analysisRevision: 1 }),
    getIdentity: (sid: string) => identities[Number(sid)],
    getProvenance: async (sid: string) => ({
      binarySha256: identities[Number(sid)].binarySha256,
      engineId: 'rizin',
      engineVersion: 'Search fixture',
      analysisRevision: 1,
      analysisConfigHash: 'config',
      elapsedMs: 1,
      cacheHit: false,
      completeness: 'complete',
      addressSpace: Number(sid) ? 'ram' : 'virtual',
      warnings: [],
      timings: {}
    })
  } as unknown as EngineManager
  const projects = new ProjectManager(engines)
  try {
    const projectId = (await projects.create(1, 'Search fixture')).document.id
    const imported = await projects.addBinaries(1, projectId, paths)
    const binaries = imported.document.binaries.map((row) => row.id)
    for (const [index, id] of binaries.entries()) {
      const sid = String(index)
      projects.bindObservation(1, projectId, id, sid)
      const functions = Array.from({ length: index ? 1 : 201 }, (_, n) => ({
        name: `common_function_${n}`,
        address: `0x${(0x1000 + n).toString(16)}`,
        size: '1',
        bits: 64,
        type: 'fcn'
      }))
      await projects.observe(1, sid, 'getFunctions', [], functions)
      await projects.observe(
        1,
        sid,
        'getStrings',
        [],
        [
          { string: 'irrelevant', address: '0x2000' },
          { string: 'indexed_phrase', address: '0x3000' }
        ]
      )
      await projects.observe(1, sid, 'decompileFunction', ['0x1000'], { code: 'indexed_phrase' })
      const run = projects.binaryRuns(1, projectId, id)[0]
      const now = new Date().toISOString()
      projects.setBinaryWorkspace(1, projectId, { binaryId: id, runId: run.id, view: {} }, [
        {
          id: randomUUID(),
          binaryId: id,
          runId: run.id,
          kind: 'bookmark',
          address: '0x1000',
          addressSpace: run.provenance.addressSpace,
          fileOffset: '0x20',
          content: 'indexed_phrase',
          createdAt: now,
          updatedAt: now
        }
      ])
    }
    const path = join(dir, 'search.bstudio')
    await projects.save(1, path)
    await action({ projects, projectId, binaries, path })
  } finally {
    await projects.closeAll()
    await rm(dir, { recursive: true, force: true })
  }
}

test('scoped saved index search preserves binary and run evidence for the same address', async () =>
  fixture(async ({ projects, projectId, binaries }) => {
    const { ProjectSearch } = await import('../../src/main/project/ProjectSearch.ts')
    const search = new ProjectSearch(projects)
    async function page(request: ProjectSearchRequest, limit?: number): Promise<ProjectSearchPage> {
      const job = search.start(1, projectId, request)
      return completed(search, projectId, job.id, limit)
    }
    const scoped = await page({
      text: 'common_function',
      scope: { kind: 'current', binaryId: binaries[1] }
    })
    assert.equal(scoped.truncated, false)
    assert.equal(scoped.results.length, 1)
    assert.deepEqual(
      scoped.results.map((row) => [row.binaryId, row.address, row.addressSpace, row.kind]),
      [[binaries[1], '0x1000', 'ram', 'functions']]
    )
    assert.equal(scoped.results[0].runId, projects.binaryRuns(1, projectId, binaries[1])[0].id)
    assert.equal(scoped.results[0].engineId, 'rizin')
    const matches = await page({
      text: 'indexed_phrase',
      scope: { kind: 'open', binaryIds: binaries }
    })
    assert.equal(matches.results.length, 6)
    const strings = matches.results.filter((row) => row.kind === 'strings')
    assert.ok(strings.every((row) => row.address === undefined && row.navigation === 'none'))
    const anchors = matches.results.filter((row) => row.kind !== 'strings')
    assert.ok(anchors.every((row) => row.address === '0x1000' && row.navigation === 'virtual'))
    assert.equal(matches.results.filter((row) => row.fileOffset === '0x20').length, 2)
    const saved = await page({ text: 'common_function', scope: { kind: 'project' } }, 50)
    assert.equal(saved.count, 200)
    assert.equal(saved.truncated, true)
    assert.equal(saved.results.length, 50)
    assert.equal(saved.nextOffset, 50)
  }))

test('search evidence comes from saved records and an external write invalidates retained pages', async () =>
  fixture(async ({ projects, projectId, binaries, path }) => {
    const { ProjectSearch } = await import('../../src/main/project/ProjectSearch.ts')
    const search = new ProjectSearch(projects)
    const saved = projects.get(1)!.document
    const bookmark = saved.annotations.find((row) => row.binaryId === binaries[0])!
    projects.setBinaryWorkspace(1, projectId, { binaryId: binaries[0], view: {} }, [
      { ...bookmark, address: '0x9001', content: 'unsaved content' }
    ])
    const job = search.start(1, projectId, {
      text: 'indexed_phrase',
      scope: { kind: 'current', binaryId: binaries[0] },
      kinds: ['bookmarks']
    })
    const page = await completed(search, projectId, job.id)
    assert.equal(page.results[0].address, '0x1000')
    assert.equal(page.results[0].text, 'indexed_phrase')
    await projects.save(1, path)
    const retained = search.start(1, projectId, {
      text: 'unsaved content',
      scope: { kind: 'project' },
      kinds: ['bookmarks']
    })
    await completed(search, projectId, retained.id)
    const other = await ProjectDatabase.open(path)
    try {
      await other.save(saved)
      await assert.rejects(search.page(1, projectId, retained.id), /another window/)
    } finally {
      await other.close()
    }
    assert.throws(
      () =>
        search.start(1, projectId, {
          text: 'indexed_phrase',
          scope: { kind: 'project' },
          source: 'live'
        }),
      /Live cross-file search is unavailable/
    )
  }))

test('saved project search rejects foreign access, cancelled results and removed source ownership', async () =>
  fixture(async ({ projects, projectId, binaries }) => {
    const { ProjectSearch } = await import('../../src/main/project/ProjectSearch.ts')
    const search = new ProjectSearch(projects)
    const request: ProjectSearchRequest = {
      text: 'indexed_phrase',
      scope: { kind: 'current', binaryId: binaries[0] }
    }
    const cancelled = search.start(1, projectId, request)
    await assert.rejects(search.page(2, projectId, cancelled.id), /own|unknown/i)
    search.cancel(1, projectId, cancelled.id)
    assert.equal((await search.page(1, projectId, cancelled.id)).state, 'cancelled')
    const obsolete = search.start(1, projectId, request)
    const impact = projects.removeImpact(1, projectId, binaries[0])
    await projects.removeBinary(1, projectId, binaries[0], impact.token)
    await assert.rejects(search.page(1, projectId, obsolete.id), /binary|stale/i)
  }))

test('live project search uses explicit scoped sessions, invalidates revisions and cancels late results', async () =>
  fixture(async ({ projects, projectId, binaries }) => {
    const { ProjectSearch } = await import('../../src/main/project/ProjectSearch.ts')
    let revision = 1
    let unblock: (() => void) | undefined
    let captured: AbortSignal | undefined
    const search = new ProjectSearch(projects, async (owner, pid, ids, request, signal) => {
      assert.equal(owner, 1)
      assert.equal(pid, projectId)
      assert.deepEqual(ids, [binaries[1]])
      assert.equal(request.source, 'live')
      const expected = revision
      captured = signal
      if (request.text === 'delayed')
        await new Promise<void>((done) => {
          unblock = done
        })
      return {
        results: [
          {
            id: 'observed',
            kind: 'functions',
            binaryId: binaries[1],
            binaryName: 'live',
            source: 'live',
            completeness: 'partial',
            navigation: 'none',
            text: request.text
          }
        ],
        truncated: false,
        warnings: [],
        validate() {
          signal.throwIfAborted()
          if (revision !== expected) throw Error('Live analysis changed')
        }
      }
    })
    const request: ProjectSearchRequest = {
      text: 'current',
      source: 'live',
      scope: { kind: 'current', binaryId: binaries[1] }
    }
    const first = search.start(1, projectId, request)
    const actual = await completed(search, projectId, first.id)
    assert.equal(actual.results[0].source, 'live')
    revision++
    await assert.rejects(search.page(1, projectId, first.id), /Live analysis changed/)
    const delayed = search.start(1, projectId, { ...request, text: 'delayed' })
    assert.ok(unblock)
    search.cancel(1, projectId, delayed.id)
    assert.equal(captured?.aborted, true)
    unblock()
    await new Promise((resolve) => setImmediate(resolve))
    const page = await search.page(1, projectId, delayed.id)
    assert.equal(page.state, 'cancelled')
    assert.deepEqual(page.results, [])
    search.close(1)
  }))
