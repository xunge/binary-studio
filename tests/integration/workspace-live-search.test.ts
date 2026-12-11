import test from 'node:test'
import assert from 'node:assert/strict'
import { appendFile, copyFile, mkdtemp, rm } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import { ProjectSearch } from '../../src/main/project/ProjectSearch.ts'
import { WorkspaceSessionManager } from '../../src/main/workspace/WorkspaceSessionManager.ts'
import { workspaceLiveSearch } from '../../src/main/workspace/WorkspaceLiveSearch.ts'

test('real equal-VA binaries retain separate live search, saved observations and native PIDs', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'bstudio-equal-va-'))
  const paths = [join(directory, 'original.elf'), join(directory, 'tail-variant.elf')]
  for (const path of paths) await copyFile(resolve('tests/samples/generated/demo_x86_64.elf'), path)
  // An inert file tail changes content identity without changing the ELF virtual address layout.
  await appendFile(paths[1], Buffer.from('Binary Studio equal-VA integration fixture\n'))
  const engines = new EngineManager(),
    engine = new RizinEngine()
  engines.register(engine)
  const projects = new ProjectManager(engines)
  const broker = new WorkspaceSessionManager(engines, {
    validate: (owner, binding) => projects.validateWorkspaceBinding(owner, binding),
    stage: (owner) => projects.flushRecovery(owner),
    acquired: (owner, context) =>
      projects.bindObservation(owner, context.projectId, context.binaryId, context.sessionId),
    released: (owner, context) => projects.unbindObservation(owner, context.sessionId)
  })
  try {
    const { document } = await projects.create(1, 'Equal VA')
    const imported = await projects.addBinaries(1, document.id, paths)
    const binaries = imported.document.binaries
    assert.notEqual(binaries[0].sha256, binaries[1].sha256)
    const opened = await Promise.all(
      binaries.map((b, i) =>
        broker.open(
          1,
          {
            projectId: document.id,
            projectEpoch: projects.epoch(1),
            binaryId: b.id,
            binarySha256: b.sha256
          },
          paths[i],
          'rizin',
          'fast'
        )
      )
    )
    const pids = opened.map(({ context }) => engine['get'](context.sessionId).proc.pid!)
    assert.equal(new Set(pids).size, 2)
    const functions = await Promise.all(
      opened.map(({ context }) =>
        broker.withQuery(1, context, async (sid) => {
          const rows = await engine.getFunctions(sid)
          await projects.observe(1, sid, 'getFunctions', [], rows)
          return rows
        })
      )
    )
    const names = functions.map((rows) => rows.find((f) => /sum_values/.test(f.name))!)
    assert.ok(names.every(Boolean))
    assert.equal(names[0].address, names[1].address)
    const search = new ProjectSearch(
      projects,
      workspaceLiveSearch(projects, engines, () => broker)
    )
    const job = search.start(1, document.id, {
      text: 'sum_values',
      scope: { kind: 'project' },
      kinds: ['functions'],
      source: 'live'
    })
    let page = await search.page(1, document.id, job.id)
    for (let n = 0; page.state === 'running' && n < 200; n++) {
      await new Promise((done) => setTimeout(done, 10))
      page = await search.page(1, document.id, job.id)
    }
    assert.equal(page.state, 'completed', page.error)
    assert.equal(page.results.length, 2)
    assert.equal(new Set(page.results.map((r) => r.binaryId)).size, 2)
    assert.ok(
      page.results.every(
        (r) =>
          r.address === names[0].address &&
          r.engineId === 'rizin' &&
          r.navigation === 'virtual' &&
          r.runId &&
          r.source === 'live'
      )
    )
    await broker.closeBinary(1, document.id, binaries[0].id)
    await assert.rejects(search.page(1, document.id, job.id), /Live analysis changed/)
    assert.ok((await engine.getDisassembly(opened[1].context.sessionId, names[1].address)).length)
    await broker.closeOwner(1)
    for (const pid of pids) assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
    search.close(1)
  } finally {
    await broker.closeOwner(1)
    await projects.closeAll()
    await engines.closeAll()
    await rm(directory, { recursive: true, force: true })
  }
})
