import assert from 'node:assert/strict'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { binaryIdentities } from '../../src/main/analysis/BinaryIdentity.ts'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { WorkspaceSessionManager } from '../../src/main/workspace/WorkspaceSessionManager.ts'
import type { WorkspaceBinding, WorkspaceContext } from '../../src/shared/workspace-session.ts'

const pathA = fileURLToPath(new URL('../samples/generated/demo_arm64_O0', import.meta.url))
const pathB = fileURLToPath(new URL('../samples/generated/demo_x86_64.elf', import.meta.url))

function childPid(engine: RizinEngine, sessionId: string): number {
  const pid = engine['get'](sessionId).proc.pid
  assert.ok(typeof pid === 'number')
  return pid
}

class ObservedRizin extends RizinEngine {
  readonly created = Promise.withResolvers<string>()

  override openBinary(
    path?: string,
    onCreated?: (sessionId: string) => void
  ): ReturnType<RizinEngine['openBinary']> {
    return super.openBinary(path, (sessionId) => {
      onCreated?.(sessionId)
      this.created.resolve(sessionId)
    })
  }
}

test('real Rizin workspace sessions isolate binaries and release actual PIDs', async () => {
  const engines = new EngineManager()
  const engine = new RizinEngine()
  engines.register(engine)
  const bind = async (binaryId: string, path: string): Promise<WorkspaceBinding> => ({
    projectId: 'project',
    projectEpoch: 1,
    binaryId,
    binarySha256: (await binaryIdentities.capture(path)).binarySha256
  })
  const [a, b] = await Promise.all([bind('a', pathA), bind('b', pathB)])
  const members = new Map([
    ['a', a],
    ['b', b]
  ])
  const staged: string[] = []
  const sessions = new WorkspaceSessionManager(engines, {
    validate(owner, binding) {
      assert.equal(owner, 7)
      assert.deepEqual(binding, members.get(binding.binaryId))
    },
    async stage(_owner, context) {
      staged.push(context.binaryId)
    }
  })
  try {
    const [{ context: first }, { context: second }, { context: duplicate }] = await Promise.all([
      sessions.open(7, a, pathA, 'rizin', 'fast'),
      sessions.open(7, b, pathB, 'rizin', 'fast'),
      sessions.open(7, a, pathA, 'rizin', 'fast')
    ])
    assert.notEqual(first.sessionId, second.sessionId)
    assert.deepEqual(duplicate, first)
    assert.equal(first.analysisRevision, 1)
    assert.equal(second.analysisRevision, 1)
    assert.match(first.analysisConfigHash, /^[a-f0-9]{64}$/)
    assert.equal(first.backend, 'rizin')
    const pidA = childPid(engine, first.sessionId)
    const pidB = childPid(engine, second.sessionId)
    assert.notEqual(pidA, pidB)

    const inspect = (context: WorkspaceContext, detailed = false): Promise<string> =>
      sessions.withQuery(7, context, async (sid) => {
        const functions = await engine.getFunctions(sid)
        const fn = functions.find((row) => /sum_(?:selected|values)/.test(row.name)) ?? functions[0]
        assert.ok(fn)
        const graph = await engine.getControlFlowGraph(sid, fn.address)
        assert.ok(graph.blocks.length)
        assert.ok((await engine.getDisassembly(sid, fn.address)).length)
        const info = await engine.getBinaryInfo(sid)
        if (detailed) {
          assert.ok(
            (await engine.getIRPage(sid, fn.address, 'rizin-il', undefined, 2)).statements.length
          )
          if (info.decompilerAvailable)
            assert.ok((await engine.decompileFunction(sid, fn.address)).code.trim())
        }
        return info.format
      })
    assert.match(await inspect(first, true), /mach/i)
    assert.match(await inspect(second), /elf/i)
    await assert.rejects(sessions.withQuery(8, first, async () => 'wrong owner'))
    await assert.rejects(
      sessions.withQuery(7, { ...first, binaryId: 'b' }, async () => 'wrong binary')
    )

    const updated = (await sessions.reanalyze(7, second, 'full')).context
    assert.equal(updated.sessionId, second.sessionId)
    assert.equal(updated.analysisRevision, 2)
    assert.notEqual(updated.requestGeneration, second.requestGeneration)
    assert.deepEqual(sessions.context(7, 'project', 'b', 'rizin'), updated)
    await assert.rejects(inspect(second), /stale/)
    assert.match(await inspect(updated, true), /elf/i)

    const compare = await engines.openBinary(pathA, 'rizin', '7', 'compare', 'fast')
    assert.equal(compare.sessionId, first.sessionId)
    await assert.rejects(sessions.reanalyze(7, first, 'full'), /Compare/)
    await sessions.closeBinary(7, 'project', 'a')
    assert.deepEqual(staged, ['a'])
    assert.equal(engines.leaseCount(first.sessionId), 1)
    await assert.rejects(inspect(first))
    assert.match(await inspect(updated), /elf/i)
    process.kill(pidA, 0)
    await engines.releaseBinary(compare.sessionId, 'compare')
    assert.throws(() => process.kill(pidA, 0), { code: 'ESRCH' })

    const started = Promise.withResolvers<string>()
    engines.setLogger((sid, line) => {
      if (line.includes('Starting fast static analysis')) started.resolve(sid)
    })
    const canceled = assert.rejects(sessions.open(7, a, pathA, 'rizin', 'fast'), /closed/)
    const canceledSid = await started.promise
    const canceledPid = childPid(engine, canceledSid)
    await sessions.closeBinary(7, 'project', 'a')
    await canceled
    assert.throws(() => process.kill(canceledPid, 0), { code: 'ESRCH' })
    assert.match(await inspect(updated), /elf/i)

    const settings = engines.getSettings()
    settings.engines.rizin.timeoutMs++
    engines.configure(settings)
    await assert.rejects(sessions.reanalyze(7, updated, 'full'), /configuration changed/)
    const configured = (await sessions.open(7, b, pathB, 'rizin', 'full')).context
    assert.notEqual(configured.analysisConfigHash, updated.analysisConfigHash)
    assert.notEqual(configured.sessionId, updated.sessionId)
    assert.throws(() => process.kill(pidB, 0), { code: 'ESRCH' })
    const configuredPid = childPid(engine, configured.sessionId)

    await sessions.closeProject(7, 'project')
    assert.deepEqual(sessions.list(7, 'project'), [])
    assert.throws(() => process.kill(configuredPid, 0), { code: 'ESRCH' })
  } finally {
    await sessions.closeOwner(7)
    await engines.closeAll()
  }
})

test('closing a project cancels an actual pending Rizin open and permits a fresh retry', async () => {
  const core = new EngineManager()
  const engine = new ObservedRizin()
  core.register(engine)
  const binding = {
    projectId: 'project',
    projectEpoch: 1,
    binaryId: 'binary',
    binarySha256: (await binaryIdentities.capture(pathA)).binarySha256
  }
  const staged: string[] = []
  const sessions = new WorkspaceSessionManager(core, {
    validate(owner, actual) {
      assert.equal(owner, 7)
      assert.deepEqual(actual, binding)
    },
    async stage(_owner, context) {
      staged.push(context.sessionId)
    }
  })
  try {
    const opening = assert.rejects(sessions.open(7, binding, pathA, 'rizin', 'fast'), /closed/)
    const pending = await engine.created.promise
    const pid = childPid(engine, pending)
    await sessions.closeProject(7, binding.projectId)
    await opening
    assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
    assert.deepEqual(sessions.list(7, binding.projectId), [])
    assert.deepEqual(staged, [])

    const retry = await sessions.open(7, binding, pathA, 'rizin', 'fast')
    assert.notEqual(retry.context.sessionId, pending)
    assert.equal(retry.context.analysisRevision, 1)
    const retryPid = childPid(engine, retry.context.sessionId)
    await sessions.closeSession(7, retry.context)
    assert.deepEqual(staged, [retry.context.sessionId])
    assert.throws(() => process.kill(retryPid, 0), { code: 'ESRCH' })
  } finally {
    await sessions.closeOwner(7)
    await core.closeAll()
  }
})
