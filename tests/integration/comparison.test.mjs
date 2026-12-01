/* eslint-disable @typescript-eslint/explicit-function-return-type -- Native Node integration tests use JavaScript helpers. */
import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { Radare2Engine } from '../../src/main/engines/radare2/Radare2Engine.ts'
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { MultiEngineAnalysis } from '../../src/main/analysis/MultiEngineAnalysis.ts'
import { ComparisonExport } from '../../src/main/analysis/ComparisonExport.ts'
import {
  matchFunctions,
  comparisonStatistics,
  compareInstructions,
  compareControlFlowGraphs
} from '../../src/shared/comparison.ts'

const ids = ['rizin', 'radare2', 'ghidra']
const root = new URL('../samples/generated/', import.meta.url).pathname
const constructors = [RizinEngine, Radare2Engine, GhidraEngine]
const detected = await Promise.all(
  constructors.map(async (Engine) => {
    const engine = new Engine()
    try {
      return await engine.detect()
    } finally {
      await engine.closeAll()
    }
  })
)
const unavailable = detected
  .filter((engine) => !engine.available)
  .map((engine) => `${engine.id}: ${engine.diagnostic}`)
  .join('; ')
function setup() {
  const manager = new EngineManager(),
    engines = constructors.map((Engine) => new Engine())
  for (const engine of engines) manager.register(engine)
  const multi = new MultiEngineAnalysis(manager),
    exporter = new ComparisonExport(multi, manager)
  manager.setLogger((session, message) => multi.appendLog(session, message))
  return { manager, multi, exporter, engines }
}
async function until(read, done, description, timeout = 180000) {
  const deadline = Date.now() + timeout
  while (Date.now() < deadline) {
    const value = await read()
    if (done(value)) return value
    await new Promise((resolve) => setTimeout(resolve, 25))
  }
  assert.fail(`Timed out waiting for ${description}`)
}
const settled = (job) =>
  job.tasks.every((task) => ['ready', 'failed', 'cancelled'].includes(task.status))
function processes(engines) {
  return engines
    .flatMap((engine) =>
      [...engine.sessions.values()].map((session) => ({
        pid: (session.proc ?? session.child)?.pid,
        directory: session.directory
      }))
    )
    .filter((item) => item.pid || item.directory)
}
async function assertClean(resources) {
  await until(
    () =>
      resources.every(({ pid }) => {
        if (!pid) return true
        try {
          process.kill(pid, 0)
          return false
        } catch (error) {
          if (error.code === 'ESRCH') return true
          throw error
        }
      }),
    Boolean,
    'child process cleanup',
    10000
  )
  for (const resource of resources)
    if (resource.directory) assert.equal(existsSync(resource.directory), false)
}

for (const name of [
  'demo_arm64_O0',
  'demo_x86_64_O0',
  'demo_x86_64.elf',
  'demo_aarch64.elf',
  'demo_x86_64.exe'
]) {
  test(
    `three real engines compare and export ${name}`,
    {
      timeout: 240000,
      skip: unavailable || (!existsSync(root + name) && 'Generate real samples first')
    },
    async () => {
      const { manager, multi, exporter, engines } = setup(),
        owner = `integration:${name}`
      const directory = await mkdtemp(join(tmpdir(), 'binary-studio-comparison-'))
      let job, source
      try {
        source = await manager.openBinary(root + name, 'rizin', owner)
        await manager.ensureAnalyzed(source.sessionId)
        job = await multi.create(owner, source.sessionId, ids, 2)
        const ready = await until(() => multi.get(owner, job.id), settled, 'all three engines')
        assert.deepEqual(
          ready.tasks.map((task) => [task.engineId, task.status, task.error]),
          ids.map((id) => [id, 'ready', undefined])
        )
        const results = ready.tasks.map((task) => task.result)
        assert.equal(new Set(results.map((result) => result.provenance.binarySha256)).size, 1)
        assert.ok(results.every((result) => /^[a-f\d]{64}$/.test(result.provenance.binarySha256)))
        assert.ok(results.every((result) => result.provenance.analysisRevision === 1))
        assert.equal(results[0].sessionId, source.sessionId, 'workbench session is reused')
        assert.equal(results[0].cacheHit, true)
        assert.equal(manager.leaseCount(source.sessionId), 2)
        const rows = matchFunctions(results),
          stats = comparisonStatistics(rows, ids)
        const common =
          rows.find(
            (row) =>
              row.status === 'Exact Match' &&
              ids.every((id) => row.candidates[id]?.length === 1) &&
              ids.some((id) =>
                row.candidates[id][0].function.name.includes(
                  name.includes('.elf') ? 'sum_values' : 'sum_selected'
                )
              )
          ) ??
          rows.find(
            (row) =>
              row.status === 'Exact Match' &&
              ids.every((id) => row.candidates[id]?.length === 1) &&
              ids.every((id) => BigInt(row.candidates[id][0].function.size) > 8n)
          )
        assert.ok(
          common,
          JSON.stringify({
            name,
            rows: rows.map((row) => ({
              status: row.status,
              reasons: row.reasons,
              candidates: row.candidates
            }))
          })
        )
        assert.ok(stats.intersection > 0 && stats.union >= stats.intersection)
        assert.equal(new Set(ids.map((id) => common.candidates[id][0].entryFileOffset)).size, 1)
        const observations = []
        for (const id of ids) {
          const candidate = common.candidates[id][0]
          const data = await multi.query(owner, job.id, id, candidate.function.address)
          assert.equal(data.errors.instructions, undefined)
          assert.equal(data.errors.graph, undefined)
          const capabilities = detected.find((engine) => engine.id === id).capabilities
          if (capabilities.ir) assert.equal(data.errors.ir, undefined)
          else {
            assert.match(data.errors.ir, /unsupported capability/)
            assert.equal(data.ir, undefined)
            assert.equal(data.status, 'unsupported')
          }
          assert.ok(data.instructions?.length > 0)
          assert.ok(
            data.instructions.every((instruction) => instruction.bytes && instruction.mnemonic)
          )
          assert.ok(data.graph?.blocks.length > 0)
          if (detected.find((engine) => engine.id === id).capabilities.decompiler) {
            assert.equal(data.errors.decompile, undefined)
            assert.match(data.decompile?.code, /\{[\s\S]+\}/)
          }
          if (id === 'ghidra') {
            assert.equal(data.ir?.language, 'pcode')
            assert.ok(data.ir.pcode?.length > 0)
          } else if (capabilities.ir)
            assert.ok(data.ir?.instructions.some((instruction) => instruction.text.length > 0))
          const again = await multi.query(owner, job.id, id, candidate.function.address)
          assert.equal(again.cacheHit, true)
          assert.deepEqual(again.instructions, data.instructions)
          assert.equal(again.provenance.analysisRevision, data.provenance.analysisRevision)
          observations.push({ ...results.find((result) => result.engineId === id), ...data })
        }
        const assembly = compareInstructions(observations)
        assert.ok(assembly.rows.length > 0)
        assert.ok(assembly.rows.some((row) => ids.every((id) => row.candidates[id]?.length)))
        const cfg = compareControlFlowGraphs(observations)
        assert.ok(cfg.blocks.length > 0)
        assert.ok(cfg.blocks.some((block) => ids.every((id) => block.candidates[id]?.length)))
        const path = join(directory, 'comparison.jsonl')
        const exporting = exporter.start(owner, job.id, path, { format: 'jsonl', scope: 'queried' })
        const complete = await until(
          () => exporter.get(owner, job.id, exporting.id),
          (value) => value.status !== 'running',
          'JSONL export'
        )
        assert.equal(complete.status, 'complete', complete.error)
        const records = (await readFile(path, 'utf8'))
          .trim()
          .split('\n')
          .map((line) => JSON.parse(line))
        assert.equal(
          records.length,
          results.reduce((sum, result) => sum + result.functions.length, 0)
        )
        for (const id of ids) {
          const record = records.find(
            (record) =>
              record.engine === id &&
              record.function_address === common.candidates[id][0].function.address
          )
          assert.ok(record)
          assert.equal(record.schema_version, 1)
          assert.equal(record.binary_sha256, results[0].provenance.binarySha256)
          assert.equal(record.normalized_address, common.fileOffset)
          assert.equal(record.match_status, 'Exact Match')
          assert.equal(record.field_status.assembly, 'fetched')
          assert.equal(record.field_status.cfg, 'fetched')
          assert.equal(
            record.field_status.ir,
            detected.find((engine) => engine.id === id).capabilities.ir ? 'fetched' : 'unsupported'
          )
          assert.ok(record.assembly.length > 0 && record.cfg.blocks.length > 0)
          if (detected.find((engine) => engine.id === id).capabilities.ir)
            assert.ok(record.intermediate_representation)
          else {
            assert.equal(record.intermediate_representation, null)
            assert.match(record.error.ir, /unsupported capability/)
          }
          assert.equal(record.provenance.engineId, id)
          assert.ok(record.analysis_configuration && Number.isFinite(record.query_time_ms))
        }
        // Real asynchronous export cancellation leaves no published or partial file.
        const cancelledPath = join(directory, 'cancelled.jsonl')
        const cancelling = exporter.start(owner, job.id, cancelledPath, {
          format: 'jsonl',
          scope: 'all'
        })
        exporter.cancel(owner, job.id, cancelling.id)
        const cancelledExport = await until(
          () => exporter.get(owner, job.id, cancelling.id),
          (value) => value.status !== 'running',
          'export cancellation'
        )
        assert.equal(cancelledExport.status, 'cancelled')
        assert.equal(existsSync(cancelledPath), false)
        const failing = exporter.start(
          owner,
          job.id,
          join(directory, 'missing-parent', 'failure.jsonl'),
          { format: 'jsonl', scope: 'queried' }
        )
        const failedExport = await until(
          () => exporter.get(owner, job.id, failing.id),
          (value) => value.status !== 'running',
          'invalid export destination'
        )
        assert.equal(failedExport.status, 'failed')
        assert.match(failedExport.error, /ENOENT/)
        assert.ok((await readdir(directory)).every((file) => !file.endsWith('.tmp')))
        const resources = processes(engines)
        await multi.close(owner, job.id)
        job = undefined
        assert.equal(
          manager.leaseCount(source.sessionId),
          1,
          'closing comparison preserves workbench lease'
        )
        assert.ok((await manager.backend(source.sessionId).getFunctions(source.sessionId)).length)
        await manager.releaseBinary(source.sessionId)
        await assertClean(resources)
        assert.throws(() => manager.getSession(source.sessionId), /Invalid/)
        console.log(
          JSON.stringify({
            sample: name,
            functions: results.map((result) => ({
              engine: result.engineId,
              count: result.functions.length
            })),
            intersection: stats.intersection,
            union: stats.union,
            assemblyRows: assembly.rows.length,
            cfgBlocks: cfg.blocks.length,
            exported: records.length
          })
        )
      } finally {
        if (job) await multi.close(owner, job.id).catch(() => {})
        await manager.closeAll()
        await rm(directory, { recursive: true, force: true })
      }
    }
  )
}

test(
  'real comparison leases, failure isolation, retry, cancellation and cleanup',
  {
    timeout: 180000,
    skip: unavailable || (!existsSync(root + 'demo_arm64_O0') && 'Generate real samples first')
  },
  async () => {
    const { manager, multi, engines } = setup(),
      owner = 'integration:lifecycle',
      jobs = []
    try {
      const source = await manager.openBinary(root + 'demo_arm64_O0', 'rizin', owner)
      await manager.ensureAnalyzed(source.sessionId)
      const settings = manager.getSettings(),
        broken = structuredClone(settings)
      broken.engines.rizin.executablePath = '/nonexistent/binary-studio-integration-rizin'
      manager.configure(broken)
      const failure = await multi.create(owner, source.sessionId, ['rizin', 'radare2'], 2)
      jobs.push(failure.id)
      const failed = await until(
        () => multi.get(owner, failure.id),
        settled,
        'isolated executable failure'
      )
      assert.equal(failed.tasks.find((task) => task.engineId === 'rizin').status, 'failed')
      assert.ok(failed.tasks.find((task) => task.engineId === 'rizin').error)
      assert.equal(failed.tasks.find((task) => task.engineId === 'radare2').status, 'ready')
      manager.configure(settings)
      await multi.retry(owner, failure.id, 'rizin')
      const retried = await until(() => multi.get(owner, failure.id), settled, 'real engine retry')
      assert.ok(retried.tasks.every((task) => task.status === 'ready'))
      assert.equal(
        retried.tasks.find((task) => task.engineId === 'rizin').sessionId,
        source.sessionId
      )
      await assert.rejects(multi.query('other-owner', failure.id, 'rizin', '0x0'), /belong/)
      const queued = await multi.create(owner, source.sessionId, ['rizin', 'ghidra'], 1)
      jobs.push(queued.id)
      await multi.cancel(owner, queued.id, 'ghidra')
      const cancelled = await until(
        () => multi.get(owner, queued.id),
        settled,
        'queued engine cancellation'
      )
      assert.equal(cancelled.tasks.find((task) => task.engineId === 'ghidra').status, 'cancelled')
      assert.equal(cancelled.tasks.find((task) => task.engineId === 'ghidra').sessionId, undefined)
      const active = await multi.create(owner, source.sessionId, ['ghidra'], 1)
      jobs.push(active.id)
      const ghidra = engines.find((engine) => engine.engineId === 'ghidra')
      await until(
        () => processes([ghidra]),
        (items) => items.some((item) => item.pid),
        'real Ghidra import PID'
      )
      const resources = processes(engines)
      await multi.cancel(owner, active.id, 'ghidra')
      await multi.close(owner, active.id)
      jobs.splice(jobs.indexOf(active.id), 1)
      assert.ok((await manager.backend(source.sessionId).getFunctions(source.sessionId)).length)
      await multi.closeWindow(owner)
      jobs.length = 0
      assert.equal(manager.leaseCount(source.sessionId), 1)
      await manager.releaseBinary(source.sessionId)
      await assertClean(resources)
    } finally {
      for (const id of jobs) await multi.close(owner, id).catch(() => {})
      await manager.closeAll()
    }
  }
)

for (const action of ['cancel', 'close']) {
  test(
    `real Ghidra loading import ${action} promptly kills actual PID`,
    {
      timeout: 30000,
      skip: unavailable || (!existsSync(root + 'demo_arm64_O0') && 'Generate real samples first')
    },
    async () => {
      const { manager, multi, engines } = setup(),
        owner = `integration:loading-${action}`
      let job
      try {
        const source = await manager.openBinary(root + 'demo_arm64_O0', 'rizin', owner)
        const ghidra = engines.find((engine) => engine.engineId === 'ghidra')
        job = await multi.create(owner, source.sessionId, ['ghidra'], 1)
        const importing = await until(
          () => ({ snapshot: multi.get(owner, job.id), resources: processes([ghidra]) }),
          (state) =>
            state.snapshot.tasks[0].status === 'loading' &&
            state.resources.some((resource) => resource.pid),
          'loading task with actual import child PID',
          10000
        )
        assert.equal(
          importing.snapshot.tasks[0].sessionId,
          undefined,
          'openBinary has not yet returned'
        )
        assert.equal(importing.snapshot.tasks[0].result, undefined)
        const resource = importing.resources.find((resource) => resource.pid)
        assert.ok(
          resource.directory && existsSync(resource.directory),
          'owned import directory exists'
        )
        assert.doesNotThrow(
          () => process.kill(resource.pid, 0),
          'actual import PID is alive before cancellation'
        )
        const started = performance.now()
        if (action === 'cancel') {
          await multi.cancel(owner, job.id, 'ghidra')
          assert.equal(multi.get(owner, job.id).tasks[0].status, 'cancelled')
        }
        await multi.close(owner, job.id)
        job = undefined
        await assertClean(importing.resources)
        const elapsedMs = performance.now() - started
        assert.ok(elapsedMs < 8000, `loading import cleanup took ${Math.round(elapsedMs)} ms`)
        assert.throws(
          () => process.kill(resource.pid, 0),
          { code: 'ESRCH' },
          'observed import PID is gone'
        )
        assert.equal(existsSync(resource.directory), false)
        assert.equal(ghidra.sessions.size, 0)
        assert.equal(
          manager.leaseCount(source.sessionId),
          1,
          'workbench lease survives import cancellation'
        )
        assert.equal(
          (await manager.backend(source.sessionId).getBinaryInfo(source.sessionId)).engineId,
          'rizin'
        )
        console.log(
          JSON.stringify({
            loadingImportAction: action,
            killedPid: resource.pid,
            cleanupMs: Math.round(elapsedMs)
          })
        )
      } finally {
        if (job) await multi.close(owner, job.id).catch(() => {})
        await manager.closeAll()
      }
    }
  )
}
