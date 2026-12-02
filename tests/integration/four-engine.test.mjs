/* eslint-disable @typescript-eslint/explicit-function-return-type -- Native Node integration tests use JavaScript helpers. */
import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { Radare2Engine } from '../../src/main/engines/radare2/Radare2Engine.ts'
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { AngrEngine } from '../../src/main/engines/angr/AngrEngine.ts'
import { MultiEngineAnalysis } from '../../src/main/analysis/MultiEngineAnalysis.ts'
import { ComparisonExport } from '../../src/main/analysis/ComparisonExport.ts'
import {
  matchFunctions,
  compareInstructions,
  compareControlFlowGraphs
} from '../../src/shared/comparison.ts'
import { compareIRRepresentations } from '../../src/shared/comparison-differences.ts'
import { engineIds } from '../../src/shared/engines.ts'
const directory = new URL('../samples/generated/', import.meta.url).pathname
async function wait(read, done) {
  const end = Date.now() + 180000
  while (Date.now() < end) {
    const result = await read()
    if (done(result)) return result
    await new Promise((resolve) => setTimeout(resolve, 25))
  }
  throw new Error('Four-engine real analysis deadline exceeded')
}
for (const name of [
  'demo_x86_64.elf',
  'demo_aarch64.elf',
  'demo_x86_64.exe',
  'demo_x86_64_O0',
  'demo_arm64_O0'
])
  test(`four real engines match, query and export ${name}`, { timeout: 240000 }, async () => {
    const manager = new EngineManager()
    for (const engine of [
      new RizinEngine(),
      new Radare2Engine(),
      new GhidraEngine(),
      new AngrEngine()
    ])
      manager.register(engine)
    const service = new MultiEngineAnalysis(manager),
      output = new ComparisonExport(service, manager),
      owner = 'four-engine-real'
    const temp = await mkdtemp(join(tmpdir(), 'binary-studio-four-'))
    let job
    try {
      const source = await manager.openBinary(directory + name, 'rizin', owner)
      await manager.ensureAnalyzed(source.sessionId)
      job = await service.create(owner, source.sessionId, [...engineIds], 2)
      job = await wait(
        () => service.get(owner, job.id),
        (value) =>
          value.tasks.every((task) => ['ready', 'failed', 'cancelled'].includes(task.status))
      )
      assert.deepEqual(
        job.tasks.map((task) => [task.engineId, task.status]),
        engineIds.map((id) => [id, 'ready']),
        JSON.stringify(job.tasks.map((task) => ({ engine: task.engineId, error: task.error })))
      )
      assert.equal(job.tasks.find((task) => task.engineId === 'angr').mode, 'fast')
      const inputs = job.tasks.map((task) => task.result)
      const matches = matchFunctions(inputs)
      const match = matches.find(
        (row) =>
          row.status === 'Exact Match' &&
          Object.keys(row.candidates).length === 4 &&
          Object.values(row.candidates).every((candidates) => candidates.length === 1)
      )
      assert.ok(match, 'at least one uniquely file-backed common function must exist')
      const data = []
      for (const input of inputs) {
        const fn = match.candidates[input.engineId][0].function
        const value = await service.query(owner, job.id, input.engineId, fn.address)
        assert.ok(value.instructions?.length > 0)
        assert.ok(value.graph?.blocks.length > 0)
        assert.match(value.decompile?.code ?? '', /\{[\s\S]+\}/)
        assert.equal(value.provenance.binarySha256, inputs[0].provenance.binarySha256)
        if (input.engineId === 'angr') {
          assert.equal(value.ir.language, 'vex')
          assert.ok(value.ir.statements.length > 0)
          const ail = await manager
            .backend(input.sessionId)
            .getIRPage(input.sessionId, fn.address, 'ail', undefined, 7)
          assert.equal(ail.language, 'ail')
          assert.ok(ail.statements.length > 0)
        }
        data.push(value)
      }
      assert.ok(
        compareInstructions(
          inputs.map((input, i) => ({ ...input, instructions: data[i].instructions }))
        ).rows.length > 0
      )
      assert.ok(
        compareControlFlowGraphs(inputs.map((input, i) => ({ ...input, graph: data[i].graph })))
          .blocks.length > 0
      )
      assert.equal(
        compareIRRepresentations(
          data
            .filter((value) => value.ir)
            .map((value) => ({ ir: value.ir, provenance: value.provenance }))
        ).status,
        'not-comparable'
      )
      const reused = await service.create(owner, source.sessionId, [...engineIds], 2)
      const ready = await wait(
        () => service.get(owner, reused.id),
        (value) => value.tasks.every((task) => task.status === 'ready')
      )
      assert.deepEqual(
        ready.tasks.map((task) => task.sessionId),
        job.tasks.map((task) => task.sessionId)
      )
      assert.ok(ready.tasks.every((task) => task.result.cacheHit))
      await service.close(owner, reused.id)
      for (const format of ['json', 'jsonl', 'csv']) {
        const path = join(temp, `comparison.${format}`),
          exportJob = output.start(owner, job.id, path, { format, scope: 'queried' })
        const progress = await wait(
          () => output.get(owner, job.id, exportJob.id),
          (value) => value.status !== 'running'
        )
        assert.equal(progress.status, 'complete', progress.error)
        const text = await readFile(path, 'utf8')
        const records =
          format === 'json'
            ? JSON.parse(text).records
            : format === 'jsonl'
              ? text
                  .trim()
                  .split('\n')
                  .map((line) => JSON.parse(line))
              : undefined
        if (records) {
          const row = records.find((record) => record.engine === 'angr' && record.assembly)
          assert.ok(row?.pseudocode)
          assert.equal(row.intermediate_representation.language, 'vex')
          assert.equal(row.differences.ir.status, 'not-comparable')
          assert.ok(row.provenance.dependencies?.angr)
        } else {
          assert.ok(text.includes('binary_sha256'))
          assert.ok(text.includes('angr'))
        }
      }
      console.log(
        JSON.stringify({
          sample: name,
          engines: inputs.map((input) => ({
            engine: input.engineId,
            functions: input.functions.length
          })),
          commonFileOffset: match.fileOffset
        })
      )
    } finally {
      if (job) await service.close(owner, job.id)
      await manager.closeAll()
      await rm(temp, { recursive: true, force: true })
    }
  })

test(
  'angr ET_REL comparison retains recovered functions with explicitly unsupported file mapping',
  { timeout: 30000 },
  async () => {
    const manager = new EngineManager()
    manager.register(new AngrEngine())
    const service = new MultiEngineAnalysis(manager),
      owner = 'relocatable-real'
    let job
    try {
      const source = await manager.openBinary(directory + 'demo_x86_64.elf.o', 'angr', owner)
      job = await service.create(owner, source.sessionId, ['angr'])
      const finished = await wait(
        () => service.get(owner, job.id),
        (value) => ['ready', 'failed'].includes(value.tasks[0].status)
      )
      const task = finished.tasks[0]
      assert.equal(task.status, 'ready', task.error)
      assert.ok(task.result.functions.length > 0)
      assert.equal(task.result.fieldStatus.segments.status, 'unsupported')
      assert.equal(task.result.segments.length, 0)
      assert.ok(matchFunctions([task.result]).every((row) => row.status === 'Unsupported'))
      const data = await service.query(owner, job.id, 'angr', task.result.functions[0].address, [
        'instructions',
        'decompile'
      ])
      assert.ok(data.instructions.length > 0 && data.decompile.code.includes('{'))
    } finally {
      if (job) await service.close(owner, job.id)
      await manager.closeAll()
    }
  }
)
test(
  'dead angr Worker invalidates manager revision and reopening creates a fresh session',
  { timeout: 30000 },
  async () => {
    const manager = new EngineManager(),
      engine = new AngrEngine()
    manager.register(engine)
    try {
      const first = await manager.openBinary(directory + 'demo_x86_64.elf', 'angr', 'recovery-real')
      await manager.ensureAnalyzed(first.sessionId, 'fast')
      const worker = engine.sessions.get(first.sessionId).process
      assert.ok(worker.pid)
      process.kill(worker.pid, 'SIGKILL')
      await worker.closed
      assert.equal(manager.getSession(first.sessionId).state, 'failed')
      await assert.rejects(
        manager.ensureAnalyzed(first.sessionId, 'fast'),
        /invalid|closed|reopen/i
      )
      const reopened = await manager.openBinary(
        directory + 'demo_x86_64.elf',
        'angr',
        'recovery-real'
      )
      assert.notEqual(reopened.sessionId, first.sessionId)
      assert.equal(await manager.ensureAnalyzed(reopened.sessionId, 'fast'), false)
      assert.ok((await engine.getFunctions(reopened.sessionId)).length > 0)
      assert.throws(() => process.kill(worker.pid, 0), { code: 'ESRCH' })
    } finally {
      await manager.closeAll()
    }
  }
)

test(
  'angr default analysis follows its sole Fast capability and reuses the completed revision',
  { timeout: 30000 },
  async () => {
    const manager = new EngineManager(),
      engine = new AngrEngine()
    manager.register(engine)
    try {
      const source = await manager.openBinary(
        directory + 'demo_x86_64.elf',
        'angr',
        'default-mode-real'
      )
      assert.equal(await manager.ensureAnalyzed(source.sessionId), false)
      assert.equal((await manager.getProvenance(source.sessionId)).analysisMode, 'fast')
      assert.equal(await manager.ensureAnalyzed(source.sessionId), true)
      assert.equal(manager.getSession(source.sessionId).analysisRevision, 1)
      assert.ok((await engine.getFunctions(source.sessionId)).length > 0)
    } finally {
      await manager.closeAll()
    }
  }
)
