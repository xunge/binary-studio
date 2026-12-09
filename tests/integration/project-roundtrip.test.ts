import test from 'node:test'
import assert from 'node:assert/strict'
import { copyFile, mkdtemp, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { Radare2Engine } from '../../src/main/engines/radare2/Radare2Engine.ts'
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { AngrEngine } from '../../src/main/engines/angr/AngrEngine.ts'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
import { defaultEngineSettings } from '../../src/shared/engines.ts'
import { matchFunctions, type ComparisonInput } from '../../src/shared/comparison.ts'
import type { JsonValue } from '../../src/shared/types/index.ts'

const source = new URL('../samples/generated/demo_x86_64.elf', import.meta.url).pathname
const json = (value: unknown): JsonValue => JSON.parse(JSON.stringify(value)) as JsonValue

test(
  'real four-engine results survive complete native shutdown, offline reopen, identity change and Save As',
  { timeout: 240000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'binary-studio-roundtrip-'))
    const binary = join(directory, 'sample.elf'),
      path = join(directory, 'analysis.bstudio')
    await copyFile(source, binary)
    const engines = [new RizinEngine(), new Radare2Engine(), new GhidraEngine(), new AngrEngine()]
    const manager = new EngineManager()
    for (const engine of engines) manager.register(engine)
    const settings = defaultEngineSettings()
    settings.engines.ghidra.ghidraBackend = 'auto'
    settings.engines.ghidra.startupTimeoutMs = 120000
    manager.configure(settings)
    const project = new ProjectManager(manager),
      offline = new ProjectManager()
    const inputs: ComparisonInput[] = []
    const pids: number[] = []
    try {
      await project.create(1, 'Real four-engine roundtrip')
      for (const engine of engines) {
        const id = engine.engineId
        const opened = await manager.openBinary(binary, id)
        await manager.analyzeBinary(opened.sessionId, id === 'angr' ? 'fast' : 'full')
        const functions = await engine.getFunctions(opened.sessionId)
        assert.ok(functions.length > 0, `${id} real functions`)
        await project.observe(1, opened.sessionId, 'getFunctions', [], functions)
        const fn = functions.find((row) => /sum_values|sum_selected/.test(row.name))
        assert.ok(fn, `${id} named sample function`)
        const queries = [
          [
            'getDisassembly',
            [fn.address],
            await engine.getDisassembly(opened.sessionId, fn.address)
          ],
          [
            'getControlFlowGraph',
            [fn.address],
            await engine.getControlFlowGraph(opened.sessionId, fn.address)
          ],
          [
            'decompileFunction',
            [fn.address],
            await engine.decompileFunction(opened.sessionId, fn.address)
          ],
          [
            'getIntermediateRepresentation',
            [fn.address],
            await engine.getIntermediateRepresentation(opened.sessionId, fn.address)
          ]
        ] as const
        assert.ok(queries[0][2].length > 0)
        assert.ok(queries[1][2].blocks.length > 0)
        assert.ok(queries[2][2].code.trim().length > 0)
        assert.ok(JSON.stringify(queries[3][2]).length > 100, `${id} actual IR payload`)
        for (const [method, args, value] of queries)
          await project.observe(1, opened.sessionId, method, [...args], value)
        const segments = await engine.getSegments(opened.sessionId)
        await project.observe(1, opened.sessionId, 'getSegments', [], segments)
        inputs.push({
          engineId: id,
          info: opened.info,
          provenance: await manager.getProvenance(opened.sessionId),
          functions,
          segments
        })
        const sessions = Reflect.get(engine, 'sessions') as Map<string, object>
        const native = sessions.get(opened.sessionId)!
        const process =
          Reflect.get(native, 'proc') ??
          Reflect.get(native, 'child') ??
          Reflect.get(native, 'process')
        const pid: unknown = process && Reflect.get(process, 'pid')
        assert.equal(typeof pid, 'number', `${id} actual native PID observed`)
        if (typeof pid === 'number') pids.push(pid)
        await manager.closeBinary(opened.sessionId)
      }
      const matches = matchFunctions(inputs)
      assert.ok(matches.length > 0)
      assert.ok(
        matches.some((row) => row.status === 'Exact Match'),
        'actual matcher yields an exact file-offset match'
      )
      const observed = project.get(1)!
      assert.equal(observed.document.runs.length, 4)
      const now = new Date().toISOString()
      const annotations = ['note', 'bookmark'].map((kind) => ({
        id: randomUUID(),
        binaryId: observed.document.binaries[0]!.id,
        kind,
        address: observed.document.runs[0]!.functions[0]!.address,
        content: `Persistent ${kind} from actual analysis`,
        createdAt: now,
        updatedAt: now
      }))
      await project.update(
        1,
        {
          comparisons: [json({ id: randomUUID(), inputs, matches })],
          navigation: { address: observed.document.runs[0]!.functions[0]!.address },
          dockview: { fixture: 'workspace persistence verification' }
        },
        annotations
      )
      const start = performance.now()
      const saved = await project.save(1, path)
      const saveMs = performance.now() - start
      const expected = json(saved.document)
      await project.closeAll()
      await manager.closeAll()
      for (const pid of pids) {
        for (let attempt = 0; attempt < 50; attempt++) {
          try {
            process.kill(pid, 0)
          } catch {
            break
          }
          await new Promise((resolve) => setTimeout(resolve, 20))
        }
        assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' }, `native PID ${pid} reaped`)
      }
      const opened = await offline.open(2, path)
      assert.deepEqual(json(opened.document), expected)
      assert.equal(opened.binaryStatus, 'verified')
      assert.equal(opened.document.annotations.length, 2)
      assert.deepEqual(json(opened.document.comparisons), json(saved.document.comparisons))
      for (const run of opened.document.runs) {
        assert.equal(run.nativeState, 'Reanalysis Required')
        assert.deepEqual(await offline.read(2, run.id, 'getFunctions', []), json(run.functions))
        for (const entry of run.cache)
          assert.deepEqual(await offline.read(2, run.id, entry.method, entry.args), entry.value)
        await assert.rejects(offline.read(2, run.id, 'getHexBytes', ['0x0', 1]), /Not Cached/)
      }
      const second = join(directory, 'copy.bstudio')
      assert.equal((await offline.save(2, second)).document.id, saved.document.id)
      await offline.closeAll()
      await writeFile(binary, 'different binary content at the same path')
      const changed = await offline.open(2, second)
      assert.equal(changed.binaryStatus, 'changed')
      await assert.rejects(offline.relocate(2, binary), /mismatch/)
      assert.equal(changed.document.runs.length, 4)
      await offline.closeAll()
      console.log(
        JSON.stringify({
          acceptance: 'real-four-engine-project-roundtrip',
          nativePidsReaped: pids.length,
          savedRuns: saved.document.runs.map((run) => ({
            engine: run.provenance.engineId,
            functions: run.functions.length,
            cachedQueries: run.cache.length
          })),
          bytes: (await stat(path)).size,
          saveMs,
          offlineUsesEngineManager: false
        })
      )
    } finally {
      await manager.closeAll()
      await project.closeAll()
      await offline.closeAll()
      await rm(directory, { recursive: true, force: true })
    }
  }
)
