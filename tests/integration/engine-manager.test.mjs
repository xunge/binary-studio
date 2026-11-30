import test from 'node:test'
import assert from 'node:assert/strict'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { Radare2Engine } from '../../src/main/engines/radare2/Radare2Engine.ts'
import { existsSync } from 'node:fs'
const sample = new URL('../samples/generated/demo_arm64_O0', import.meta.url).pathname
for (const id of ['rizin', 'radare2']) {
  const engine = id === 'rizin' ? new RizinEngine() : new Radare2Engine()
  const status = await engine.detect()
  test(
    `manager routes real ${id} analysis and releases sessions`,
    {
      skip: !status.available
        ? `${id} unavailable: ${status.diagnostic}`
        : !existsSync(sample)
          ? 'Generate samples first'
          : false
    },
    async () => {
      const manager = new EngineManager()
      manager.register(engine)
      const opened = await manager.openBinary(sample, id)
      try {
        assert.equal(manager.backend(opened.sessionId), engine)
        assert.equal(manager.getSession(opened.sessionId).engineId, id)
        await manager.analyzeBinary(opened.sessionId, 'fast')
        assert.equal(manager.getSession(opened.sessionId).analysisRevision, 1)
        const functions = await engine.getFunctions(opened.sessionId)
        const fn = functions.find((item) => item.name.includes('sum_selected'))
        assert.ok(fn, 'real sample function must be identified')
        const instructions = await engine.getDisassembly(opened.sessionId, fn.address)
        assert.ok(instructions.length > 0 && instructions.some((item) => item.bytes.length > 0))
        const linear = await engine.getLinearDisassembly(opened.sessionId, fn.address, 4)
        assert.equal(linear.length, 4)
        assert.equal(linear[0].address, fn.address)
        const graph = await engine.getControlFlowGraph(opened.sessionId, fn.address)
        assert.ok(graph.blocks.length > 0 && graph.edges.length > 0)
        assert.ok((await engine.getStrings(opened.sessionId)).length > 0)
        assert.ok((await engine.getSections(opened.sessionId)).length > 0)
        assert.ok((await engine.getSymbols(opened.sessionId)).length > 0)
        assert.ok(
          (await engine.getFunctionCallGraph(opened.sessionId, fn.address)).nodes.length > 0
        )
        if (status.capabilities.decompiler) {
          const result = await engine.decompileFunction(opened.sessionId, fn.address)
          assert.match(result.code, /sum_selected/)
        }
      } finally {
        await manager.closeAll()
      }
      assert.throws(() => manager.getSession(opened.sessionId), /Invalid/)
    }
  )
}
