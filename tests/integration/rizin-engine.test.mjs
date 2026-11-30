import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'

const candidates = [
  new URL('../samples/generated/demo_arm64_O0', import.meta.url).pathname,
  new URL('../samples/demo_arm64_O0', import.meta.url).pathname
]
const sample = candidates.find(existsSync)
const executable = process.env.BINARY_STUDIO_RIZIN || '/opt/homebrew/bin/rizin'

test(
  'persistent Rizin analysis produces real ARM64 results',
  { skip: !sample || !existsSync(executable) },
  async () => {
    process.env.BINARY_STUDIO_RIZIN = executable
    const engine = new RizinEngine()
    const opened = await engine.openBinary(sample)
    try {
      assert.equal(opened.info.bits, 64)
      assert.match(opened.info.arch.toLowerCase(), /arm/)
      assert.match(opened.info.format, /MACH|mach/i)
      await engine.analyzeBinary(opened.sessionId)
      const functions = await engine.getFunctions(opened.sessionId)
      assert.ok(functions.length > 0, 'Rizin should identify at least one function')
      const target = functions.find((fn) => /sum_selected/.test(fn.name)) || functions[0]
      assert.ok(target.address.startsWith('0x'))
      const instructions = await engine.getDisassembly(opened.sessionId, target.address)
      assert.ok(instructions.length > 0)
      assert.ok(instructions[0].mnemonic.length > 0)
      const graph = await engine.getControlFlowGraph(opened.sessionId, target.address)
      assert.ok(graph.blocks.length > 0)
      assert.ok(
        graph.blocks.some((block) => block.instructions.length > 0),
        'CFG blocks should carry real instructions'
      )
      assert.ok(
        graph.edges.every(
          (edge) =>
            graph.blocks.some((block) => block.address === edge.source) &&
            graph.blocks.some((block) => block.address === edge.target)
        ),
        'CFG edges must connect returned blocks'
      )
      const callGraph = await engine.getFunctionCallGraph(opened.sessionId, target.address)
      assert.ok(callGraph.nodes.some((node) => node.address === target.address))
      assert.ok(callGraph.nodes.length > 1, 'call graph should contain related functions')
      assert.ok(callGraph.edges.length > 0, 'call graph should contain real call relationships')
      assert.ok(
        callGraph.edges.every(
          (edge) =>
            callGraph.nodes.some((node) => node.address === edge.source) &&
            callGraph.nodes.some((node) => node.address === edge.target)
        ),
        'call graph edges must connect returned functions'
      )
      const virtualBytes = await engine.getHexBytes(opened.sessionId, target.address, 16, 'virtual')
      assert.ok(virtualBytes.length > 0 && virtualBytes.every((byte) => byte >= 0 && byte <= 255))
      const fileBytes = await engine.getHexBytes(opened.sessionId, '0x0', 4, 'offset')
      assert.deepEqual(fileBytes, [0xcf, 0xfa, 0xed, 0xfe])
      const strings = await engine.getStrings(opened.sessionId)
      assert.ok(strings.some((item) => item.string.includes('Binary Studio')))
      if (opened.info.decompilerAvailable) {
        const result = await engine.decompileFunction(opened.sessionId, target.address)
        assert.ok(result.code.trim().length > 0)
      }
      await engine.analyzeBinary(opened.sessionId, 'fast')
      assert.ok((await engine.getFunctions(opened.sessionId)).length > 0)
    } finally {
      await engine.closeBinary(opened.sessionId)
    }
  }
)
