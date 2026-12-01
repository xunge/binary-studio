import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { once } from 'node:events'
import { defaultEngineSettings } from '../../src/shared/engines.ts'
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { Radare2Engine } from '../../src/main/engines/radare2/Radare2Engine.ts'
import { buildDecompileSourceIndex } from '../../src/shared/analysis-data.ts'
const detection = await new GhidraEngine().detect()
const root = new URL('../samples/generated/', import.meta.url).pathname
const names = ['arm64', 'x86_64'].flatMap((arch) =>
  [0, 1, 2, 3].flatMap((opt) => [`demo_${arch}_O${opt}`, `demo_${arch}_O${opt}_stripped`])
)
names.push('demo_x86_64.elf.o', 'demo_aarch64.elf.o', 'demo_x86_64.exe')
for (const name of names)
  test(
    `real full Ghidra: ${name}`,
    {
      timeout: 120000,
      skip: !detection.available
        ? detection.diagnostic
        : !existsSync(root + name)
          ? name.endsWith('.exe')
            ? 'lld-link not installed; no real PE executable generated'
            : 'Generate samples first'
          : false
    },
    async () => {
      const engine = new GhidraEngine()
      const logs = []
      engine.setLogger((id, message) => logs.push(message))
      const start = performance.now()
      const opened = await engine.openBinary(root + name)
      const session = engine.sessions.get(opened.sessionId)
      const directory = session.directory
      try {
        assert.equal(opened.info.engineId, 'ghidra')
        assert.equal(opened.info.bits, 64)
        assert.match(
          opened.info.format,
          name.includes('elf') ? /ELF/ : name.endsWith('.exe') ? /Portable Executable/ : /Mach-O/
        )
        assert.ok(opened.info.languageId && opened.info.addressSpace)
        assert.equal(session.revision, 0)
        const imported = await engine.getFunctions(opened.sessionId)
        await engine.analyzeBinary(opened.sessionId)
        assert.equal(session.revision, 1)
        const functions = await engine.getFunctions(opened.sessionId)
        assert.ok(functions.length >= 3)
        assert.ok(functions.every((f) => f.ranges.length && f.addressSpace))
        const fn =
          functions.find((f) =>
            f.name.includes(name.includes('elf') ? 'sum_values' : 'sum_selected')
          ) ??
          [...functions]
            .filter((f) => !f.thunk)
            .sort((a, b) => Number(BigInt(b.size) - BigInt(a.size)))[0]
        assert.ok(fn)
        const instructions = await engine.getDisassembly(opened.sessionId, fn.address)
        assert.equal(instructions[0].address, fn.address)
        assert.ok(instructions.length > 1 && instructions[0].bytes && instructions[0].mnemonic)
        const graph = await engine.getControlFlowGraph(opened.sessionId, fn.address)
        assert.ok(graph.blocks.length && graph.blocks.some((b) => b.instructions.length))
        const result = await engine.decompileFunction(opened.sessionId, fn.address)
        assert.match(result.code, /\{[\s\S]+\}/)
        assert.ok(result.rawCode)
        assert.ok(result.annotations.some((a) => a.coordinateEncoding === 'utf16'))
        assert.ok(buildDecompileSourceIndex(result.code, result.annotations).ranges.length > 0)
        const ir = await engine.getIntermediateRepresentation(opened.sessionId, fn.address)
        assert.equal(ir.language, 'pcode')
        assert.ok(ir.pcode.length && ir.high.length)
        assert.ok(
          ir.pcode.some((op) => op.inputs.some((v) => v.addressSpace && /^0x/.test(v.offset)))
        )
        const count = logs.filter((line) => line.includes('REPORT: Execute script:')).length
        await engine.getDisassembly(opened.sessionId, fn.address)
        assert.equal(
          logs.filter((line) => line.includes('REPORT: Execute script:')).length,
          count,
          'cache causes no JVM query'
        )
        assert.equal(logs.filter((line) => line.includes('IMPORTING:')).length > 0, true)
        const imports = (logs.join('').match(/REPORT: Import succeeded/g) ?? []).length
        assert.equal(imports, 1, 'exactly one binary import')
        assert.equal(imported.length <= functions.length, true)
        const bytes = await engine.getHexBytes(opened.sessionId, fn.address, instructions[0].size)
        assert.equal(Buffer.from(bytes).toString('hex'), instructions[0].bytes.replaceAll(' ', ''))
        assert.ok(
          (await engine.getSegments(opened.sessionId)).some(
            (s) => s.source === 'ghidra-memory-source' && BigInt(s.fileSize) > 0n
          )
        )
        assert.ok(
          (await engine.getSections(opened.sessionId)).every(
            (s) => s.source === 'ghidra-memory-block'
          )
        )
        assert.ok((await engine.getSymbols(opened.sessionId)).length > 0)
        assert.ok(
          (await engine.getStrings(opened.sessionId)).some((s) =>
            s.string.includes('Binary Studio')
          )
        )
        assert.ok(
          (await engine.getFunctionCallGraph(opened.sessionId, fn.address)).nodes.length > 0
        )
        const provenance = await engine.getProvenance(opened.sessionId)
        assert.equal(provenance.analysisRevision, 1)
        assert.match(provenance.binarySha256, /^[\da-f]{64}$/)
        assert.equal(provenance.cacheHit, true)
        console.log(
          JSON.stringify({
            sample: name,
            totalMs: Math.round(performance.now() - start),
            timings: provenance.timings,
            functions: functions.length,
            pcode: ir.pcode.length,
            high: ir.high.length
          })
        )
      } finally {
        await engine.closeAll()
      }
      assert.equal(existsSync(directory), false, 'owned project and locks removed')
    }
  )
test(
  'Ghidra cancellation rejects opening and removes owned project/PID',
  { skip: !detection.available, timeout: 30000 },
  async () => {
    const engine = new GhidraEngine()
    const opening = engine.openBinary(root + 'demo_arm64_O0')
    const rejected = assert.rejects(opening, /closed|failed|killed|SIGKILL/)
    let session
    for (let i = 0; i < 200; i++) {
      session = [...engine.sessions.values()][0]
      if (session?.child?.pid) break
      await new Promise((accept) => setTimeout(accept, 10))
    }
    assert.ok(session?.child?.pid)
    const child = session.child,
      pid = child.pid,
      directory = session.directory
    const exit = once(child, 'close')
    await engine.closeBinary(session.id)
    await rejected
    await exit
    assert.equal(existsSync(directory), false)
    assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
  }
)
for (const name of ['demo_x86_64.elf.o', 'demo_aarch64.elf.o'])
  for (const Engine of [RizinEngine, Radare2Engine])
    test(
      `same real ELF fixture: ${new Engine().engineId} ${name}`,
      { skip: !existsSync(root + name) },
      async () => {
        const engine = new Engine()
        const opened = await engine.openBinary(root + name)
        try {
          assert.match(opened.info.format, /ELF/i)
          await engine.analyzeBinary(opened.sessionId)
          const functions = await engine.getFunctions(opened.sessionId)
          assert.ok(functions.some((f) => f.name.includes('sum_values')))
          const fn = functions.find((f) => f.name.includes('sum_values'))
          assert.ok((await engine.getDisassembly(opened.sessionId, fn.address)).length > 0)
        } finally {
          await engine.closeAll()
        }
      }
    )

test(
  'Ghidra Program reuse, revision invalidation, refs, linear bytes and overview',
  { timeout: 90000, skip: !detection.available },
  async () => {
    const engine = new GhidraEngine()
    const logs = []
    const config = defaultEngineSettings().engines.ghidra
    config.analysisOptions = { 'Decompiler Parameter ID': false }
    engine.configure(config)
    engine.setLogger((id, line) => logs.push(line))
    const opened = await engine.openBinary(root + 'demo_arm64_O0')
    try {
      await assert.rejects(engine.analyzeBinary(opened.sessionId, 'fast'), /Fast mode/)
      await engine.analyzeBinary(opened.sessionId)
      const fn = (await engine.getFunctions(opened.sessionId)).find(
        (f) => f.name === 'sum_selected'
      )
      await engine.getDisassembly(opened.sessionId, fn.address)
      const to = await engine.getXrefsTo(opened.sessionId, fn.address)
      assert.ok(to.some((ref) => /CALL/.test(ref.type)))
      const call = to.find((ref) => /CALL/.test(ref.type))
      assert.ok(
        (await engine.getXrefsFrom(opened.sessionId, call.from)).some(
          (ref) => ref.to === fn.address
        )
      )
      const linear = await engine.getLinearDisassembly(opened.sessionId, fn.address, 4)
      assert.equal(linear.length, 4)
      assert.equal(linear[0].address, fn.address)
      assert.ok(
        (await engine.getImports(opened.sessionId)).some((item) => item.name.includes('printf'))
      )
      assert.ok(
        (await engine.getExports(opened.sessionId)).some((item) => item.name.includes('main'))
      )
      const overview = await engine.getBinaryOverview(opened.sessionId)
      assert.match(overview.hashes.sha256, /^[\da-f]{64}$/)
      assert.ok(overview.entropy.file > 0 && overview.entropy.file < 8)
      const last = `0x${(BigInt(opened.info.size) - 2n).toString(16)}`
      assert.equal((await engine.getHexData(opened.sessionId, last, 16, 'offset')).length, 2)
      const before = await engine.getProvenance(opened.sessionId)
      await engine.analyzeBinary(opened.sessionId)
      await engine.getDisassembly(opened.sessionId, fn.address)
      const after = await engine.getProvenance(opened.sessionId)
      assert.equal(after.analysisRevision, 2)
      assert.ok(
        after.timings.function > before.timings.function,
        'reanalysis invalidates query cache'
      )
      assert.equal(
        (logs.join('').match(/REPORT: Import succeeded/g) ?? []).length,
        1,
        'same Program reused'
      )
    } finally {
      await engine.closeAll()
    }
  }
)

test(
  'closing engine also cancels an active detection JVM and its project',
  { timeout: 30000, skip: !detection.available },
  async () => {
    const engine = new GhidraEngine()
    const detecting = engine.detect()
    let probe
    for (let i = 0; i < 300; i++) {
      probe = [...engine.activeProbes][0]
      if (probe?.child?.pid) break
      await new Promise((accept) => setTimeout(accept, 10))
    }
    assert.ok(probe?.child?.pid)
    const pid = probe.child.pid,
      directory = probe.directory
    await engine.closeAll()
    assert.equal((await detecting).available, false)
    assert.equal(existsSync(directory), false)
    assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
  }
)
