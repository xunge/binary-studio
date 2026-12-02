import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { AngrEngine } from '../../src/main/engines/angr/AngrEngine.ts'
import { defaultEngineSettings } from '../../src/shared/engines.ts'
const detector = new AngrEngine()
const detection = await detector.detect()
await detector.closeAll()
const root = new URL('../samples/generated/', import.meta.url).pathname
for (const name of ['demo_x86_64.elf', 'demo_aarch64.elf', 'demo_x86_64.exe'])
  test(
    `real persistent angr CFG, decompile, VEX, AIL and file mapping: ${name}`,
    {
      timeout: 90000,
      skip: !detection.available
        ? detection.diagnostic
        : !existsSync(root + name)
          ? 'Generate controlled samples first'
          : false
    },
    async () => {
      const engine = new AngrEngine()
      const config = defaultEngineSettings().engines.angr
      config.pythonPath = detection.executablePath
      engine.configure(config)
      const opened = await engine.openBinary(root + name)
      const id = opened.sessionId,
        session = engine.sessions.get(id),
        pid = session.process.pid
      try {
        assert.equal(opened.info.engineId, 'angr')
        assert.equal(opened.info.bits, 64)
        await assert.rejects(engine.getFunctions(id), /analy|CFG/i)
        await engine.analyzeBinary(id, 'fast')
        const functions = await engine.getFunctions(id)
        const fn =
          functions.find((f) => f.name.includes('sum_values')) ??
          functions.find((f) => f.name.includes('sum_selected')) ??
          functions.find((f) => !f.external && !f.thunk)
        assert.ok(fn)
        assert.ok(fn.ranges.length)
        assert.equal(fn.external, false)
        const instructions = await engine.getDisassembly(id, fn.address)
        assert.ok(instructions.length > 0 && instructions[0].bytes && instructions[0].mnemonic)
        const cfg = await engine.getControlFlowGraph(id, fn.address)
        assert.ok(cfg.blocks.length > 0)
        assert.ok(cfg.blocks.some((b) => b.instructions.length > 0))
        assert.ok((await engine.getFunctionCallGraph(id, fn.address)).nodes.length > 0)
        const decompile = await engine.decompileFunction(id, fn.address)
        assert.match(decompile.code, /\{[\s\S]+\}/)
        assert.ok(
          decompile.annotations.every((a) => a.coordinateEncoding === 'utf16'),
          'real mappings use Monaco UTF-16'
        )
        const vex = await engine.getIRPage(id, fn.address, 'vex', undefined, 3)
        assert.equal(vex.language, 'vex')
        assert.ok(vex.statements.length > 0 && vex.statements.length <= 3)
        assert.equal(vex.analysisRevision, 1)
        assert.ok(vex.blocks.some((b) => b.jumpkind && b.rawText))
        assert.ok(vex.nextCursor)
        const continuation = await engine.getIRPage(id, fn.address, 'vex', vex.nextCursor, 3)
        assert.notEqual(continuation.statements[0].id, vex.statements[0].id)
        const ail = await engine.getIRPage(id, fn.address, 'ail')
        assert.equal(ail.language, 'ail')
        assert.ok(ail.statements.length > 0)
        assert.match(ail.stage, /clinic/)
        const bytes = await engine.getHexBytes(id, instructions[0].address, instructions[0].size)
        assert.equal(Buffer.from(bytes).toString('hex'), instructions[0].bytes.replaceAll(' ', ''))
        assert.ok((await engine.getSegments(id)).some((s) => s.mapping === 'file-backed'))
        const symbols = await engine.getSymbols(id)
        assert.ok(name.endsWith('.exe') || symbols.length > 0)
        await engine.getStrings(id)
        const before = await engine.getProvenance(id)
        assert.match(before.binarySha256, /^[\da-f]{64}$/)
        assert.equal(before.analysisRevision, 1)
        assert.equal(before.dependencies.angr, detection.version)
        assert.match(before.pythonVersion, /^3\./)
        assert.equal(before.fieldStatus.functions.status, 'fetched')
        assert.equal(before.fieldStatus.strings.status, 'partial')
        assert.equal(before.fieldStatus.vex.status, 'partial')
        await engine.decompileFunction(id, fn.address)
        const cached = await engine.getProvenance(id)
        assert.equal(cached.cacheHit, true)
        assert.equal(engine.sessions.get(id).process.pid, pid, 'same persistent Python process')
        await engine.analyzeBinary(id, 'fast')
        await assert.rejects(
          engine.getIRPage(id, fn.address, 'vex', vex.nextCursor, 3),
          /cursor|stale|revision|invalid/i
        )
        assert.equal((await engine.getProvenance(id)).analysisRevision, 2)
        console.log(
          JSON.stringify({
            sample: name,
            functions: functions.length,
            instructions: instructions.length,
            blocks: cfg.blocks.length,
            vexPage: vex.statements.length,
            ail: ail.statements.length,
            timings: cached.timings
          })
        )
      } finally {
        await engine.closeAll()
      }
      assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
    }
  )
for (const name of ['demo_x86_64_O0', 'demo_arm64_O0'])
  test(
    `angr Mach-O reports actual support or a truthful unsupported error: ${name}`,
    {
      timeout: 60000,
      skip: !detection.available
        ? detection.diagnostic
        : !existsSync(root + name)
          ? 'Generate controlled samples first'
          : false
    },
    async () => {
      const engine = new AngrEngine()
      let opened
      try {
        opened = await engine.openBinary(root + name)
      } catch (error) {
        assert.match(error.message, /unsupported|Mach|loader|CLE|segment|reloc/i)
        console.log(
          JSON.stringify({ sample: name, status: 'Unsupported', diagnostic: error.message })
        )
        return
      } finally {
        if (!opened) await engine.closeAll()
      }
      try {
        assert.match(opened.info.format, /macho/i)
        await engine.analyzeBinary(opened.sessionId, 'fast')
        assert.ok((await engine.getFunctions(opened.sessionId)).length > 0)
      } finally {
        await engine.closeAll()
      }
    }
  )
test(
  'angr opening can be cancelled through onCreated and reopens cleanly',
  { timeout: 60000, skip: !detection.available ? detection.diagnostic : false },
  async () => {
    const engine = new AngrEngine()
    let id, pid
    const opening = engine.openBinary(root + 'demo_x86_64.elf', (created) => {
      id = created
      pid = engine.sessions.get(id).process.pid
      void engine.cancelAnalysis(id)
    })
    await assert.rejects(opening, /closed|invalid|exited/)
    assert.ok(id && pid)
    assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
    const reopened = await engine.openBinary(root + 'demo_x86_64.elf')
    assert.notEqual(reopened.sessionId, id)
    await engine.closeAll()
  }
)

test(
  'closing angr during dependency detection stops candidate discovery and reaps probes',
  { timeout: 30000, skip: !detection.available ? detection.diagnostic : false },
  async () => {
    const engine = new AngrEngine()
    const detecting = engine.detect()
    for (let i = 0; i < 200 && !engine.probes.size; i++)
      await new Promise((resolve) => setTimeout(resolve, 5))
    const probes = [...engine.probes]
    assert.ok(probes.length > 0)
    const pids = probes.map((probe) => probe.pid).filter(Boolean)
    await engine.closeAll()
    assert.equal((await detecting).available, false)
    assert.equal(engine.probes.size, 0)
    for (const pid of pids) assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
  }
)
