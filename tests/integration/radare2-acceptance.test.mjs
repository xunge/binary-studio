import test from 'node:test'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { Radare2Engine } from '../../src/main/engines/radare2/Radare2Engine.ts'
import { buildDecompileSourceIndex } from '../../src/shared/analysis-data.ts'
const detected = await new Radare2Engine().detect()
const options = { skip: !detected.available && detected.diagnostic }
for (const arch of ['arm64', 'x86_64'])
  for (const optimization of [0, 1, 2, 3])
    for (const suffix of ['', '_stripped']) {
      const name = `demo_${arch}_O${optimization}${suffix}`
      const sample = new URL(`../samples/generated/${name}`, import.meta.url).pathname
      test(
        `radare2 real interfaces: ${name}`,
        { ...options, skip: options.skip || (!existsSync(sample) && 'Generate samples first') },
        async () => {
          const engine = new Radare2Engine()
          const opened = await engine.openBinary(sample)
          const session = engine.get(opened.sessionId)
          const pid = session.proc.pid
          try {
            assert.equal(opened.info.bits, 64)
            assert.match(opened.info.arch, arch === 'arm64' ? /arm/ : /x86/)
            assert.match(opened.info.format, /mach/i)
            await engine.analyzeBinary(opened.sessionId)
            const functions = await engine.getFunctions(opened.sessionId)
            assert.ok(functions.length >= 3)
            assert.ok(functions.every((fn) => BigInt(fn.address) > 0n))
            const fn =
              functions.find((item) => item.name.includes('sum_selected')) ??
              functions
                .filter((item) => !item.name.includes('imp.'))
                .sort((a, b) => Number(BigInt(b.size) - BigInt(a.size)))[0]
            const instructions = await engine.getDisassembly(opened.sessionId, fn.address)
            assert.equal(instructions[0].address, fn.address)
            assert.ok(new Set(instructions.map((op) => op.address)).size > 1)
            assert.ok(instructions.every((op) => op.mnemonic && BigInt(op.address) > 0n))
            const linear = await engine.getLinearDisassembly(opened.sessionId, fn.address, 4)
            assert.equal(linear[0].address, fn.address)
            const blocks = await engine.getBasicBlocks(opened.sessionId, fn.address)
            assert.ok(blocks.length && blocks.every((block) => block.instructions.length > 0))
            const cfg = await engine.getControlFlowGraph(opened.sessionId, fn.address)
            assert.equal(cfg.blocks.length, blocks.length)
            assert.equal(
              cfg.edges.length,
              blocks.reduce((count, block) => count + (block.edges?.length ?? 0), 0)
            )
            if (blocks.length > 1) assert.ok(cfg.edges.length > 0)
            assert.ok(
              (await engine.getStrings(opened.sessionId)).some((item) =>
                item.string.includes('Binary Studio')
              )
            )
            const symbols = await engine.getSymbols(opened.sessionId)
            assert.ok(symbols.some((symbol) => symbol.name && BigInt(symbol.address) > 0n))
            assert.ok(
              (await engine.getImports(opened.sessionId)).some((item) =>
                item.name.includes('printf')
              )
            )
            assert.ok(
              (await engine.getExports(opened.sessionId)).some((symbol) =>
                symbol.name.includes('mh_execute_header')
              )
            )
            assert.ok((await engine.getSections(opened.sessionId)).length > 0)
            assert.ok((await engine.getSegments(opened.sessionId)).length > 0)
            const incoming = await engine.getXrefsTo(opened.sessionId, fn.address)
            assert.ok(incoming.every((ref) => ref.to === fn.address))
            const call = incoming.find((ref) => ref.type === 'CALL')
            if (call)
              assert.ok(
                (await engine.getXrefsFrom(opened.sessionId, call.from)).some(
                  (ref) => ref.to === fn.address
                )
              )
            const bytes = await engine.getHexBytes(
              opened.sessionId,
              fn.address,
              instructions[0].bytes.replaceAll(' ', '').length / 2
            )
            assert.equal(
              Buffer.from(bytes).toString('hex'),
              instructions[0].bytes.replaceAll(' ', '')
            )
            const ir = await engine.getIntermediateRepresentation(opened.sessionId, fn.address)
            assert.equal(ir.language, 'esil')
            assert.ok(ir.instructions.some((op) => op.address === fn.address && op.text.length > 0))
            const calls = await engine.getFunctionCallGraph(opened.sessionId, fn.address)
            assert.ok(calls.nodes.some((node) => node.address === fn.address))
            assert.ok(calls.edges.length > 0)
            assert.deepEqual(await engine.getFunctionCallGraph(opened.sessionId, fn.address), calls)
            if (opened.info.decompilerAvailable) {
              const decompiled = await engine.decompileFunction(opened.sessionId, fn.address)
              assert.match(decompiled.code, /\{[\s\S]+\}/)
              assert.ok(
                decompiled.annotations.some(
                  (annotation) =>
                    annotation.type === 'function_name' && annotation.offset === fn.address
                )
              )
              assert.ok(
                buildDecompileSourceIndex(decompiled.code, decompiled.annotations).byAddress.size >
                  0
              )
              assert.match(await engine.command(session, `pdg @ ${fn.address}`), /\{[\s\S]+\}/)
            } else assert.fail('r2ghidra required for this host acceptance matrix')
          } finally {
            await engine.closeAll()
          }
          assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
        }
      )
    }
const sample = new URL('../samples/generated/demo_arm64_O0', import.meta.url).pathname
test(
  'real radare2 framed queue handles empty/JSON responses and stderr separately',
  options,
  async () => {
    const engine = new Radare2Engine()
    const logs = []
    engine.setLogger((id, message) => logs.push(message))
    const opened = await engine.openBinary(sample)
    try {
      const session = engine.get(opened.sessionId)
      const [empty, json, last] = await Promise.all([
        engine.command(session, ''),
        engine.command(session, 'ij'),
        engine.command(session, '?e framing-sentinel')
      ])
      assert.equal(empty.trim(), '')
      assert.equal(JSON.parse(json).bin.bits, 64)
      assert.equal(last.trim(), 'framing-sentinel')
      await engine.analyzeBinary(opened.sessionId)
      assert.ok(logs.some((line) => line.includes('INFO:')))
    } finally {
      await engine.closeAll()
    }
  }
)
for (const mode of ['timeout', 'exit', 'decompile-timeout'])
  test(`real radare2 ${mode} rejects queued work and releases PID`, options, async () => {
    const engine = new Radare2Engine()
    const opened = await engine.openBinary(sample)
    const session = engine.get(opened.sessionId)
    const exited = once(session.proc, 'exit')
    if (mode === 'decompile-timeout') await engine.analyzeBinary(opened.sessionId)
    const work = engine.command(
      session,
      mode === 'decompile-timeout'
        ? `pdgj @ ${(await engine.getFunctions(opened.sessionId)).find((fn) => fn.name.includes('sum_selected')).address}`
        : 'aaa',
      mode === 'exit' ? 10000 : 1
    )
    const queued = engine.command(session, 'ij')
    const assertions = Promise.all([
      assert.rejects(work, mode === 'exit' ? /exited/ : /timed out/),
      assert.rejects(queued, /closed/)
    ])
    if (mode === 'exit') {
      while (!session.pending) await new Promise(setImmediate)
      session.proc.kill('SIGKILL')
    }
    await assertions
    await exited
    assert.throws(() => process.kill(session.proc.pid, 0), { code: 'ESRCH' })
    await engine.closeAll()
  })
test(
  'real plugin-disabled radare2 keeps static analysis and rejects decompilation',
  options,
  async () => {
    const previous = process.env.R2_NOPLUGINS
    process.env.R2_NOPLUGINS = '1'
    const engine = new Radare2Engine()
    try {
      assert.equal((await engine.detect()).capabilities.decompiler, false)
      const opened = await engine.openBinary(sample)
      await engine.analyzeBinary(opened.sessionId)
      const functions = await engine.getFunctions(opened.sessionId)
      assert.ok(functions.length > 0)
      await assert.rejects(
        engine.decompileFunction(opened.sessionId, functions[0].address),
        /unsupported capability/
      )
    } finally {
      await engine.closeAll()
      if (previous === undefined) delete process.env.R2_NOPLUGINS
      else process.env.R2_NOPLUGINS = previous
    }
  }
)

test('real Unicode pdgj annotations map UTF-8 bytes to UTF-16 positions', options, async () => {
  const engine = new Radare2Engine()
  const opened = await engine.openBinary(sample)
  try {
    await engine.analyzeBinary(opened.sessionId)
    const fn = (await engine.getFunctions(opened.sessionId)).find((item) =>
      item.name.includes('sum_selected')
    )
    // Only updates an in-memory analysis comment; the target file remains read-only.
    await engine.command(engine.get(opened.sessionId), `CCu Unicode café 🚀 @ ${fn.address}`)
    const result = await engine.decompileFunction(opened.sessionId, fn.address)
    assert.ok(result.code.includes('café 🚀'))
    const index = buildDecompileSourceIndex(result.code, result.annotations)
    assert.equal(
      index.ranges.length,
      result.annotations.filter((item) => item.end > item.start).length
    )
    const afterUnicode = index.ranges.find(
      (range) =>
        range.startOffset > result.code.indexOf('🚀') + 2 && range.annotation.type === 'offset'
    )
    assert.ok(afterUnicode)
    assert.ok(
      afterUnicode.annotation.start > afterUnicode.startOffset,
      'UTF-8 offsets differ from UTF-16 after Unicode'
    )
    const utf8Token = Buffer.from(result.code)
      .subarray(afterUnicode.annotation.start, afterUnicode.annotation.end)
      .toString('utf8')
    assert.equal(result.code.slice(afterUnicode.startOffset, afterUnicode.endOffset), utf8Token)
    assert.equal(index.annotationsAtOffset(afterUnicode.endOffset).includes(afterUnicode), false)
  } finally {
    await engine.closeAll()
  }
})
test(
  'real call graph queries only the selected function and reuses its cache',
  options,
  async () => {
    const engine = new Radare2Engine()
    const opened = await engine.openBinary(sample)
    try {
      await engine.analyzeBinary(opened.sessionId)
      const fn = (await engine.getFunctions(opened.sessionId)).find((item) =>
        item.name.includes('main')
      )
      const commands = []
      const command = engine.command.bind(engine)
      engine.command = (session, text, timeout) => {
        commands.push(text)
        return command(session, text, timeout)
      }
      const graph = await engine.getFunctionCallGraph(opened.sessionId, fn.address)
      assert.ok(graph.edges.length >= 2)
      assert.equal(commands.filter((text) => text.startsWith('pdfj')).length, 1)
      assert.ok(commands.includes(`afxj @ ${fn.address}`))
      const count = commands.length
      await engine.getFunctionCallGraph(opened.sessionId, fn.address)
      assert.equal(commands.length, count, 'cached graph issues no engine commands')
      const ir = await engine.getIntermediateRepresentation(opened.sessionId, fn.address)
      const actual = JSON.parse(
        await command(engine.get(opened.sessionId), `aoj 1 @ ${fn.address}`)
      )[0]
      assert.equal(ir.instructions[0].text, actual.esil, 'ESIL matches real analysis-op output')
    } finally {
      await engine.closeAll()
    }
  }
)
