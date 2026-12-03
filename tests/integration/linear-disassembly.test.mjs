import test from 'node:test'
import assert from 'node:assert/strict'
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { AngrEngine } from '../../src/main/engines/angr/AngrEngine.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { LinearDisassemblyService } from '../../src/main/analysis/LinearDisassemblyService.ts'

for (const name of ['demo_x86_64.elf', 'demo_x86_64.exe', 'demo_arm64_O0']) {
  test(`real linear page and address boundaries: ${name}`, { timeout: 90000 }, async () => {
    const engine = new RizinEngine()
    const opened = await engine.openBinary(
      new URL(`../samples/generated/${name}`, import.meta.url).pathname
    )
    try {
      await engine.analyzeBinary(opened.sessionId)
      const functions = await engine.getFunctions(opened.sessionId)
      const fn = functions.find((fn) => /sum_selected/.test(fn.name)) || functions[0]
      assert.ok(fn)
      const service = new LinearDisassemblyService()
      const page = await service.getPage(engine, opened.sessionId, fn.address, { byteLength: 64 })
      const code = page.rows.filter((row) => row.instruction)
      assert.ok(code.length > 0, 'real engine must return decoded instructions')
      assert.equal(page.capability, 'decode')
      assert.ok(page.rows.some((row) => row.functionStart === fn.name))
      const bytes = await engine.getHexData(opened.sessionId, fn.address, 64, 'virtual')
      const actual = new Map(bytes.map((byte) => [BigInt(byte.address), byte]))
      for (const row of page.rows) {
        assert.ok(BigInt(row.address) >= BigInt(page.start))
        assert.ok(BigInt(row.address) + BigInt(row.size) <= BigInt(page.end))
        if (row.instruction) {
          const expected = Array.from({ length: row.size }, (_, i) =>
            actual
              .get(BigInt(row.address) + BigInt(i))
              ?.value?.toString(16)
              .padStart(2, '0')
          ).join(' ')
          assert.equal(row.bytes, expected)
          assert.equal(
            row.instruction.bytes.replace(/\s/g, '').toLowerCase(),
            expected.replace(/\s/g, '')
          )
        }
      }
      const next = await service.getPage(engine, opened.sessionId, page.next, { byteLength: 64 })
      assert.equal(page.end, next.start)
      const previous = await service.getPage(engine, opened.sessionId, next.start, {
        byteLength: 64,
        direction: 'backward'
      })
      assert.equal(previous.start, page.start)
      const unmapped = await service.getPage(engine, opened.sessionId, '0xfffffffffffffff0', {
        byteLength: 16
      })
      assert.ok(unmapped.rows.every((row) => row.kind === 'unmapped'))
    } finally {
      await engine.closeAll()
    }
  })
}

for (const Engine of [GhidraEngine, AngrEngine]) {
  test(`real defined-only linear instructions: ${Engine.name}`, { timeout: 180000 }, async () => {
    const engine = new Engine()
    const opened = await engine.openBinary(
      new URL('../samples/generated/demo_x86_64.elf', import.meta.url).pathname
    )
    try {
      await engine.analyzeBinary(opened.sessionId)
      const functions = await engine.getFunctions(opened.sessionId)
      const fn = functions.find((fn) => /sum_selected/.test(fn.name)) || functions[0]
      const page = await new LinearDisassemblyService().getPage(
        engine,
        opened.sessionId,
        fn.address,
        { byteLength: 32 }
      )
      assert.equal(page.capability, 'defined-only')
      const code = page.rows.filter((row) => row.kind === 'defined-code')
      assert.ok(code.length > 0)
      for (const row of code)
        assert.equal(
          row.instruction.bytes.replace(/\s/g, '').toLowerCase(),
          row.bytes.replace(/\s/g, '')
        )
      assert.ok(page.rows.every((row) => row.kind !== 'decoded-code'))
    } finally {
      await engine.closeAll()
    }
  })
}
