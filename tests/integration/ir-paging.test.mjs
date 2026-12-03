import { Writable } from 'node:stream'
import { streamIRExport } from '../../src/main/engines/core/IRExport.ts'
import test from 'node:test'
import assert from 'node:assert/strict'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { Radare2Engine } from '../../src/main/engines/radare2/Radare2Engine.ts'
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { AngrEngine } from '../../src/main/engines/angr/AngrEngine.ts'
import { defaultEngineSettings } from '../../src/shared/engines.ts'
const sample = new URL('../samples/generated/demo_x86_64.elf', import.meta.url).pathname
for (const [engine, languages] of [
  [new RizinEngine(), ['rizin-il']],
  [new Radare2Engine(), ['esil']],
  [new GhidraEngine(), ['pcode', 'high-pcode']],
  [new AngrEngine(), ['vex', 'ail']]
]) {
  test(
    `real native ${engine.engineId} IR pages and stale/filter cursors`,
    { timeout: 180000 },
    async () => {
      const config = defaultEngineSettings().engines[engine.engineId]
      if (engine.engineId === 'ghidra') config.ghidraBackend = 'resident'
      engine.configure(config)
      const detected = await engine.detect()
      assert.ok(detected.available, detected.diagnostic)
      const { sessionId: id } = await engine.openBinary(sample)
      try {
        await engine.analyzeBinary(id, engine.engineId === 'ghidra' ? 'full' : 'fast')
        const functions = await engine.getFunctions(id)
        const fn = functions.find((f) => /sum_values|sum_selected/.test(f.name))
        assert.ok(fn)
        for (const language of languages) {
          const first = await engine.getIRPage(id, fn.address, language, undefined, 1)
          assert.equal(first.statements.length, 1)
          assert.ok(first.nextCursor)
          const second = await engine.getIRPage(id, fn.address, language, first.nextCursor, 1)
          assert.notEqual(first.statements[0].id, second.statements[0].id)
          assert.equal(first.language, language)
          let detailText = ''
          let detailCursor
          do {
            const detail = await engine.getIRStatementDetail(
              id,
              fn.address,
              language,
              first.statements[0].id,
              detailCursor,
              7
            )
            assert.ok(detail.text.length <= 8)
            detailText += detail.text
            detailCursor = detail.nextCursor
          } while (detailCursor)
          if (language === 'rizin-il')
            assert.deepEqual(JSON.parse(detailText), first.statements[0].details.raw)
          else if (language === 'pcode' || language === 'high-pcode')
            assert.deepEqual(JSON.parse(detailText), first.statements[0].details)
          else assert.equal(detailText, first.statements[0].text)

          if (language === 'rizin-il') {
            assert.equal(typeof first.statements[0].details.raw, 'object')
            assert.ok(first.statements[0].details.raw.opcode)
          }
          let serialized = ''
          const output = new Writable({
            write(chunk, _encoding, callback) {
              serialized += chunk.toString()
              callback()
            }
          })
          const paged = Object.create(engine)
          paged.getIRPage = (sid, at, lang, cursor, _limit, filter) =>
            engine.getIRPage(sid, at, lang, cursor, 2, filter)
          const exported = await streamIRExport(paged, id, fn.address, language, output)
          assert.ok(exported.pages > 1)
          assert.ok(JSON.parse(serialized).pages.length > 1)
          const scoped = await engine.getIRPage(id, fn.address, language, undefined, 1, {
            instructionAddress: first.statements[0].address ?? fn.address
          })
          if (scoped.nextCursor)
            await assert.rejects(
              engine.getIRPage(id, fn.address, language, scoped.nextCursor, 1, {
                instructionAddress: '0x0'
              }),
              /cursor|context/
            )
        }
        const stale = await engine.getIRPage(id, fn.address, languages[0], undefined, 1)
        await engine.analyzeBinary(id, engine.engineId === 'ghidra' ? 'full' : 'fast')
        await assert.rejects(
          engine.getIRPage(id, fn.address, languages[0], stale.nextCursor, 1),
          /cursor|revision|context/i
        )
      } finally {
        await engine.closeAll()
      }
    }
  )
}
