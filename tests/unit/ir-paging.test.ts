import test from 'node:test'
import assert from 'node:assert/strict'
import { Writable } from 'node:stream'
import { irCursor, readIRCursor, makeIRPage } from '../../src/main/engines/core/IRPaging.ts'
import { streamIRExport } from '../../src/main/engines/core/IRExport.ts'
import type { BinaryAnalysisEngine } from '../../src/main/engines/core/BinaryAnalysisEngine.ts'
import type { IRLanguage } from '../../src/shared/ir.ts'
const context = {
  sessionId: 'session',
  analysisRevision: 1,
  functionAddress: '0xfffffffffffffff0',
  language: 'pcode' as const,
  filter: { instructionAddress: '0x10' },
  configuration: { nativeDefaults: true }
}
test('IR cursor authenticates session, revision, function, type, filter and configuration', () => {
  const cursor = irCursor(context, 500)
  assert.equal(readIRCursor(context, cursor), 500)
  for (const change of [
    { sessionId: 'other' },
    { analysisRevision: 2 },
    { functionAddress: '0x10' },
    { language: 'high-pcode' as const },
    { filter: {} },
    { configuration: { nativeDefaults: false } }
  ])
    assert.throws(() => readIRCursor({ ...context, ...change }, cursor), /cursor/)
  assert.throws(() => readIRCursor(context, cursor.slice(0, -5) + 'bad'), /cursor/)
})
for (const language of [
  'rizin-il',
  'esil',
  'pcode',
  'high-pcode',
  'vex',
  'ail'
] satisfies IRLanguage[])
  test(`${language} export streams all backend pages independently of loaded viewer subset`, async () => {
    let serialized = ''
    let calls = 0
    const output = new Writable({
      write(chunk, _encoding, callback) {
        serialized += chunk.toString()
        callback()
      }
    })
    const engine = {
      getIRPage: async (_id: string, _address: string, _language: IRLanguage, cursor?: string) => {
        const offset = readIRCursor({ ...context, language }, cursor)
        calls++
        return makeIRPage(
          { ...context, language },
          [
            {
              id: String(offset),
              index: offset,
              kind: 'operation',
              text: 'real raw',
              blockAddress: '0x10',
              mapped: false
            }
          ],
          offset < 2 ? offset + 1 : undefined
        )
      }
    } as BinaryAnalysisEngine
    const result = await streamIRExport(
      engine,
      context.sessionId,
      context.functionAddress,
      language,
      output
    )
    const parsed = JSON.parse(serialized)
    assert.equal(result.pages, 3)
    assert.equal(calls, 3)
    assert.equal(parsed.pages.length, 3)
    assert.equal(parsed.exportCompleteness, 'complete')
  })

test('abort during native IR query waits for that query, rejects export before writing its page', async () => {
  const controller = new AbortController()
  let release: () => void = () => {}
  let queried: () => void = () => {}
  const started = new Promise<void>((resolve) => {
    queried = resolve
  })
  const pending = new Promise<void>((resolve) => {
    release = resolve
  })
  let serialized = ''
  const output = new Writable({
    write(chunk, _encoding, callback) {
      serialized += chunk.toString()
      callback()
    }
  })
  const engine = {
    getIRPage: async () => {
      queried()
      await pending
      return makeIRPage(context, [])
    }
  } as BinaryAnalysisEngine
  const exporting = streamIRExport(
    engine,
    context.sessionId,
    context.functionAddress,
    'pcode',
    output,
    {},
    controller.signal
  )
  await started
  controller.abort(new Error('IR export canceled'))
  release()
  await assert.rejects(exporting, /canceled/)
  assert.ok(!serialized.includes('exportCompleteness'))
})

test('complete export streams original long operation chunks after bounded preview', async () => {
  const raw = '{"opcode":"REAL_BACKEND_OP","payload":"' + 'abc'.repeat(100000) + '"}'
  let serialized = ''
  let detailQueries = 0
  const output = new Writable({
    write(chunk, _encoding, callback) {
      assert.ok(chunk.length < 400000)
      serialized += chunk.toString()
      callback()
    }
  })
  const engine = {
    getIRPage: async () =>
      makeIRPage(
        context,
        [
          {
            id: 'pcode:0',
            index: 0,
            kind: 'operation',
            text: 'preview',
            mapped: false,
            blockAddress: '0x10',
            details: { truncated: true }
          }
        ],
        undefined,
        ['IRTruncated: preview']
      ),
    getIRStatementDetail: async (
      _session: string,
      _fn: string,
      _language: IRLanguage,
      statementId: string,
      cursor?: string
    ) => {
      const offset = cursor ? Number(cursor) : 0
      const end = Math.min(raw.length, offset + 32768)
      detailQueries++
      return {
        ...context,
        statementId,
        format: 'json' as const,
        text: raw.slice(offset, end),
        complete: end === raw.length,
        nextCursor: end < raw.length ? String(end) : undefined
      }
    }
  } as BinaryAnalysisEngine
  await streamIRExport(engine, context.sessionId, context.functionAddress, 'pcode', output)
  const parsed = JSON.parse(serialized)
  assert.ok(detailQueries > 1)
  assert.equal(parsed.pages[0].fullStatementDetails[0].chunks.join(''), raw)
  assert.equal(parsed.exportCompleteness, 'complete')
})
