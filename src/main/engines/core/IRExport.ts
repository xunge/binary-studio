import type { Writable } from 'node:stream'
import type { BinaryAnalysisEngine } from './BinaryAnalysisEngine.ts'
import type { IRLanguage, IRFilter } from '../../../shared/ir.ts'
import { validateIRRequest } from './IRPaging.ts'
/** Streams every backend page with backpressure; retained viewer pages are irrelevant. */
export async function streamIRExport(
  engine: BinaryAnalysisEngine,
  sessionId: string,
  address: string,
  language: IRLanguage,
  output: Writable,
  filter: IRFilter = {},
  signal?: AbortSignal
): Promise<{ pages: number; statements: number }> {
  validateIRRequest(address, 250, filter)
  if (!engine.getIRPage) throw new Error('Engine does not support paged IR')
  const write = (text: string): Promise<void> =>
    new Promise((resolve, reject) =>
      output.write(text, 'utf8', (cause) => (cause ? reject(cause) : resolve()))
    )
  signal?.throwIfAborted()
  await write('{"schemaVersion":3,"exportScope":"all-function-pages","pages":[')
  let cursor: string | undefined
  let pages = 0
  let statements = 0
  let identity: string | undefined
  let partial = false
  let previousCursor: string | undefined
  do {
    signal?.throwIfAborted()
    if (engine.isSessionValid && !engine.isSessionValid(sessionId))
      throw new Error('IR export session closed')
    const page = await engine.getIRPage(sessionId, address, language, cursor, 250, filter)
    signal?.throwIfAborted()
    partial ||=
      page.status === 'unsupported' ||
      page.blocks.some(
        (block) =>
          Reflect.get(block, 'rawTextTruncated') === true &&
          !!block.next &&
          block.next.length >= 2048
      ) ||
      page.statements.some((row) => row.kind === 'unsupported') ||
      page.warnings.some((warning) => !/^IRTruncated:/.test(warning))
    const key = JSON.stringify([
      page.sessionId,
      page.analysisRevision,
      page.functionAddress,
      page.language,
      page.stage
    ])
    if (
      page.sessionId !== sessionId ||
      BigInt(page.functionAddress) !== BigInt(address) ||
      page.language !== language ||
      (identity && identity !== key)
    )
      throw new Error('IR export context changed')
    identity = key
    await write(`${pages ? ',' : ''}${JSON.stringify(page).slice(0, -1)},"fullStatementDetails":[`)
    let detailed = 0
    for (const row of page.statements) {
      if (!row.details?.truncated) continue
      if (!engine.getIRStatementDetail)
        throw new Error('Original IR detail unavailable; complete export refused')
      let detailCursor: string | undefined
      let chunks = 0
      do {
        signal?.throwIfAborted()
        const detail = await engine.getIRStatementDetail(
          sessionId,
          address,
          language,
          row.id,
          detailCursor,
          32768
        )
        signal?.throwIfAborted()
        if (
          detail.sessionId !== sessionId ||
          detail.analysisRevision !== page.analysisRevision ||
          BigInt(detail.functionAddress) !== BigInt(address) ||
          detail.language !== language ||
          detail.statementId !== row.id
        )
          throw new Error('IR detail export context changed')
        if (chunks === 0)
          await write(
            `${detailed ? ',' : ''}{"statementId":${JSON.stringify(row.id)},"format":${JSON.stringify(detail.format)},"chunks":[`
          )
        await write(`${chunks ? ',' : ''}${JSON.stringify(detail.text)}`)
        chunks++
        if (detail.nextCursor && detail.nextCursor === detailCursor)
          throw new Error('IR detail cursor did not advance')
        detailCursor = detail.nextCursor
      } while (detailCursor)
      await write(']}')
      detailed++
    }
    await write(']}')
    pages++
    statements += page.statements.length
    cursor = page.nextCursor
    if (cursor) {
      if (previousCursor === cursor) throw new Error('IR export cursor did not advance')
      previousCursor = cursor
    }
  } while (cursor)
  await write(
    `],"pageCount":${pages},"statementCount":${statements},"exportCompleteness":"${partial ? 'partial' : 'complete'}"}`
  )
  return { pages, statements }
}
