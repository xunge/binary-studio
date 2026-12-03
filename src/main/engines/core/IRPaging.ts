import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import type { IRFilter, IRLanguage, PagedIRResult, AngrIRStatement } from '../../../shared/ir.ts'
const secret = randomBytes(32)
export interface IRContext {
  sessionId: string
  analysisRevision: number
  functionAddress: string
  language: IRLanguage
  configuration?: unknown
  filter?: IRFilter
}
export function validateIRRequest(address: string, limit: number, filter: IRFilter = {}): void {
  if (!/^0x[\da-f]{1,16}$/i.test(address) || !Number.isInteger(limit) || limit < 1 || limit > 500)
    throw new Error('Invalid IR request')
  for (const [key, value] of Object.entries(filter)) {
    if (
      !['blockAddress', 'instructionAddress', 'rangeStart', 'rangeEnd', 'addressSpace'].includes(
        key
      ) ||
      typeof value !== 'string' ||
      (key === 'addressSpace' ? !value || value.length > 128 : !/^0x[\da-f]{1,16}$/i.test(value))
    )
      throw new Error('Invalid IR filter')
  }
  if (filter.rangeStart && filter.rangeEnd && BigInt(filter.rangeStart) >= BigInt(filter.rangeEnd))
    throw new Error('Invalid IR range')
}
function scope(context: IRContext): string {
  return createHmac('sha256', secret).update(JSON.stringify(context)).digest('hex')
}
export function irCursor(context: IRContext, offset: number): string {
  const payload = Buffer.from(JSON.stringify({ scope: scope(context), offset })).toString(
    'base64url'
  )
  return `${payload}.${createHmac('sha256', secret).update(payload).digest('base64url')}`
}
export function readIRCursor(context: IRContext, cursor?: string): number {
  if (!cursor) return 0
  if (cursor.length > 8192) throw new Error('Invalid IR cursor')
  const [payload, signature, ...extra] = cursor.split('.')
  const expected = createHmac('sha256', secret).update(payload).digest()
  const actual = Buffer.from(signature ?? '', 'base64url')
  if (extra.length || actual.length !== expected.length || !timingSafeEqual(actual, expected))
    throw new Error('Invalid IR cursor signature')
  const decoded: unknown = JSON.parse(Buffer.from(payload, 'base64url').toString())
  if (
    !decoded ||
    typeof decoded !== 'object' ||
    !('scope' in decoded) ||
    decoded.scope !== scope(context) ||
    !('offset' in decoded) ||
    typeof decoded.offset !== 'number' ||
    !Number.isSafeInteger(decoded.offset) ||
    decoded.offset < 0
  )
    throw new Error('Stale IR cursor context')
  return decoded.offset
}
export function matchesIR(row: AngrIRStatement, filter: IRFilter = {}): boolean {
  if (
    filter.blockAddress &&
    (!row.blockAddress || BigInt(row.blockAddress) !== BigInt(filter.blockAddress))
  )
    return false
  if (filter.addressSpace && row.addressSpace !== filter.addressSpace) return false
  if (
    filter.instructionAddress &&
    (!row.address || BigInt(row.address) !== BigInt(filter.instructionAddress))
  )
    return false
  if (filter.rangeStart && (!row.address || BigInt(row.address) < BigInt(filter.rangeStart)))
    return false
  if (filter.rangeEnd && (!row.address || BigInt(row.address) >= BigInt(filter.rangeEnd)))
    return false
  return true
}
export function makeIRPage(
  context: IRContext,
  statements: AngrIRStatement[],
  nextOffset?: number,
  warnings: string[] = []
): PagedIRResult {
  return {
    sessionId: context.sessionId,
    analysisRevision: context.analysisRevision,
    functionAddress: context.functionAddress,
    language: context.language,
    filter: context.filter,
    stage: context.language,
    instructions: statements.flatMap((row) =>
      row.address ? [{ address: row.address, text: row.text }] : []
    ),
    statements,
    blocks: [...new Set(statements.map((s) => s.blockAddress).filter(Boolean))].map((address) => ({
      address
    })),
    warnings,
    ...(nextOffset === undefined ? {} : { nextCursor: irCursor(context, nextOffset) }),
    status: warnings.length ? 'partial' : 'success'
  }
}
export function bindIRCursor(context: IRContext, nativeCursor: string): string {
  const payload = Buffer.from(JSON.stringify({ scope: scope(context), nativeCursor })).toString(
    'base64url'
  )
  return `${payload}.${createHmac('sha256', secret).update(payload).digest('base64url')}`
}
export function unbindIRCursor(context: IRContext, cursor?: string): string | undefined {
  if (!cursor) return undefined
  if (cursor.length > 8192) throw new Error('Invalid IR cursor')
  const [payload, signature, ...extra] = cursor.split('.')
  const expected = createHmac('sha256', secret).update(payload).digest()
  const actual = Buffer.from(signature ?? '', 'base64url')
  if (extra.length || expected.length !== actual.length || !timingSafeEqual(expected, actual))
    throw new Error('Invalid IR cursor signature')
  const decoded: unknown = JSON.parse(Buffer.from(payload, 'base64url').toString())
  if (
    !decoded ||
    typeof decoded !== 'object' ||
    !('scope' in decoded) ||
    decoded.scope !== scope(context) ||
    !('nativeCursor' in decoded) ||
    typeof decoded.nativeCursor !== 'string'
  )
    throw new Error('Stale IR cursor context')
  return decoded.nativeCursor
}
export function detailContext(context: IRContext, statementId: string): IRContext {
  if (typeof statementId !== 'string' || !statementId || statementId.length > 512)
    throw new Error('Invalid IR statement identity')
  return { ...context, configuration: { configuration: context.configuration, statementId } }
}
export function irDetailResult(
  context: IRContext,
  statementId: string,
  format: 'json' | 'text',
  text: string,
  nextOffset?: number
): import('../../../shared/ir.ts').IRStatementDetail {
  return {
    sessionId: context.sessionId,
    analysisRevision: context.analysisRevision,
    functionAddress: context.functionAddress,
    language: context.language,
    statementId,
    format,
    text,
    complete: nextOffset === undefined,
    ...(nextOffset === undefined ? {} : { nextCursor: irCursor(context, nextOffset) })
  }
}
export function detailChunk(
  text: string,
  offset: number,
  limit: number
): { text: string; nextOffset?: number } {
  if (!Number.isInteger(limit) || limit < 1 || limit > 32768)
    throw new Error('Invalid IR detail limit')
  let end = Math.min(text.length, offset + limit)
  if (end < text.length && /[\ud800-\udbff]/.test(text[end - 1])) end--
  if (end === offset && offset < text.length) end = Math.min(text.length, offset + 2)
  return { text: text.slice(offset, end), ...(end < text.length ? { nextOffset: end } : {}) }
}
