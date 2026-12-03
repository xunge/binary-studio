import type { Instruction } from './types/index.ts'
export interface LinearPageOptions {
  byteLength?: number
  direction?: 'forward' | 'backward'
  requestId?: string
}
export type LinearRowKind =
  'defined-code' | 'decoded-code' | 'data' | 'string' | 'undefined' | 'zero-fill' | 'unmapped'
export interface LinearRow {
  address: string
  size: number
  bytes: string
  kind: LinearRowKind
  text?: string
  instruction?: Instruction
  functionAddress?: string
  functionStart?: string
  functionEnd?: string
  uncertain?: boolean
}
export interface LinearPage {
  start: string
  /** Exclusive end; may equal 0x10000000000000000 at the 64-bit boundary. */
  end: string
  previous?: string
  next?: string
  capability: 'defined-only' | 'decode' | 'unsupported'
  uncertainBoundary: boolean
  rows: LinearRow[]
  warnings: string[]
}
export interface LinearApi {
  getLinearPage(
    sessionId: string,
    address: string,
    options?: LinearPageOptions
  ): Promise<LinearPage>
  cancelLinearPage(sessionId: string, requestId: string): Promise<void>
}
export function validateLinearRequest(
  address: unknown,
  options: unknown = {}
): asserts options is LinearPageOptions {
  if (typeof address !== 'string' || !/^0x[\da-f]{1,16}$/i.test(address))
    throw new Error('Invalid linear address')
  if (!options || typeof options !== 'object' || Array.isArray(options))
    throw new Error('Invalid linear options')
  const value = options as Record<string, unknown>
  if (Object.keys(value).some((key) => !['byteLength', 'direction', 'requestId'].includes(key)))
    throw new Error('Invalid linear options')
  if (
    value.byteLength !== undefined &&
    (!Number.isInteger(value.byteLength) ||
      Number(value.byteLength) < 1 ||
      Number(value.byteLength) > 4096)
  )
    throw new Error('Invalid linear byte length')
  if (
    value.direction !== undefined &&
    value.direction !== 'forward' &&
    value.direction !== 'backward'
  )
    throw new Error('Invalid linear direction')
  if (
    value.requestId !== undefined &&
    (typeof value.requestId !== 'string' || !/^[\w-]{1,80}$/.test(value.requestId))
  )
    throw new Error('Invalid linear request ID')
}
