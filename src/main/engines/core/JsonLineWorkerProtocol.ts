import { z } from 'zod'
export const addressSchema = z.string().regex(/^0x[\da-f]{1,16}$/i)
export const envelopeSchema = z.object({
  schemaVersion: z.literal(1),
  requestId: z.string().min(1),
  sessionId: z.string().min(1),
  status: z.enum(['success', 'partial', 'unsupported', 'failed']),
  data: z.unknown(),
  warnings: z.array(z.string()),
  error: z.object({ code: z.string(), message: z.string() }).nullable()
})
export type WorkerEnvelope = z.infer<typeof envelopeSchema>
export function parseWorkerEnvelope(
  text: string,
  expected: { requestId: string; sessionId: string }
): WorkerEnvelope {
  const value: unknown = JSON.parse(text)
  const packet = envelopeSchema.parse(value)
  if (!Object.hasOwn(packet, 'data')) throw new Error('worker response is missing data')
  if (packet.requestId !== expected.requestId || packet.sessionId !== expected.sessionId)
    throw new Error('worker protocol request/session identity mismatch')
  if ((packet.status === 'success' || packet.status === 'partial') && packet.error)
    throw new Error('worker success response contains an error')
  if ((packet.status === 'failed' || packet.status === 'unsupported') && !packet.error)
    throw new Error('worker failure response is missing an error')
  return packet
}
/** Retains at most one bounded frame; scans each input chunk once. */
export class JsonLineDecoder {
  private buffer: Buffer
  private size = 0
  private readonly maxBytes: number
  constructor(maxBytes: number) {
    this.maxBytes = maxBytes
    this.buffer = Buffer.alloc(Math.min(4096, maxBytes))
  }
  push(chunk: Buffer): string[] {
    const output: string[] = []
    let start = 0
    for (;;) {
      const end = chunk.indexOf(10, start)
      const part = chunk.subarray(start, end === -1 ? chunk.length : end)
      this.size += part.length
      if (this.size > this.maxBytes) throw new Error('worker response frame exceeds byte limit')
      if (this.size > this.buffer.length) {
        const expanded = Buffer.alloc(
          Math.min(this.maxBytes, Math.max(this.size, this.buffer.length * 2))
        )
        this.buffer.copy(expanded)
        this.buffer = expanded
      }
      part.copy(this.buffer, this.size - part.length)
      if (end === -1) return output
      const frame = this.buffer.subarray(0, this.size)
      this.size = 0
      try {
        output.push(new TextDecoder('utf-8', { fatal: true }).decode(frame))
      } catch {
        throw new Error('worker protocol contains invalid UTF-8 encoding')
      }
      start = end + 1
      if (start === chunk.length) return output
    }
  }
}
