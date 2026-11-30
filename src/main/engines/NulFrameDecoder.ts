export class NulFrameDecoder {
  private parts: Buffer[] = []
  private size = 0
  private discardHandshake = true
  private readonly maxFrameBytes: number

  constructor(maxFrameBytes = 16 * 1024 * 1024) {
    this.maxFrameBytes = maxFrameBytes
  }

  push(chunk: Buffer): string[] {
    const frames: string[] = []
    let start = 0
    for (let index = 0; index < chunk.length; index++) {
      if (chunk[index] !== 0) continue
      const part = chunk.subarray(start, index)
      const frameSize = this.size + part.length
      if (frameSize > this.maxFrameBytes)
        throw new Error(`Rizin output frame exceeds ${this.maxFrameBytes} bytes`)
      if (part.length) this.parts.push(part)
      const frame =
        this.parts.length === 0 ? '' : Buffer.concat(this.parts, frameSize).toString('utf8')
      this.parts = []
      this.size = 0
      if (this.discardHandshake) this.discardHandshake = false
      else frames.push(frame)
      start = index + 1
    }
    const remainder = chunk.subarray(start)
    if (this.size + remainder.length > this.maxFrameBytes)
      throw new Error(`Rizin output frame exceeds ${this.maxFrameBytes} bytes`)
    if (remainder.length) {
      this.parts.push(remainder)
      this.size += remainder.length
    }
    return frames
  }
}
