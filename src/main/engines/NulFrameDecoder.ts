export class NulFrameDecoder {
  private buffer = Buffer.alloc(0)
  private discardHandshake = true

  push(chunk: Buffer): string[] {
    this.buffer = Buffer.concat([this.buffer, chunk])
    const frames: string[] = []
    let boundary = this.buffer.indexOf(0)
    while (boundary >= 0) {
      const frame = this.buffer.subarray(0, boundary).toString('utf8')
      this.buffer = this.buffer.subarray(boundary + 1)
      if (this.discardHandshake) this.discardHandshake = false
      else frames.push(frame)
      boundary = this.buffer.indexOf(0)
    }
    return frames
  }
}
