import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { stat } from 'node:fs/promises'
import { resolve } from 'node:path'
export interface BinaryIdentity {
  path: string
  binarySha256: string
  size: string
  fingerprint: string
  formatKind: 'elf-executable' | 'elf-shared' | 'elf-relocatable' | 'pe' | 'mach-o' | 'unknown'
}
export class StaleBinary extends Error {
  readonly code = 'StaleBinary'
  constructor() {
    super(
      'The original binary changed; analysis is stale. Close and reopen it before comparing results.'
    )
    this.name = 'StaleBinary'
  }
}
export function binaryKind(header: Buffer): BinaryIdentity['formatKind'] {
  if (header.length >= 18 && header.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) {
    const type = header[5] === 2 ? header.readUInt16BE(16) : header.readUInt16LE(16)
    return type === 1
      ? 'elf-relocatable'
      : type === 2
        ? 'elf-executable'
        : type === 3
          ? 'elf-shared'
          : 'unknown'
  }
  if (header[0] === 0x4d && header[1] === 0x5a) return 'pe'
  if (
    header.length >= 4 &&
    [0xfeedfacf, 0xcffaedfe, 0xfeedface, 0xcefaedfe, 0xcafebabe, 0xbebafeca].includes(
      header.readUInt32BE(0)
    )
  )
    return 'mach-o'
  return 'unknown'
}
export class BinaryIdentityService {
  private readonly cache = new Map<string, Promise<BinaryIdentity>>()
  private async fingerprint(path: string): Promise<{ fingerprint: string; size: string }> {
    const s = await stat(path, { bigint: true })
    if (!s.isFile()) throw new Error('Binary must be a regular file')
    return {
      fingerprint: [s.dev, s.ino, s.size, s.mtimeNs, s.ctimeNs].join(':'),
      size: String(s.size)
    }
  }
  async capture(input: string): Promise<BinaryIdentity> {
    const path = resolve(input),
      before = await this.fingerprint(path),
      key = `${path}:${before.fingerprint}`
    const cached = this.cache.get(key)
    if (cached) return cached
    const work = (async (): Promise<BinaryIdentity> => {
      const hash = createHash('sha256')
      let header = Buffer.alloc(0)
      for await (const value of createReadStream(path)) {
        const data = Buffer.isBuffer(value) ? value : Buffer.from(value)
        if (header.length < 64)
          header = Buffer.concat([header, data.subarray(0, 64 - header.length)])
        hash.update(data)
      }
      if ((await this.fingerprint(path)).fingerprint !== before.fingerprint) throw new StaleBinary()
      return { path, binarySha256: hash.digest('hex'), ...before, formatKind: binaryKind(header) }
    })()
    this.cache.set(key, work)
    if (this.cache.size > 64) this.cache.delete(this.cache.keys().next().value!)
    void work.catch(() => this.cache.delete(key))
    return work
  }
  async verify(identity: BinaryIdentity): Promise<void> {
    if ((await this.fingerprint(identity.path)).fingerprint !== identity.fingerprint)
      throw new StaleBinary()
  }
}
export const binaryIdentities = new BinaryIdentityService()
