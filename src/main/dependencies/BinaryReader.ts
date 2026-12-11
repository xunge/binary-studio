import type { FileHandle } from 'node:fs/promises'
import type { BinaryDependencyInfo, DependencyFormat } from '../../shared/dependencies.ts'

export const MAX_RECORDS = 16_384
export const MAX_STRING = 4096
export const MAX_TABLE = 8 * 1024 * 1024
const MAX_TOTAL = 24 * 1024 * 1024
const MAX_VA = 0xffff_ffff_ffff_ffffn

export type ParsedDependencies = Omit<BinaryDependencyInfo, 'binarySha256'>

export class BinaryReader {
  private bytes = 0
  private readonly file: FileHandle
  readonly size: bigint

  constructor(file: FileHandle, size: bigint) {
    this.file = file
    this.size = size
  }

  async read(offset: bigint, length: number, limit = this.size): Promise<Buffer> {
    if (
      offset < 0n ||
      !Number.isSafeInteger(length) ||
      length < 0 ||
      offset + BigInt(length) > limit ||
      limit > this.size ||
      offset + BigInt(length) > BigInt(Number.MAX_SAFE_INTEGER)
    )
      throw Error('Invalid or truncated binary dependency table bounds')
    if (length > MAX_TABLE || this.bytes + length > MAX_TOTAL)
      throw Error('Binary dependency read budget exceeded')
    this.bytes += length
    const buffer = Buffer.alloc(length)
    const position = Number(offset)
    let consumed = 0
    while (consumed < length) {
      const { bytesRead } = await this.file.read(
        buffer,
        consumed,
        length - consumed,
        position + consumed
      )
      if (bytesRead === 0) throw Error('Truncated binary dependency table')
      consumed += bytesRead
    }
    return buffer
  }
}

export function unsigned(
  buffer: Buffer,
  little: boolean
): {
  u16: (offset: number) => number
  u32: (offset: number) => number
  u64: (offset: number) => bigint
} {
  return {
    u16: (at) => (little ? buffer.readUInt16LE(at) : buffer.readUInt16BE(at)),
    u32: (at) => (little ? buffer.readUInt32LE(at) : buffer.readUInt32BE(at)),
    u64: (at) => (little ? buffer.readBigUInt64LE(at) : buffer.readBigUInt64BE(at))
  }
}

export function stringAt(buffer: Buffer, offset: number, end = buffer.length): string {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset >= end || end > buffer.length)
    throw Error('Invalid binary dependency string bounds')
  const limit = Math.min(end, offset + MAX_STRING + 1)
  const nul = buffer.subarray(offset, limit).indexOf(0)
  if (nul < 0) throw Error('Truncated binary dependency string or string limit exceeded')
  return buffer.toString('utf8', offset, offset + nul)
}

export function tableSize(count: number, stride: number): number {
  if (!Number.isSafeInteger(count) || count < 0 || count > MAX_RECORDS)
    throw Error('Binary dependency record limit exceeded')
  return count * stride
}

export function limitedLength(bytes: bigint): number {
  if (bytes < 0n || bytes > BigInt(MAX_TABLE)) throw Error('Binary dependency table limit exceeded')
  return Number(bytes)
}

export function clipLength(bytes: bigint, maximum: number): number {
  return Number(bytes < BigInt(maximum) ? bytes : BigInt(maximum))
}

export function addressRecord(value: bigint): { address: string; addressSpace: 'virtual' } {
  if (value < 0n || value > MAX_VA) throw Error('Invalid binary dependency address bounds')
  return { address: `0x${value.toString(16)}`, addressSpace: 'virtual' }
}

export function blank(
  format: DependencyFormat,
  architecture: string,
  bits: number,
  endian?: 'little' | 'big'
): ParsedDependencies {
  return {
    format,
    architecture,
    bits,
    endian,
    dependencies: [],
    imports: [],
    exports: [],
    rpath: [],
    runpath: [],
    completeness: 'complete',
    warnings: []
  }
}

export function partial(result: ParsedDependencies, warning: string): void {
  result.completeness = 'partial'
  result.warnings.push(warning)
}

export function unsupported(result: ParsedDependencies, warning: string): ParsedDependencies {
  result.completeness = 'unsupported'
  result.warnings.push(warning)
  return result
}
