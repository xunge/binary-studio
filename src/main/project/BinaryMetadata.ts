import { randomUUID } from 'node:crypto'
import { constants } from 'node:fs'
import { open, type FileHandle } from 'node:fs/promises'
import { basename } from 'node:path'
import type { ProjectBinary } from '../../shared/project.ts'
import { binaryIdentities, type BinaryIdentity } from '../analysis/BinaryIdentity.ts'

type Metadata = Pick<
  ProjectBinary['info'],
  'format' | 'arch' | 'bits' | 'endian' | 'entry' | 'base' | 'metadataWarnings'
>
const limit = 1024 * 1024
const elfArch: Record<number, string> = {
  2: 'sparc',
  3: 'x86',
  8: 'mips',
  20: 'ppc',
  21: 'ppc',
  22: 's390',
  40: 'arm',
  62: 'x86',
  183: 'arm',
  243: 'riscv',
  258: 'loongarch'
}
const peArch: Record<number, string> = {
  0x014c: 'x86',
  0x0200: 'ia64',
  0x01c0: 'arm',
  0x01c4: 'arm',
  0x8664: 'x86',
  0xaa64: 'arm',
  0xa641: 'arm',
  0xa64e: 'arm',
  0x5032: 'riscv',
  0x5064: 'riscv'
}
const machoArch: Record<number, string> = {
  7: 'x86',
  12: 'arm',
  18: 'ppc',
  0x01000007: 'x86',
  0x0100000c: 'arm',
  0x01000012: 'ppc',
  0x0200000c: 'arm'
}

const hex = (value: bigint): string => `0x${value.toString(16)}`

function lengths(
  buffer: Buffer,
  little: boolean
): {
  u16: (offset: number) => number
  u32: (offset: number) => number
  u64: (offset: number) => bigint
} {
  return {
    u16: (offset) => (little ? buffer.readUInt16LE(offset) : buffer.readUInt16BE(offset)),
    u32: (offset) => (little ? buffer.readUInt32LE(offset) : buffer.readUInt32BE(offset)),
    u64: (offset) => (little ? buffer.readBigUInt64LE(offset) : buffer.readBigUInt64BE(offset))
  }
}

async function read(
  file: FileHandle,
  size: bigint,
  offset: number,
  length: number
): Promise<Buffer> {
  if (length > limit || offset < 0 || BigInt(offset) + BigInt(length) > size)
    throw Error('Binary metadata header is truncated or exceeds its read limit')
  const buffer = Buffer.alloc(length)
  let consumed = 0
  while (consumed < length) {
    const { bytesRead } = await file.read(buffer, consumed, length - consumed, offset + consumed)
    if (bytesRead === 0) throw Error('Binary metadata header is truncated')
    consumed += bytesRead
  }
  return buffer
}

function finish(metadata: Metadata, warnings: string[] = []): Metadata {
  if (metadata.arch === 'Unknown') warnings.push('Architecture is not recognized')
  if (!metadata.entry) warnings.push('Entry point is unavailable for this binary')
  return { ...metadata, ...(warnings.length ? { metadataWarnings: warnings } : {}) }
}

async function elf(file: FileHandle, size: bigint, ident: Buffer): Promise<Metadata> {
  if (![1, 2].includes(ident[4]) || ![1, 2].includes(ident[5]) || ident[6] !== 1)
    throw Error('Invalid ELF identification')
  const bits = ident[4] === 1 ? 32 : 64
  const little = ident[5] === 1
  const header = await read(file, size, 0, bits === 32 ? 52 : 64)
  const { u16, u32, u64 } = lengths(header, little)
  const entry = bits === 32 ? BigInt(u32(24)) : u64(24)
  return finish({
    format: 'ELF',
    arch: elfArch[u16(18)] ?? 'Unknown',
    bits,
    endian: little ? 'little' : 'big',
    ...(entry !== 0n && [2, 3].includes(u16(16)) ? { entry: hex(entry) } : {})
  })
}
async function pe(file: FileHandle, size: bigint): Promise<Metadata> {
  const dos = await read(file, size, 0, 64)
  const offset = dos.readUInt32LE(60)
  if (offset < 64) throw Error('Invalid PE header offset')
  const header = await read(file, size, offset, 24)
  if (header.readUInt32LE(0) !== 0x4550) throw Error('Invalid PE signature')
  const optionalSize = header.readUInt16LE(20)
  const optional = await read(file, size, offset + 24, optionalSize)
  if (optionalSize < 32) throw Error('Invalid PE optional header length')
  const magic = optional.readUInt16LE(0)
  const arch = peArch[header.readUInt16LE(4)] ?? 'Unknown'
  if (magic !== 0x10b && magic !== 0x20b)
    return finish({ format: 'PE', arch, bits: 0, endian: 'little' }, [
      'PE optional header type is unsupported'
    ])
  const bits = magic === 0x10b ? 32 : 64
  const base = bits === 32 ? BigInt(optional.readUInt32LE(28)) : optional.readBigUInt64LE(24)
  const rva = optional.readUInt32LE(16)
  const entry = base + BigInt(rva)
  return finish({
    format: 'PE',
    arch,
    bits,
    endian: 'little',
    base: hex(base),
    ...(rva && entry <= 0xffffffffffffffffn ? { entry: hex(entry) } : {})
  })
}

async function universalMachO(file: FileHandle, size: bigint, magic: number): Promise<Metadata> {
  const little = magic === 0xbebafeca || magic === 0xbfbafeca
  const wide = magic === 0xcafebabf || magic === 0xbfbafeca
  const count = lengths(await read(file, size, 0, 8), little).u32(4)
  if (!count || count > 64) throw Error('Invalid Mach-O universal slice count')
  const stride = wide ? 32 : 20
  const { u32, u64 } = lengths(await read(file, size, 8, count * stride), little)
  for (let row = 0; row < count * stride; row += stride) {
    const start = wide ? u64(row + 8) : BigInt(u32(row + 8))
    const length = wide ? u64(row + 16) : BigInt(u32(row + 12))
    if (start < BigInt(8 + count * stride) || length < 28n || start + length > size)
      throw Error('Invalid Mach-O universal slice bounds')
  }
  return finish({ format: 'Mach-O', arch: 'Universal', bits: 0 }, [
    'Metadata requires selecting an architecture slice'
  ])
}

async function macho(file: FileHandle, size: bigint, magic: number): Promise<Metadata> {
  const bits = magic === 0xfeedfacf || magic === 0xcffaedfe ? 64 : 32
  const little = magic === 0xcefaedfe || magic === 0xcffaedfe
  const headerSize = bits === 64 ? 32 : 28
  const header = lengths(await read(file, size, 0, headerSize), little)
  const commandCount = header.u32(16)
  const bytes = header.u32(20)
  const metadata: Metadata = {
    format: 'Mach-O',
    arch: machoArch[header.u32(4)] ?? 'Unknown',
    bits,
    endian: little ? 'little' : 'big'
  }
  if (commandCount > Math.floor(bytes / 8) || BigInt(bytes + headerSize) > size)
    throw Error('Invalid Mach-O load command bounds')
  if (bytes > limit)
    return finish(metadata, ['Mach-O load commands exceed the metadata read limit'])
  const commands = await read(file, size, headerSize, bytes)
  const { u32, u64 } = lengths(commands, little)
  let entryOffset: bigint | undefined
  let text: { address: bigint; fileSize: bigint; virtualSize: bigint } | undefined
  let offset = 0
  for (let index = 0; index < commandCount; index++) {
    if (offset + 8 > bytes) throw Error('Truncated Mach-O load command')
    const kind = u32(offset)
    const length = u32(offset + 4)
    if (length < 8 || offset + length > bytes) throw Error('Invalid Mach-O load command length')
    if (kind === 0x80000028) {
      if (length < 24) throw Error('Truncated Mach-O entry command')
      entryOffset = u64(offset + 8)
    }
    const wide = kind === 0x19
    if (kind === 1 || wide) {
      if (length < (wide ? 72 : 56)) throw Error('Truncated Mach-O segment command')
      const name = commands.toString('ascii', offset + 8, offset + 24).replace(/\0.*$/, '')
      if (name === '__TEXT') {
        const word = (at: number): bigint => (wide ? u64(at) : BigInt(u32(at)))
        text = {
          address: word(offset + 24),
          virtualSize: word(offset + (wide ? 32 : 28)),
          fileSize: word(offset + (wide ? 48 : 36))
        }
      }
    }
    offset += length
  }
  if (offset !== bytes) throw Error('Invalid Mach-O load command table length')
  if (
    text &&
    entryOffset !== undefined &&
    entryOffset < text.fileSize &&
    entryOffset < text.virtualSize
  ) {
    const entry = text.address + entryOffset
    if (entry <= 0xffffffffffffffffn) metadata.entry = hex(entry)
  }
  return finish(metadata)
}

async function metadata(file: FileHandle, size: bigint): Promise<Metadata> {
  const header = await read(file, size, 0, Number(size < 16n ? size : 16n))
  if (header.length >= 4) {
    const magic = header.readUInt32BE(0)
    if (magic === 0x7f454c46) return elf(file, size, header)
    if ([0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca].includes(magic))
      return universalMachO(file, size, magic)
    if ([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe].includes(magic))
      return macho(file, size, magic)
  }
  if (header[0] === 0x4d && header[1] === 0x5a) return pe(file, size)
  return finish({ format: 'Unknown', arch: 'Unknown', bits: 0 }, [
    'Binary format is not recognized'
  ])
}

export async function inspectProjectBinary(path: string): Promise<{
  record: ProjectBinary
  identity: BinaryIdentity
}> {
  const identity = await binaryIdentities.capture(path)
  const file = await open(identity.path, constants.O_RDONLY | constants.O_NONBLOCK)
  try {
    const stat = await file.stat({ bigint: true })
    const fingerprint = [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs].join(':')
    if (!stat.isFile() || identity.fingerprint !== fingerprint)
      throw Error('Binary changed during metadata inspection')
    const info = await metadata(file, stat.size)
    await binaryIdentities.verify(identity)
    return {
      identity,
      record: {
        id: randomUUID(),
        originalPath: identity.path,
        sha256: identity.binarySha256,
        size: identity.size,
        importedAt: new Date().toISOString(),
        info: {
          ...info,
          path: identity.path,
          name: basename(identity.path),
          size: identity.size,
          engineVersion: 'Unanalyzed',
          decompilerAvailable: false
        }
      }
    }
  } finally {
    await file.close()
  }
}
