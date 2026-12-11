import {
  BinaryReader,
  MAX_RECORDS,
  MAX_STRING,
  addressRecord,
  blank,
  clipLength,
  partial,
  stringAt,
  tableSize,
  unsupported,
  type ParsedDependencies
} from './BinaryReader.ts'

const architectures: Record<number, string> = {
  0x14c: 'x86',
  0x1c0: 'arm',
  0x1c4: 'arm',
  0x200: 'ia64',
  0x8664: 'x86_64',
  0xaa64: 'arm64',
  0xa641: 'arm64ec',
  0xa64e: 'arm64x',
  0x5032: 'riscv32',
  0x5064: 'riscv64'
}

interface FileRegion {
  virtualStart: number
  fileStart: bigint
  length: number
}
interface Directory {
  rva: number
  size: number
}

class PeImage {
  private readonly reader: BinaryReader
  private readonly regions: FileRegion[]
  readonly bits: 32 | 64
  readonly base: bigint

  constructor(reader: BinaryReader, regions: FileRegion[], bits: 32 | 64, base: bigint) {
    this.reader = reader
    this.regions = regions
    this.bits = bits
    this.base = base
  }

  async bytes(rva: number, length: number, clipped = false): Promise<Buffer> {
    if (!Number.isSafeInteger(rva) || rva < 0 || rva > 0xffff_ffff)
      throw Error('Invalid PE RVA bounds')
    const region = this.regions.find(
      (row) => row.virtualStart <= rva && rva - row.virtualStart < row.length
    )
    if (!region) throw Error('PE dependency RVA lies outside file-backed sections')
    const delta = rva - region.virtualStart
    const remaining = region.length - delta
    if (!clipped && length > remaining) throw Error('Truncated PE dependency table')
    return this.reader.read(region.fileStart + BigInt(delta), Math.min(length, remaining))
  }

  async name(rva: number, max = MAX_STRING + 1): Promise<string> {
    if (!rva) throw Error('Invalid PE dependency name RVA')
    return stringAt(await this.bytes(rva, Math.min(MAX_STRING + 1, max), true), 0)
  }
}

async function readImports(
  image: PeImage,
  directory: Directory,
  result: ParsedDependencies,
  delay: boolean
): Promise<void> {
  const stride = delay ? 32 : 20
  const table = await image.bytes(directory.rva, directory.size)
  const size = tableSize(Math.floor(table.length / stride), stride)
  const evidence = delay ? 'PE delay-import directory' : 'PE import directory'
  for (let offset = 0; offset < size; offset += stride) {
    const entry = table.subarray(offset, offset + stride)
    if (entry.every((byte) => !byte)) return
    const convert = delay && (entry.readUInt32LE(0) & 1) === 0
    const rva = (word: number): number => {
      if (!convert || !word) return word
      const mapped = BigInt(word) - image.base
      if (mapped < 0n || mapped > 0xffff_ffffn) throw Error('Invalid PE delay import VA bounds')
      return Number(mapped)
    }
    const library = await image.name(rva(entry.readUInt32LE(delay ? 4 : 12)))
    if (!library) throw Error('Invalid empty PE dependency name')
    result.dependencies.push({ name: library, kind: delay ? 'delay' : 'required', evidence })
    const lookup = delay ? entry.readUInt32LE(16) : entry.readUInt32LE(0)
    const fallback = delay ? entry.readUInt32LE(12) : entry.readUInt32LE(16)
    if (!(lookup || fallback)) {
      partial(result, `PE import lookup table is absent for ${library}`)
      continue
    }
    await readThunks(image, rva(lookup || fallback), result, library, evidence, convert)
  }
  throw Error('Truncated PE import descriptor table')
}

async function readThunks(
  image: PeImage,
  rva: number,
  result: ParsedDependencies,
  library: string,
  evidence: string,
  legacyVa: boolean
): Promise<void> {
  const stride = image.bits / 8
  const table = await image.bytes(rva, (MAX_RECORDS + 1) * stride, true)
  const flag = 1n << BigInt(image.bits - 1)
  for (let at = 0; at + stride <= table.length; at += stride) {
    const value = image.bits === 64 ? table.readBigUInt64LE(at) : BigInt(table.readUInt32LE(at))
    if (!value) return
    if (result.imports.length >= MAX_RECORDS)
      throw Error('PE dependency import record limit exceeded')
    if (value & flag) {
      if (value & ~(flag | 0xffffn)) throw Error('Invalid PE ordinal import bits')
      result.imports.push({ library, ordinal: Number(value & 0xffffn), evidence })
    } else {
      const nameRva = legacyVa ? value - image.base : value
      if (nameRva < 0n || nameRva > 0xffff_fffdn) throw Error('Invalid PE import name RVA bounds')
      const name = await image.name(Number(nameRva) + 2)
      if (!name) throw Error('Invalid empty PE symbol name')
      result.imports.push({ library, name, evidence })
    }
  }
  throw Error('Truncated PE import lookup table')
}

async function readExports(
  image: PeImage,
  directory: Directory,
  result: ParsedDependencies
): Promise<void> {
  if (directory.size < 40) throw Error('Truncated PE export directory')
  const header = await image.bytes(directory.rva, 40)
  result.identityName = await image.name(header.readUInt32LE(12))
  const ordinalBase = header.readUInt32LE(16)
  const functions = header.readUInt32LE(20)
  const named = header.readUInt32LE(24)
  if (ordinalBase + functions > 0x1_0000_0000) throw Error('Invalid PE ordinal bounds')
  const [addresses, names, ordinals] = await Promise.all([
    functions ? image.bytes(header.readUInt32LE(28), tableSize(functions, 4)) : Buffer.alloc(0),
    named ? image.bytes(header.readUInt32LE(32), tableSize(named, 4)) : Buffer.alloc(0),
    named ? image.bytes(header.readUInt32LE(36), tableSize(named, 2)) : Buffer.alloc(0)
  ])
  const aliases = new Map<number, string[]>()
  for (let i = 0; i < named; i++) {
    const index = ordinals.readUInt16LE(i * 2)
    if (index >= functions) throw Error('Invalid PE export name ordinal')
    const name = await image.name(names.readUInt32LE(i * 4))
    if (!name) throw Error('Invalid empty PE export name')
    const list = aliases.get(index) ?? []
    list.push(name)
    aliases.set(index, list)
  }
  const end = directory.rva + directory.size
  for (let i = 0; i < functions; i++) {
    const rva = addresses.readUInt32LE(i * 4)
    if (!rva) continue
    const details =
      rva >= directory.rva && rva < end
        ? { forwarder: await image.name(rva, end - rva) }
        : addressRecord(image.base + BigInt(rva))
    for (const name of aliases.get(i) ?? [undefined]) {
      if (result.exports.length >= MAX_RECORDS)
        throw Error('PE dependency export record limit exceeded')
      result.exports.push({
        name,
        ordinal: ordinalBase + i,
        ...details,
        evidence: 'PE export directory'
      })
    }
  }
}

export async function inspectPe(reader: BinaryReader): Promise<ParsedDependencies> {
  const dos = await reader.read(0n, 64)
  const peOffset = dos.readUInt32LE(60)
  if (peOffset < 64) throw Error('Invalid PE header offset')
  const coff = await reader.read(BigInt(peOffset), 24)
  if (coff.readUInt32LE(0) !== 0x4550) throw Error('Invalid PE signature')
  const optional = await reader.read(BigInt(peOffset + 24), coff.readUInt16LE(20))
  if (optional.length < 2) throw Error('Truncated PE optional header')
  const machine = coff.readUInt16LE(4)
  const architecture = architectures[machine] ?? `pe-machine-${machine.toString(16)}`
  const magic = optional.readUInt16LE(0)
  if (magic !== 0x10b && magic !== 0x20b)
    return unsupported(
      blank('PE', architecture, 0, 'little'),
      'PE optional header format is unsupported'
    )
  const wide = magic === 0x20b
  const bits = wide ? 64 : 32
  const directoryOffset = wide ? 112 : 96
  if (optional.length < directoryOffset) throw Error('Truncated PE data directory header')
  const directories = optional.readUInt32LE(directoryOffset - 4)
  if (directories > Math.floor((optional.length - directoryOffset) / 8))
    throw Error('Invalid PE data directory count')
  const base = wide ? optional.readBigUInt64LE(24) : BigInt(optional.readUInt32LE(28))
  const headerLength = optional.readUInt32LE(60)
  const sectionsCount = coff.readUInt16LE(6)
  if (sectionsCount > 1024) throw Error('PE section limit exceeded')
  const sectionOffset = peOffset + 24 + optional.length
  const sections = await reader.read(BigInt(sectionOffset), sectionsCount * 40)
  if (BigInt(headerLength) > reader.size || headerLength < sectionOffset + sections.length)
    throw Error('Invalid PE header bounds')
  const regions: FileRegion[] = [{ virtualStart: 0, fileStart: 0n, length: headerLength }]
  for (let index = 0; index < sections.length; index += 40) {
    const virtualStart = sections.readUInt32LE(index + 12)
    const length = sections.readUInt32LE(index + 16)
    const fileStart = BigInt(sections.readUInt32LE(index + 20))
    if (!length) continue
    if (fileStart + BigInt(length) > reader.size || virtualStart + length > 0x1_0000_0000)
      throw Error('Invalid PE file section bounds')
    regions.push({ virtualStart, fileStart, length })
  }
  const result = blank('PE', architecture, bits, 'little')
  const image = new PeImage(reader, regions, bits, base)
  const directory = (index: number): Directory | undefined => {
    if (index >= directories) return undefined
    const at = directoryOffset + index * 8
    const rva = optional.readUInt32LE(at)
    const size = optional.readUInt32LE(at + 4)
    if (!rva && !size) return undefined
    if (!rva || !size || rva + size > 0x1_0000_0000)
      throw Error('Invalid PE dependency directory bounds')
    return { rva, size: clipLength(BigInt(size), 0xffff_ffff) }
  }
  const imports = directory(1),
    delay = directory(13),
    exports = directory(0)
  if (imports) await readImports(image, imports, result, false)
  if (delay) await readImports(image, delay, result, true)
  if (exports) await readExports(image, exports, result)
  if (directory(14))
    partial(result, 'Managed imports and exports are outside the native PE directory metadata')
  return result
}
