import {
  BinaryReader,
  MAX_RECORDS,
  addressRecord,
  blank,
  clipLength,
  limitedLength,
  partial,
  stringAt,
  tableSize,
  unsigned,
  unsupported,
  type ParsedDependencies
} from './BinaryReader.ts'

const machines: Record<number, string> = {
  2: 'sparc',
  3: 'x86',
  8: 'mips',
  20: 'powerpc',
  21: 'powerpc64',
  22: 's390',
  40: 'arm',
  43: 'sparc64',
  62: 'x86_64',
  183: 'arm64',
  243: 'riscv',
  258: 'loongarch'
}

const DT = {
  NEEDED: 1n,
  HASH: 4n,
  STRTAB: 5n,
  SYMTAB: 6n,
  STRSZ: 10n,
  SYMENT: 11n,
  SONAME: 14n,
  RPATH: 15n,
  RUNPATH: 29n,
  GNU_HASH: 0x6fff_fef5n,
  VERSYM: 0x6fff_fff0n,
  VERDEF: 0x6fff_fffcn,
  VERDEFNUM: 0x6fff_fffdn,
  VERNEED: 0x6fff_fffen,
  VERNEEDNUM: 0x6fff_ffffn
}

interface Region {
  offset: bigint
  vaddr: bigint
  length: bigint
}
interface Version {
  name: string
  library?: string
}

class ElfImage {
  private readonly reader: BinaryReader
  private readonly regions: Region[]
  readonly little: boolean
  readonly wide: boolean

  constructor(reader: BinaryReader, regions: Region[], little: boolean, wide: boolean) {
    this.reader = reader
    this.regions = regions
    this.little = little
    this.wide = wide
  }

  async bytes(address: bigint, length: number, clip = false): Promise<Buffer> {
    const region = this.regions.find(
      (row) => address >= row.vaddr && address - row.vaddr < row.length
    )
    if (!region) throw Error('ELF dynamic pointer lies outside file-backed segments')
    const delta = address - region.vaddr
    const remaining = region.length - delta
    return this.reader.read(
      region.offset + delta,
      clip ? clipLength(remaining, length) : length,
      region.offset + region.length
    )
  }
}

async function gnuSymbolCount(image: ElfImage, address: bigint): Promise<number> {
  const { u32 } = unsigned(await image.bytes(address, 16), image.little)
  const buckets = u32(0),
    first = u32(4),
    bloomSize = u32(8)
  if (!buckets || !bloomSize || first > MAX_RECORDS) throw Error('Invalid ELF GNU hash header')
  const bucketStart = address + BigInt(16 + tableSize(bloomSize, image.wide ? 8 : 4))
  const bucketBytes = tableSize(buckets, 4)
  const numbers = unsigned(await image.bytes(bucketStart, bucketBytes), image.little)
  let last = 0
  for (let at = 0; at < bucketBytes; at += 4) {
    const value = numbers.u32(at)
    if (value && (value < first || value >= MAX_RECORDS))
      throw Error('Invalid ELF GNU hash symbol bounds')
    last = Math.max(last, value)
  }
  if (!last) return first
  const chain = bucketStart + BigInt(bucketBytes + (last - first) * 4)
  const data = await image.bytes(chain, (MAX_RECORDS - last) * 4, true)
  const words = unsigned(data, image.little)
  for (let at = 0; at + 4 <= data.length; at += 4) {
    if (words.u32(at) & 1) return last + at / 4 + 1
  }
  throw Error('Truncated ELF GNU hash chain')
}

async function readVersions(
  image: ElfImage,
  strings: Buffer,
  tags: Map<bigint, bigint[]>,
  definition: boolean
): Promise<Map<number, Version>> {
  const result = new Map<number, Version>()
  const start = tags.get(definition ? DT.VERDEF : DT.VERNEED)?.[0]
  const count = tags.get(definition ? DT.VERDEFNUM : DT.VERNEEDNUM)?.[0]
  if (start === undefined && count === undefined) return result
  if (start === undefined || count === undefined || count > BigInt(MAX_RECORDS))
    throw Error('Invalid ELF symbol version table bounds')
  let entry = start
  let handledAux = 0
  for (let i = 0; i < Number(count); i++) {
    const width = definition ? 20 : 16
    const { u16, u32 } = unsigned(await image.bytes(entry, width), image.little)
    if (u16(0) !== 1) throw Error('Invalid ELF symbol version table revision')
    const offset = u32(definition ? 12 : 8)
    const next = u32(definition ? 16 : 12)
    const auxiliaryCount = definition ? 1 : u16(2)
    if (!auxiliaryCount || offset < width || (i + 1 < Number(count) && next < width))
      throw Error('Invalid ELF version auxiliary bounds')
    if (definition) {
      const aux = unsigned(await image.bytes(entry + BigInt(offset), 8), image.little)
      result.set(u16(4) & 0x7fff, { name: stringAt(strings, aux.u32(0)) })
    } else {
      const library = stringAt(strings, u32(4))
      let auxAddress = entry + BigInt(offset)
      handledAux += auxiliaryCount
      if (handledAux > MAX_RECORDS) throw Error('ELF version auxiliary record limit exceeded')
      for (let j = 0; j < auxiliaryCount; j++) {
        const aux = unsigned(await image.bytes(auxAddress, 16), image.little)
        result.set(aux.u16(6) & 0x7fff, { name: stringAt(strings, aux.u32(8)), library })
        const auxNext = aux.u32(12)
        if (j + 1 < auxiliaryCount && auxNext < 16) throw Error('Invalid ELF version chain bounds')
        auxAddress += BigInt(auxNext)
      }
    }
    entry += BigInt(next)
  }
  return result
}

interface ElfSections {
  offset: bigint
  stride: number
  count: number
}

async function sectionSymbolCount(
  reader: BinaryReader,
  sections: ElfSections,
  image: ElfImage,
  symbolVa: bigint,
  stride: number
): Promise<number | undefined> {
  if (!sections.offset || !sections.count) return undefined
  const entries = await reader.read(sections.offset, tableSize(sections.count, sections.stride))
  const { u32, u64 } = unsigned(entries, image.little)
  const word = (at: number): bigint => (image.wide ? u64(at) : BigInt(u32(at)))
  for (let row = 0; row < entries.length; row += sections.stride) {
    if (u32(row + 4) !== 11 || word(row + (image.wide ? 16 : 12)) !== symbolVa) continue
    const bytes = word(row + (image.wide ? 32 : 20))
    if (bytes % BigInt(stride)) throw Error('Invalid ELF dynamic symbol section size')
    return Number(bytes / BigInt(stride))
  }
  return undefined
}

async function readSymbols(
  reader: BinaryReader,
  image: ElfImage,
  sections: ElfSections,
  strings: Buffer,
  tags: Map<bigint, bigint[]>,
  result: ParsedDependencies
): Promise<void> {
  const table = tags.get(DT.SYMTAB)?.[0]
  if (table === undefined) return
  const stride = image.wide ? 24 : 16
  if (tags.get(DT.SYMENT)?.[0] !== BigInt(stride)) throw Error('Invalid ELF dynamic symbol stride')
  const hash = tags.get(DT.HASH)?.[0]
  const hashGnu = tags.get(DT.GNU_HASH)?.[0]
  const count =
    hash !== undefined
      ? unsigned(await image.bytes(hash, 8), image.little).u32(4)
      : hashGnu !== undefined
        ? await gnuSymbolCount(image, hashGnu)
        : await sectionSymbolCount(reader, sections, image, table, stride)
  if (count === undefined) {
    partial(
      result,
      'ELF dynamic symbol count is unavailable without a hash table or matching section'
    )
    return
  }
  if (!count) return
  const entries = await image.bytes(table, tableSize(count, stride))
  const { u16, u32, u64 } = unsigned(entries, image.little)
  const versionsAt = tags.get(DT.VERSYM)?.[0]
  const versions =
    versionsAt === undefined
      ? undefined
      : unsigned(await image.bytes(versionsAt, tableSize(count, 2)), image.little)
  const [needed, defined] = await Promise.all([
    readVersions(image, strings, tags, false),
    readVersions(image, strings, tags, true)
  ])
  let unmappedVersion = false
  for (let index = 0; index < count; index++) {
    const at = index * stride
    const stringIndex = u32(at)
    const info = entries[at + (image.wide ? 4 : 12)]
    const visibility = entries[at + (image.wide ? 5 : 13)] & 3
    const section = u16(at + (image.wide ? 6 : 14))
    const binding = info >> 4
    const type = info & 15
    if (!stringIndex || ![1, 2, 10].includes(binding) || [3, 4].includes(type)) continue
    const name = stringAt(strings, stringIndex)
    if (!name) continue
    const versionAndFlags = versions?.u16(index * 2) ?? 0
    const versionIndex = versionAndFlags & 0x7fff
    const version = (section ? defined : needed).get(versionIndex)
    if (versionIndex > 1 && !version) {
      unmappedVersion = true
      continue
    }
    if (section === 0) {
      result.imports.push({
        name,
        version: version?.name,
        library: version?.library,
        weak: binding === 2,
        evidence: 'ELF dynamic symbol table'
      })
    } else if (visibility === 0 || visibility === 3) {
      const value = image.wide ? u64(at + 8) : BigInt(u32(at + 4))
      result.exports.push({
        name,
        version: versionIndex > 1 ? version?.name : undefined,
        defaultVersion: versionIndex > 1 ? !(versionAndFlags & 0x8000) : undefined,
        ...(type === 6 || section === 0xfff1 ? {} : addressRecord(value)),
        evidence: 'ELF dynamic symbol table'
      })
    }
  }
  if (unmappedVersion) partial(result, 'Some ELF symbols refer to unavailable version definitions')
}

export async function inspectElf(reader: BinaryReader, ident: Buffer): Promise<ParsedDependencies> {
  if (
    ident.length < 16 ||
    ![1, 2].includes(ident[4]) ||
    ![1, 2].includes(ident[5]) ||
    ident[6] !== 1
  )
    throw Error('Invalid ELF identification')
  const wide = ident[4] === 2
  const little = ident[5] === 1
  const header = unsigned(await reader.read(0n, wide ? 64 : 52), little)
  const word = (at: number): bigint => (wide ? header.u64(at) : BigInt(header.u32(at)))
  const machine = header.u16(18)
  const result = blank(
    'ELF',
    machines[machine] ?? `elf-machine-${machine}`,
    wide ? 64 : 32,
    little ? 'little' : 'big'
  )
  const type = header.u16(16)
  if (![2, 3].includes(type))
    return unsupported(
      result,
      'ELF object has no executable or shared-image dependency representation'
    )
  const programOffset = word(wide ? 32 : 28)
  const sectionOffset = word(wide ? 40 : 32)
  const programStride = header.u16(wide ? 54 : 42)
  let programCount = header.u16(wide ? 56 : 44)
  const sectionStride = header.u16(wide ? 58 : 46)
  let sectionCount = header.u16(wide ? 60 : 48)
  if (sectionOffset && sectionStride < (wide ? 64 : 40))
    throw Error('Invalid ELF section header size')
  if (programCount === 0xffff || (sectionOffset && !sectionCount)) {
    const section = unsigned(await reader.read(sectionOffset, sectionStride), little)
    if (programCount === 0xffff) {
      if (!sectionOffset) throw Error('Missing extended ELF program header count')
      programCount = section.u32(wide ? 44 : 28)
    }
    if (!sectionCount) sectionCount = wide ? Number(section.u64(32)) : section.u32(20)
  }
  if (!programCount) return result
  if (!programOffset || programStride < (wide ? 56 : 32))
    throw Error('Invalid ELF program table size')
  const headers = await reader.read(programOffset, tableSize(programCount, programStride))
  const words = unsigned(headers, little)
  const phword = (at: number): bigint => (wide ? words.u64(at) : BigInt(words.u32(at)))
  const loads: Region[] = []
  let dynamic: Region | undefined
  for (let row = 0; row < headers.length; row += programStride) {
    const kind = words.u32(row)
    if (kind !== 1 && kind !== 2) continue
    const region = {
      offset: phword(row + (wide ? 8 : 4)),
      vaddr: phword(row + (wide ? 16 : 8)),
      length: phword(row + (wide ? 32 : 16))
    }
    if (
      region.offset + region.length > reader.size ||
      region.vaddr + region.length > 1n << BigInt(wide ? 64 : 32)
    )
      throw Error('Invalid ELF segment bounds')
    if (kind === 1) loads.push(region)
    else {
      if (dynamic) throw Error('Invalid multiple ELF dynamic segments')
      dynamic = region
    }
  }
  if (!dynamic) return result
  const image = new ElfImage(reader, loads, little, wide)
  const entries = await reader.read(dynamic.offset, limitedLength(dynamic.length))
  const stride = wide ? 16 : 8
  const tags = new Map<bigint, bigint[]>()
  const dynamicWords = unsigned(entries, little)
  const dynamicWord = (at: number): bigint =>
    wide ? dynamicWords.u64(at) : BigInt(dynamicWords.u32(at))
  let terminated = false
  const maximum = tableSize(Math.floor(entries.length / stride), stride)
  for (let at = 0; at < maximum; at += stride) {
    const tag = dynamicWord(at)
    if (tag === 0n) {
      terminated = true
      break
    }
    const entries = tags.get(tag) ?? []
    entries.push(dynamicWord(at + stride / 2))
    tags.set(tag, entries)
  }
  if (!terminated) throw Error('Truncated ELF dynamic table terminator')
  const stringsAt = tags.get(DT.STRTAB)?.[0]
  const stringsLength = tags.get(DT.STRSZ)?.[0]
  if (stringsAt === undefined || stringsLength === undefined) {
    if ([DT.NEEDED, DT.SONAME, DT.RPATH, DT.RUNPATH, DT.SYMTAB].some((tag) => tags.has(tag)))
      throw Error('Missing ELF dynamic string table')
    return result
  }
  const strings = await image.bytes(stringsAt, limitedLength(stringsLength))
  const names = (tag: bigint): string[] =>
    (tags.get(tag) ?? []).map((at) => stringAt(strings, Number(at)))
  result.identityName = names(DT.SONAME)[0]
  result.dependencies = names(DT.NEEDED).map((name) => ({
    name,
    kind: 'required',
    evidence: 'DT_NEEDED'
  }))
  result.rpath = names(DT.RPATH).flatMap((value) => value.split(':'))
  result.runpath = names(DT.RUNPATH).flatMap((value) => value.split(':'))
  await readSymbols(
    reader,
    image,
    { offset: sectionOffset, stride: sectionStride, count: sectionCount },
    strings,
    tags,
    result
  )
  return result
}
