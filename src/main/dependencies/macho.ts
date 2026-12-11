import type { BinaryDependency, ExportedSymbol } from '../../shared/dependencies.ts'
import {
  BinaryReader,
  MAX_RECORDS,
  MAX_STRING,
  addressRecord,
  blank,
  partial,
  stringAt,
  tableSize,
  unsigned,
  unsupported,
  type ParsedDependencies
} from './BinaryReader.ts'

const dylibCommands: Record<number, { kind: BinaryDependency['kind']; evidence: string }> = {
  0xc: { kind: 'required', evidence: 'LC_LOAD_DYLIB' },
  0x80000018: { kind: 'weak', evidence: 'LC_LOAD_WEAK_DYLIB' },
  0x8000001f: { kind: 'reexport', evidence: 'LC_REEXPORT_DYLIB' },
  0x20: { kind: 'lazy', evidence: 'LC_LAZY_LOAD_DYLIB' },
  0x80000023: { kind: 'upward', evidence: 'LC_LOAD_UPWARD_DYLIB' }
}

const cpus: Record<number, string> = {
  7: 'x86',
  12: 'arm',
  18: 'powerpc',
  0x01000007: 'x86_64',
  0x0100000c: 'arm64',
  0x01000012: 'powerpc64',
  0x0200000c: 'arm64_32'
}

interface Location {
  offset: number
  size: number
}
interface SymbolTable {
  symbols: number
  count: number
  strings: Location
}

function commandName(command: Buffer, little: boolean, minimum: number): string {
  if (command.length < minimum) throw Error('Truncated Mach-O name load command')
  const offset = unsigned(command, little).u32(8)
  if (offset < minimum) throw Error('Invalid Mach-O command name offset')
  const result = stringAt(command, offset)
  if (!result) throw Error('Invalid empty Mach-O dependency name')
  return result
}

function uleb(data: Buffer, cursor: { at: number }, limit = data.length): bigint {
  let value = 0n
  for (let shift = 0n; shift <= 63n && cursor.at < limit; shift += 7n) {
    const byte = data[cursor.at++]
    const bits = byte & 0x7f
    if (shift === 63n && bits > 1) throw Error('Invalid Mach-O ULEB128 bounds')
    value |= BigInt(bits) << shift
    if (!(byte & 0x80)) return value
  }
  throw Error('Invalid or truncated Mach-O ULEB128')
}

function libraryAt(result: ParsedDependencies, ordinal: number): string | undefined {
  return ordinal > 0 ? result.dependencies[ordinal - 1]?.name : undefined
}

async function exportTrie(
  reader: BinaryReader,
  location: Location,
  result: ParsedDependencies,
  base: bigint | undefined,
  evidence: string
): Promise<void> {
  const trie = await reader.read(BigInt(location.offset), location.size)
  const queue = [{ at: 0, prefix: '' }]
  const visited = new Set<number>()
  while (queue.length) {
    const { at, prefix } = queue.pop()!
    if (at >= trie.length || visited.has(at)) throw Error('Invalid Mach-O export trie node bounds')
    if (visited.size >= MAX_RECORDS) throw Error('Mach-O export trie node limit exceeded')
    visited.add(at)
    const cursor = { at }
    const terminalSize = uleb(trie, cursor)
    if (terminalSize >= BigInt(trie.length - cursor.at))
      throw Error('Truncated Mach-O export trie terminal')
    const terminalEnd = cursor.at + Number(terminalSize)
    if (terminalSize) {
      if (!prefix) throw Error('Invalid empty Mach-O export symbol')
      const flags = uleb(trie, cursor, terminalEnd)
      const symbol: ExportedSymbol = { name: prefix, evidence }
      if (flags & 8n) {
        const ordinal = uleb(trie, cursor, terminalEnd)
        const library = libraryAt(result, Number(ordinal))
        if (!library) throw Error('Invalid Mach-O reexport library ordinal')
        const imported = stringAt(trie, cursor.at, terminalEnd) || prefix
        cursor.at += Buffer.byteLength(stringAt(trie, cursor.at, terminalEnd), 'utf8') + 1
        symbol.forwarder = `${library}:${imported}`
      } else {
        const value = uleb(trie, cursor, terminalEnd)
        if ((flags & 3n) === 0n && base !== undefined)
          Object.assign(symbol, addressRecord(base + value))
        if (flags & 0x10n) uleb(trie, cursor, terminalEnd)
      }
      if (cursor.at > terminalEnd) throw Error('Invalid Mach-O export terminal bounds')
      result.exports.push(symbol)
    }
    cursor.at = terminalEnd
    const children = trie[cursor.at++]
    if (queue.length + children + visited.size > MAX_RECORDS)
      throw Error('Mach-O export trie node limit exceeded')
    for (let i = 0; i < children; i++) {
      const edge = stringAt(trie, cursor.at)
      const edgeEnd = trie.indexOf(0, cursor.at)
      if (!edge || prefix.length + edge.length > MAX_STRING)
        throw Error('Invalid Mach-O export trie label')
      cursor.at = edgeEnd + 1
      const target = uleb(trie, cursor)
      if (target >= BigInt(trie.length)) throw Error('Invalid Mach-O export trie child bounds')
      queue.push({ at: Number(target), prefix: prefix + edge })
    }
  }
}

async function chainedImports(
  reader: BinaryReader,
  location: Location,
  little: boolean,
  result: ParsedDependencies
): Promise<boolean> {
  const data = await reader.read(BigInt(location.offset), location.size)
  if (data.length < 28) throw Error('Truncated Mach-O chained fixups header')
  const { u32, u64 } = unsigned(data, little)
  const version = u32(0),
    importsAt = u32(8),
    symbolsAt = u32(12),
    count = u32(16)
  const importFormat = u32(20),
    symbolFormat = u32(24)
  const stride = [0, 4, 8, 16][importFormat] ?? 0
  if (version !== 0 || !stride || symbolFormat !== 0) {
    partial(result, 'Mach-O chained fixups import or compressed symbol format is unsupported')
    return false
  }
  if (!count) return true
  if (
    importsAt < 28 ||
    importsAt + tableSize(count, stride) > symbolsAt ||
    symbolsAt >= data.length
  )
    throw Error('Invalid Mach-O chained fixups import bounds')
  const wide = importFormat === 3
  const ordinalMask = wide ? 0xffff : 0xff
  const weakFlag = ordinalMask + 1
  for (let i = 0; i < count; i++) {
    const at = importsAt + i * stride
    const bits = wide ? Number(u64(at) & 0xffff_ffffn) : u32(at)
    const ordinalBits = bits & ordinalMask
    // dyld reserves the top 15 encoded ordinals for special bindings.
    const ordinal = ordinalBits > ordinalMask - 15 ? ordinalBits - ordinalMask - 1 : ordinalBits
    const nameOffset = wide ? Number(u64(at) >> 32n) : bits >>> 9
    const name = stringAt(data, symbolsAt + nameOffset)
    if (!name) throw Error('Invalid empty Mach-O chained import name')
    const library = libraryAt(result, ordinal)
    if (ordinal > 0 && !library) throw Error('Invalid Mach-O chained import library ordinal')
    result.imports.push({
      name,
      library,
      weak: !!(bits & weakFlag),
      evidence: 'LC_DYLD_CHAINED_FIXUPS'
    })
  }
  return true
}

async function symbolTable(
  reader: BinaryReader,
  table: SymbolTable,
  result: ParsedDependencies,
  little: boolean,
  wide: boolean,
  twoLevel: boolean,
  imports: boolean,
  exports: boolean
): Promise<void> {
  if (!table.count) return
  const stride = wide ? 16 : 12
  const [symbols, strings] = await Promise.all([
    reader.read(BigInt(table.symbols), tableSize(table.count, stride)),
    reader.read(BigInt(table.strings.offset), table.strings.size)
  ])
  const { u16, u32, u64 } = unsigned(symbols, little)
  for (let i = 0; i < symbols.length; i += stride) {
    const flags = symbols[i + 4]
    const type = flags & 0xe
    if (!(flags & 1) || flags & 0xf0 || (!type && !imports) || (type && !exports)) continue
    const name = stringAt(strings, u32(i))
    if (!name) continue
    const value = wide ? u64(i + 8) : BigInt(u32(i + 8))
    const evidence = 'LC_SYMTAB external symbol'
    if (!type) {
      if (value) continue
      const description = u16(i + 6)
      const ordinal = description >>> 8
      const library = twoLevel && ordinal < 254 ? libraryAt(result, ordinal) : undefined
      result.imports.push({ name, library, weak: !!(description & 0x40), evidence })
    } else if (type === 0xe || type === 2) {
      result.exports.push({ name, ...(type === 0xe ? addressRecord(value) : {}), evidence })
    }
  }
}

export async function inspectMachO(
  reader: BinaryReader,
  magic: number
): Promise<ParsedDependencies> {
  const wide = magic === 0xfeedfacf || magic === 0xcffaedfe
  const little = magic === 0xcefaedfe || magic === 0xcffaedfe
  const headerSize = wide ? 32 : 28
  const header = unsigned(await reader.read(0n, headerSize), little)
  const cpu = header.u32(4)
  const subtype = header.u32(8) & 0x00ff_ffff
  const architecture =
    cpu === 0x0100000c && subtype === 2
      ? 'arm64e'
      : cpu === 0x01000007 && subtype === 8
        ? 'x86_64h'
        : (cpus[cpu] ?? `mach-cpu-${cpu}`)
  const result = blank('Mach-O', architecture, wide ? 64 : 32, little ? 'little' : 'big')
  const fileType = header.u32(12)
  if (![2, 6, 7, 8, 9, 11].includes(fileType))
    return unsupported(result, 'Mach-O file type has no supported dynamic image metadata')
  const count = header.u32(16),
    bytes = header.u32(20)
  if (count > MAX_RECORDS || count > Math.floor(bytes / 8))
    throw Error('Invalid Mach-O load command table bounds')
  const commands = await reader.read(BigInt(headerSize), bytes)
  const { u32 } = unsigned(commands, little)
  let offset = 0
  let strings: SymbolTable | undefined
  let trie: Location | undefined
  let legacyTrie: Location | undefined
  let chained: Location | undefined
  let hasLegacyBinds = false
  let base: bigint | undefined
  for (let i = 0; i < count; i++) {
    if (offset + 8 > commands.length) throw Error('Truncated Mach-O load command')
    const kind = u32(offset),
      size = u32(offset + 4)
    if (size < 8 || offset + size > commands.length || size % 4)
      throw Error('Invalid Mach-O load command bounds')
    const command = commands.subarray(offset, offset + size)
    const words = unsigned(command, little)
    const dependency = dylibCommands[kind]
    if (dependency)
      result.dependencies.push({ ...dependency, name: commandName(command, little, 24) })
    if (kind === 0xd) result.identityName = commandName(command, little, 24)
    if (kind === 0x8000001c) result.rpath.push(commandName(command, little, 12))
    if (kind === 0x2) {
      if (size < 24) throw Error('Truncated Mach-O symbol table command')
      strings = {
        symbols: words.u32(8),
        count: words.u32(12),
        strings: { offset: words.u32(16), size: words.u32(20) }
      }
    }
    if (kind === 0x80000033 || kind === 0x80000034) {
      if (size < 16) throw Error('Truncated Mach-O dyld linkedit command')
      const link = { offset: words.u32(8), size: words.u32(12) }
      if (kind === 0x80000033) trie = link
      else chained = link
    }
    if (kind === 0x22 || kind === 0x80000022) {
      if (size < 48) throw Error('Truncated Mach-O dyld info command')
      legacyTrie = { offset: words.u32(40), size: words.u32(44) }
      hasLegacyBinds = !!(words.u32(20) || words.u32(28) || words.u32(36))
    }
    if (kind === 1 || kind === 0x19) {
      const segmentWide = kind === 0x19
      if (size < (segmentWide ? 72 : 56)) throw Error('Truncated Mach-O segment command')
      const word = (at: number): bigint => (segmentWide ? words.u64(at) : BigInt(words.u32(at)))
      const fileOffset = word(segmentWide ? 40 : 32)
      const fileSize = word(segmentWide ? 48 : 36)
      if (fileOffset + fileSize > reader.size) throw Error('Invalid Mach-O segment file bounds')
      if (!fileOffset && fileSize && command.toString('ascii', 8, 14) === '__TEXT') base = word(24)
    }
    offset += size
  }
  if (offset !== bytes) throw Error('Invalid Mach-O load command table length')
  const exportTable = trie?.size ? trie : legacyTrie
  if (exportTable?.size) {
    await exportTrie(
      reader,
      exportTable,
      result,
      base,
      trie?.size ? 'LC_DYLD_EXPORTS_TRIE' : 'LC_DYLD_INFO export trie'
    )
    if (base === undefined) partial(result, 'Mach-O export image base is unavailable')
  } else if (strings?.count)
    partial(result, 'Mach-O exports are limited to external symbols in LC_SYMTAB')
  const chainedParsed = !!chained?.size && (await chainedImports(reader, chained, little, result))
  if (!chainedParsed && hasLegacyBinds)
    partial(result, 'Mach-O legacy bind opcodes are not decoded; imports are limited to LC_SYMTAB')
  if ((!chainedParsed || !exportTable?.size) && strings)
    await symbolTable(
      reader,
      strings,
      result,
      little,
      wide,
      !!(header.u32(24) & 0x80),
      !chainedParsed,
      !exportTable?.size
    )
  return result
}
