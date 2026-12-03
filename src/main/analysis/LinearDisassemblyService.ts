import type { BinaryAnalysisEngine } from '../engines/core/BinaryAnalysisEngine.ts'
import type { Instruction } from '../../shared/types/index.ts'
import {
  validateLinearRequest,
  type LinearPage,
  type LinearPageOptions,
  type LinearRow
} from '../../shared/linear.ts'
const limit = 1n << 64n
const hex = (value: bigint): string => `0x${value.toString(16)}`
function cancelled(signal?: AbortSignal): void {
  if (signal?.aborted) throw new Error('Linear query cancelled')
}
function number(value: string | undefined): bigint {
  try {
    return BigInt(value || '0')
  } catch {
    return 0n
  }
}
function instructionSize(row: Instruction): number {
  return (
    row.size ||
    (row.bytes.replace(/\s/g, '').match(/^[\da-f]+$/i)
      ? row.bytes.replace(/\s/g, '').length / 2
      : 0)
  )
}
/** Bounded read-only pages. Engine responses never establish trustworthy arbitrary x86 boundaries. */
export class LinearDisassemblyService {
  private readonly boundaries = new Map<string, Set<string>>()
  async getPage(
    engine: BinaryAnalysisEngine,
    sessionId: string,
    address: string,
    options: LinearPageOptions = {},
    signal?: AbortSignal,
    revision = 0
  ): Promise<LinearPage> {
    validateLinearRequest(address, options)
    cancelled(signal)
    const length = BigInt(options.byteLength ?? 512)
    const anchor = BigInt(address)
    const start =
      options.direction === 'backward' ? (anchor > length ? anchor - length : 0n) : anchor
    const end =
      options.direction === 'backward' ? anchor : start + length > limit ? limit : start + length
    const [segments, functions, strings, info, capabilities] = await Promise.all([
      engine.getSegments(sessionId),
      engine.getFunctions(sessionId),
      engine.getStrings(sessionId),
      engine.getBinaryInfo(sessionId),
      engine.getCapabilities()
    ])
    cancelled(signal)
    const capability = !capabilities.linearDisassembly
      ? 'unsupported'
      : engine.engineId === 'ghidra' || engine.engineId === 'angr'
        ? 'defined-only'
        : 'decode'
    const key = `${sessionId}:${revision}`
    let known = this.boundaries.get(key)
    if (!known) {
      known = new Set()
      this.boundaries.set(key, known)
      if (this.boundaries.size > 32) this.boundaries.delete(this.boundaries.keys().next().value!)
    }
    const entries = new Set(
      functions
        .filter(
          (fn) => !fn.addressSpace || !info.addressSpace || fn.addressSpace === info.addressSpace
        )
        .map((fn) => hex(number(fn.address)))
    )
    const isKnown = known.has(hex(start)) || entries.has(hex(start))
    const uncertain = capability === 'decode' && /x86|amd64|i[3-6]86/i.test(info.arch) && !isKnown
    const warnings =
      capability === 'defined-only'
        ? ['This engine lists defined instructions only; arbitrary bytes are not re-decoded.']
        : capability === 'unsupported'
          ? ['Linear instruction decoding is unavailable; showing mapped bytes.']
          : []
    if (uncertain)
      warnings.push(
        'Variable-length instruction boundary is uncertain at this address. Decoded rows are candidates.'
      )
    const bytes =
      end > start
        ? await engine.getHexData(sessionId, hex(start), Number(end - start), 'virtual')
        : []
    cancelled(signal)
    const byAddress = new Map(bytes.map((byte) => [number(byte.address), byte]))
    const segmentAt = (point: bigint): (typeof segments)[number] | undefined =>
      segments.find(
        (s) =>
          (!s.addressSpace || !info.addressSpace || s.addressSpace === info.addressSpace) &&
          point >= number(s.address) &&
          point < number(s.address) + number(s.virtualSize)
      )
    const stringsAt = new Map<bigint, (typeof strings)[number]>()
    for (const str of strings) {
      const at = number(str.address),
        until = at + BigInt(Math.max(1, str.size))
      if (at >= end || until <= start) continue
      for (let point = at > start ? at : start; point < until && point < end; point++)
        stringsAt.set(point, str)
    }
    const decoded = new Map<bigint, Instruction>()
    const uncertainRows = new Set<bigint>()
    const trustedEnds = new Set<string>()
    const x86 = /x86|amd64|i[3-6]86/i.test(info.arch)
    if (capability !== 'unsupported') {
      let point = start
      let requests = 0
      while (point < end && requests < 32) {
        cancelled(signal)
        const segment = segmentAt(point)
        if (
          !segment?.permissions?.includes('x') ||
          byAddress.get(point)?.kind !== 'file' ||
          stringsAt.has(point)
        ) {
          point++
          continue
        }
        let runEnd = point + 1n
        while (
          runEnd < end &&
          segmentAt(runEnd) === segment &&
          byAddress.get(runEnd)?.kind === 'file' &&
          !stringsAt.has(runEnd)
        )
          runEnd++
        const instructions = await engine.getLinearDisassembly(
          sessionId,
          hex(point),
          Math.min(500, Number(runEnd - point))
        )
        requests++
        cancelled(signal)
        let progress = point
        let trusted =
          !x86 || known.has(hex(point)) || entries.has(hex(point)) || trustedEnds.has(hex(point))
        for (const row of instructions.slice(0, 500)) {
          const at = number(row.address),
            size = instructionSize(row)
          if (
            !Number.isInteger(size) ||
            size < 1 ||
            at < point ||
            at + BigInt(size) > runEnd ||
            (row.addressSpace && info.addressSpace && row.addressSpace !== info.addressSpace)
          )
            continue
          if (
            /^(invalid|\.byte|\.word|\.long|db|dw|dd|dq|unknown)$/i.test(row.mnemonic.trim()) ||
            !row.mnemonic.trim()
          )
            continue
          if (at !== progress && !known.has(hex(at)) && !entries.has(hex(at))) trusted = false
          decoded.set(at, row)
          if (capability === 'decode' && !trusted) uncertainRows.add(at)
          else trustedEnds.add(hex(at + BigInt(size)))
          if (at + BigInt(size) > progress) progress = at + BigInt(size)
        }
        point = progress > point ? progress : runEnd
      }
      if (requests === 32)
        warnings.push(
          'Instruction query budget reached; remaining bytes are shown without decoding.'
        )
    }
    if (!uncertain && uncertainRows.size)
      warnings.push('Decoded instruction boundaries beyond gaps are uncertain.')
    const pageFunctions = functions.filter((fn) =>
      fn.ranges?.length
        ? fn.ranges.some((range) => number(range.start) < end && number(range.end) > start)
        : number(fn.address) < end && number(fn.address) + number(fn.size) > start
    )
    const rows: LinearRow[] = []
    for (let point = start; point < end;) {
      const byte = byAddress.get(point)
      const str = stringsAt.get(point)
      const instruction = decoded.get(point)
      const segment = segmentAt(point)
      let size = 1
      let kind: LinearRow['kind'] =
        !segment || !byte || byte.kind === 'unmapped'
          ? 'unmapped'
          : byte.kind === 'zero-fill'
            ? 'zero-fill'
            : segment?.permissions?.includes('x')
              ? 'undefined'
              : 'data'
      if (segment && byte?.kind === 'file' && str) {
        kind = 'string'
        size = Math.min(
          Math.max(1, Number(number(str.address) + BigInt(str.size) - point)),
          Number(end - point)
        )
        while (
          size > 1 &&
          Array.from({ length: size }, (_, i) => byAddress.get(point + BigInt(i))?.kind).some(
            (k) => k !== 'file'
          )
        )
          size--
      } else if (segment && instruction && byte?.kind === 'file') {
        size = instructionSize(instruction)
        kind = capability === 'defined-only' ? 'defined-code' : 'decoded-code'
      }
      const fn = pageFunctions.find(
        (fn) =>
          (!fn.addressSpace || !info.addressSpace || fn.addressSpace === info.addressSpace) &&
          (fn.ranges?.length
            ? fn.ranges.some((range) => point >= number(range.start) && point < number(range.end))
            : point >= number(fn.address) && point < number(fn.address) + number(fn.size))
      )
      const functionEnd =
        fn &&
        (fn.ranges?.length
          ? fn.ranges.reduce(
              (maximum, range) => (number(range.end) > maximum ? number(range.end) : maximum),
              0n
            )
          : number(fn.address) + number(fn.size)) ===
          point + BigInt(size)
          ? fn.name
          : undefined
      rows.push({
        address: hex(point),
        size,
        kind,
        bytes: Array.from({ length: size }, (_, i) => {
          const value = byAddress.get(point + BigInt(i))?.value
          return value === undefined ? '??' : value.toString(16).padStart(2, '0')
        }).join(' '),
        text: kind === 'string' ? str?.string : undefined,
        instruction: kind.endsWith('code') ? instruction : undefined,
        functionAddress: fn?.address,
        functionStart: fn && number(fn.address) === point ? fn.name : undefined,
        functionEnd,
        uncertain: kind === 'decoded-code' && uncertainRows.has(point)
      })
      // Only defined instructions and decoding rooted at a known boundary become reusable boundaries.
      if (kind === 'defined-code' || (kind === 'decoded-code' && !uncertainRows.has(point))) {
        known.add(hex(point))
        known.add(hex(point + BigInt(size)))
        while (known.size > 8192) known.delete(known.values().next().value!)
      }
      point += BigInt(size)
    }
    return {
      start: hex(start),
      end: hex(end),
      previous: start > 0n ? hex(start) : undefined,
      next: end < limit ? hex(end) : undefined,
      capability,
      uncertainBoundary: uncertain || uncertainRows.size > 0,
      rows,
      warnings
    }
  }
}
