import type { BinarySegment } from './types/index.ts'
export interface NormalizedAddress {
  kind: 'file-offset' | 'rva' | 'virtual'
  address: string
  addressSpace: string
}
function parseAddress(address: string): bigint {
  if (!/^0x[\da-f]{1,16}$/i.test(address)) throw new Error('Invalid 64-bit address')
  return BigInt(address)
}
/** Return all real file mappings. Overlapping mappings remain ambiguous. */
export function normalizeEngineAddress(
  address: string,
  segments: readonly BinarySegment[],
  imageBase?: string,
  addressSpace = 'unknown'
): NormalizedAddress[] {
  const point = parseAddress(address)
  const results: NormalizedAddress[] = []
  for (const segment of segments) {
    if (segment.addressSpace && addressSpace !== 'unknown' && segment.addressSpace !== addressSpace)
      continue
    const delta = point - parseAddress(segment.address)
    if (delta < 0n || delta >= BigInt(segment.virtualSize) || delta >= BigInt(segment.fileSize))
      continue
    results.push({
      kind: 'file-offset',
      address: `0x${(parseAddress(segment.offset) + delta).toString(16)}`,
      addressSpace
    })
  }
  if (results.length) return results
  if (imageBase && point >= parseAddress(imageBase))
    return [
      { kind: 'rva', address: `0x${(point - parseAddress(imageBase)).toString(16)}`, addressSpace }
    ]
  return [{ kind: 'virtual', address: `0x${point.toString(16)}`, addressSpace }]
}
export function restoreFileAddress(
  location: NormalizedAddress,
  segments: readonly BinarySegment[]
): string[] {
  if (location.kind !== 'file-offset') return []
  const point = parseAddress(location.address)
  return segments.flatMap((segment) => {
    const delta = point - parseAddress(segment.offset)
    return delta >= 0n && delta < BigInt(segment.fileSize) && delta < BigInt(segment.virtualSize)
      ? [`0x${(parseAddress(segment.address) + delta).toString(16)}`]
      : []
  })
}
