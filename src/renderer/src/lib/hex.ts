export interface HexRow {
  address: string
  hex: string[]
  ascii: string
  offset: number
}
export function formatHexRows(bytes: number[], start: bigint, bytesPerRow = 16): HexRow[] {
  const rows: HexRow[] = []
  for (let offset = 0; offset < bytes.length; offset += bytesPerRow) {
    const part = bytes.slice(offset, offset + bytesPerRow)
    rows.push({
      address: `0x${(start + BigInt(offset)).toString(16)}`,
      hex: part.map((value) => value.toString(16).padStart(2, '0')),
      ascii: part
        .map((value) => (value >= 0x20 && value <= 0x7e ? String.fromCharCode(value) : '.'))
        .join(''),
      offset
    })
  }
  return rows
}
export function groupHexBytes(bytes: string[]): string[] {
  return bytes.map((byte, index) => (index === 8 ? ` ${byte}` : byte))
}
