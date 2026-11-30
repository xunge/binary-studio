export type InspectorFormat =
  | 'int8'
  | 'uint8'
  | 'int16'
  | 'uint16'
  | 'int32'
  | 'uint32'
  | 'int64'
  | 'uint64'
  | 'float32'
  | 'float64'
  | 'ascii'
  | 'utf8'

export function inspectData(
  bytes: number[],
  format: InspectorFormat,
  littleEndian: boolean
): string {
  if (format === 'ascii')
    return bytes
      .map((byte) => (byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '·'))
      .join('')
  if (format === 'utf8')
    return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes))
  const width =
    format.endsWith('64') || format === 'float64'
      ? 8
      : format.endsWith('32') || format === 'float32'
        ? 4
        : format.endsWith('16')
          ? 2
          : 1
  if (bytes.length < width) return `Need ${width} bytes`
  const view = new DataView(Uint8Array.from(bytes.slice(0, width)).buffer)
  switch (format) {
    case 'int8':
      return String(view.getInt8(0))
    case 'uint8':
      return String(view.getUint8(0))
    case 'int16':
      return String(view.getInt16(0, littleEndian))
    case 'uint16':
      return String(view.getUint16(0, littleEndian))
    case 'int32':
      return String(view.getInt32(0, littleEndian))
    case 'uint32':
      return String(view.getUint32(0, littleEndian))
    case 'int64':
      return view.getBigInt64(0, littleEndian).toString()
    case 'uint64':
      return view.getBigUint64(0, littleEndian).toString()
    case 'float32':
      return String(view.getFloat32(0, littleEndian))
    case 'float64':
      return String(view.getFloat64(0, littleEndian))
  }
}
