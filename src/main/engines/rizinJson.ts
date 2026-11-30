import type { JsonValue } from '../../shared/types/index.ts'

/** Preserve integer tokens beyond Number.MAX_SAFE_INTEGER before JSON.parse rounds them. */
export function parseRizinJson(text: string): JsonValue {
  const safeText = text.replace(/(:\s*)(-?\d{16,})(?=\s*[,}\]])/g, '$1"$2"')
  return JSON.parse(safeText) as JsonValue
}
