import type { BinaryFunction } from '../../../shared/types'

export function filterFunctions(
  functions: readonly BinaryFunction[],
  query: string
): readonly BinaryFunction[] {
  const normalized = query.trim().toLowerCase()
  if (!normalized) return functions
  return functions.filter(
    (fn) =>
      fn.name.toLowerCase().includes(normalized) || fn.address.toLowerCase().includes(normalized)
  )
}
