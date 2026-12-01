import type { BinaryFunction } from '../../../shared/types'

/** Retain overlapping candidates and honor real non-contiguous bodies when supplied. */
export function findContainingFunctions(
  functions: readonly BinaryFunction[],
  address: string,
  addressSpace?: string
): BinaryFunction[] {
  if (!/^0x[\da-f]+$/i.test(address)) return []
  const target = BigInt(address)
  return functions.filter((fn) => {
    if (fn.external || (addressSpace && fn.addressSpace && fn.addressSpace !== addressSpace))
      return false
    try {
      if (fn.ranges)
        return fn.ranges.some(
          (range) =>
            (!addressSpace || range.addressSpace === addressSpace) &&
            target >= BigInt(range.start) &&
            target < BigInt(range.end)
        )
      const start = BigInt(fn.address)
      return target >= start && target < start + BigInt(fn.size)
    } catch {
      return false
    }
  })
}
export function findContainingFunction(
  functions: readonly BinaryFunction[],
  address: string,
  addressSpace?: string
): BinaryFunction | undefined {
  return findContainingFunctions(functions, address, addressSpace)[0]
}
