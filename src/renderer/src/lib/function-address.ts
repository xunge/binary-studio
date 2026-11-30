import type { BinaryFunction } from '../../../shared/types'

export function findContainingFunction(
  functions: readonly BinaryFunction[],
  address: string
): BinaryFunction | undefined {
  if (!/^0x[\da-f]+$/i.test(address)) return undefined
  const target = BigInt(address)
  return functions.find((fn) => {
    if (!/^0x[\da-f]+$/i.test(fn.address)) return false
    const start = BigInt(fn.address)
    try {
      return target >= start && target < start + BigInt(fn.size)
    } catch {
      return false
    }
  })
}
