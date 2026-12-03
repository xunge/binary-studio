import type { BinaryFunction } from '../../../shared/types/index.ts'
import { findContainingFunction } from './function-address.ts'
export type NavigationView = 'hex' | 'xrefs' | 'decompiler' | 'linear'
export interface AddressTarget {
  fn?: BinaryFunction
  view?: NavigationView
  mode: 'virtual' | 'offset'
}
export function resolveNavigationTarget(
  functions: BinaryFunction[],
  address: string,
  addressSpace?: string,
  requestedView?: NavigationView,
  mode: 'virtual' | 'offset' = 'virtual'
): AddressTarget {
  if (mode === 'offset') return { view: 'hex', mode }
  const fn = findContainingFunction(functions, address, addressSpace)
  return { fn, view: requestedView ?? (fn ? undefined : 'linear'), mode }
}
