import type { AnalysisApi, BinaryInfo, BinaryFunction, Instruction } from '../../../shared/types'
import { normalizeEngineAddress, restoreFileAddress } from '../../../shared/engine-address.ts'
export interface PreparedEngineSwitch {
  info: BinaryInfo
  functions: BinaryFunction[]
  fn: BinaryFunction | null
  instructions: Instruction[]
  address?: string
  restored: boolean
}
export async function prepareEngineSwitch(
  api: AnalysisApi,
  source: {
    sessionId: string
    info: BinaryInfo
    functionAddress?: string
    functionByteAddress?: string
    address?: string
    addressByteAddress?: string
  },
  target: { sessionId: string; info: BinaryInfo }
): Promise<PreparedEngineSwitch> {
  const [sourceSegments, targetSegments, functions] = await Promise.all([
    api.getSegments(source.sessionId),
    api.getSegments(target.sessionId),
    api.getFunctions(target.sessionId)
  ])
  const map = (address?: string): string | undefined => {
    if (!address) return undefined
    const normalized = normalizeEngineAddress(
      address,
      sourceSegments,
      source.info.base,
      source.info.addressSpace
    )
    if (normalized.length !== 1) return undefined
    const mapped = restoreFileAddress(
      normalized[0]!,
      targetSegments.filter(
        (s) =>
          !target.info.addressSpace ||
          !s.addressSpace ||
          s.addressSpace === target.info.addressSpace
      )
    )
    return mapped.length === 1 ? mapped[0] : undefined
  }
  const functionAddress = map(source.functionByteAddress ?? source.functionAddress),
    point = map(source.addressByteAddress ?? source.address)
  const exact = functions.find(
    (fn) =>
      (fn.byteAddress ?? fn.address) === functionAddress &&
      (!fn.addressSpace || fn.addressSpace === target.info.addressSpace)
  )
  const fn = exact ?? functions.find((fn) => !fn.external) ?? null
  const instructions = fn ? await api.getDisassembly(target.sessionId, fn.address) : []
  const mappedInstruction = instructions.find((op) => (op.byteAddress ?? op.address) === point)
  const restored = !!(exact && point && mappedInstruction)
  return {
    info: target.info,
    functions,
    fn,
    instructions,
    address: restored ? mappedInstruction!.address : fn?.address,
    restored
  }
}
