import { isEngineId } from '../../shared/engines.ts'
export type AnalysisChannel =
  | 'getIRPage'
  | 'getIRStatementDetail'
  | 'getIntermediateRepresentation'
  | 'getAnalysisProvenance'
  | 'checkEngine'
  | 'openBinary'
  | 'closeBinary'
  | 'analyzeBinary'
  | 'cancelAnalysis'
  | 'getBinaryInfo'
  | 'getFunctions'
  | 'getDisassembly'
  | 'getBasicBlocks'
  | 'getControlFlowGraph'
  | 'getFunctionCallGraph'
  | 'getStrings'
  | 'getSymbols'
  | 'getImports'
  | 'getExports'
  | 'getSections'
  | 'getSegments'
  | 'getBinaryOverview'
  | 'getXrefsTo'
  | 'getXrefsFrom'
  | 'getHexBytes'
  | 'getHexData'
  | 'decompileFunction'
const addressChannels = new Set<AnalysisChannel>([
  'getIRPage',
  'getIRStatementDetail',
  'getIntermediateRepresentation',
  'getDisassembly',
  'getBasicBlocks',
  'getControlFlowGraph',
  'getFunctionCallGraph',
  'getXrefsTo',
  'getXrefsFrom',
  'getHexBytes',
  'getHexData',
  'decompileFunction'
])
export function validateAnalysisRequest(channel: AnalysisChannel, args: unknown[]): void {
  if (channel === 'openBinary') {
    if (args[2] !== undefined && args[2] !== 'fast' && args[2] !== 'full')
      throw new Error('Invalid analysis mode')
    if (args[1] !== undefined && !isEngineId(args[1])) throw new Error('Invalid engine ID')
    if (
      args[0] !== undefined &&
      (typeof args[0] !== 'string' ||
        !args[0].length ||
        args[0].length > 4096 ||
        /[\0\r\n]/.test(args[0]))
    )
      throw new Error('Invalid file path')
    return
  }
  if (channel === 'checkEngine') {
    if (args[0] !== undefined && !isEngineId(args[0])) throw new Error('Invalid engine ID')
    return
  }
  if (
    channel === 'analyzeBinary' &&
    args[1] !== undefined &&
    args[1] !== 'fast' &&
    args[1] !== 'full'
  )
    throw new Error('Invalid analysis mode')
  if (typeof args[0] !== 'string' || !/^[\w-]{36}$/.test(args[0]))
    throw new Error('Invalid session ID')
  if (
    addressChannels.has(channel) &&
    (typeof args[1] !== 'string' || !/^0x[0-9a-f]{1,16}$/i.test(args[1]))
  )
    throw new Error('Invalid address')
  if (channel === 'getIRStatementDetail') {
    if (
      typeof args[2] !== 'string' ||
      !['vex', 'ail', 'rizin-il', 'esil', 'pcode', 'high-pcode'].includes(args[2])
    )
      throw Error('Invalid IR language')
    if (
      typeof args[3] !== 'string' ||
      !args[3].length ||
      args[3].length > 512 ||
      /[\0\r\n]/.test(args[3])
    )
      throw Error('Invalid IR statement')
    if (
      args[4] !== undefined &&
      (typeof args[4] !== 'string' || args[4].length > 4096 || /[\0\r\n]/.test(args[4]))
    )
      throw Error('Invalid IR detail cursor')
    if (
      args[5] !== undefined &&
      (typeof args[5] !== 'number' || !Number.isInteger(args[5]) || args[5] < 1 || args[5] > 32768)
    )
      throw Error('Invalid IR detail limit')
  }
  if (channel === 'getIRPage') {
    if (
      typeof args[2] !== 'string' ||
      !['vex', 'ail', 'rizin-il', 'esil', 'pcode', 'high-pcode'].includes(args[2])
    )
      throw new Error('Invalid IR language')
    if (args[5] !== undefined) {
      const filter = args[5]
      if (!filter || typeof filter !== 'object' || Array.isArray(filter))
        throw new Error('Invalid IR filter')
      for (const [key, value] of Object.entries(filter)) {
        if (
          ![
            'blockAddress',
            'instructionAddress',
            'rangeStart',
            'rangeEnd',
            'addressSpace'
          ].includes(key) ||
          typeof value !== 'string' ||
          (key === 'addressSpace'
            ? !value.length || value.length > 128 || /[\0\r\n]/.test(value)
            : !/^0x[0-9a-f]{1,16}$/i.test(value))
        )
          throw new Error('Invalid IR filter')
      }
    }
    if (
      args[3] !== undefined &&
      (typeof args[3] !== 'string' || args[3].length > 4096 || /[\0\r\n]/.test(args[3]))
    )
      throw new Error('Invalid IR cursor')
    if (
      args[4] !== undefined &&
      (typeof args[4] !== 'number' ||
        !Number.isSafeInteger(args[4]) ||
        args[4] < 1 ||
        args[4] > 500)
    )
      throw new Error('Invalid IR page size')
  }
  if (channel === 'getHexBytes' || channel === 'getHexData') {
    if (typeof args[2] !== 'number' || !Number.isInteger(args[2]) || args[2] < 1 || args[2] > 4096)
      throw new Error('Invalid byte length')
    if (args[3] !== undefined && args[3] !== 'virtual' && args[3] !== 'offset')
      throw new Error('Invalid address mode')
  }
}
