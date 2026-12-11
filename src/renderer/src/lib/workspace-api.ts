import type { AnalysisApi } from '../../../shared/types'
import type { WorkspaceContext } from '../../../shared/workspace-session'
const queries = new Set([
  'getIRPage',
  'getIRStatementDetail',
  'getIntermediateRepresentation',
  'getAnalysisProvenance',
  'getBinaryInfo',
  'getFunctions',
  'getDisassembly',
  'getBasicBlocks',
  'getControlFlowGraph',
  'getFunctionCallGraph',
  'getStrings',
  'getSymbols',
  'getImports',
  'getExports',
  'getSections',
  'getSegments',
  'getBinaryOverview',
  'getXrefsTo',
  'getXrefsFrom',
  'getHexBytes',
  'getHexData',
  'decompileFunction'
])
/** Native workspace queries always carry their captured owning context, not the active tab. */
export function createWorkspaceAnalysis(
  api: AnalysisApi,
  contextFor: (sid: string) => WorkspaceContext | undefined,
  remember: (result: Awaited<ReturnType<AnalysisApi['workspaceOpen']>>) => void,
  forget: (context: WorkspaceContext) => void
): AnalysisApi {
  return new Proxy(
    { ...api },
    {
      get(target, property) {
        const method = Reflect.get(target, property)
        if (typeof property !== 'string' || typeof method !== 'function') return method
        return (...args: unknown[]): unknown => {
          const sid = args[0],
            context = typeof sid === 'string' ? contextFor(sid) : undefined
          if (!context) return method.apply(target, args)
          if (queries.has(property))
            return target.workspaceQuery(
              context,
              property,
              JSON.parse(JSON.stringify(args.slice(1)))
            )
          if (property === 'analyzeBinary')
            return target
              .workspaceReanalyze(context, args[1] === 'fast' ? 'fast' : 'full')
              .then((result) => {
                remember(result)
              })
          if (property === 'closeBinary' || property === 'cancelAnalysis')
            return target.workspaceCloseSession(context).then(() => forget(context))
          return method.apply(target, args)
        }
      }
    }
  )
}
