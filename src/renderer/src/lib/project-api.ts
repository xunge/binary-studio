import type { AnalysisApi, JsonValue } from '../../../shared/types'
import type { ProjectApi, ProjectHandle } from '../../../shared/project'
import type { SearchQuery, SearchPage, SearchResult, SearchKind } from '../../../shared/search'

/** Synthetic IDs are renderer-only. No snapshot request can fall through to an engine. */
export const snapshotSession = (runId: string): string => `snapshot:${runId}`
const reads = new Set([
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
  'decompileFunction',
  'getIntermediateRepresentation',
  'getIRPage',
  'getIRStatementDetail',
  'getLinearPage'
])
export function createProjectAnalysis(
  live: AnalysisApi & ProjectApi,
  current: () => ProjectHandle | null,
  isOffline: () => boolean = () => false,
  allowedLive: (sessionId: string) => boolean = () => false
): AnalysisApi & ProjectApi {
  const searches = new Map<string, SearchPage>()
  let nextSearch = 0
  // Electron contextBridge exposes frozen, non-configurable properties. Proxy a
  // mutable copy so wrapped methods do not violate Proxy get-trap invariants.
  return new Proxy(
    { ...live },
    {
      get(target, property) {
        const original = Reflect.get(target, property)
        if (typeof original !== 'function' || typeof property !== 'string') return original
        return (...args: unknown[]) => {
          const session = args[0]
          const safe =
            property.startsWith('project') ||
            property.startsWith('workspace') ||
            [
              'saveAnalysisData',
              'getDroppedFilePath',
              'detectEngines',
              'getEngineSettings',
              'saveEngineSettings',
              'browseEngineExecutable',
              'checkEngine',
              'onLog',
              'onAppCommand',
              'onProjectPrepareClose',
              'closeBinary'
            ].includes(property)
          if (
            isOffline() &&
            !safe &&
            !(typeof session === 'string' && allowedLive(session)) &&
            (typeof session !== 'string' || !session.startsWith('snapshot:'))
          )
            return Promise.reject(
              new Error(`Not Cached: ${property}. Saved Snapshot · Resume Live required.`)
            )
          if (typeof session !== 'string' || !session.startsWith('snapshot:'))
            return original.apply(target, args)
          if (property === 'closeBinary' || property === 'cancelLinearPage')
            return Promise.resolve()
          const run = current()?.document.runs.find(
            (entry) => snapshotSession(entry.id) === session
          )
          if (!run) return Promise.reject(new Error('Saved Snapshot is no longer open'))
          if (property === 'startSearch') {
            const query = args[1] as SearchQuery
            if (
              ['bytes', 'mnemonic', 'sequence', 'immediate'].includes(query.kind) ||
              query.regex ||
              query.start ||
              query.end ||
              query.section ||
              query.segment
            )
              return Promise.reject(
                new Error(
                  'Not Cached: offline search supports literal indexed text; byte, instruction, regex and range queries require Resume Live.'
                )
              )
            return target.projectSearch(query.text).then((rows) => {
              const results: SearchResult[] = []
              const methodKinds: Record<string, SearchKind> = {
                getStrings: 'strings',
                getSymbols: 'symbols',
                getImports: 'imports',
                getExports: 'exports',
                decompileFunction: 'cached-c'
              }
              for (const row of rows) {
                let category: SearchKind | undefined
                let address: string | null = null
                if (row.kind === 'function' && row.id.startsWith(`${run.id}:`)) {
                  category = 'functions'
                  address =
                    run.functions.find((fn) => row.id.includes(JSON.stringify(fn.address)))
                      ?.address ?? null
                } else if (row.kind === 'cache') {
                  const entry = run.cache.find((entry) => entry.id === row.id)
                  if (entry) category = methodKinds[entry.method]
                } else {
                  const annotation = current()?.document.annotations.find(
                    (entry) => entry.id === row.id && entry.binaryId === run.binaryId
                  )
                  if (annotation) {
                    category = annotation.kind === 'bookmark' ? 'bookmarks' : 'comments'
                    address = annotation.address ?? null
                  }
                }
                if (
                  category !== query.kind ||
                  (query.caseSensitive && !row.text.includes(query.text))
                )
                  continue
                results.push({
                  category,
                  address,
                  navigation: address ? 'virtual' : 'none',
                  text: row.text,
                  context: `Saved Snapshot · ${run.createdAt} · ${run.id}`
                })
              }
              const id = `snapshot-search:${++nextSearch}`
              const page: SearchPage = {
                id,
                sessionId: session,
                taskType: 'search',
                state: 'completed',
                count: results.length,
                truncated: rows.length >= 200,
                warnings: [
                  'Saved Snapshot: persisted index only; save new changes to update the index.'
                ],
                elapsedMs: 0,
                results: results.slice(0, query.maxResults ?? 10000)
              }
              searches.set(id, page)
              if (searches.size > 16) searches.delete(searches.keys().next().value!)
              return { ...page, results: undefined }
            })
          }
          if (property === 'getSearchPage') {
            const page = searches.get(String(args[1]))
            if (!page || page.sessionId !== session)
              return Promise.reject(new Error('Not Cached: unknown saved search'))
            const offset = Number(args[2] ?? 0),
              limit = Number(args[3] ?? 100)
            return Promise.resolve({
              ...page,
              results: page.results.slice(offset, offset + limit),
              nextOffset: offset + limit < page.results.length ? offset + limit : undefined
            })
          }
          if (property === 'cancelSearch') {
            searches.delete(String(args[1]))
            return Promise.resolve()
          }
          if (property === 'getFunctions') return Promise.resolve(run.functions)
          if (property === 'getAnalysisProvenance') return Promise.resolve(run.provenance)
          if (property === 'getBinaryInfo')
            return Promise.resolve(
              current()?.document.binaries.find((entry) => entry.id === run.binaryId)?.info
            )
          if (reads.has(property)) {
            // IPC represents omitted optional arguments as null. Keep argument positions intact.
            const parameters = JSON.parse(JSON.stringify(args.slice(1))) as JsonValue[]
            return target.projectRead(run.id, property, parameters)
          }
          return Promise.reject(
            new Error(`Not Cached: ${property}. Resume Live (Reanalysis Required).`)
          )
        }
      }
    }
  )
}
