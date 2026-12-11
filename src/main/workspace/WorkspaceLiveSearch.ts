import type { EngineManager } from '../engines/core/EngineManager.ts'
import type { ProjectManager } from '../project/ProjectManager.ts'
import type { WorkspaceSessionManager } from './WorkspaceSessionManager.ts'
import type { ProjectSearchRequest, ProjectSearchResult } from '../../shared/project-search.ts'
import type { ProjectIndexCategory } from '../../shared/project-index.ts'
import { PROJECT_INDEX_CATEGORIES } from '../../shared/project-index.ts'
import type { WorkspaceContext } from '../../shared/workspace-session.ts'

export interface LiveSearchResponse {
  results: ProjectSearchResult[]
  warnings: string[]
  truncated: boolean
  validate: () => void
}
export type LiveProjectSearch = (
  owner: number,
  projectId: string,
  binaryIds: string[],
  request: ProjectSearchRequest,
  signal: AbortSignal
) => Promise<LiveSearchResponse>

/** Explicit live search. Never opens, analyzes or decompiles a file. */
export function workspaceLiveSearch(
  projects: ProjectManager,
  engines: EngineManager,
  sessions: () => WorkspaceSessionManager | undefined
): LiveProjectSearch {
  return async (owner, projectId, binaryIds, request, signal) => {
    const broker = sessions()
    if (!broker) throw Error('Workspace sessions are unavailable')
    const document = projects.get(owner)?.document
    if (!document || document.id !== projectId) throw Error('Project changed')
    const contexts = broker.list(owner, projectId).filter((row) => binaryIds.includes(row.binaryId))
    const validate = (): void => {
      signal.throwIfAborted()
      const current = broker.list(owner, projectId)
      for (const row of contexts) {
        projects.validateWorkspaceBinding(owner, row)
        if (!current.some((next) => JSON.stringify(next) === JSON.stringify(row)))
          throw Error('Live analysis changed; restart the search')
      }
    }
    const results: ProjectSearchResult[] = [],
      warnings: string[] = []
    let truncated = false
    const kinds = request.kinds ?? PROJECT_INDEX_CATEGORIES
    const needle = request.text.toLocaleLowerCase()
    const liveBinaryIds = new Set(contexts.map((row) => row.binaryId))
    for (const binaryId of binaryIds)
      if (!liveBinaryIds.has(binaryId))
        warnings.push(
          `${document.binaries.find((b) => b.id === binaryId)?.info.name ?? binaryId}: no live session; skipped`
        )
    const append = (
      context: WorkspaceContext,
      kind: ProjectIndexCategory,
      text: string,
      address?: string,
      addressSpace?: string
    ): void => {
      if (!text.toLocaleLowerCase().includes(needle)) return
      if (results.length >= 200) {
        truncated = true
        return
      }
      const binary = document.binaries.find((b) => b.id === context.binaryId)!
      const run = document.runs.findLast(
        (r) =>
          r.binaryId === context.binaryId &&
          r.provenance.engineId === context.engineId &&
          r.provenance.analysisRevision === context.analysisRevision &&
          r.provenance.analysisConfigHash === context.analysisConfigHash
      )
      results.push({
        id: `${context.sessionId}:${kind}:${results.length}`,
        kind,
        binaryId: binary.id,
        binaryName: binary.displayName ?? binary.info.name,
        runId: run?.id,
        engineId: context.engineId,
        addressSpace: addressSpace ?? run?.provenance.addressSpace,
        address,
        navigation: address ? 'virtual' : 'none',
        text: text.slice(0, 4096),
        previewTruncated: text.length > 4096,
        source: 'live',
        completeness:
          kind === 'pseudocode' ? 'partial' : (run?.provenance.completeness ?? 'unknown')
      })
    }
    for (const context of contexts) {
      validate()
      try {
        await broker.withQuery(owner, context, async (sid) => {
          const backend = engines.backend(sid)
          for (const kind of kinds) {
            validate()
            if (truncated) break
            switch (kind) {
              case 'functions':
                for (const row of await backend.getFunctions(sid))
                  append(context, kind, row.name, row.address, row.addressSpace)
                break
              case 'strings':
                for (const row of await backend.getStrings(sid))
                  append(context, kind, row.string, row.address)
                break
              case 'symbols':
                for (const row of await backend.getSymbols(sid))
                  append(context, kind, row.name, row.address, row.addressSpace)
                break
              case 'imports':
                for (const row of await backend.getImports(sid))
                  append(context, kind, row.name, row.plt, row.addressSpace)
                break
              case 'exports':
                for (const row of await backend.getExports(sid))
                  append(context, kind, row.name, row.address)
                break
              case 'pseudocode': {
                warnings.push(`${context.engineId}: pseudocode search uses observed cache only`)
                const run = document.runs.findLast(
                  (r) =>
                    r.binaryId === context.binaryId &&
                    r.provenance.engineId === context.engineId &&
                    r.provenance.analysisRevision === context.analysisRevision &&
                    r.provenance.analysisConfigHash === context.analysisConfigHash
                )
                for (const entry of run?.cache ?? []) {
                  const value = entry.value
                  if (
                    entry.method === 'decompileFunction' &&
                    value &&
                    typeof value === 'object' &&
                    !Array.isArray(value) &&
                    typeof value.code === 'string'
                  )
                    append(
                      context,
                      kind,
                      value.code,
                      typeof entry.args[0] === 'string' && /^0x[\da-f]{1,16}$/i.test(entry.args[0])
                        ? entry.args[0]
                        : undefined
                    )
                }
                break
              }
              case 'bookmarks':
              case 'comments':
                for (const note of document.annotations)
                  if (
                    note.binaryId === context.binaryId &&
                    (!note.runId ||
                      document.runs.some(
                        (run) =>
                          run.id === note.runId &&
                          run.provenance.engineId === context.engineId &&
                          run.provenance.analysisRevision === context.analysisRevision
                      )) &&
                    (kind === 'bookmarks'
                      ? note.kind === 'bookmark'
                      : note.kind.includes('comment') || note.kind === 'note')
                  )
                    append(context, kind, note.content, note.address, note.addressSpace)
                break
            }
          }
        })
      } catch (error) {
        validate()
        warnings.push(`${context.engineId}/${context.binaryId}: ${String(error).slice(0, 512)}`)
      }
      if (truncated) break
    }
    validate()
    return { results, warnings, truncated, validate }
  }
}
