import type { ProjectAnnotation } from '../../../shared/project'
import type { ProjectAnnotations } from './project-annotations'

/** Merge editor-owned records by binary/kind/address; retain notes, tags and other binaries. */
export function mergeWorkspaceAnnotations(
  existing: ProjectAnnotation[],
  binaryId: string,
  addressSpace: string | undefined,
  workspace: { annotations: ProjectAnnotations; bookmarks: { address: string; label: string }[] },
  createId: () => string = () => crypto.randomUUID(),
  now = new Date().toISOString()
): ProjectAnnotation[] {
  const managed = new Set(['function-name', 'function-comment', 'instruction-comment', 'bookmark'])
  const result = existing.filter(
    (row) =>
      row.binaryId !== binaryId ||
      row.addressSpace !== addressSpace ||
      !row.address ||
      !managed.has(row.kind)
  )
  const add = (kind: ProjectAnnotation['kind'], address: string, content: string): void => {
    if (!content) return
    const previous = existing.find(
      (row) =>
        row.binaryId === binaryId &&
        row.addressSpace === addressSpace &&
        row.kind === kind &&
        row.address === address
    )
    result.push({
      ...previous,
      id: previous?.id ?? createId(),
      binaryId,
      kind,
      address,
      content,
      addressSpace,
      createdAt: previous?.createdAt ?? now,
      updatedAt: previous?.content === content ? previous.updatedAt : now
    })
  }
  for (const [address, annotation] of Object.entries(workspace.annotations.functions)) {
    if (annotation.name) add('function-name', address, annotation.name)
    if (annotation.comment) add('function-comment', address, annotation.comment)
  }
  for (const [address, content] of Object.entries(workspace.annotations.instructions))
    add('instruction-comment', address, content)
  for (const bookmark of workspace.bookmarks)
    add(
      'bookmark',
      bookmark.address,
      workspace.annotations.bookmarkNotes[bookmark.address] || bookmark.label
    )
  return result
}

export interface ProjectRunSelection {
  runId?: string
  binaryId?: string
  binarySha256?: string
  engineId?: import('../../../shared/engines').EngineId
  engineVersion?: string
  analysisRevision?: number
  analysisConfigHash?: string
  addressSpace?: string
}

/** Restore the active run, never the last unrelated engine queried by Compare. */
export function selectWorkspaceRun(
  runs: import('../../../shared/project').ProjectRun[],
  saved?: ProjectRunSelection,
  explicitRunId?: string
): import('../../../shared/project').ProjectRun | undefined {
  if (explicitRunId) return runs.find((run) => run.id === explicitRunId)
  if (saved?.runId) {
    const exact = runs.find((run) => run.id === saved.runId)
    if (exact) return exact
  }
  if (!saved?.engineId) return runs.at(-1)
  return runs.findLast((run) => {
    const provenance = run.provenance
    return (
      provenance.engineId === saved.engineId &&
      (!saved.binaryId || run.binaryId === saved.binaryId) &&
      (!saved.binarySha256 || provenance.binarySha256 === saved.binarySha256) &&
      (!saved.engineVersion || provenance.engineVersion === saved.engineVersion) &&
      (saved.analysisRevision === undefined ||
        provenance.analysisRevision === saved.analysisRevision) &&
      (!saved.analysisConfigHash || provenance.analysisConfigHash === saved.analysisConfigHash)
    )
  })
}

/** A raw virtual address is meaningful only in the saved engine/binary address space. */
export function canRestoreWorkspaceNavigation(
  saved: ProjectRunSelection | undefined,
  run: import('../../../shared/project').ProjectRun
): boolean {
  if (!saved) return false
  if (saved.runId === run.id) return true
  return (
    saved.engineId === run.provenance.engineId &&
    saved.binarySha256 === run.provenance.binarySha256 &&
    (!saved.addressSpace || saved.addressSpace === run.provenance.addressSpace)
  )
}
