import type {
  BinaryDependencyInfo,
  DependencyCandidate,
  DependencyFormat,
  DependencyGraphEdge,
  DependencyMatchEvidence,
  DependencyProjectBinary,
  DependencyResolutionStatus,
  ExportedSymbol,
  ImportedSymbol,
  LibraryCandidateResolution,
  SymbolCandidateResolution
} from '../../shared/dependencies.ts'

function available(info: BinaryDependencyInfo): boolean {
  return info.completeness !== 'unsupported' && info.format !== 'Unknown' && info.bits > 0
}

function libraryKey(format: DependencyFormat, name: string): string {
  return format === 'PE' ? name.toLowerCase() : name
}

function libraryMatch(
  source: DependencyProjectBinary,
  target: DependencyProjectBinary,
  name: string
): DependencyMatchEvidence[] | undefined {
  const { format, bits, architecture, endian } = source.info
  if (
    target.binaryId === source.binaryId ||
    !available(source.info) ||
    !available(target.info) ||
    target.info.format !== format ||
    target.info.architecture !== architecture ||
    target.info.bits !== bits ||
    target.info.endian !== endian
  )
    return undefined
  const expected = libraryKey(format, name)
  const actual = target.info.identityName || target.name
  if (!actual || libraryKey(format, actual) !== expected) return undefined
  return [
    { kind: 'format', detail: format },
    {
      kind: 'architecture',
      detail: `${architecture}, ${bits}-bit${endian ? ` ${endian}-endian` : ''}`
    },
    {
      kind: target.info.identityName ? 'declared-library' : 'file-name',
      detail: `${name} matches ${actual}`
    }
  ]
}

function status(candidates: DependencyCandidate[], supported: boolean): DependencyResolutionStatus {
  if (!supported) return 'Unsupported'
  if (candidates.length === 1) return 'UniqueCandidate'
  return candidates.length ? 'MultipleCandidates' : 'Unresolved'
}

export function resolveDependencyCandidates(
  source: DependencyProjectBinary,
  project: DependencyProjectBinary[]
): LibraryCandidateResolution[] {
  return source.info.dependencies.map((dependency) => {
    const candidates = project.flatMap((target) => {
      const evidence = libraryMatch(source, target, dependency.name)
      return evidence ? [{ binaryId: target.binaryId, name: target.name, evidence }] : []
    })
    return { dependency, candidates, status: status(candidates, available(source.info)) }
  })
}

function symbolMatch(
  format: DependencyFormat,
  imported: ImportedSymbol,
  provided: ExportedSymbol
): DependencyMatchEvidence[] | undefined {
  if (format === 'PE' && imported.ordinal !== undefined)
    return imported.ordinal === provided.ordinal
      ? [{ kind: 'ordinal', detail: String(imported.ordinal) }]
      : undefined
  if (!imported.name || imported.name !== provided.name) return undefined
  const evidence: DependencyMatchEvidence[] = [{ kind: 'symbol', detail: imported.name }]
  if (format === 'ELF') {
    if (imported.version) {
      if (imported.version !== provided.version) return undefined
      evidence.push({ kind: 'version', detail: imported.version })
    } else if (provided.version) {
      if (!provided.defaultVersion) return undefined
      evidence.push({ kind: 'version', detail: `${provided.version} (default)` })
    }
  }
  return evidence
}

export function resolveSymbolCandidates(
  source: DependencyProjectBinary,
  imported: ImportedSymbol,
  project: DependencyProjectBinary[]
): SymbolCandidateResolution {
  const { format } = source.info
  const supported =
    available(source.info) &&
    !!(imported.name || (format === 'PE' && imported.ordinal !== undefined)) &&
    !!(imported.library || format === 'ELF')
  if (!supported) return { imported, candidates: [], status: 'Unsupported' }
  const libraries = imported.library
    ? [imported.library]
    : source.info.dependencies.map((item) => item.name)
  const candidates: DependencyCandidate[] = []
  for (const target of project) {
    let library: DependencyMatchEvidence[] | undefined
    for (const name of libraries) {
      library = libraryMatch(source, target, name)
      if (library) break
    }
    if (!library) continue
    const seen = new Set<string>()
    for (const provided of target.info.exports) {
      const evidence = symbolMatch(format, imported, provided)
      if (!evidence) continue
      const key = JSON.stringify([
        imported.ordinal === undefined ? provided.name : provided.ordinal,
        provided.address,
        provided.version,
        provided.forwarder
      ])
      if (seen.has(key)) continue
      seen.add(key)
      candidates.push({
        binaryId: target.binaryId,
        name: target.name,
        evidence: [...library, ...evidence],
        symbol: provided
      })
    }
  }
  return { imported, candidates, status: status(candidates, supported) }
}

export function dependencyGraph(project: DependencyProjectBinary[]): DependencyGraphEdge[] {
  return project.flatMap((source) =>
    resolveDependencyCandidates(source, project).flatMap((row) => {
      const { status, dependency } = row
      if (status === 'Unsupported' || status === 'Unresolved') return []
      return row.candidates.map((target) => ({
        sourceBinaryId: source.binaryId,
        targetBinaryId: target.binaryId,
        dependency,
        status,
        evidence: target.evidence
      }))
    })
  )
}
