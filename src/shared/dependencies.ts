export type DependencyFormat = 'ELF' | 'PE' | 'Mach-O' | 'Unknown'

export interface BinaryDependency {
  name: string
  kind: 'required' | 'weak' | 'reexport' | 'upward' | 'lazy' | 'delay'
  evidence: string
}

export interface ImportedSymbol {
  name?: string
  ordinal?: number
  library?: string
  version?: string
  weak?: boolean
  evidence: string
}

export interface ExportedSymbol {
  name?: string
  ordinal?: number
  address?: string
  addressSpace?: 'virtual'
  version?: string
  defaultVersion?: boolean
  forwarder?: string
  evidence: string
}

export interface BinaryDependencyInfo {
  format: DependencyFormat
  architecture: string
  bits: number
  endian?: 'little' | 'big'
  binarySha256: string
  identityName?: string
  dependencies: BinaryDependency[]
  imports: ImportedSymbol[]
  exports: ExportedSymbol[]
  rpath: string[]
  runpath: string[]
  completeness: 'complete' | 'partial' | 'unsupported'
  warnings: string[]
}

export interface DependencyProjectBinary {
  binaryId: string
  name: string
  info: BinaryDependencyInfo
}

export type DependencyResolutionStatus =
  'UniqueCandidate' | 'MultipleCandidates' | 'Unresolved' | 'Unsupported'

export interface DependencyMatchEvidence {
  kind:
    'format' | 'architecture' | 'declared-library' | 'file-name' | 'symbol' | 'version' | 'ordinal'
  detail: string
}

export interface DependencyCandidate {
  binaryId: string
  name: string
  evidence: DependencyMatchEvidence[]
  symbol?: ExportedSymbol
}

interface CandidateResolution {
  status: DependencyResolutionStatus
  candidates: DependencyCandidate[]
}

export interface LibraryCandidateResolution extends CandidateResolution {
  dependency: BinaryDependency
}

export interface SymbolCandidateResolution extends CandidateResolution {
  imported: ImportedSymbol
}

export interface DependencyGraphEdge {
  sourceBinaryId: string
  targetBinaryId: string
  dependency: BinaryDependency
  status: 'UniqueCandidate' | 'MultipleCandidates'
  evidence: DependencyMatchEvidence[]
}
