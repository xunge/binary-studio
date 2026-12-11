import type {
  DependencyProjectBinary,
  LibraryCandidateResolution,
  SymbolCandidateResolution,
  DependencyGraphEdge
} from './dependencies'
export interface ProjectDependencyReport {
  projectId: string
  binaries: DependencyProjectBinary[]
  libraries: Record<string, LibraryCandidateResolution[]>
  edges: DependencyGraphEdge[]
  failures: Array<{ binaryId: string; error: string }>
  warnings: string[]
  source: 'files' | 'saved-snapshot'
}
export interface ProjectDependencyApi {
  projectDependencies(projectId: string, refresh?: boolean): Promise<ProjectDependencyReport>
  projectDependenciesCancel(projectId: string): Promise<void>
  projectResolveImport(
    projectId: string,
    binaryId: string,
    importIndex: number
  ): Promise<SymbolCandidateResolution>
}
