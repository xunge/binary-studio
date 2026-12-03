export const searchKinds = [
  'functions',
  'strings',
  'symbols',
  'imports',
  'exports',
  'comments',
  'bookmarks',
  'bytes',
  'mnemonic',
  'sequence',
  'immediate',
  'cached-c'
] as const
export type SearchKind = (typeof searchKinds)[number]
export interface SearchQuery {
  kind: SearchKind
  text: string
  regex?: boolean
  caseSensitive?: boolean
  start?: string
  end?: string
  section?: string
  segment?: string
  maxResults?: number
  cScope?: 'observed' | 'indexed'
}
export interface SearchAnnotation {
  address: string
  comment?: string
  bookmark?: string
}
export interface SearchResult {
  category: SearchKind
  address: string | null
  navigation: 'virtual' | 'offset' | 'none'
  text: string
  context: string
}
export type SearchState = 'running' | 'completed' | 'cancelled' | 'failed'
export interface SearchJob {
  id: string
  sessionId: string
  taskType: 'search'
  state: SearchState
  count: number
  truncated: boolean
  warnings: string[]
  elapsedMs: number
  error?: string
}
export interface SearchPage extends SearchJob {
  results: SearchResult[]
  nextOffset?: number
}
export interface CIndexJob {
  id: string
  sessionId: string
  taskType: 'indexing'
  state: SearchState | 'cancelling'
  completedFunctions: number
  totalFunctions: number
  failedFunctions: number
  bytes: number
  partial: boolean
  warnings: string[]
  elapsedMs: number
  error?: string
}
export interface CIndexOptions {
  maxFunctions?: number
}
export interface SearchApi {
  startSearch(
    sessionId: string,
    query: SearchQuery,
    annotations?: SearchAnnotation[]
  ): Promise<SearchJob>
  getSearchPage(sessionId: string, id: string, offset?: number, limit?: number): Promise<SearchPage>
  cancelSearch(sessionId: string, id: string): Promise<void>
  startCIndex(sessionId: string, options?: CIndexOptions): Promise<CIndexJob>
  getCIndex(sessionId: string, id: string): Promise<CIndexJob>
  cancelCIndex(sessionId: string, id: string): Promise<void>
}
