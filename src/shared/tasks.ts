export interface BackgroundTask {
  id: string
  sessionId: string
  kind: 'Analysis' | 'Search' | 'Indexing' | 'Export' | 'IR Query' | 'Overview'
  label: string
  state: 'running' | 'completed' | 'failed' | 'cancelled' | 'cancelling'
  elapsedMs: number
  error?: string
  cancellable: boolean
  retryable: boolean
  completed?: number
  total?: number
}
export interface TasksApi {
  getBackgroundTasks(sessionId: string): Promise<BackgroundTask[]>
  cancelBackgroundTask(sessionId: string, id: string): Promise<void>
  retryBackgroundTask(sessionId: string, id: string): Promise<void>
}
