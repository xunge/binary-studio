import type {
  ProjectIndexRequest,
  ProjectIndexProgress,
  ProjectIndexResult,
  ProjectIndexStatus
} from '../../shared/project-index.ts'
import type { ProjectSearchResult } from '../../shared/project-search.ts'
import type { ProjectIndexCategory } from '../../shared/project-index.ts'
import { resourceBudget } from '../analysis/ResourceBudget.ts'
import { Worker } from 'node:worker_threads'
import { existsSync } from 'node:fs'
import { dirname, isAbsolute, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const MAX_FRAME = 64 * 1024 * 1024
function workerPath(): string {
  const directory = dirname(fileURLToPath(import.meta.url))
  const resources = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath
  if (directory.includes('.asar/')) {
    const script = resources && resolve(resources, 'project/database.worker.mjs')
    if (!script || !existsSync(script))
      throw new Error('Packaged project database worker is missing')
    return script
  }
  const script = [
    resources && resolve(resources, 'project/database.worker.mjs'),
    resolve(directory, '../../resources/project/database.worker.mjs'),
    resolve(directory, '../../../resources/project/database.worker.mjs')
  ].find((p): p is string => !!p && existsSync(p))
  if (!script) throw new Error('Project database worker is missing')
  return script
}
export interface ProjectDatabaseRuntime {
  node: string
  sqlite: string
  fts5: boolean
  schemaVersion: number
}
export class ProjectDatabase {
  private readonly worker: Worker
  private readonly release: () => void
  private sequence = 0
  private indexProgress?: (progress: ProjectIndexProgress) => void
  private indexRunning = false
  private closed = false
  private closing?: Promise<void>
  private pending = new Map<
    number,
    {
      resolve: (value: unknown) => void
      reject: (error: Error) => void
      timer: ReturnType<typeof setTimeout>
    }
  >()
  private constructor() {
    const script = workerPath()
    this.release = resourceBudget.reserve('Project database', 256)
    try {
      this.worker = new Worker(script, {
        execArgv: [],
        resourceLimits: { maxOldGenerationSizeMb: 256 }
      })
    } catch (error) {
      this.release()
      throw error
    }
    this.worker.on('message', (message) => {
      if (!message || typeof message.id !== 'number') return
      if (message.progress) {
        try {
          this.indexProgress?.(message.progress)
        } catch {
          /* observers do not control the transaction */
        }
        return
      }
      const pending = this.pending.get(message.id)
      if (!pending) return
      clearTimeout(pending.timer)
      this.pending.delete(message.id)
      if (message.error) pending.reject(new Error(String(message.error)))
      else pending.resolve(message.value)
    })
    this.worker.on('error', (error) => this.fail(error))
    this.worker.on('exit', (code) => {
      if (!this.closed) this.fail(new Error(`Project database worker exited (${code})`))
    })
  }
  private fail(error: Error): void {
    this.closed = true
    this.release()
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timer)
      pending.reject(error)
    }
    this.pending.clear()
    void this.worker.terminate()
  }
  static async open(
    path: string,
    options: { readOnly?: boolean; create?: boolean } = {}
  ): Promise<ProjectDatabase> {
    if (!isAbsolute(path) || path.length > 4096 || path.includes('\0'))
      throw new Error('Invalid absolute project path')
    const db = new ProjectDatabase()
    try {
      await db.request('open', { path, ...options })
      return db
    } catch (error) {
      await db.close()
      throw error
    }
  }
  private request(operation: string, input?: unknown): Promise<unknown> {
    if (this.closed || (this.closing && operation !== 'close'))
      return Promise.reject(new Error('Project database is closed'))
    if (this.pending.size >= 8) return Promise.reject(new Error('Project database queue is full'))
    // JSON serialization itself rejects cycles/BigInt; the worker validates depth, count and finite values.
    let size: number
    try {
      size = Buffer.byteLength(JSON.stringify(input) ?? '')
    } catch {
      return Promise.reject(new Error('Invalid JSON project payload'))
    }
    if (size > MAX_FRAME) return Promise.reject(new Error('Project payload exceeds 64 MiB limit'))
    const id = ++this.sequence
    return new Promise((resolveResult, reject) => {
      const timer = setTimeout(
        () => this.fail(new Error('Project database operation timed out')),
        operation === 'indexStart' || this.indexRunning ? 30 * 60 * 1000 : 30000
      )
      this.pending.set(id, { resolve: resolveResult, reject, timer })
      try {
        this.worker.postMessage({ id, operation, input })
      } catch (error) {
        clearTimeout(timer)
        this.pending.delete(id)
        reject(error)
      }
    })
  }
  async save(snapshot: unknown): Promise<void> {
    await this.request('save', snapshot)
  }
  load(): Promise<unknown | null> {
    return this.request('load')
  }
  async autosave(snapshot: unknown): Promise<void> {
    await this.request('autosave', snapshot)
  }
  recovery(): Promise<unknown | null> {
    return this.request('recovery')
  }
  async backup(path: string): Promise<void> {
    await this.request('backup', { path })
  }
  async search(text: string): Promise<Array<{ kind: string; id: string; text: string }>> {
    return (await this.request('search', { text })) as Array<{
      kind: string
      id: string
      text: string
    }>
  }
  async searchWorkspaceIndex(
    text: string,
    binaryIds: string[],
    kinds?: ProjectIndexCategory[]
  ): Promise<{
    results: ProjectSearchResult[]
    truncated: boolean
    warnings: string[]
    version: string
  }> {
    return (await this.request('workspaceSearch', { text, binaryIds, kinds })) as Awaited<
      ReturnType<ProjectDatabase['searchWorkspaceIndex']>
    >
  }
  async workspaceIndexVersion(): Promise<string> {
    return (await this.request('workspaceSearchVersion')) as string
  }
  resourceUsage(): Promise<{
    categories: {
      userData: number | null
      analysisCache: number | null
      searchIndex: number | null
      workspace: number | null
    }
    databaseBytes: number
    walBytes: number
    shmBytes: number
    bytesMethod: 'dbstat' | 'unavailable'
  }> {
    return this.request('resourceUsage') as ReturnType<ProjectDatabase['resourceUsage']>
  }
  indexStatus(): Promise<ProjectIndexStatus> {
    return this.request('indexStatus') as Promise<ProjectIndexStatus>
  }
  async startIndex(
    request: ProjectIndexRequest,
    onProgress?: (progress: ProjectIndexProgress) => void
  ): Promise<ProjectIndexResult> {
    if (this.indexRunning) throw new Error('An index task is already running')
    this.indexRunning = true
    this.indexProgress = onProgress
    try {
      return (await this.request('indexStart', request)) as ProjectIndexResult
    } finally {
      this.indexRunning = false
      this.indexProgress = undefined
    }
  }
  async cancelIndex(): Promise<void> {
    await this.request('indexCancel')
  }
  async runtime(): Promise<ProjectDatabaseRuntime> {
    return (await this.request('runtime')) as ProjectDatabaseRuntime
  }
  close(): Promise<void> {
    if (this.closed) return Promise.resolve()
    if (this.closing) return this.closing
    if (this.indexRunning) void this.cancelIndex().catch(() => {})
    this.closing = (async () => {
      try {
        await this.request('close')
      } finally {
        this.closed = true
        this.release()
        for (const pending of this.pending.values()) {
          clearTimeout(pending.timer)
          pending.reject(new Error('Project database is closed'))
        }
        this.pending.clear()
        await this.worker.terminate()
      }
    })()
    return this.closing
  }
}
