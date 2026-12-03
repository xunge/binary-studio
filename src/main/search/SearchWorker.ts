import { resourceBudget } from '../analysis/ResourceBudget.ts'
import { Worker } from 'node:worker_threads'
import { existsSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { SearchQuery, SearchResult } from '../../shared/search.ts'
export interface SearchMapping {
  address: string
  offset: string
  size: string
  name: string
}
export interface WorkerInput {
  rows?: SearchResult[]
  path?: string
  indexPath?: string
  mappings?: SearchMapping[]
}
export interface WorkerOutput {
  results: SearchResult[]
  truncated: boolean
}
function workerPath(): string {
  const packaged = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath
  const moduleDirectory = dirname(fileURLToPath(import.meta.url))
  // A packaged app must never fall back to a worker from its launch directory.
  if (moduleDirectory.includes('.asar/')) {
    const script = packaged && resolve(packaged, 'engines/search/worker.cjs')
    if (!script || !existsSync(script))
      throw new Error('Packaged controlled search worker resource is missing')
    return script
  }
  const candidates = [
    packaged && resolve(packaged, 'engines/search/worker.cjs'),
    resolve(moduleDirectory, '../../resources/engines/search/worker.cjs'),
    resolve(moduleDirectory, '../../../resources/engines/search/worker.cjs')
  ]
  const found = candidates.find((path): path is string => !!path && existsSync(path))
  if (!found) throw new Error('Controlled search worker resource is missing')
  return found
}
export class SearchWorker {
  private worker?: Worker
  private reject?: (error: Error) => void
  private timeoutMs: number
  constructor(timeoutMs = 10000) {
    this.timeoutMs = timeoutMs
  }
  run(query: SearchQuery, input: WorkerInput): Promise<WorkerOutput> {
    if (this.worker) return Promise.reject(new Error('Search worker is busy'))
    return new Promise((resolveResult, reject) => {
      const script = workerPath()
      const release = resourceBudget.reserve('Global search', 128)
      let worker: Worker
      try {
        worker = new Worker(script, {
          workerData: { query, input },
          resourceLimits: { maxOldGenerationSizeMb: 128, stackSizeMb: 4 },
          execArgv: []
        })
      } catch (error) {
        release()
        reject(error)
        return
      }
      this.worker = worker
      let finished = false
      const finish = (error?: Error, value?: WorkerOutput): void => {
        if (finished) return
        finished = true
        clearTimeout(timer)
        this.worker = undefined
        this.reject = undefined
        void worker
          .terminate()
          .then(() => {
            release()
            if (error) reject(error)
            else resolveResult(value!)
          })
          .catch((error: unknown) => {
            release()
            reject(error)
          })
      }
      const timer = setTimeout(() => finish(new Error('Search worker timed out')), this.timeoutMs)
      this.reject = (error): void => finish(error)
      worker.once('message', (message: WorkerOutput & { error?: string }): void => {
        if (message.error) finish(new Error(message.error))
        else finish(undefined, message)
      })
      worker.once('error', (error): void => finish(error))
      worker.once('exit', (code): void => {
        if (!finished) finish(new Error(`Search worker exited (${code})`))
      })
    })
  }
  async close(): Promise<void> {
    const worker = this.worker
    this.reject?.(new Error('Search cancelled'))
    if (worker) await worker.terminate()
  }
}
