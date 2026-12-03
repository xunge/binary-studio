import { resourceBudget } from './ResourceBudget.ts'
import { Worker } from 'node:worker_threads'
import { existsSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { z } from 'zod'
const schema = z.object({
  hashes: z.object({
    md5: z.string().regex(/^[a-f0-9]{32}$/),
    sha1: z.string().regex(/^[a-f0-9]{40}$/),
    sha256: z.string().regex(/^[a-f0-9]{64}$/)
  }),
  entropy: z.object({
    file: z.number().min(0).max(8).nullable(),
    sections: z.array(z.object({ name: z.string(), value: z.number().min(0).max(8).nullable() }))
  })
})
export type FileStatistics = z.infer<typeof schema>
const active = new Map<string, Set<() => void>>()
let running = 0
const waiting: (() => void)[] = []
export function cancelFileStatistics(sessionId: string): void {
  for (const cancel of active.get(sessionId) ?? []) cancel()
}
export function cancelAllFileStatistics(): void {
  for (const id of active.keys()) cancelFileStatistics(id)
}
export async function getFileStatistics(
  path: string,
  sections: { name: string; offset: string; size: string }[],
  sessionId: string
): Promise<FileStatistics> {
  if (waiting.length >= 16) throw Error('Overview task queue budget reached')
  return new Promise((accept, reject) => {
    let worker: Worker | undefined,
      done = false,
      started = false
    let release: (() => void) | undefined
    let timer: ReturnType<typeof setTimeout> | undefined
    const finish = (error?: Error, value?: FileStatistics): void => {
      if (done) return
      done = true
      clearTimeout(timer)
      const index = waiting.indexOf(start)
      if (index >= 0) waiting.splice(index, 1)
      active.get(sessionId)?.delete(cancel)
      if (!active.get(sessionId)?.size) active.delete(sessionId)
      const complete = (): void => {
        release?.()
        if (started) {
          running--
          waiting.shift()?.()
        }
        if (error) reject(error)
        else if (value) accept(value)
      }
      if (worker) void worker.terminate().then(complete, complete)
      else complete()
    }
    const cancel = (): void => finish(new Error('Overview calculation cancelled'))
    const start = (): void => {
      if (done) return
      started = true
      running++
      try {
        const resources = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath
        const moduleDirectory =
          typeof __dirname === 'string' ? __dirname : dirname(fileURLToPath(import.meta.url))
        const candidates = moduleDirectory.includes('.asar/')
          ? [resources && resolve(resources, 'engines/statistics/worker.mjs')]
          : [
              resources && resolve(resources, 'engines/statistics/worker.mjs'),
              resolve(moduleDirectory, '../../resources/engines/statistics/worker.mjs'),
              resolve(moduleDirectory, '../../../resources/engines/statistics/worker.mjs')
            ]
        const script = candidates.find((p): p is string => !!p && existsSync(p))
        if (!script) throw Error('Packaged statistics worker missing')
        release = resourceBudget.reserve('Overview statistics', 128)
        worker = new Worker(script, {
          workerData: { path, sections },
          resourceLimits: { maxOldGenerationSizeMb: 128 },
          trackUnmanagedFds: true
        })
        worker.once('message', (value: unknown) => {
          try {
            if (value && typeof value === 'object' && 'error' in value)
              throw Error(String(value.error))
            finish(undefined, schema.parse(value))
          } catch (error) {
            finish(error instanceof Error ? error : new Error(String(error)))
          }
        })
        worker.once('error', finish)
        worker.once('exit', (code) => {
          if (!done) finish(new Error(`Overview worker exited (${code})`))
        })
        timer = setTimeout(() => finish(new Error('Overview worker timed out')), 120000)
      } catch (error) {
        finish(error instanceof Error ? error : new Error(String(error)))
      }
    }
    const cancels = active.get(sessionId) ?? new Set<() => void>()
    cancels.add(cancel)
    active.set(sessionId, cancels)
    if (running < 2) start()
    else waiting.push(start)
  })
}
