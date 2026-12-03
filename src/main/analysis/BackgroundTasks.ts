import { randomUUID } from 'node:crypto'
import type { BackgroundTask } from '../../shared/tasks.ts'
interface Entry {
  task: BackgroundTask
  started: number
  cancel?: () => Promise<unknown> | void
  retry?: () => Promise<unknown>
}
export class BackgroundTasks {
  private entries = new Map<string, Entry>()
  start(
    sessionId: string,
    kind: BackgroundTask['kind'],
    label: string,
    cancel?: () => Promise<unknown> | void,
    retry?: () => Promise<unknown>
  ): string {
    if (this.entries.size >= 128) {
      const old = [...this.entries].find(
        ([, entry]) => entry.task.state !== 'running' && entry.task.state !== 'cancelling'
      )
      if (old) this.entries.delete(old[0])
      else throw Error('Background task capacity exceeded')
    }
    const id = randomUUID()
    this.entries.set(id, {
      task: {
        id,
        sessionId,
        kind,
        label,
        state: 'running',
        elapsedMs: 0,
        cancellable: !!cancel,
        retryable: !!retry
      },
      started: performance.now(),
      cancel,
      retry
    })
    return id
  }
  finish(id: string, error?: unknown): void {
    const entry = this.entries.get(id)
    if (!entry) return
    entry.task.elapsedMs = performance.now() - entry.started
    if (entry.task.state === 'running') {
      entry.task.state = error ? 'failed' : 'completed'
      if (error) entry.task.error = String(error).slice(0, 4096)
    }
  }
  list(sessionId: string): BackgroundTask[] {
    return [...this.entries.values()]
      .filter((e) => e.task.sessionId === sessionId)
      .map((e) => ({
        ...e.task,
        elapsedMs: e.task.state === 'running' ? performance.now() - e.started : e.task.elapsedMs
      }))
  }
  async cancel(sessionId: string, id: string): Promise<void> {
    const entry = this.get(sessionId, id)
    if (!entry.cancel) throw Error('Task cannot be cancelled')
    entry.task.state = 'cancelling'
    try {
      await entry.cancel()
      entry.task.state = 'cancelled'
    } catch (error) {
      entry.task.state = 'failed'
      entry.task.error = String(error)
    }
    entry.task.elapsedMs = performance.now() - entry.started
  }
  async retry(sessionId: string, id: string): Promise<void> {
    const entry = this.get(sessionId, id)
    if (!entry.retry || entry.task.state === 'running') throw Error('Task cannot be retried')
    const next = this.start(sessionId, entry.task.kind, entry.task.label, entry.cancel, entry.retry)
    try {
      await entry.retry()
      this.finish(next)
    } catch (error) {
      this.finish(next, error)
    }
  }
  close(sessionId: string, cancelRunning = true): void {
    for (const [id, entry] of this.entries)
      if (entry.task.sessionId === sessionId) {
        if (cancelRunning && entry.task.state === 'running')
          void Promise.resolve(entry.cancel?.()).catch(() => {})
        this.entries.delete(id)
      }
  }
  private get(sessionId: string, id: string): Entry {
    const entry = this.entries.get(id)
    if (!entry || entry.task.sessionId !== sessionId) throw Error('Unknown task')
    return entry
  }
}
