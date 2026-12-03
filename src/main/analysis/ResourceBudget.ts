import { totalmem } from 'node:os'

/** Reservations bound aggregate defaults before spawning; RSS guards remain per process tree. */
export class ResourceBudget {
  private readonly reservations = new Map<symbol, number>()
  private readonly maxWorkers: number
  private readonly maxMemoryMiB: number
  constructor(maxWorkers: number, maxMemoryMiB: number) {
    this.maxWorkers = maxWorkers
    this.maxMemoryMiB = maxMemoryMiB
  }
  usage(): { workers: number; memoryMiB: number } {
    return {
      workers: this.reservations.size,
      memoryMiB: [...this.reservations.values()].reduce((sum, value) => sum + value, 0)
    }
  }
  reserve(label: string, memoryMiB: number): () => void {
    if (!Number.isFinite(memoryMiB) || memoryMiB <= 0) throw Error('Invalid resource reservation')
    const used = this.usage()
    if (used.workers >= this.maxWorkers)
      throw Error(`Global worker budget reached; close a session before starting ${label}`)
    if (used.memoryMiB + memoryMiB > this.maxMemoryMiB)
      throw Error(
        `Global memory budget reached (${this.maxMemoryMiB} MiB reserved maximum); close a session or lower the ${label} budget`
      )
    const key = Symbol(label)
    this.reservations.set(key, memoryMiB)
    return () => {
      this.reservations.delete(key)
    }
  }
}
// On a 16 GiB host reserve at most 8 GiB across Python/JVM workers and CPU worker threads.
// Native engine heaps, graphics and the OS remain outside this accounting, not falsely capped.
export const resourceBudget = new ResourceBudget(
  8,
  Math.max(512, Math.min(8192, Math.floor(totalmem() / 2097152)))
)
