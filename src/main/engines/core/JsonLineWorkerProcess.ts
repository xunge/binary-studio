import { resourceBudget } from '../../analysis/ResourceBudget.ts'
import { spawn, execFile, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  JsonLineDecoder,
  parseWorkerEnvelope,
  type WorkerEnvelope
} from './JsonLineWorkerProtocol.ts'
interface Pending {
  operation: string
  params: Record<string, unknown>
  timeout: number
  resolve: (value: WorkerEnvelope) => void
  reject: (error: Error) => void
  requestId: string
}
export interface JsonLineWorkerOptions {
  executablePath: string
  args: string[]
  label: string
  env?: NodeJS.ProcessEnv
  maxQueuedRequests?: number
  maxRequestBytes?: number
  sessionId: string
  maxResponseBytes?: number
  maxWorkerMemory?: number
  log?: (text: string) => void
  onProcess?: (child: ChildProcessWithoutNullStreams) => void
}
export class JsonLineWorkerProcess {
  readonly child: ChildProcessWithoutNullStreams
  readonly closed: Promise<void>
  private failure?: Error
  private queue: Pending[] = []
  private active?: Pending
  private timer?: ReturnType<typeof setTimeout>
  private memoryTimer?: ReturnType<typeof setInterval>
  private killTimer?: ReturnType<typeof setTimeout>
  private memorySampling = false
  private logBytes = 0
  peakRssBytes = 0
  lastRssBytes = 0
  private readonly options: JsonLineWorkerOptions
  constructor(options: JsonLineWorkerOptions) {
    this.options = options
    const decoder = new JsonLineDecoder(options.maxResponseBytes ?? 8 * 1024 * 1024)
    const release = resourceBudget.reserve(options.label, options.maxWorkerMemory ?? 2048)
    try {
      this.child = spawn(options.executablePath, options.args, {
        shell: false,
        detached: process.platform !== 'win32',
        stdio: ['pipe', 'pipe', 'pipe'],
        env: { ...process.env, PYTHONUNBUFFERED: '1', PYTHONDONTWRITEBYTECODE: '1', ...options.env }
      })
    } catch (error) {
      release()
      throw error
    }
    const child = this.child
    this.closed = new Promise<void>((done) =>
      child.once('close', () => {
        release()
        this.fail(new Error(`${options.label} worker exited; session requires reopening`))
        clearTimeout(this.timer)
        clearInterval(this.memoryTimer)
        done()
      })
    )
    child.once('error', (error) => this.fail(error))
    child.stdin.on('error', (error) => this.fail(error))
    child.stdout.on('data', (data: Buffer) => {
      try {
        for (const frame of decoder.push(data)) {
          const pending = this.active
          if (!pending)
            throw new Error(`${options.label} protocol received unsolicited stdout frame`)
          const packet = parseWorkerEnvelope(frame, {
            requestId: pending.requestId,
            sessionId: options.sessionId
          })
          clearTimeout(this.timer)
          this.active = undefined
          pending.resolve(packet)
          // Advance after the current chunk: extra stdout frames cannot impersonate a queued request.
          queueMicrotask(() => this.drain())
        }
      } catch (error) {
        this.fail(error instanceof Error ? error : new Error(String(error)))
      }
    })
    child.stderr.on('data', (data: Buffer) => {
      this.logBytes += data.length
      if (this.logBytes > 32 * 1024 * 1024)
        this.fail(new Error(`${options.label} worker stderr output limit exceeded`))
      else options.log?.(data.toString('utf8').slice(0, 16384))
    })
    this.memoryTimer = setInterval(() => this.sampleMemory(), 1000)
    this.memoryTimer.unref()
    options.onProcess?.(child)
  }
  get pid(): number | undefined {
    return this.child.pid
  }
  get isAlive(): boolean {
    return !this.failure && this.child.exitCode === null && this.child.signalCode === null
  }
  get alive(): boolean {
    return this.isAlive
  }
  request(
    operation: string,
    params: Record<string, unknown> = {},
    timeout = 60000
  ): Promise<WorkerEnvelope> {
    if (this.failure) return Promise.reject(this.failure)
    if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > 1800000)
      return Promise.reject(new Error('Invalid worker request timeout'))
    let size: number
    try {
      size = Buffer.byteLength(JSON.stringify({ operation, params }), 'utf8')
    } catch {
      return Promise.reject(new Error('Worker request is not serializable'))
    }
    if (size > (this.options.maxRequestBytes ?? 1024 * 1024) - 192)
      return Promise.reject(new Error('Worker request byte limit exceeded'))
    if (this.queue.length >= (this.options.maxQueuedRequests ?? 128))
      return Promise.reject(new Error('Worker queue capacity limit exceeded'))
    return new Promise((resolve, reject) => {
      this.queue.push({ operation, params, timeout, resolve, reject, requestId: randomUUID() })
      this.drain()
    })
  }
  private drain(): void {
    if (this.active || this.failure) return
    const pending = this.queue.shift()
    if (!pending) return
    this.active = pending
    this.timer = setTimeout(
      () =>
        this.fail(
          new Error(
            `${this.options.label} ${pending.operation} timed out; worker terminated and session invalidated`
          )
        ),
      pending.timeout
    )
    const message = {
      schemaVersion: 1,
      requestId: pending.requestId,
      sessionId: this.options.sessionId,
      operation: pending.operation,
      params: pending.params
    }
    this.child.stdin.write(JSON.stringify(message) + '\n', (error) => {
      if (error) this.fail(error)
    })
  }
  private sampleMemory(): void {
    if (this.failure || this.memorySampling || !this.pid) return
    this.memorySampling = true
    const pid = this.pid
    const command = process.platform === 'win32' ? 'tasklist' : 'ps'
    const args =
      process.platform === 'win32'
        ? ['/FI', `PID eq ${pid}`, '/FO', 'CSV', '/NH']
        : ['-axo', 'pid=,ppid=,rss=']
    execFile(command, args, { timeout: 2000, maxBuffer: 4 * 1024 * 1024 }, (error, stdout) => {
      this.memorySampling = false
      if (error || this.failure) return
      let rss: number
      if (process.platform === 'win32') {
        rss = Number(stdout.match(/"([\d,]+) K"/)?.[1]?.replaceAll(',', ''))
      } else {
        const rows = stdout
          .trim()
          .split('\n')
          .flatMap((line) => {
            const columns = line.trim().split(/\s+/).map(Number)
            return columns.length === 3 && columns.every(Number.isFinite)
              ? [{ pid: columns[0]!, parent: columns[1]!, rss: columns[2]! }]
              : []
          })
        const owned = new Set([pid])
        for (let size = -1; size !== owned.size;) {
          size = owned.size
          for (const row of rows) if (owned.has(row.parent)) owned.add(row.pid)
        }
        rss = rows.reduce((sum, row) => sum + (owned.has(row.pid) ? row.rss : 0), 0)
      }
      this.lastRssBytes = rss * 1024
      this.peakRssBytes = Math.max(this.peakRssBytes, this.lastRssBytes)
      if (Number.isFinite(rss) && rss > (this.options.maxWorkerMemory ?? 2048) * 1024)
        this.fail(
          new Error(
            `${this.options.label} worker memory budget exceeded (${this.options.maxWorkerMemory ?? 2048} MiB); session invalidated`
          )
        )
    })
  }
  private signal(signal: NodeJS.Signals): void {
    if (!this.pid) return
    try {
      if (process.platform !== 'win32') process.kill(-this.pid, signal)
      else this.child.kill(signal)
    } catch {
      try {
        this.child.kill(signal)
      } catch {
        /* Already reaped. */
      }
    }
  }
  private fail(error: Error): void {
    if (this.failure) return
    this.failure = error
    clearTimeout(this.timer)
    clearInterval(this.memoryTimer)
    this.active?.reject(error)
    this.active = undefined
    for (const pending of this.queue.splice(0)) pending.reject(error)
    if (process.platform === 'win32' && this.pid)
      execFile('taskkill', ['/PID', String(this.pid), '/T', '/F'], { timeout: 5000 }, () => {})
    this.signal('SIGTERM')
    // Kill the process group even if its parent exits first, preventing orphaned descendants.
    this.killTimer = setTimeout(() => this.signal('SIGKILL'), 150)
    this.killTimer.unref()
  }
  async close(reason = `${this.options.label} session closed`): Promise<void> {
    this.fail(new Error(reason))
    await this.closed
    // Ensure the process group has no surviving descendants before close resolves.
    clearTimeout(this.killTimer)
    this.signal('SIGKILL')
  }
}
