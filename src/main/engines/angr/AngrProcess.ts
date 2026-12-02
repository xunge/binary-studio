import { spawn, execFile, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { JsonLineDecoder, parseAngrEnvelope, type AngrEnvelope } from './AngrProtocol.ts'
export function angrWorkerPath(resourcesRoot?: string): string {
  const roots = [
    resourcesRoot ?? (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath,
    typeof __dirname === 'string' ? resolve(__dirname, '../..') : undefined,
    process.cwd()
  ]
  for (const root of roots) {
    if (!root) continue
    for (const candidate of [
      resolve(root, 'engines/angr/worker.py'),
      resolve(root, 'resources/engines/angr/worker.py')
    ])
      if (existsSync(candidate)) return candidate
  }
  throw new Error('Misconfigured: Binary Studio angr worker resource is missing')
}
interface Pending {
  operation: string
  params: Record<string, unknown>
  timeout: number
  resolve: (value: AngrEnvelope) => void
  reject: (error: Error) => void
  requestId: string
}
export interface AngrProcessOptions {
  pythonPath: string
  sessionId: string
  maxResponseBytes?: number
  maxWorkerMemory?: number
  log?: (text: string) => void
  /** Internal test harness only; never supplied by renderer configuration. */
  workerArgs?: string[]
  onProcess?: (child: ChildProcessWithoutNullStreams) => void
}
export class AngrProcess {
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
  private readonly options: AngrProcessOptions
  constructor(options: AngrProcessOptions) {
    this.options = options
    const decoder = new JsonLineDecoder(options.maxResponseBytes ?? 8 * 1024 * 1024)
    this.child = spawn(options.pythonPath, options.workerArgs ?? ['-u', angrWorkerPath()], {
      shell: false,
      detached: process.platform !== 'win32',
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, PYTHONUNBUFFERED: '1', PYTHONDONTWRITEBYTECODE: '1' }
    })
    const child = this.child
    this.closed = new Promise<void>((done) =>
      child.once('close', () => {
        this.fail(new Error('angr worker exited; session requires reopening'))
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
          if (!pending) throw new Error('angr protocol received unsolicited stdout frame')
          const packet = parseAngrEnvelope(frame, {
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
        this.fail(new Error('angr worker stderr output limit exceeded'))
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
  ): Promise<AngrEnvelope> {
    if (this.failure) return Promise.reject(this.failure)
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
            `angr ${pending.operation} timed out; worker terminated and session invalidated`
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
        : ['-o', 'rss=', '-p', String(pid)]
    execFile(command, args, { timeout: 2000, maxBuffer: 16384 }, (error, stdout) => {
      this.memorySampling = false
      if (error || this.failure) return
      const rss =
        process.platform === 'win32'
          ? Number(stdout.match(/"([\d,]+) K"/)?.[1]?.replaceAll(',', ''))
          : Number(stdout.trim())
      if (Number.isFinite(rss) && rss > (this.options.maxWorkerMemory ?? 2048) * 1024)
        this.fail(
          new Error(
            `angr worker memory budget exceeded (${this.options.maxWorkerMemory ?? 2048} MiB); session invalidated`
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
  async close(reason = 'angr session closed'): Promise<void> {
    this.fail(new Error(reason))
    await this.closed
    // Ensure the process group has no surviving descendants before close resolves.
    clearTimeout(this.killTimer)
    this.signal('SIGKILL')
  }
}
