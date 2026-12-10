import { spawn, type ChildProcess } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'

type Message = {
  id?: number
  ready?: boolean
  pid?: number
  electron?: string | null
  node?: string
  barrier?: string
  error?: string
  value?: unknown
}
export class CrashProcess {
  child: ChildProcess
  messages: Message[] = []
  stderr = ''
  private sequence = 0
  private waiters = new Set<() => void>()
  runtime?: Message
  readonly exited: Promise<{ code: number | null; signal: NodeJS.Signals | null }>
  constructor() {
    const electron = process.env.BSTUDIO_CRASH_ELECTRON
    const env = { ...process.env }
    delete env.ELECTRON_RUN_AS_NODE
    this.child = spawn(
      electron || process.execPath,
      [
        ...(!electron
          ? [
              '--disable-warning=ExperimentalWarning',
              '--disable-warning=MODULE_TYPELESS_PACKAGE_JSON',
              '--experimental-strip-types'
            ]
          : []),
        fileURLToPath(new URL('./child.mts', import.meta.url))
      ],
      { env, stdio: ['ignore', 'pipe', 'pipe', 'ipc'] }
    )
    this.child.stdout!.on('data', () => {})
    this.child.stderr!.on('data', (data) => {
      this.stderr += String(data)
    })
    this.child.on('message', (message: Message) => {
      this.messages.push(message)
      this.wake()
    })
    this.child.on('error', () => this.wake())
    this.exited = new Promise((resolve) =>
      this.child.once('exit', (code, signal) => {
        resolve({ code, signal })
        this.wake()
      })
    )
  }
  private wake(): void {
    for (const waiter of this.waiters) waiter()
  }
  async wait(predicate: (value: Message) => boolean): Promise<Message> {
    return new Promise((resolve, reject) => {
      const finish = (): void => {
        const found = this.messages.find(predicate)
        if (found) {
          cleanup()
          resolve(found)
        } else if (this.child.exitCode !== null || this.child.signalCode !== null) {
          cleanup()
          reject(Error(`Child exited before barrier: ${this.stderr}`))
        }
      }
      const timer = setTimeout(() => {
        cleanup()
        reject(Error(`Child barrier timeout: ${this.stderr}`))
      }, 20000)
      const cleanup = (): void => {
        clearTimeout(timer)
        this.waiters.delete(finish)
      }
      this.waiters.add(finish)
      finish()
    })
  }
  async ready(): Promise<void> {
    const message = await this.wait((m) => m.ready === true)
    this.runtime = message
    assert.equal(message.pid, this.child.pid)
    assert.equal(!!message.electron, !!process.env.BSTUDIO_CRASH_ELECTRON)
  }
  post(op: string, args: object = {}): number {
    const id = ++this.sequence
    this.child.send({ id, op, ...args })
    return id
  }
  async result(id: number): Promise<unknown> {
    const result = await this.wait((m) => m.id === id && !m.barrier)
    if (result.error) throw Error(result.error)
    return result.value
  }
  async call(op: string, args: object = {}): Promise<unknown> {
    return this.result(this.post(op, args))
  }
  async kill(): Promise<void> {
    assert.equal(this.child.kill('SIGKILL'), true)
    const result = await this.exited
    assert.equal(result.signal, 'SIGKILL')
    assert.throws(() => process.kill(this.child.pid!, 0), { code: 'ESRCH' })
  }
  async dispose(): Promise<void> {
    if (this.child.exitCode !== null || this.child.signalCode !== null) return
    this.child.kill('SIGKILL')
    await this.exited
  }
  async normalExit(): Promise<void> {
    await this.call('close')
    this.child.disconnect()
    assert.deepEqual(await this.exited, { code: 0, signal: null })
    assert.throws(() => process.kill(this.child.pid!, 0), { code: 'ESRCH' })
  }
}
