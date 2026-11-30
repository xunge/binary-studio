import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { NulFrameDecoder } from '../../src/main/engines/NulFrameDecoder.ts'

interface TestSession {
  id: string
  proc: ReturnType<typeof spawn>
  decoder: NulFrameDecoder
  chain: Promise<unknown>
  pending:
    | { resolve: (value: string) => void; reject: (error: Error) => void; timer: NodeJS.Timeout }
    | undefined
  closed: boolean
  cancelled: boolean
  path: string
  info: Record<string, never>
  fileHandle: { close: () => Promise<void> }
}
function makeSession(script: string): { engine: RizinEngine; session: TestSession } {
  const proc = spawn(process.execPath, ['-e', script], { stdio: ['pipe', 'pipe', 'pipe'] })
  const id = crypto.randomUUID()
  const session = {
    id,
    proc,
    decoder: new NulFrameDecoder(),
    chain: Promise.resolve(),
    pending: undefined,
    closed: false,
    cancelled: false,
    path: '',
    info: {},
    fileHandle: { close: async () => {} }
  }
  const engine = new RizinEngine()
  engine.sessions.set(id, session)
  proc.stdout.on('data', (chunk) => engine.consume(session, chunk))
  proc.on('exit', () => {
    if (session.pending) {
      clearTimeout(session.pending.timer)
      session.pending.reject(new Error('Rizin process exited'))
    }
  })
  return { engine, session }
}

test('command queue rejects queued work after a timeout destroys its session', async () => {
  const { engine, session } = makeSession(`
    process.stdout.write(Buffer.from([0]));
    process.stdin.on('data', () => {});
  `)
  const first = engine.command(session, 'slow', 25)
  const second = engine.command(session, 'queued', 100)
  await assert.rejects(first, /timed out/)
  await assert.rejects(second, /closed/)
  assert.equal(engine.sessions.has(session.id), false)
})

test('process exit rejects an outstanding command and can be released', async () => {
  const { engine, session } = makeSession(`
    process.stdout.write(Buffer.from([0]));
    process.stdin.once('data', () => process.exit(7));
  `)
  const request = engine.command(session, 'exit-now', 1000)
  await assert.rejects(request, /process exited/)
  engine.closeAll()
  assert.equal(engine.sessions.size, 0)
})
