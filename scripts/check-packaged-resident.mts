import assert from 'node:assert/strict'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtemp, writeFile, rm, readFile } from 'node:fs/promises'
import { getRawHeader, extractFile } from '@electron/asar'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createServer } from 'node:net'
import { defaultEngineSettings } from '../src/shared/engines.ts'
import { z } from 'zod'
const pages = z.array(z.object({ type: z.string(), webSocketDebuggerUrl: z.string().optional() }))
const bundle = resolve(process.argv[2] ?? 'dist/mac-arm64/Binary Studio.app')
const archive = join(bundle, 'Contents/Resources/app.asar')
assert.ok(
  !('dist' in getRawHeader(archive).header.files),
  'Release must not include previous dist applications or disk images'
)
for (const file of ['out/main/index.js', 'out/preload/index.js']) {
  assert.deepEqual(
    extractFile(archive, file),
    await readFile(resolve(file)),
    `Packaged ${file} must match the tested production build`
  )
}
const profile = await mkdtemp(join(tmpdir(), 'studio-package-check-'))
const configuration = defaultEngineSettings()
configuration.defaultEngine = 'ghidra'
configuration.engines.ghidra.ghidraBackend = 'resident'
await writeFile(join(profile, 'analysis-engines.json'), JSON.stringify(configuration))
const server = createServer()
await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
const address = server.address()
assert.ok(address && typeof address === 'object')
const port = address.port
await new Promise<void>((resolve) => server.close(() => resolve()))
const child = spawn(
  join(bundle, 'Contents/MacOS/Binary Studio'),
  [`--user-data-dir=${profile}`, `--remote-debugging-port=${port}`],
  { cwd: profile, stdio: ['ignore', 'pipe', 'pipe'], detached: true }
)
child.stdout.resume()
let diagnostics = ''
child.stderr.on('data', (chunk: Buffer) => {
  diagnostics = (diagnostics + chunk.toString()).slice(-8192)
})
const exited = new Promise<void>((resolve) => child.once('close', () => resolve()))
let socket: WebSocket | undefined
const observedWorkers = new Map<number, string>()
const observe = (): void => {
  if (!child.pid) return
  const lines = execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,args='], { encoding: 'utf8' }).split(
    '\n'
  )
  for (const line of lines) {
    const match = line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/)
    if (
      match &&
      Number(match[2]) === child.pid &&
      match[3]!.includes('/engines/ghidra/worker.py')
    ) {
      assert.ok(
        match[3]!.includes(join(bundle, 'Contents/Resources/engines/ghidra/worker.py')),
        'Worker must load from packaged resources'
      )
      observedWorkers.set(Number(match[1]), match[3]!)
    }
  }
}
const monitor = setInterval(observe, 100)
try {
  let endpoint: string | undefined
  for (let i = 0; i < 300; i++) {
    try {
      const rows: z.infer<typeof pages> = pages.parse(
        await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()
      )
      endpoint = rows.find((row) => row.type === 'page')?.webSocketDebuggerUrl
      if (endpoint) break
    } catch {
      /* Startup not ready. */
    }
    if (child.exitCode !== null) throw Error('Packaged app exited: ' + diagnostics)
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  assert.ok(endpoint, 'Packaged debugger did not start: ' + diagnostics)
  socket = new WebSocket(endpoint)
  await new Promise<void>((resolve, reject) => {
    socket!.onopen = () => resolve()
    socket!.onerror = () => reject(Error('CDP connection failed'))
  })
  let sequence = 0
  const pending = new Map<
    number,
    { resolve: (result: unknown) => void; reject: (error: Error) => void }
  >()
  socket.onmessage = (event): void => {
    const packet = z
      .object({
        id: z.number().optional(),
        result: z.unknown().optional(),
        error: z.unknown().optional()
      })
      .parse(JSON.parse(String(event.data)))
    const task = packet.id === undefined ? undefined : pending.get(packet.id)
    if (task && packet.id !== undefined) {
      pending.delete(packet.id)
      if (packet.error) task.reject(Error(JSON.stringify(packet.error)))
      else task.resolve(packet.result)
    }
  }
  const evaluate = async (expression: string): Promise<unknown> => {
    const result = await new Promise<unknown>((resolve, reject) => {
      const id = ++sequence
      const timeout = setTimeout(() => {
        pending.delete(id)
        reject(Error('Packaged IPC check timed out'))
      }, 180000)
      pending.set(id, {
        resolve: (value) => {
          clearTimeout(timeout)
          resolve(value)
        },
        reject: (error) => {
          clearTimeout(timeout)
          reject(error)
        }
      })
      socket!.send(
        JSON.stringify({
          id,
          method: 'Runtime.evaluate',
          params: { expression, returnByValue: true, awaitPromise: true, userGesture: true }
        })
      )
    })
    const parsed = z
      .object({
        result: z.object({ value: z.unknown().optional() }).optional(),
        exceptionDetails: z.unknown().optional()
      })
      .parse(result)
    if (parsed.exceptionDetails) throw Error(JSON.stringify(parsed.exceptionDetails))
    return parsed.result?.value
  }
  const target = resolve('tests/samples/generated/demo_x86_64.elf')
  const result = await evaluate(
    `(async()=>{const opened=await window.analysis.openBinary(${JSON.stringify(target)},'ghidra','full');try{await window.analysis.analyzeBinary(opened.sessionId,'full');const fns=await window.analysis.getFunctions(opened.sessionId);const fn=fns.find(f=>f.name.includes('sum_values'));if(!fn)throw Error('missing real function');const asm=await window.analysis.getDisassembly(opened.sessionId,fn.address);const c=await window.analysis.decompileFunction(opened.sessionId,fn.address);const ir=await window.analysis.getIRPage(opened.sessionId,fn.address,'pcode',undefined,2);const search=await window.analysis.startSearch(opened.sessionId,{kind:'functions',text:'sum_values'});let page;for(let i=0;i<200;i++){page=await window.analysis.getSearchPage(opened.sessionId,search.id);if(page.state!=='running')break;await new Promise(r=>setTimeout(r,25))}const overview=await window.analysis.getBinaryOverview(opened.sessionId);const provenance=await window.analysis.getAnalysisProvenance(opened.sessionId);window.__packageSession=opened.sessionId;return {functions:fns.length,instructions:asm.length,code:c.code,ir:ir.statements.length,search:page.count,hash:overview.hashes.sha256,provenance,title:document.title,url:location.href}}finally{await window.analysis.closeBinary(opened.sessionId)}})()`
  )
  const checked = z
    .object({
      functions: z.number().positive(),
      instructions: z.number().positive(),
      code: z.string().min(10),
      ir: z.number().positive(),
      search: z.number().positive(),
      hash: z.string().length(64),
      title: z.literal('Binary Studio'),
      url: z.string(),
      provenance: z.object({
        backendType: z.literal('resident'),
        timings: z.object({ jvmStarts: z.literal(1) })
      })
    })
    .passthrough()
    .parse(result)
  assert.ok(checked.url.includes('app.asar'))
  observe()
  assert.ok(observedWorkers.size > 0, 'Actual packaged PyGhidra worker must have been observed')
  for (const pid of observedWorkers.keys()) {
    assert.throws(() => process.kill(pid, 0), `Worker ${pid} survived closeBinary`)
  }
  console.log(JSON.stringify({ packagedResident: true, bundle, ...checked }))
  socket.send(
    JSON.stringify({
      id: ++sequence,
      method: 'Runtime.evaluate',
      params: { expression: 'window.close()' }
    })
  )
} finally {
  clearInterval(monitor)
  socket?.close()
  if (child.pid) {
    try {
      process.kill(-child.pid, 'SIGTERM')
    } catch {
      /* Already closed. */
    }
  }
  await Promise.race([exited, new Promise((resolve) => setTimeout(resolve, 5000))])
  if (child.pid) {
    try {
      process.kill(-child.pid, 'SIGKILL')
    } catch {
      /* Already reaped. */
    }
  }
  for (const [pid, command] of observedWorkers) {
    const current = execFileSync('/bin/ps', ['-axo', 'pid=,args='], { encoding: 'utf8' })
      .split('\n')
      .find((line) => line.trim().startsWith(`${pid} `))
    if (current?.includes(command)) {
      try {
        process.kill(-pid, 'SIGKILL')
      } catch {
        /* Already reaped. */
      }
    }
  }
  await rm(profile, { recursive: true, force: true })
}
