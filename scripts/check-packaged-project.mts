import assert from 'node:assert/strict'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { createServer } from 'node:net'
import { join, resolve, dirname } from 'node:path'
import { tmpdir } from 'node:os'
import { getRawHeader, extractFile } from '@electron/asar'
import { z } from 'zod'
import { parseProjectDocument } from '../src/shared/project-schema.ts'

const bundle = resolve(process.argv[2] ?? 'dist/mac-arm64/Binary Studio.app')
assert.ok(
  process.argv[3],
  'Usage: node --experimental-strip-types scripts/check-packaged-project.mts <bundle.app> <real.bstudio>'
)
const projectPath = resolve(process.argv[3]!)
const hash = (value: Buffer): string => createHash('sha256').update(value).digest('hex')
const originalHash = hash(await readFile(projectPath))
const archive = join(bundle, 'Contents/Resources/app.asar')
assert.ok(!('dist' in getRawHeader(archive).header.files), 'Archive must exclude historical dist')
for (const file of ['out/main/index.js', 'out/preload/index.js'])
  assert.deepEqual(
    extractFile(archive, file),
    await readFile(resolve(file)),
    'Packaged ' + file + ' must match tested build'
  )
const packagedWorker = join(bundle, 'Contents/Resources/project/database.worker.mjs')
const workerHash = hash(await readFile(packagedWorker))
assert.equal(
  workerHash,
  hash(await readFile(resolve('resources/project/database.worker.mjs'))),
  'Packaged database Worker must match source resource'
)
const profile = await mkdtemp(join(tmpdir(), 'binary-studio-packaged-project-'))
const server = createServer()
await new Promise<void>((done) => server.listen(0, '127.0.0.1', done))
const address = server.address()
assert.ok(address && typeof address === 'object')
const port = address.port
await new Promise<void>((done) => server.close(() => done()))
const child = spawn(
  join(bundle, 'Contents/MacOS/Binary Studio'),
  ['--user-data-dir=' + profile, '--remote-debugging-port=' + port],
  { cwd: profile, detached: true, stdio: ['ignore', 'pipe', 'pipe'] }
)
child.stdout.resume()
let diagnostics = ''
child.stderr.on('data', (chunk: Buffer) => {
  diagnostics = (diagnostics + chunk.toString()).slice(-12000)
})
const exited = new Promise<void>((done) => child.once('close', () => done()))
const observedNative = new Map<number, string>()
let processObservationError: string | undefined
const observe = (): void => {
  if (!child.pid) return
  try {
    const rows = execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,args='], {
      encoding: 'utf8',
      timeout: 3000
    })
      .split('\n')
      .flatMap((line) => {
        const match = line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/)
        return match
          ? [{ pid: Number(match[1]), parent: Number(match[2]), command: match[3]! }]
          : []
      })
    const owned = new Set([child.pid])
    for (let size = -1; size !== owned.size;) {
      size = owned.size
      for (const row of rows) if (owned.has(row.parent)) owned.add(row.pid)
    }
    for (const row of rows)
      if (
        owned.has(row.pid) &&
        /(?:\/(?:rizin|radare2|java|decompile)(?:\s|$)|engines\/(?:ghidra|angr)\/worker\.py(?:\s|$))/.test(
          row.command
        )
      )
        observedNative.set(row.pid, row.command)
  } catch (error) {
    processObservationError = String(error)
  }
}
const monitor = setInterval(observe, 50)
let socket: WebSocket | undefined
try {
  let endpoint: string | undefined
  const pages = z.array(z.object({ type: z.string(), webSocketDebuggerUrl: z.string().optional() }))
  for (let attempt = 0; attempt < 300; attempt++) {
    if (child.exitCode !== null) throw Error('Packaged app exited: ' + diagnostics)
    try {
      endpoint = pages
        .parse(await (await fetch('http://127.0.0.1:' + port + '/json/list')).json())
        .find((row) => row.type === 'page')?.webSocketDebuggerUrl
    } catch {
      /* Wait for CDP. */
    }
    if (endpoint) break
    await new Promise((done) => setTimeout(done, 100))
  }
  assert.ok(endpoint, 'Packaged debugger did not start: ' + diagnostics)
  socket = new WebSocket(endpoint)
  await new Promise<void>((done, reject) => {
    socket!.onopen = () => done()
    socket!.onerror = () => reject(Error('CDP connection failed'))
  })
  let sequence = 0
  const pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (error: Error) => void }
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
    const response = await new Promise<unknown>((done, reject) => {
      const id = ++sequence
      const timer = setTimeout(() => {
        pending.delete(id)
        reject(Error('Packaged project IPC timed out'))
      }, 45000)
      pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer)
          done(value)
        },
        reject: (error) => {
          clearTimeout(timer)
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
      .parse(response)
    if (parsed.exceptionDetails) throw Error(JSON.stringify(parsed.exceptionDetails))
    return parsed.result?.value
  }
  for (let attempt = 0; attempt < 200; attempt++) {
    if (await evaluate('Boolean(window.analysis && document.querySelector(".project-bar"))')) break
    if (attempt === 199) throw Error('Packaged preload/project UI unavailable')
    await new Promise((done) => setTimeout(done, 50))
  }
  const response = await evaluate(
    '(async()=>{' +
      [
        'const api=window.analysis;const stable=v=>Array.isArray(v)?v.map(stable):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])])):v;const same=(a,b)=>JSON.stringify(stable(a))===JSON.stringify(stable(b));',
        'if(await api.projectGet()!==null)throw Error("Fresh profile unexpectedly has a project");',
        'const opened=await api.projectOpen(' + JSON.stringify(projectPath) + ',true);',
        'if(!opened||opened.state!=="ReadOnly"||!opened.readOnly)throw Error("Read-only project open failed");',
        'let cachedQueries=0,functions=0;const methods=new Set();',
        'for(const run of opened.document.runs){',
        'const fs=await api.projectRead(run.id,"getFunctions",[]);if(!same(fs,run.functions))throw Error("Function roundtrip mismatch");functions+=fs.length;',
        'for(const entry of run.cache){if(entry.value===undefined||["unsupported","failed","invalid"].includes(entry.status))continue;',
        'const value=await api.projectRead(run.id,entry.method,entry.args);if(!same(value,entry.value))throw Error("Cache mismatch "+entry.method);cachedQueries++;methods.add(entry.method);}}',
        'let rejected=false;try{await api.projectUpdate({forbidden:"read-only mutation"})}catch{rejected=true}if(!rejected)throw Error("Read-only mutation accepted");',
        'const current=await api.projectGet();if(!same(current.document,opened.document))throw Error("Read-only state changed");',
        'await api.projectClose("discard");if(await api.projectGet()!==null)throw Error("Close did not release project");',
        'const draft=await api.projectCreate("Packaged SQLite write check");await api.projectUpdate({test:"real packaged database write"});await api.projectClose("discard");if(await api.projectGet()!==null)throw Error("Draft database close failed");',
        'return {document:opened.document,cachedQueries,functions,methods:[...methods],title:document.title,url:location.href,readOnlyEnforced:rejected,draftWriteRoundtrip:true};'
      ].join('\n') +
      '})()'
  )
  const checked = z
    .object({
      document: z.unknown(),
      cachedQueries: z.number().positive(),
      functions: z.number().positive(),
      methods: z.array(z.string()),
      title: z.literal('Binary Studio'),
      url: z.string(),
      readOnlyEnforced: z.literal(true),
      draftWriteRoundtrip: z.literal(true)
    })
    .parse(response)
  assert.ok(checked.url.includes('app.asar'), 'Renderer must load from actual packaged archive')
  const document = parseProjectDocument(checked.document)
  assert.ok(document.runs.length >= 4, 'Real fixture must include all four engine runs')
  assert.deepEqual([...new Set(document.runs.map((run) => run.provenance.engineId))].sort(), [
    'angr',
    'ghidra',
    'radare2',
    'rizin'
  ])
  for (const required of [
    'getDisassembly',
    'getControlFlowGraph',
    'decompileFunction',
    'getIntermediateRepresentation'
  ])
    assert.ok(checked.methods.includes(required), 'Missing real cached ' + required)
  assert.ok(document.comparisons.length > 0, 'Actual saved comparison must survive packaging')
  assert.ok(
    document.annotations.some((note) => note.content.trim()),
    'User note must survive packaging'
  )
  const expectedPath = join(dirname(projectPath), 'expected.json')
  if (existsSync(expectedPath))
    assert.deepEqual(
      document,
      JSON.parse(await readFile(expectedPath, 'utf8')),
      'Packaged open must exactly match original development fixture'
    )
  observe()
  assert.equal(processObservationError, undefined, 'Native PID observation must succeed')
  assert.deepEqual(
    [...observedNative],
    [],
    'Offline project check must never start native analysis engines'
  )
  assert.equal(
    hash(await readFile(projectPath)),
    originalHash,
    'Read-only acceptance must preserve original project bytes'
  )
  console.log(
    JSON.stringify({
      acceptance: 'packaged-project-read-only',
      bundle,
      projectPath,
      freshProfile: true,
      cwdOutsideRepository: profile,
      packagedWorker,
      workerHash,
      projectSha256: originalHash,
      engines: document.runs.map((run) => run.provenance.engineId),
      cachedQueries: checked.cachedQueries,
      functions: checked.functions,
      annotations: document.annotations.length,
      comparisons: document.comparisons.length,
      readOnlyEnforced: checked.readOnlyEnforced,
      draftWriteRoundtrip: checked.draftWriteRoundtrip,
      nativePidsObserved: observedNative.size,
      title: checked.title,
      url: checked.url
    })
  )
  socket.send(
    JSON.stringify({
      id: ++sequence,
      method: 'Runtime.evaluate',
      params: { expression: 'window.close()' }
    })
  )
} catch (error) {
  console.error('Packaged app diagnostics:', diagnostics)
  throw error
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
  await Promise.race([exited, new Promise((done) => setTimeout(done, 5000))])
  if (child.pid) {
    try {
      process.kill(-child.pid, 'SIGKILL')
    } catch {
      /* Already reaped. */
    }
  }
  await rm(profile, { recursive: true, force: true })
}
