import assert from 'node:assert/strict'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtemp, readFile, writeFile, rm, stat, readdir } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { createServer } from 'node:net'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { extractFile } from '@electron/asar'
import { ProjectDatabase } from '../src/main/project/ProjectDatabase.ts'
import type { ProjectHandle } from '../src/shared/project.ts'

assert.ok(
  process.argv[2] && process.argv[3],
  'Usage: node --experimental-strip-types scripts/check-packaged-project-tools.mts <mounted-or-built.app> <genuine-four-engine.bstudio>'
)
const bundle = resolve(process.argv[2]!)
const fixture = resolve(process.argv[3]!)
const sha = (buffer: Buffer): string => createHash('sha256').update(buffer).digest('hex')
const asar = join(bundle, 'Contents/Resources/app.asar')
for (const path of ['out/main/index.js', 'out/preload/index.js'])
  assert.equal(
    sha(extractFile(asar, path)),
    sha(await readFile(resolve(path))),
    'Packaged ' + path + ' must match the tested build'
  )
assert.equal(
  sha(await readFile(join(bundle, 'Contents/Resources/project/database.worker.mjs'))),
  sha(await readFile(resolve('resources/project/database.worker.mjs'))),
  'Packaged worker must match source'
)
const fixtureHash = sha(await readFile(fixture))
const directory = await mkdtemp(join(tmpdir(), 'bstudio-packaged-tools-'))
const profile = join(directory, 'profile')
const projectPath = join(directory, 'source.bstudio')
const archivePath = join(directory, 'portable.bstudiox')
const cancelledPath = join(directory, 'cancelled.bstudiox')
const importedPath = join(directory, 'imported')
const source = await ProjectDatabase.open(fixture, { readOnly: true })
let expected: ProjectHandle['document']
try {
  expected = (await source.load()) as ProjectHandle['document']
  await source.backup(projectPath)
} finally {
  await source.close()
}
assert.deepEqual(
  [...new Set(expected.runs.map((run) => run.provenance.engineId))].sort(),
  ['angr', 'ghidra', 'radare2', 'rizin'],
  'Fixture must contain genuine saved four-engine runs'
)
assert.ok(expected.annotations.some((note) => note.content.trim()))
assert.ok(expected.comparisons.length > 0)
async function port(): Promise<number> {
  const server = createServer()
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done))
  const address = server.address()
  assert.ok(address && typeof address === 'object')
  await new Promise<void>((done) => server.close(() => done()))
  return address.port
}
const rendererPort = await port(),
  mainPort = await port()
assert.notEqual(rendererPort, mainPort)
const env = { ...process.env }
delete env.ELECTRON_RUN_AS_NODE
const child = spawn(
  join(bundle, 'Contents/MacOS/Binary Studio'),
  [
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${rendererPort}`,
    `--inspect=127.0.0.1:${mainPort}`
  ],
  { cwd: directory, env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] }
)
child.stdout.resume()
let diagnostics = ''
child.stderr.on('data', (chunk) => {
  diagnostics = (diagnostics + String(chunk)).slice(-16000)
})
const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((done) =>
  child.once('exit', (code, signal) => done({ code, signal }))
)
const sockets: WebSocket[] = []
const observedNative = new Set<number>()
function observeNative(): void {
  const rows = execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,args='], {
    encoding: 'utf8',
    timeout: 3000
  })
    .split('\n')
    .flatMap((line) => {
      const m = line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/)
      return m ? [{ pid: Number(m[1]), parent: Number(m[2]), command: m[3]! }] : []
    })
  const owned = new Set([child.pid!])
  for (let size = -1; size !== owned.size;) {
    size = owned.size
    for (const row of rows) if (owned.has(row.parent)) owned.add(row.pid)
  }
  for (const row of rows)
    if (
      owned.has(row.pid) &&
      /\/(?:rizin|radare2|java|decompile)(?:\s|$)|engines\/(?:angr|ghidra)\/worker\.py/.test(
        row.command
      )
    )
      observedNative.add(row.pid)
}
let observationError: unknown
const monitor = setInterval(() => {
  try {
    observeNative()
  } catch (error) {
    observationError = error
  }
}, 100)
async function endpoint(port: number, renderer: boolean): Promise<string> {
  const until = Date.now() + 30000
  while (Date.now() < until) {
    if (child.exitCode !== null || child.signalCode !== null)
      throw Error('Packaged app exited: ' + diagnostics)
    try {
      const rows = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()) as Array<{
        type: string
        webSocketDebuggerUrl?: string
      }>
      const url = rows.find((row) => !renderer || row.type === 'page')?.webSocketDebuggerUrl
      if (url) return url
    } catch {
      /* Endpoint is not ready yet. */
    }
    await new Promise((done) => setTimeout(done, 50))
  }
  throw Error(
    `${renderer ? 'Renderer CDP' : 'Main inspector'} unavailable; packaged GUI test cannot substitute native dialogs: ${diagnostics}`
  )
}
async function connect(url: string): Promise<(expression: string) => Promise<unknown>> {
  const socket = new WebSocket(url)
  sockets.push(socket)
  await new Promise<void>((done, reject) => {
    socket.onopen = () => done()
    socket.onerror = () => reject(Error('Inspector WebSocket failed'))
  })
  let sequence = 0
  const pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (error: Error) => void }
  >()
  socket.onmessage = (event): void => {
    const packet = JSON.parse(String(event.data)) as {
      id?: number
      result?: unknown
      error?: unknown
    }
    if (packet.id === undefined) return
    const task = pending.get(packet.id)
    if (!task) return
    pending.delete(packet.id)
    if (packet.error) task.reject(Error(JSON.stringify(packet.error)))
    else task.resolve(packet.result)
  }
  return async (expression): Promise<unknown> => {
    const response = (await new Promise<unknown>((done, reject) => {
      const id = ++sequence
      const timer = setTimeout(() => {
        pending.delete(id)
        reject(Error('Inspector evaluation timed out'))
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
      socket.send(
        JSON.stringify({
          id,
          method: 'Runtime.evaluate',
          params: { expression, returnByValue: true, awaitPromise: true }
        })
      )
    })) as { result?: { value?: unknown }; exceptionDetails?: unknown }
    if (response.exceptionDetails) throw Error(JSON.stringify(response.exceptionDetails))
    return response.result?.value
  }
}
let success = false
try {
  const [renderEndpoint, mainEndpoint] = await Promise.all([
    endpoint(rendererPort, true),
    endpoint(mainPort, false)
  ])
  const evaluate = await connect(renderEndpoint),
    main = await connect(mainEndpoint)
  assert.equal(
    await main("typeof process.mainModule?.require('electron').dialog.showSaveDialog"),
    'function',
    'Main inspector must access actual native dialogs'
  )
  await main(
    `(()=>{ const {dialog}=process.mainModule.require('electron'); globalThis.__bstudioDialogChoices={open:${JSON.stringify(projectPath)},save:${JSON.stringify(archivePath)}}; dialog.showOpenDialog=async()=>({canceled:false,filePaths:[globalThis.__bstudioDialogChoices.open]});dialog.showSaveDialog=async()=>({canceled:false,filePath:globalThis.__bstudioDialogChoices.save});dialog.showMessageBox=async()=>({response:1,checkboxChecked:false});return true;})()`
  )
  const until = async (expression: string, description: string): Promise<void> => {
    const end = Date.now() + 45000
    while (Date.now() < end) {
      if (await evaluate(expression)) {
        console.log('Packaged tools:', description)
        return
      }
      await new Promise((done) => setTimeout(done, 25))
    }
    throw Error(
      'Timed out ' + description + ': ' + (await evaluate('document.body.innerText.slice(-5000)'))
    )
  }
  const click = async (label: string, selector = '.project-settings button'): Promise<void> => {
    const expression = `(()=>{const b=[...document.querySelectorAll(${JSON.stringify(selector)})].find(e=>e.textContent.trim()===${JSON.stringify(label)});return !!b&&!b.disabled;})()`
    await until(expression, 'enabled ' + label)
    await evaluate(
      `(()=>{[...document.querySelectorAll(${JSON.stringify(selector)})].find(e=>e.textContent.trim()===${JSON.stringify(label)}).click();})()`
    )
  }
  await until(
    'Boolean(window.analysis&&document.querySelector(".project-bar"))',
    'production preload'
  )
  const url = (await evaluate('location.href')) as string
  assert.ok(url.includes('app.asar'), 'Renderer must run from actual app.asar')
  await click('Open Project', '.project-menu button')
  await until(
    'document.body.innerText.includes("Saved Snapshot")&&document.body.innerText.includes("Offline")',
    'genuine cached project displayed'
  )
  await until(
    'document.querySelectorAll(".instruction-row").length>0',
    'actual saved assembly rendered'
  )
  const opened = (await evaluate('window.analysis.projectGet()')) as ProjectHandle
  assert.equal(opened.document.id, expected.id)
  await click('Project Settings', '.project-menu button')
  const started = performance.now()
  await click('Rebuild all')
  await until(
    'window.analysis.projectTasks().then(ts=>ts.some(t=>t.kind==="Indexing"&&t.state==="completed"))',
    'packaged index rebuilt'
  )
  await until(
    'document.querySelector(".index-status")?.textContent.includes("ready")',
    'ready index displayed'
  )
  const fullIndexMs = performance.now() - started
  const first = expected.runs.flatMap((run) => run.functions).find((fn) => fn.name.trim())!
  const search = (await evaluate(
    `window.analysis.projectSearch(${JSON.stringify(first.name)})`
  )) as unknown[]
  assert.ok(search.length > 0, 'Actual saved function must be searchable')
  await click('Portable Archive')
  await evaluate(
    `(()=>{const input=[...document.querySelectorAll('.project-settings label')].find(e=>e.textContent.includes('Include Original Binary'))?.querySelector('input');if(!input)throw Error('Missing original binary checkbox');if(!input.checked)input.click();})()`
  )
  await main(`globalThis.__bstudioDialogChoices.save=${JSON.stringify(cancelledPath)}`)
  await evaluate(
    `(()=>{const observer=new MutationObserver(()=>{const b=[...document.querySelectorAll('.project-settings button')].find(e=>e.textContent.trim()==='Cancel archive task'&&!e.disabled);if(b){observer.disconnect();b.click();}});observer.observe(document.querySelector('.project-settings'),{subtree:true,childList:true,attributes:true});})()`
  )
  await click('Export Portable Project')
  await until(
    'document.querySelector(".archive-state")?.textContent.includes("cancelled")',
    'packaged export cancellation'
  )
  await assert.rejects(stat(cancelledPath), { code: 'ENOENT' })
  await main(`globalThis.__bstudioDialogChoices.save=${JSON.stringify(archivePath)}`)
  const exportStart = performance.now()
  await click('Export Portable Project')
  await until(
    'document.querySelector(".archive-state")?.textContent.includes("completed")',
    'packaged binary export'
  )
  const exportMs = performance.now() - exportStart
  assert.ok((await stat(archivePath)).size > 0)
  await main(`globalThis.__bstudioDialogChoices.open=${JSON.stringify(archivePath)}`)
  await click('Choose archive / verify')
  await until(
    'document.querySelector(".archive-preview")?.textContent.includes("SHA256 verified")',
    'packaged SHA256 verification preview'
  )
  // The preview must display every embedded binary digest, not only a generic success label.
  for (const binary of expected.binaries)
    assert.ok(
      await evaluate(
        `document.querySelector('.archive-preview').textContent.includes(${JSON.stringify(binary.sha256)})`
      )
    )
  await main(`globalThis.__bstudioDialogChoices.save=${JSON.stringify(importedPath)}`)
  const importStart = performance.now()
  await click('Import verified project')
  await until(
    'document.querySelector(".archive-state")?.textContent.includes("archive-import · completed")',
    'packaged import completed'
  )
  const importMs = performance.now() - importStart
  await click('Open imported project')
  if (await evaluate('Boolean(document.querySelector(".project-confirm"))'))
    await click('Discard', '.project-confirm button')
  await until(
    `window.analysis.projectGet().then(p=>p?.path.startsWith(${JSON.stringify(importedPath)})&&p.binaryStatus==='verified')`,
    'imported binary identity verified'
  )
  await until(
    'document.body.innerText.includes("Saved Snapshot")&&document.querySelectorAll(".instruction-row").length>0',
    'imported cached assembly displayed'
  )
  const restored = (await evaluate('window.analysis.projectGet()')) as ProjectHandle
  assert.equal(restored.document.id, expected.id)
  assert.deepEqual(restored.document.annotations, expected.annotations)
  assert.deepEqual(restored.document.comparisons, expected.comparisons)
  assert.deepEqual(
    restored.document.runs.map((run) => ({ functions: run.functions, cache: run.cache })),
    expected.runs.map((run) => ({ functions: run.functions, cache: run.cache }))
  )
  let cachedQueries = 0
  for (const run of restored.document.runs)
    for (const entry of run.cache) {
      if (entry.value === undefined || ['failed', 'unsupported', 'invalid'].includes(entry.status))
        continue
      const actual = await evaluate(
        `window.analysis.projectRead(${JSON.stringify(run.id)},${JSON.stringify(entry.method)},${JSON.stringify(entry.args)})`
      )
      assert.deepEqual(actual, entry.value)
      cachedQueries++
    }
  assert.ok(cachedQueries > 0)
  observeNative()
  assert.equal(observationError, undefined)
  assert.equal(
    observedNative.size,
    0,
    'Offline packaged project tools must not spawn native engines'
  )
  assert.equal(
    sha(await readFile(fixture)),
    fixtureHash,
    'Original genuine fixture must remain byte-identical'
  )
  assert.deepEqual(
    (await readdir(directory)).filter((name) => name.startsWith('.binary-studio-archive-')),
    [],
    'Archive staging directories must be cleaned'
  )
  await evaluate('window.analysis.projectClose("discard")')
  await main("process.mainModule.require('electron').app.quit()")
  for (const socket of sockets) socket.close()
  const normal = await Promise.race([
    exited,
    new Promise<never>((_done, reject) =>
      setTimeout(() => reject(Error('Packaged app did not exit normally')), 10000)
    )
  ])
  assert.deepEqual(normal, { code: 0, signal: null }, 'Actual packaged process must quit normally')
  assert.throws(() => process.kill(child.pid!, 0), { code: 'ESRCH' })
  const report = {
    acceptance: 'packaged-project-tools',
    bundle,
    fixture,
    url,
    fullIndexMs,
    exportMs,
    importMs,
    archiveBytes: (await stat(archivePath)).size,
    cachedQueries,
    runs: restored.document.runs.length,
    annotations: restored.document.annotations.length,
    comparisons: restored.document.comparisons.length,
    nativePidsObserved: observedNative.size,
    normalExit: normal,
    sha256Verified: true,
    cancelledExportUnpublished: true
  }
  await writeFile('/tmp/binary-studio-packaged-tools-report.json', JSON.stringify(report, null, 2))
  console.log(JSON.stringify(report))
  success = true
} catch (error) {
  console.error('Packaged tools diagnostics:', diagnostics)
  console.error('Retained fixture directory:', directory)
  throw error
} finally {
  clearInterval(monitor)
  for (const socket of sockets) socket.close()
  if (child.exitCode === null && child.signalCode === null && child.pid) {
    try {
      process.kill(-child.pid, 'SIGTERM')
    } catch {
      /*Already gone*/
    }
    await Promise.race([exited, new Promise((done) => setTimeout(done, 3000))])
    if (child.exitCode === null && child.signalCode === null) {
      try {
        process.kill(-child.pid, 'SIGKILL')
      } catch {
        /*Already gone*/
      }
      await exited
    }
  }
  if (success) await rm(directory, { recursive: true, force: true })
}
