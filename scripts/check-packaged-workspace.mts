import assert from 'node:assert/strict'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtemp, readFile, writeFile, rm, stat } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { createServer } from 'node:net'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { extractFile } from '@electron/asar'
import { ProjectDatabase } from '../src/main/project/ProjectDatabase.ts'
import type { ProjectHandle } from '../src/shared/project.ts'

assert.ok(
  process.argv[2] && process.argv[3],
  'Usage: node --experimental-strip-types scripts/check-packaged-workspace.mts <mounted-or-built.app> <genuine-four-engine.bstudio>'
)
const bundle = resolve(process.argv[2]!)
const fixture = resolve(process.argv[3]!)
const sha = (buffer: Buffer): string => createHash('sha256').update(buffer).digest('hex')
const asar = join(bundle, 'Contents/Resources/app.asar')
for (const path of ['out/main/index.js', 'out/preload/index.js', 'out/renderer/index.html'])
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
const directory = await mkdtemp(join(tmpdir(), 'bstudio-packaged-workspace-'))
const profile = join(directory, 'profile')
const projectPath = join(directory, 'source.bstudio')
const archivePath = join(directory, 'portable.bstudiox')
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
  assert.equal(expected.schemaVersion, 2)
  assert.ok(expected.binaries.length >= 3)
  assert.ok(expected.tabs && expected.tabs.tabs.length >= 2)
  const [renderEndpoint, mainEndpoint] = await Promise.all([
    endpoint(rendererPort, true),
    endpoint(mainPort, false)
  ])
  const evaluate = await connect(renderEndpoint),
    main = await connect(mainEndpoint)
  await main(
    `(() => { const {dialog} = process.mainModule.require('electron'); globalThis.__workspaceChoices = {open:${JSON.stringify(projectPath)},save:${JSON.stringify(archivePath)}}; dialog.showOpenDialog = async () => ({canceled:false,filePaths:[globalThis.__workspaceChoices.open]}); dialog.showSaveDialog = async () => ({canceled:false,filePath:globalThis.__workspaceChoices.save}); dialog.showMessageBox = async () => ({response:1,checkboxChecked:false}); return true })()`
  )
  const until = async (expression: string): Promise<void> => {
    const end = Date.now() + 45000
    while (Date.now() < end) {
      if (await evaluate(expression)) return
      await new Promise((done) => setTimeout(done, 30))
    }
    throw Error(
      `Timed out ${expression}: ${await evaluate('document.body.innerText.slice(-5000)')}`
    )
  }
  const click = async (label: string, selector: string): Promise<void> => {
    const target = `[...document.querySelectorAll(${JSON.stringify(selector)})].find(row => row.textContent.trim() === ${JSON.stringify(label)} && !row.disabled)`
    await until(`Boolean(${target})`)
    await evaluate(`${target}.click()`)
  }
  const file = async (label: string): Promise<void> => {
    await evaluate('document.querySelector(".project-bar details").open = true')
    await click(label, '.project-menu button')
    await evaluate('document.querySelector(".project-bar details").open = false')
  }
  await until(
    'Boolean(window.analysis && document.querySelector(".welcome .primary:not(:disabled)"))'
  )
  assert.ok(String(await evaluate('location.href')).includes('app.asar'))
  await file('Open Project')
  await until(
    'document.querySelectorAll(".binary-tabs [role=tab]").length >= 2 || document.querySelectorAll(".tab-name").length >= 2'
  )
  const opened = (await evaluate('window.analysis.projectGet()')) as ProjectHandle
  assert.equal(opened.document.id, expected.id)
  let actualCachedRows = 0
  for (const tab of expected.tabs!.tabs) {
    await evaluate(`document.querySelector('.tab-name[data-binary-id="${tab.binaryId}"]').click()`)
    if (!expected.runs.some((run) => run.binaryId === tab.binaryId)) {
      await until(
        `Boolean(document.querySelector('.tab-name[data-binary-id="${tab.binaryId}"][aria-selected="true"]')) && !document.querySelector('.workbench-shell')`
      )
      continue
    }
    const view = expected.binaryWorkspaces?.find((row) => row.binaryId === tab.binaryId)?.view
    const navigation = view?.navigation
    const functionAddress =
      navigation && typeof navigation === 'object' && !Array.isArray(navigation)
        ? navigation.functionAddress
        : undefined
    assert.equal(typeof functionAddress, 'string')
    await until(
      `Boolean(document.querySelector('.tab-name[data-binary-id="${tab.binaryId}"][aria-selected="true"]')) && document.querySelector('.function-list .chosen .fn-meta span')?.textContent === ${JSON.stringify(functionAddress)} && document.querySelectorAll('.instruction-row').length > 0`
    )
    const selected = await evaluate(
      'document.querySelector(".function-list .chosen .fn-meta span").textContent'
    )
    assert.ok(
      expected.runs.some(
        (run) =>
          run.binaryId === tab.binaryId && run.functions.some((fn) => fn.address === selected)
      )
    )
    actualCachedRows += Number(
      await evaluate('document.querySelectorAll(".instruction-row").length')
    )
  }
  assert.ok(actualCachedRows > 0)
  const searchBinary = expected.tabs!.activeBinaryId!
  const savedWorkspace = expected.binaryWorkspaces!.find((row) => row.binaryId === searchBinary)!
  const navigation = savedWorkspace.view.navigation
  assert.ok(navigation && typeof navigation === 'object' && !Array.isArray(navigation))
  const cachedName = expected.runs
    .find((run) => run.id === savedWorkspace.runId)!
    .functions.find((fn) => fn.address === navigation.functionAddress)!.name
  await evaluate(`document.querySelector('.tab-name[data-binary-id="${searchBinary}"]').click()`)
  await until(
    `Boolean(document.querySelector('.tab-name[data-binary-id="${searchBinary}"][aria-selected="true"]')) && document.querySelectorAll('.instruction-row').length > 0`
  )
  await file('Project Search')
  await evaluate(
    `(() => { const input = document.querySelector('[aria-label="Project search text"]'); input.value = ${JSON.stringify(cachedName)}; input.dispatchEvent(new Event('input', {bubbles:true})) })()`
  )
  await evaluate(
    `(() => { const select = document.querySelector('[aria-label="Search scope"]'); select.value = 'current'; select.dispatchEvent(new Event('change', {bubbles:true})) })()`
  )
  await click('Search', '.project-tools button')
  await until('document.querySelectorAll(".project-search-result").length > 0')
  await evaluate('document.querySelector(".project-search-result").click()')
  await until(
    '!document.querySelector(".project-tools") && document.querySelectorAll(".instruction-row").length > 0'
  )
  await file('Project Settings')
  await click('Portable Archive', '.project-settings button')
  await evaluate(
    `(() => { const input = [...document.querySelectorAll('.project-settings label')].find(label => label.textContent.includes('Include Original Binary')).querySelector('input'); if (!input.checked) input.click() })()`
  )
  await until(`Boolean(document.querySelector('[aria-label="Archive binaries"]'))`)
  await evaluate(
    `(() => { const select = document.querySelector('[aria-label="Archive binaries"]'); select.value = 'selected'; select.dispatchEvent(new Event('change', {bubbles:true})) })()`
  )
  await until(
    'document.querySelectorAll(".archive-binary-selection input[type=checkbox]").length === 3'
  )
  const embeddedIds = expected
    .tabs!.tabs.filter((tab) => expected.runs.some((run) => run.binaryId === tab.binaryId))
    .map((tab) => tab.binaryId)
  await evaluate(
    `(async () => { for (const input of document.querySelectorAll('.archive-binary-selection input')) { if (input.checked !== ${JSON.stringify(embeddedIds)}.includes(input.value)) input.click(); await new Promise(done => requestAnimationFrame(done)) } })()`
  )
  await click('Export Portable Project', '.project-settings button')
  await until('document.querySelector(".archive-state")?.textContent.includes("completed")')
  assert.ok((await stat(archivePath)).size > 0)
  await main(`globalThis.__workspaceChoices.open = ${JSON.stringify(archivePath)}`)
  await click('Choose archive / verify', '.project-settings button')
  await until('document.querySelector(".archive-preview")?.textContent.includes("SHA256 verified")')
  for (const binary of expected.binaries)
    assert.ok(
      String(await evaluate('document.querySelector(".archive-preview").textContent')).includes(
        binary.sha256
      )
    )
  await main(`globalThis.__workspaceChoices.save = ${JSON.stringify(importedPath)}`)
  await click('Import verified project', '.project-settings button')
  await until(
    'document.querySelector(".archive-state")?.textContent.includes("archive-import · completed")'
  )
  await click('Open imported project', '.project-settings button')
  if (await evaluate('Boolean(document.querySelector(".project-confirm"))'))
    await click('Discard', '.project-confirm button')
  await until(
    `window.analysis.projectGet().then(p => !!p?.path.startsWith(${JSON.stringify(importedPath)}))`
  )
  await until('document.querySelectorAll(".instruction-row").length > 0')
  const imported = (await evaluate('window.analysis.projectGet()')) as ProjectHandle
  assert.deepEqual(imported.document.annotations, expected.annotations)
  assert.equal(imported.document.binaries.length, expected.binaries.length)
  assert.deepEqual(imported.document.runs, expected.runs)
  for (const binary of imported.document.binaries.filter((b) => embeddedIds.includes(b.id)))
    assert.equal(sha(await readFile(binary.originalPath)), binary.sha256)
  observeNative()
  assert.equal(observedNative.size, 0, 'packaged saved workspace must never start analysis engines')
  assert.equal(observationError, undefined)
  assert.equal(sha(await readFile(fixture)), fixtureHash)
  await file('Close Project')
  if (await evaluate('Boolean(document.querySelector(".project-confirm"))'))
    await click('Discard', '.project-confirm button')
  await until('window.analysis.projectGet().then(p => p === null)')
  await main("setImmediate(() => process.mainModule.require('electron').app.quit()); true")
  for (const socket of sockets) socket.close()
  const exit = await Promise.race([
    exited,
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(Error('Packaged workspace exit timed out')), 10000)
    )
  ])
  assert.equal(exit.code, 0)
  const report = {
    bundle,
    fixture,
    schemaVersion: 2,
    binaries: expected.binaries.length,
    runs: expected.runs.length,
    restoredTabs: expected.tabs!.tabs.length,
    actualCachedRows,
    embeddedBinaries: embeddedIds.length,
    sha256Verified: true,
    savedSearch: true,
    annotationsRestored: expected.annotations.length,
    nativeProcessesObserved: observedNative.size,
    normalExit: true,
    archiveBytes: (await stat(archivePath)).size
  }
  await writeFile('/tmp/bstudio-packaged-workspace-report.json', JSON.stringify(report, null, 2))
  console.log(JSON.stringify(report))
  success = true
} catch (error) {
  console.error('Packaged workspace diagnostics:', diagnostics)
  console.error('Retained fixture:', directory)
  throw error
} finally {
  clearInterval(monitor)
  for (const socket of sockets) socket.close()
  if (child.exitCode === null && child.signalCode === null && child.pid) {
    try {
      process.kill(-child.pid, 'SIGTERM')
    } catch {
      /* Child already exited. */
    }
    await Promise.race([exited, new Promise((done) => setTimeout(done, 3000))])
    if (child.exitCode === null && child.signalCode === null) {
      try {
        process.kill(-child.pid, 'SIGKILL')
      } catch {
        /* Child already exited. */
      }
      await exited
    }
  }
  if (success) await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })
}
