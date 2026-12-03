import { app, BrowserWindow, dialog, ipcMain } from 'electron'
import { execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { createHash } from 'node:crypto'
import { z } from 'zod'
import { defaultEngineSettings } from '../src/shared/engines.ts'

const profile = mkdtempSync(join(tmpdir(), 'binary-studio-resident-gui-'))
const backend = process.env.GHIDRA_GUI_BACKEND === 'headless' ? 'headless' : 'resident'
const cohortPath = process.env.GHIDRA_GUI_COHORT
const cohort = cohortPath
  ? z
      .object({
        input: z.object({ path: z.string(), sha256: z.string() }),
        sessions: z.array(
          z.object({
            functions: z.array(
              z.object({
                offset: z.string(),
                fn: z.object({ name: z.string(), address: z.string() })
              })
            )
          })
        )
      })
      .parse(JSON.parse(readFileSync(cohortPath, 'utf8')))
  : undefined
const source = resolve(cohort?.input.path ?? 'tests/samples/generated/demo_x86_64.elf')
if (cohort)
  assert.equal(createHash('sha256').update(readFileSync(source)).digest('hex'), cohort.input.sha256)
const names = cohort
  ? cohort.sessions[0]!.functions.map((row) => row.fn.name)
  : ['sum_values', 'choose', 'entry']
const rounds = cohort ? 2 : 1
assert.ok(!cohort || names.length >= 30)
const finalFunction = names.at(-1)!
const config = defaultEngineSettings()
config.defaultEngine = 'ghidra'
config.engines.ghidra.jvmMemoryLimit = 2048
config.engines.ghidra.analysisTimeoutMs = 180000
config.engines.ghidra.startupTimeoutMs = 180000
writeFileSync(join(profile, 'analysis-engines.json'), JSON.stringify(config))
app.setPath('userData', profile)
dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [source] })
let sessionId = ''
let decompilations = 0
const latency: { functionName: string; elapsedMs: number; cacheState?: string; round: number }[] =
  []
const provenanceSchema = z.object({
  timings: z.object({ cacheHits: z.number().optional(), adapterCacheHits: z.number().optional() })
})
const hitCount = (value: unknown): number => {
  const metrics = provenanceSchema.parse(value).timings
  return (metrics.cacheHits ?? 0) + (metrics.adapterCacheHits ?? 0)
}
const handle = ipcMain.handle.bind(ipcMain)
ipcMain.handle = (channel, listener): void =>
  handle(channel, async (event, ...args) => {
    const result: unknown = await listener(event, ...args)
    if (
      channel === 'analysis:openBinary' &&
      result &&
      typeof result === 'object' &&
      'sessionId' in result &&
      typeof result.sessionId === 'string'
    )
      sessionId = result.sessionId
    if (channel === 'analysis:decompileFunction') decompilations++
    return result
  })
function children(): number[] {
  const rows = execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,args='], { encoding: 'utf8' })
    .split('\n')
    .flatMap((line) => {
      const match = line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/)
      return match ? [{ pid: Number(match[1]), parent: Number(match[2]), args: match[3]! }] : []
    })
  const owned = new Set([process.pid])
  for (let size = -1; size !== owned.size;) {
    size = owned.size
    for (const row of rows) if (owned.has(row.parent)) owned.add(row.pid)
  }
  return rows
    .filter(
      (row) =>
        owned.has(row.pid) &&
        /(?:engines\/ghidra\/worker\.py|\/(?:java|decompile)(?:\s|$))/.test(row.args)
    )
    .map((row) => row.pid)
}
const observed = new Set<number>()
const observer = setInterval(() => {
  for (const pid of children()) observed.add(pid)
}, 100)
const deadline = setTimeout(() => {
  console.error('Resident GUI acceptance deadline exceeded')
  app.once('will-quit', () => app.exit(1))
  app.quit()
}, 900000)
app.on('quit', () => {
  clearInterval(observer)
  clearTimeout(deadline)
  rmSync(profile, { recursive: true, force: true })
})
app.once('browser-window-created', (_, window) => {
  const contents = window.webContents
  const evaluate = (expression: string): Promise<unknown> => contents.executeJavaScript(expression)
  const until = async (expression: string): Promise<void> => {
    for (let i = 0; i < 12000; i++) {
      if (await evaluate(expression)) return
      await new Promise((resolve) => setTimeout(resolve, 10))
    }
    throw new Error('GUI condition timed out: ' + expression)
  }
  contents.once('did-finish-load', async () => {
    try {
      await evaluate(
        "[...document.querySelectorAll('button')].find(b=>b.textContent.includes('Settings · Analysis Engines')).click()"
      )
      await until(
        "document.querySelector('[aria-label=\"Ghidra backend\"]') && !document.querySelector('.engine-settings footer button')?.disabled"
      )
      await evaluate(
        `const select=document.querySelector('[aria-label="Ghidra backend"]');select.value=${JSON.stringify(backend)};select.dispatchEvent(new Event('change',{bubbles:true}))`
      )
      await evaluate(
        "[...document.querySelectorAll('.engine-settings footer button')].find(b=>b.textContent.includes('Save')).click()"
      )
      await until(
        "document.querySelector('.engine-settings')?.textContent.includes('Settings saved') && !document.querySelector('.engine-settings footer button')?.disabled"
      )
      await evaluate("document.querySelector('.engine-settings header button').click()")
      await evaluate("document.querySelector('.primary').click()")
      await until("document.querySelectorAll('.fn-name').length >= 3")
      contents.send('app:command', 'view:disassembly')
      await until("document.querySelectorAll('.instruction-row').length > 0")
      for (let round = 0; round < rounds; round++)
        for (const [index, functionName] of names.entries()) {
          const expected = cohort?.sessions[0]!.functions[index]
          const matches = `n.textContent===${JSON.stringify(functionName)}${expected ? ` && n.closest('button').querySelector('.fn-meta')?.textContent.includes(${JSON.stringify(expected.fn.address)})` : ''}`
          if (cohort) {
            await evaluate(
              `{const search=document.querySelector('[placeholder="Filter functions"]');search.value=${JSON.stringify(functionName)};search.dispatchEvent(new Event('input',{bubbles:true}))}`
            )
            await until(
              `[...document.querySelectorAll('.fn-name')].some(node=>node.textContent===${JSON.stringify(functionName)})`
            )
          }
          const hitsBefore = hitCount(
            await evaluate(`window.analysis.getAnalysisProvenance(${JSON.stringify(sessionId)})`)
          )
          const start = performance.now()
          await evaluate(
            `{const fn=[...document.querySelectorAll('.fn-name')].find(n=>${matches});if(!fn)throw new Error('Missing real function');fn.click();}`
          )
          await until(
            `document.querySelector('.chosen .fn-name')?.textContent.includes(${JSON.stringify(functionName)}) ${expected ? `&& document.querySelector('.chosen .fn-meta')?.textContent.includes(${JSON.stringify(expected.fn.address)})` : ''} && document.querySelectorAll('.instruction-row').length > 0`
          )
          await evaluate(
            'new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true))))'
          )
          const elapsedMs = performance.now() - start
          const hitsAfter = hitCount(
            await evaluate(`window.analysis.getAnalysisProvenance(${JSON.stringify(sessionId)})`)
          )
          latency.push({
            functionName,
            round,
            address: expected?.fn.address,
            fileOffset: expected?.offset,
            elapsedMs,
            cacheState: hitsAfter > hitsBefore ? 'warm-function-cache' : 'cold-function-cache'
          })
        }
      assert.equal(decompilations, 0, 'assembly-only browsing must not request C')
      const provenance: unknown = await evaluate(
        `window.analysis.getAnalysisProvenance(${JSON.stringify(sessionId)})`
      )
      assert.ok(provenance && typeof provenance === 'object' && 'timings' in provenance)
      if (backend === 'resident') {
        assert.ok(
          provenance.timings &&
            typeof provenance.timings === 'object' &&
            'jvmStarts' in provenance.timings
        )
        assert.equal(provenance.timings.jvmStarts, 1)
        assert.ok('decompilations' in provenance.timings)
        assert.equal(provenance.timings.decompilations, 0)
      }
      const pids = children()
      if (backend === 'resident')
        assert.ok(pids.length, 'resident Python/JVM process should be alive')
      contents.send('app:command', 'view:decompiler')
      await until(
        `document.querySelector('.monaco-editor')?.textContent.includes('{') && document.querySelector('.decompiler-view strong')?.textContent.includes(${JSON.stringify(finalFunction)})`
      )
      assert.ok(decompilations > 0)
      contents.send('app:command', 'view:disassembly')
      const before = decompilations
      await evaluate(
        `{const search=document.querySelector('[placeholder="Filter functions"]');search.value=${JSON.stringify(names[0])};search.dispatchEvent(new Event('input',{bubbles:true}))}`
      )
      await until(
        `[...document.querySelectorAll('.fn-name')].some(node=>node.textContent===${JSON.stringify(names[0])})`
      )
      await evaluate(
        `[...document.querySelectorAll('.fn-name')].find(n=>n.textContent===${JSON.stringify(names[0])}).click()`
      )
      await until(
        `document.querySelector('.chosen .fn-name')?.textContent===${JSON.stringify(names[0])} && document.querySelectorAll('.instruction-row').length > 0`
      )
      assert.equal(decompilations, before, 'inactive decompiler must not issue queries')
      const after: unknown = await evaluate(
        `window.analysis.getAnalysisProvenance(${JSON.stringify(sessionId)})`
      )
      assert.ok(
        after &&
          typeof after === 'object' &&
          'timings' in after &&
          after.timings &&
          typeof after.timings === 'object'
      )
      if (backend === 'resident') {
        assert.ok('jvmStarts' in after.timings)
        assert.equal(after.timings.jvmStarts, 1)
      }
      console.log(
        JSON.stringify({
          ghidraGui: backend,
          source,
          sha256: cohort?.input.sha256,
          rounds,
          functions: names.length,
          pollResolutionMs: 10,
          presentationCheck: 'DOM readiness plus two animation frames',
          latency,
          provenance: after,
          observedPids: [...observed]
        })
      )
      contents.send('app:command', 'close')
      await until("Boolean(document.querySelector('.primary'))")
      for (let i = 0; i < 100 && children().length; i++)
        await new Promise((resolve) => setTimeout(resolve, 10))
      assert.equal(children().length, 0)
      for (const pid of new Set([...pids, ...observed]))
        assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
      console.log(
        `Ghidra ${backend} GUI: settings, lazy queries, function switching and real PID cleanup passed`
      )
      BrowserWindow.getAllWindows()[0]?.close()
      app.quit()
    } catch (error) {
      console.error(error, await evaluate('document.body.innerText').catch(String))
      app.once('will-quit', () => app.exit(1))
      app.quit()
    }
  })
})
await import('../out/main/index.js')
