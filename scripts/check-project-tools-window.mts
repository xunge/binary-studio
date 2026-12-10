import { app, BrowserWindow, dialog, ipcMain } from 'electron'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtemp, rm, copyFile, appendFile, stat, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import type { ProjectHandle } from '../src/shared/project.ts'
import type { ArchiveTask, ArchivePreview } from '../src/shared/archive.ts'
import type { ProjectIndexTask } from '../src/shared/project-index.ts'

// Real renderer, Main IPC, Rizin and SQLite. Only native file/confirmation dialogs are substituted.
// The input is a genuine ARM64 Mach-O with an inert 64 MiB tail; it is parsed, never executed.
const directory = await mkdtemp(join(tmpdir(), 'bstudio-project-tools-gui-'))
app.setPath('userData', join(directory, 'profile'))
const projectPath = join(directory, 'gui.bstudio')
const binaryPath = join(directory, 'demo_arm64_padded')
const archivePath = join(directory, 'verified.bstudiox')
const cancelledPath = join(directory, 'cancelled.bstudiox')
const importPath = join(directory, 'imported')
let saveDestination = projectPath
const openDestination = archivePath
const observed: Array<{ channel: string; args: unknown[]; value: unknown }> = []
const handle = ipcMain.handle.bind(ipcMain)
ipcMain.handle = (channel, listener): void =>
  handle(channel, async (event, ...args) => {
    const value: unknown = await listener(event, ...args)
    observed.push({ channel, args, value })
    return value
  })
dialog.showSaveDialog = async () => ({ canceled: false, filePath: saveDestination })
dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [openDestination] })
dialog.showMessageBox = async () => ({ response: 1, checkboxChecked: false })
const deadline = setTimeout(() => {
  console.error('Project tools GUI deadline exceeded')
  app.exit(1)
}, 180000)
function nativePids(): number[] {
  const rows = execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,args='], { encoding: 'utf8' })
    .split('\n')
    .flatMap((line) => {
      const match = line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/)
      return match ? [{ pid: Number(match[1]), parent: Number(match[2]), command: match[3]! }] : []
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
        /\/(?:rizin|radare2|java|decompile)(?:\s|$)|engines\/(?:angr|ghidra)\/worker\.py/.test(
          row.command
        )
    )
    .map((row) => row.pid)
}
app.once('browser-window-created', (_event, window) => {
  window.webContents.on('console-message', (event) => console.error('renderer:', event.message))
  window.webContents.once('did-finish-load', async () => {
    const evaluate = <T = unknown,>(source: string): Promise<T> =>
      window.webContents.executeJavaScript(source) as Promise<T>
    const until = async (expression: string, description: string): Promise<void> => {
      const expiry = Date.now() + 45000
      while (Date.now() < expiry) {
        if (await evaluate(expression)) {
          console.log('Project tools GUI:', description)
          return
        }
        await new Promise((done) => setTimeout(done, 25))
      }
      throw Error('Timed out: ' + description)
    }
    const click = async (label: string, selector = '.project-settings button'): Promise<void> => {
      await until(
        `(() => { const b=[...document.querySelectorAll(${JSON.stringify(selector)})].find(e=>e.textContent.trim()===${JSON.stringify(label)});return Boolean(b&&!b.disabled); })()`,
        'enabled button: ' + label
      )
      await evaluate(
        `(() => { const button=[...document.querySelectorAll(${JSON.stringify(selector)})].find(e=>e.textContent.trim()===${JSON.stringify(label)}); if(!button||button.disabled)throw Error('Missing/disabled button '+${JSON.stringify(label)});button.click(); })()`
      )
    }
    const last = <T,>(method: string): T => {
      const row = observed.findLast((row) => row.channel === `analysis:${method}`)
      assert.ok(row, `${method} must cross real Main IPC`)
      return row.value as T
    }
    const metrics: Record<string, unknown> = {}
    try {
      await until(
        'Boolean(window.analysis && document.querySelector(".project-bar"))',
        'workbench loaded'
      )
      await click('Project Settings', '.project-menu button')
      await until(
        'Boolean(document.querySelector(".project-settings[role=dialog]"))',
        'settings opens without a project'
      )
      assert.ok(
        await evaluate(
          'document.querySelector(".project-settings").textContent.includes("Portable Archive")'
        )
      )
      await click('Close')
      await copyFile(resolve('tests/samples/generated/demo_arm64_O0'), binaryPath)
      await appendFile(binaryPath, Buffer.alloc(64 * 1024 * 1024))
      const sample = await readFile(binaryPath)
      assert.equal(sample.readUInt32LE(0), 0xfeedfacf, 'genuine 64-bit Mach-O fixture')
      await evaluate('void (window.prompt = () => "Actual ARM64 project tools GUI")')
      await click('New Project', '.project-menu button')
      await until('Boolean(document.querySelector(".project-panel"))', 'new project rendered')
      await click('Close', '.project-panel header button')
      const analysis = await evaluate<{
        sessionId: string
        functionName: string
        functionCount: number
        instructionCount: number
      }>(`(async()=>{
        const api=window.analysis; const opened=await api.openBinary(${JSON.stringify(binaryPath)},'rizin');
        await api.analyzeBinary(opened.sessionId,'full');
        const functions=await api.getFunctions(opened.sessionId); const fn=functions.find(f=>/sum_values|sum_selected/.test(f.name));
        if(!fn)throw Error('Rizin did not find actual sample function');
        const asm=await api.getDisassembly(opened.sessionId,fn.address); if(!asm.length)throw Error('No actual instructions');
        await api.getControlFlowGraph(opened.sessionId,fn.address);
        for(const actual of functions)if(actual.address!==fn.address)await api.getDisassembly(opened.sessionId,actual.address);
        return {sessionId:opened.sessionId,functionName:fn.name,functionCount:functions.length,instructionCount:asm.length};
      })()`)
      assert.ok(analysis.functionCount > 0)
      assert.ok(analysis.instructionCount > 0)
      const native = nativePids()
      assert.ok(native.length > 0, 'actual native Rizin PID exists')
      await click('Save Project', '.project-menu button')
      await until(
        'window.analysis.projectGet().then(p=>p.state==="Ready" && Boolean(p.path))',
        'saved project reflected in renderer'
      )
      const saved = await evaluate<ProjectHandle>('window.analysis.projectGet()')
      assert.ok(
        saved.document.runs.some((run) =>
          run.functions.some((fn) => fn.name === analysis.functionName)
        )
      )
      await evaluate(`window.analysis.closeBinary(${JSON.stringify(analysis.sessionId)})`)
      for (const pid of native)
        assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' }, `native PID ${pid} reaped`)
      assert.deepEqual(nativePids(), [])
      await click('Project Settings', '.project-menu button')
      await click('Index Management')
      const rebuildStarted = performance.now()
      await click('Rebuild all')
      await until(
        'window.analysis.projectTasks().then(tasks=>tasks.some(t=>t.kind==="Indexing"&&t.state==="completed"))',
        'index rebuild completed'
      )
      const full = last<ProjectIndexTask>('projectIndexStart')
      const rebuilt = await evaluate<ProjectIndexTask>(
        `window.analysis.projectIndexGet(${JSON.stringify(full.id)})`
      )
      assert.equal(rebuilt.state, 'completed')
      assert.equal(rebuilt.completed, rebuilt.total)
      metrics.fullIndexMs = performance.now() - rebuildStarted
      await until(
        'document.querySelector(".index-status")?.textContent.includes("ready")',
        'index status rendered ready'
      )
      const search = await evaluate<Array<{ text: string }>>(
        `window.analysis.projectSearch(${JSON.stringify(analysis.functionName)})`
      )
      assert.ok(
        search.some((row) => row.text.includes(analysis.functionName)),
        'actual function searchable'
      )
      await click('Incremental update')
      // Read the actual new task id after the asynchronous IPC response, rather than assuming UI timing.
      await until(
        `window.analysis.projectTasks().then(tasks=>tasks.filter(t=>t.kind==='Indexing'&&t.state==='completed').length>=2)`,
        'incremental update completed'
      )
      const inc = last<ProjectIndexTask>('projectIndexStart')
      assert.notEqual(inc.id, full.id)
      const incResult = await evaluate<ProjectIndexTask>(
        `window.analysis.projectIndexGet(${JSON.stringify(inc.id)})`
      )
      metrics.incrementalIndexMs = incResult.durationMs
      metrics.indexRecords = rebuilt.total
      await click('Background Tasks')
      await until(
        'document.querySelector(".background-tasks")?.textContent.includes("completed")',
        'completed background tasks rendered'
      )
      await click('Resources')
      await until(
        'document.querySelector(".project-settings").textContent.includes("Remove Temporary Files")',
        'resource categories rendered'
      )
      await click('Remove Temporary Files')
      await until(
        'Boolean(document.querySelector(".resource-impact"))',
        'cleanup impact preview rendered'
      )
      assert.ok(
        observed.some(
          (row) => row.channel === 'analysis:projectResourcePreview' && row.args[0] === 'temporary'
        )
      )
      await click('Confirm cleanup')
      await until('!document.querySelector(".resource-impact")', 'confirmed cleanup completed')
      assert.ok(observed.some((row) => row.channel === 'analysis:projectResourceClean'))
      const afterCleanup = await evaluate<ProjectHandle>('window.analysis.projectGet()')
      assert.deepEqual(afterCleanup.document.annotations, saved.document.annotations)
      assert.deepEqual(afterCleanup.document.runs, saved.document.runs)
      await click('Portable Archive')
      await evaluate(
        `(() => { const label=[...document.querySelectorAll('.project-settings label')].find(e=>e.textContent.includes('Include Original Binary')); const input=label?.querySelector('input');if(!input)throw Error('Missing binary checkbox');if(!input.checked)input.click(); })()`
      )
      saveDestination = cancelledPath
      // DOM-only observer: click the actual Cancel button as soon as Vue renders it enabled.
      await evaluate(
        `(() => { const observer=new MutationObserver(()=>{const b=[...document.querySelectorAll('.project-settings button')].find(e=>e.textContent.trim()==='Cancel archive task'&&!e.disabled);if(b){observer.disconnect();b.click();}});observer.observe(document.querySelector('.project-settings'),{subtree:true,childList:true,attributes:true}); })()`
      )
      await click('Export Portable Project')
      await until(
        'document.querySelector(".archive-state")?.textContent.includes("cancelled")',
        'export cancelled through rendered Cancel button'
      )
      const cancelled = last<ArchiveTask>('projectArchiveCancel')
      const cancelledFinal = await evaluate<ArchiveTask>(
        `window.analysis.projectArchiveGet(${JSON.stringify(cancelled.id)})`
      )
      assert.equal(cancelledFinal.state, 'cancelled')
      assert.equal(cancelledFinal.cancelRequested, true)
      await assert.rejects(stat(cancelledPath), { code: 'ENOENT' })
      saveDestination = archivePath
      const exportStarted = performance.now()
      await click('Export Portable Project')
      await until(
        'document.querySelector(".archive-state")?.textContent.includes("completed")',
        'portable export completed in UI'
      )
      metrics.exportMs = performance.now() - exportStarted
      metrics.archiveBytes = (await stat(archivePath)).size
      const exported = last<ArchiveTask>('projectArchiveExport')
      const exportedFinal = await evaluate<ArchiveTask>(
        `window.analysis.projectArchiveGet(${JSON.stringify(exported.id)})`
      )
      assert.equal(exportedFinal.state, 'completed')
      assert.ok(exportedFinal.completedBytes > 64 * 1024 * 1024)
      await click('Choose archive / verify')
      await until(
        'Boolean(document.querySelector(".archive-preview"))',
        'verified preview rendered'
      )
      const preview = last<ArchivePreview>('projectArchivePreview')
      assert.equal(preview.verification, 'verified')
      assert.ok(preview.binaryBytes >= 64 * 1024 * 1024)
      assert.equal(preview.manifest.binaries[0]?.sha256, saved.document.binaries[0]?.sha256)
      assert.ok(
        await evaluate(
          'document.querySelector(".archive-preview").textContent.includes("verified")'
        )
      )
      saveDestination = importPath
      const importStarted = performance.now()
      await click('Import verified project')
      await until(
        'document.querySelector(".archive-state")?.textContent.includes("completed") && window.analysis.projectTasks().then(ts=>ts.some(t=>t.label==="archive-import"&&t.state==="completed"))',
        'import completed in UI'
      )
      metrics.importMs = performance.now() - importStarted
      const imported = last<ArchiveTask>('projectArchiveImport')
      const importedFinal = await evaluate<ArchiveTask>(
        `window.analysis.projectArchiveGet(${JSON.stringify(imported.id)})`
      )
      assert.equal(importedFinal.state, 'completed')
      assert.ok(importedFinal.path)
      await click('Open imported project')
      await until(
        `window.analysis.projectGet().then(p=>p&&p.path.startsWith(${JSON.stringify(importPath)}))`,
        'imported project opened'
      )
      await until(
        'document.body.innerText.includes("Saved Snapshot") && document.body.innerText.includes("Offline")',
        'imported offline workbench rendered after binary verification'
      )
      await until(
        'document.querySelectorAll(".instruction-row").length>0',
        'real cached assembly rendered after archive import'
      )
      const restored = await evaluate<ProjectHandle>('window.analysis.projectGet()')
      assert.equal(restored.document.id, saved.document.id)
      assert.deepEqual(
        restored.document.runs.map((r) => r.functions),
        saved.document.runs.map((r) => r.functions)
      )
      assert.equal(restored.binaryStatus, 'verified')
      assert.deepEqual(nativePids(), [], 'import uses cached records without opening Rizin')
      await evaluate('window.analysis.projectUpdate({recoveryMarker:"actual GUI autosave marker"})')
      const expiry = Date.now() + 15000
      let recoveryCommitted = false
      while (Date.now() < expiry) {
        const sql = new DatabaseSync(restored.path, { readOnly: true })
        try {
          recoveryCommitted = String(
            sql.prepare('SELECT payload FROM recovery_document').get()?.payload
          ).includes('actual GUI autosave marker')
        } finally {
          sql.close()
        }
        if (recoveryCommitted) break
        await new Promise((done) => setTimeout(done, 25))
      }
      assert.equal(recoveryCommitted, true, 'actual autosave row committed')
      const recovered = await evaluate<ProjectHandle>('window.analysis.projectRecover()')
      assert.equal(recovered.document.workspace.recoveryMarker, 'actual GUI autosave marker')
      await writeFile(
        '/tmp/binary-studio-project-tools.png',
        (await window.webContents.capturePage()).toPNG()
      )
      await evaluate('window.analysis.projectClose("discard")')
      assert.deepEqual(nativePids(), [])
      metrics.realFunctions = analysis.functionCount
      metrics.realInstructions = analysis.instructionCount
      metrics.nativePidsReaped = native.length
      await writeFile(
        '/tmp/binary-studio-project-tools-report.json',
        JSON.stringify(
          {
            ...metrics,
            electron: process.versions.electron,
            node: process.versions.node,
            screenshot: '/tmp/binary-studio-project-tools.png'
          },
          null,
          2
        )
      )
      console.log(
        JSON.stringify({
          acceptance: 'project-tools-real-electron-gui',
          passed: true,
          ...metrics,
          exportCancelled: true,
          previewVerified: true,
          importedBinarySha256Verified: true,
          autosaveRecoveryVerified: true
        })
      )
      clearTimeout(deadline)
      for (const view of BrowserWindow.getAllWindows()) view.destroy()
      if (process.env.BSTUDIO_PROJECT_TOOLS_KEEP !== '1')
        await rm(directory, { recursive: true, force: true })
      app.exit(0)
    } catch (error) {
      console.error(error)
      console.error(
        'Project tools GUI:',
        await evaluate('document.body.innerText.slice(-6000)').catch(() => 'unavailable')
      )
      console.error('Retained fixture directory:', directory)
      app.exit(1)
    }
  })
})
await import(pathToFileURL(resolve('out/main/index.js')).href)
