import { app, BrowserWindow, dialog, ipcMain } from 'electron'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtemp, rm, readFile, writeFile, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import assert from 'node:assert/strict'
import { defaultEngineSettings } from '../src/shared/engines.ts'
import type { ProjectHandle } from '../src/shared/project.ts'
import type { ComparisonJob } from '../src/shared/comparison-api.ts'
import { matchFunctions } from '../src/shared/comparison.ts'

function nativeEnginePids(): number[] {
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
        /(?:\/(?:rizin|radare2|java|decompile)(?:\s|$)|engines\/(?:angr|ghidra)\/worker\.py(?:\s|$))/.test(
          row.command
        )
    )
    .map((row) => row.pid)
}

// Run after build. Two independent normal Electron processes prove a restart.
const phase = process.env.BINARY_STUDIO_PROJECT_CHECK_PHASE
const deadline = setTimeout(() => app.exit(1), 360000)
if (!phase) {
  void app.whenReady().then(async () => {
    const directory = await mkdtemp(join(tmpdir(), 'binary-studio-project-gui-'))
    try {
      for (const step of ['write', 'read'])
        await new Promise<void>((done, reject) => {
          const child = spawn(process.execPath, [resolve('scripts/check-project-window.mts')], {
            stdio: 'inherit',
            env: {
              ...process.env,
              BINARY_STUDIO_PROJECT_CHECK_PHASE: step,
              BINARY_STUDIO_PROJECT_CHECK_DIRECTORY: directory
            }
          })
          child.once('error', reject)
          child.once('exit', (code) =>
            code === 0 ? done() : reject(Error('GUI phase ' + step + ' exited ' + code))
          )
        })
      console.log(
        JSON.stringify({
          acceptance: 'two-process-project-gui-roundtrip',
          passed: true,
          ...(process.env.BINARY_STUDIO_PROJECT_CHECK_KEEP === '1'
            ? { fixtureDirectory: directory, projectPath: join(directory, 'gui-copy.bstudio') }
            : {})
        })
      )
      clearTimeout(deadline)
      if (process.env.BINARY_STUDIO_PROJECT_CHECK_KEEP !== '1')
        await rm(directory, { recursive: true, force: true })
      app.exit(0)
    } catch (error) {
      console.error(error)
      if (process.env.BINARY_STUDIO_PROJECT_CHECK_KEEP !== '1')
        await rm(directory, { recursive: true, force: true })
      app.exit(1)
    }
  })
} else {
  const directory = process.env.BINARY_STUDIO_PROJECT_CHECK_DIRECTORY!
  const projectPath = join(directory, 'gui.bstudio'),
    copyPath = join(directory, 'gui-copy.bstudio')
  app.setPath('userData', join(directory, 'profile'))
  let saveDestination = projectPath
  dialog.showSaveDialog = async () => ({ canceled: false, filePath: saveDestination })
  dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [copyPath] })
  // Only native dialog choices are substituted; engine/persistence responses are real.
  dialog.showMessageBox = async () => ({ response: 1, checkboxChecked: false })
  let opened = 0,
    analyzed = 0
  const originalHandle = ipcMain.handle.bind(ipcMain)
  ipcMain.handle = (channel, listener): void =>
    originalHandle(channel, async (event, ...args) => {
      if (channel === 'analysis:openBinary') opened++
      if (channel === 'analysis:analyzeBinary') analyzed++
      try {
        return await listener(event, ...args)
      } catch (error) {
        if (channel === 'analysis:projectRead')
          console.error('Project cached read:', args[1], JSON.stringify(args[2]))
        throw error
      }
    })
  app.once('browser-window-created', (_event, window) => {
    window.webContents.on('console-message', (event) => console.error('renderer:', event.message))
    window.webContents.once('did-finish-load', async () => {
      const evaluate = <T = unknown,>(source: string): Promise<T> =>
        window.webContents.executeJavaScript(source) as Promise<T>
      const until = async (expression: string, description: string): Promise<void> => {
        for (let attempt = 0; attempt < 2400; attempt++) {
          if (attempt === 100)
            console.log(
              'Waiting',
              description,
              await evaluate('document.body.innerText.slice(0,2000)')
            )
          if (await evaluate(expression)) {
            console.log('Project GUI step:', phase, description)
            return
          }
          await new Promise((done) => setTimeout(done, 50))
        }
        throw Error('Timed out: ' + description)
      }
      const click = (label: string, selector = 'button'): Promise<unknown> =>
        evaluate(
          '(() => { const button = [...document.querySelectorAll(' +
            JSON.stringify(selector) +
            ')].find(e => e.textContent.trim() === ' +
            JSON.stringify(label) +
            '); if (!button) throw Error("Missing button"); button.click(); })()'
        )
      const command = (name: string): void => window.webContents.send('app:command', name)
      try {
        await until(
          'Boolean(window.analysis && document.querySelector(".project-bar"))',
          'project UI'
        )
        if (phase === 'write') {
          console.log('Project GUI: starting write phase')
          const settings = defaultEngineSettings()
          settings.engines.ghidra.ghidraBackend = 'auto'
          await evaluate('window.analysis.saveEngineSettings(' + JSON.stringify(settings) + ')')
          await evaluate('void (window.prompt = () => "Real GUI project")')
          await click('New Project', '.project-menu button')
          await until('Boolean(document.querySelector(".project-panel"))', 'new panel')
          await click('Close', '.project-panel header button')
          await evaluate(
            'window.__samplePath=' +
              JSON.stringify(resolve('tests/samples/generated/demo_x86_64.elf'))
          )
          await evaluate(
            '(async () => {' +
              [
                'const api=window.analysis, sessions={};',
                'for(const engine of ["rizin","radare2","ghidra","angr"]){',
                'const opened=await api.openBinary(window.__samplePath,engine);sessions[engine]=opened.sessionId;',
                'await api.analyzeBinary(opened.sessionId,engine==="angr"?"fast":"full");',
                'const fs=await api.getFunctions(opened.sessionId);const fn=fs.find(f=>/sum_values|sum_selected/.test(f.name));if(!fn)throw Error(engine+" no sample function");',
                'const asm=await api.getDisassembly(opened.sessionId,fn.address);const cfg=await api.getControlFlowGraph(opened.sessionId,fn.address);',
                'const c=await api.decompileFunction(opened.sessionId,fn.address);const ir=await api.getIntermediateRepresentation(opened.sessionId,fn.address);',
                'if(!asm.length||!cfg.blocks.length||!c.code.trim()||JSON.stringify(ir).length<100)throw Error(engine+" empty real result");',
                'if(engine!=="rizin")await api.closeBinary(opened.sessionId);}',
                'let job=await api.createComparison(sessions.rizin,["rizin","radare2","ghidra","angr"],1);',
                'for(let n=0;n<2400&&job.tasks.some(t=>!["ready","failed","cancelled"].includes(t.status));n++){await new Promise(r=>setTimeout(r,50));job=await api.getComparison(job.id);}',
                'if(job.tasks.some(t=>t.status!=="ready"))throw Error("Compare failed "+JSON.stringify(job.tasks));',
                'const queried={};for(const task of job.tasks){const fn=task.result.functions.find(f=>/sum_values|sum_selected/.test(f.name));queried[task.engineId+":"+fn.address]=await api.queryComparison(job.id,task.engineId,fn.address,["instructions","graph","decompile","ir"]);}',
                'window.__projectComparison={job,queried};await api.closeComparison(job.id);await api.closeBinary(sessions.rizin);'
              ].join('\n') +
              '})()'
          )
          const realJob = await evaluate<ComparisonJob>('window.__projectComparison.job')
          const selected = matchFunctions(
            realJob.tasks.flatMap((task) => (task.result ? [task.result] : []))
          ).find((match) =>
            Object.values(match.candidates).some((candidates) =>
              candidates?.some((candidate) =>
                /sum_values|sum_selected/.test(candidate.function.name)
              )
            )
          )
          assert.ok(selected, 'real Compare function match')
          await evaluate('window.__projectComparison.selected=' + JSON.stringify(selected))
          command('project-properties')
          await until(
            'document.querySelector(".project-panel")?.textContent.includes("1 binaries")',
            'observations in panel'
          )
          await evaluate(
            '(() => {const t=document.querySelector(".project-panel textarea");t.value="Real GUI persistent analysis note";t.dispatchEvent(new Event("input",{bubbles:true}));})()'
          )
          await click('Add record', '.project-panel button')
          await until(
            'document.querySelector(".project-panel")?.textContent.includes("Real GUI persistent analysis note")',
            'note'
          )
          await click('Save Project', '.project-panel button')
          await until(
            'window.analysis.projectGet().then(p=>p.state==="Ready" && Boolean(p.path))',
            'explicit save'
          )
          await click('Close', '.project-panel header button')
          saveDestination = copyPath
          await click('Save Project As', '.project-menu button')
          await until(
            'window.analysis.projectGet().then(p=>p.path===' +
              JSON.stringify(copyPath) +
              ' && p.state==="Ready")',
            'save as'
          )
          await evaluate(
            '(async()=>{const p=await window.analysis.projectGet();const c=window.__projectComparison;const run=p.document.runs.at(-1);const activeAnalysis={runId:run.id,binaryId:run.binaryId,binarySha256:run.provenance.binarySha256,engineId:run.provenance.engineId,engineVersion:run.provenance.engineVersion,analysisRevision:run.provenance.analysisRevision,analysisConfigHash:run.provenance.analysisConfigHash,addressSpace:run.provenance.addressSpace};const fn=run.functions.find(f=>/sum_values|sum_selected/.test(f.name));if(!fn)throw Error("No saved function identity");await window.analysis.projectUpdate(JSON.parse(JSON.stringify({...p.document.workspace,activeAnalysis,navigation:{address:fn.address,functionAddress:fn.address},comparisons:[c],comparison:{...c,view:"decompiler"}})));await window.analysis.projectSave();})()'
          )
          const saved = await evaluate<ProjectHandle>('window.analysis.projectGet()')
          assert.ok(saved.document.runs.length >= 4)
          assert.ok(
            saved.document.annotations.some(
              (a) => a.content === 'Real GUI persistent analysis note'
            )
          )
          saveDestination = join(directory, 'saved-export.bstudio')
          const exported = await evaluate<{ id: string }>(
            "window.analysis.projectExportStart('snapshot')"
          )
          await until(
            `window.analysis.projectExportGet(${JSON.stringify(exported.id)}).then(job=>{if(job.state==='failed')throw Error(job.error);return job.state==='completed'})`,
            'consistent project export'
          )
          assert.ok((await stat(saveDestination)).size > 0)
          await writeFile(join(directory, 'expected.json'), JSON.stringify(saved.document))
          await evaluate('window.analysis.projectClose("discard")')
          assert.ok(opened >= 4)
          console.log(
            JSON.stringify({
              phase,
              opened,
              analyzed,
              savedRuns: saved.document.runs.length,
              annotations: saved.document.annotations.length,
              bytes: (await stat(copyPath)).size
            })
          )
        } else {
          const expected: unknown = JSON.parse(
            await readFile(join(directory, 'expected.json'), 'utf8')
          )
          assert.equal(opened, 0)
          await click('Open Project', '.project-menu button')
          await until(
            'document.body.innerText.includes("Saved Snapshot") && document.body.innerText.includes("Offline")',
            'offline workbench'
          )
          await until(
            'document.querySelectorAll(".instruction-row").length>0',
            'saved assembly displayed'
          )
          const restored = await evaluate<ProjectHandle>('window.analysis.projectGet()')
          assert.deepEqual(restored.document, expected)
          assert.equal(opened, 0, 'snapshot reopen must not open native binary')
          assert.equal(analyzed, 0, 'snapshot reopen must not analyze')
          await evaluate(
            '(async()=>{const p=await window.analysis.projectGet();for(const run of p.document.runs)for(const e of run.cache)if(e.value!==undefined)await window.analysis.projectRead(run.id,e.method,e.args);})()'
          )
          command('project-properties')
          await until('Boolean(document.querySelector(".project-panel"))', 'reopened properties')
          assert.ok(
            await evaluate(
              'document.querySelector(".project-panel").textContent.includes("Real GUI persistent analysis note")'
            )
          )
          assert.ok(await evaluate('document.querySelectorAll(".project-panel article").length>=5'))
          await click('Close', '.project-panel header button')
          command('compare-engines')
          await until(
            'document.querySelector(".compare-toolbar")?.textContent.includes("Saved Snapshot")',
            'saved Compare workspace'
          )
          assert.equal(opened, 0)
          await writeFile(
            '/tmp/binary-studio-project-offline.png',
            (await window.webContents.capturePage()).toPNG()
          )
          let nativeClosePrompts = 0
          const originalMessageBox = dialog.showMessageBox
          dialog.showMessageBox = async () => {
            nativeClosePrompts++
            return { response: 2, checkboxChecked: false }
          }
          window.close()
          for (let attempt = 0; attempt < 200 && !nativeClosePrompts; attempt++)
            await new Promise((resolve) => setTimeout(resolve, 25))
          assert.equal(
            nativeClosePrompts,
            1,
            'native close must stage unsaved workspace edits before prompting'
          )
          assert.equal(
            window.isDestroyed(),
            false,
            'Cancel must keep the actual BrowserWindow alive'
          )
          dialog.showMessageBox = originalMessageBox
          console.log('Native close: latest renderer workspace staged and Cancel preserved window')
          await click('Return to Workbench', '.compare-toolbar button')
          command('project-properties')
          await until('Boolean(document.querySelector(".project-panel"))', 'edit offline record')
          await evaluate(
            '(() => {const t=document.querySelector(".project-panel textarea");t.value="Discard this unsaved GUI note";t.dispatchEvent(new Event("input",{bubbles:true}));})()'
          )
          await click('Add record', '.project-panel button')
          await until(
            'window.analysis.projectGet().then(p=>p.state==="Dirty")',
            'dirty offline edit'
          )
          await click('Close', '.project-panel header button')
          command('project-close')
          await until('Boolean(document.querySelector(".project-confirm"))', 'unsaved close prompt')
          await click('Cancel', '.project-confirm button')
          assert.ok(await evaluate('window.analysis.projectGet()'))
          command('project-close')
          await until(
            'Boolean(document.querySelector(".project-confirm"))',
            'second unsaved prompt'
          )
          await click('Discard', '.project-confirm button')
          await until('window.analysis.projectGet().then(p=>p===null)', 'close reopened')
          const discarded = await evaluate<ProjectHandle>(
            'window.analysis.projectOpen(' + JSON.stringify(copyPath) + ')'
          )
          assert.ok(
            !discarded.document.annotations.some(
              (row) => row.content === 'Discard this unsaved GUI note'
            )
          )
          assert.equal(discarded.recoveryAvailable, false)
          await evaluate('window.analysis.projectClose("discard")')
          assert.equal(opened, 0)
          assert.deepEqual(
            nativeEnginePids(),
            [],
            'offline browsing leaves no native engine process'
          )
          console.log(
            JSON.stringify({
              phase,
              opened,
              analyzed,
              offlineQueriesVerified: restored.document.runs.reduce(
                (sum, run) => sum + run.cache.length,
                0
              ),
              restoredRuns: restored.document.runs.length,
              separateElectronProcess: true
            })
          )
        }
        clearTimeout(deadline)
        for (const view of BrowserWindow.getAllWindows()) view.destroy()
        app.exit(0)
      } catch (error) {
        console.error(String(error).slice(0, 4000))
        console.error(
          'Project GUI:',
          await evaluate('document.body.innerText.slice(-5000)').catch(() => 'unavailable')
        )
        app.exit(1)
      }
    })
  })
  await import(pathToFileURL(resolve('out/main/index.js')).href)
}
