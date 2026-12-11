import { spawn, execFileSync } from 'node:child_process'
import assert from 'node:assert/strict'
import { app, dialog, ipcMain } from 'electron'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { ProjectHandle } from '../src/shared/project.ts'
import type { WorkspaceContext } from '../src/shared/workspace-session.ts'
import type { ProjectDependencyReport } from '../src/shared/project-dependencies.ts'

const directory =
  process.env.BSTUDIO_WORKSPACE_TOOLS_DIR ??
  (await mkdtemp(join(tmpdir(), 'bstudio-workspace-tools-')))
if (!process.env.BSTUDIO_WORKSPACE_TOOLS_DIR) {
  void app.whenReady().then(async () => {
    const code = await new Promise<number>((done, reject) => {
      const child = spawn(process.execPath, [resolve(import.meta.filename)], {
        stdio: 'inherit',
        env: { ...process.env, BSTUDIO_WORKSPACE_TOOLS_DIR: directory }
      })
      child.once('error', reject)
      child.once('exit', (code) => done(code ?? 1))
    })
    if (code === 0)
      await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })
    app.exit(code)
  })
} else {
  const fixtures = resolve('tests/samples/dependencies/fixtures')
  const files = [
    'consumer.elf',
    'library-x86_64.elf',
    'consumer.exe',
    'studio.dll',
    'consumer.dylib',
    'libstudio.dylib'
  ].map((name) => join(fixtures, name))
  app.setPath('userData', join(directory, 'profile'))
  let nativeOpens = 0
  let dependencyReport: ProjectDependencyReport | undefined
  const handle = ipcMain.handle.bind(ipcMain)
  ipcMain.handle = (channel, listener): void =>
    handle(channel, async (event, ...args) => {
      const result: unknown = await listener(event, ...args)
      if (channel === 'analysis:workspaceOpen' || channel === 'analysis:openBinary') nativeOpens++
      if (channel === 'analysis:projectDependencies')
        dependencyReport = result as ProjectDependencyReport
      return result
    })
  const projectPath = join(directory, 'tools.bstudio')
  dialog.showSaveDialog = async () => ({
    canceled: false,
    filePath: projectPath
  })
  dialog.showOpenDialog = async (...args: unknown[]) => {
    const options = args.at(-1)
    const multi =
      options &&
      typeof options === 'object' &&
      'properties' in options &&
      Array.isArray(options.properties) &&
      options.properties.includes('multiSelections')
    return { canceled: false, filePaths: multi ? files : [projectPath] }
  }
  dialog.showMessageBox = async () => ({ response: 1, checkboxChecked: false })
  const deadline = setTimeout(() => {
    console.error('Workspace tools deadline exceeded')
    app.exit(1)
  }, 120000)
  app.once('browser-window-created', (_event, window) => {
    window.webContents.once('did-finish-load', async () => {
      const evaluate = <T = unknown,>(source: string): Promise<T> =>
        window.webContents.executeJavaScript(`(async () => (${source}))()`) as Promise<T>
      const until = async (source: string): Promise<void> => {
        const limit = performance.now() + 45000
        while (!(await evaluate<boolean>(source))) {
          if (performance.now() > limit) throw Error('Timed out: ' + source)
          await new Promise((done) => setTimeout(done, 50))
        }
      }
      const click = async (label: string, selector: string): Promise<void> => {
        const target = `[...document.querySelectorAll(${JSON.stringify(selector)})].find(row => row.textContent.trim() === ${JSON.stringify(label)} && !row.disabled)`
        await until(`Boolean(${target})`)
        await evaluate(`${target}.click()`)
      }
      const file = async (name: string): Promise<void> => {
        await evaluate('document.querySelector(".project-bar details").open = true')
        await click(name, '.project-menu button')
        await evaluate('document.querySelector(".project-bar details").open = false')
      }
      try {
        await until(
          'Boolean(window.analysis && document.querySelector(".welcome .primary:not(:disabled)"))'
        )
        await evaluate('void (window.prompt = () => "Real workspace dependencies")')
        await file('New Project')
        await click('Close', '.project-panel header button')
        await evaluate(
          `document.querySelector('.project-explorer [aria-label="Add Binaries"]').click()`
        )
        await until('(await window.analysis.projectGet()).document.binaries.length === 6')
        const project = await evaluate<ProjectHandle>('window.analysis.projectGet()')
        const binaries = project.document.binaries
        const consumer = binaries.find((b) => b.originalPath === files[0])!
        const library = binaries.find((b) => b.originalPath === files[1])!
        await click('Edit project notes', '.project-explorer button')
        await click('Add note', '.project-notes button')
        await evaluate(
          `(() => { const input = document.querySelector('[aria-label="Project note content"]'); input.value = 'Independent project note'; input.dispatchEvent(new Event('input', { bubbles: true })) })()`
        )
        await click('Save notes', '.project-notes button')
        await until('!document.querySelector(".project-notes")')
        const noteProject = await evaluate<ProjectHandle>('window.analysis.projectGet()')
        assert.equal(noteProject.document.notes?.[0]?.content, 'Independent project note')
        assert.equal('binaryId' in noteProject.document.notes![0], false)
        await file('Dependencies')
        await click('Inspect dependencies', '.project-tools button')
        await until(
          'document.querySelector(".project-tools").textContent.includes("6 inspected binaries")'
        )
        assert.ok(dependencyReport)
        assert.equal(dependencyReport.failures.length, 0)
        assert.equal(dependencyReport.edges.length, 3)
        assert.ok(
          ['ELF', 'PE', 'Mach-O'].every((format) =>
            dependencyReport!.binaries.some((b) => b.info.format === format)
          )
        )
        assert.equal(nativeOpens, 0, 'dependency parser never starts an engine')
        await evaluate(
          `(() => { const select = document.querySelector('[aria-label="Dependency source binary"]'); select.value = ${JSON.stringify(consumer.id)}; select.dispatchEvent(new Event('change', { bubbles: true })) })()`
        )
        await until(
          'document.querySelector(".project-tools").textContent.includes("libstudio.so.1 · UniqueCandidate")'
        )
        await click('Resolve candidate', '.project-tools button')
        await until(
          'Boolean([...document.querySelectorAll(".project-tools article button")].find(row => row.textContent.includes("studio_increment") && row.textContent.includes("0x")))'
        )
        await evaluate(
          '[...document.querySelectorAll(".project-tools article button")].find(row => row.textContent.includes("studio_increment") && row.textContent.includes("0x")).click()'
        )
        await until(
          `Boolean(document.querySelector('.tab-name[data-binary-id="${library.id}"][aria-selected="true"]'))`
        )
        assert.equal(nativeOpens, 0, 'candidate navigation stays offline until explicit Analyze')
        await evaluate(
          `document.querySelector('.binary-open[data-binary-id="${consumer.id}"]').dispatchEvent(new MouseEvent('contextmenu', {bubbles:true,button:2,clientX:90,clientY:90}))`
        )
        await click('Analyze', '.workspace-menu:popover-open button')
        await until(
          'document.querySelectorAll(".function-list .fn-name").length > 0 && document.querySelectorAll(".instruction-row").length > 0'
        )
        const name = await evaluate<string>(
          'document.querySelector(".function-list .chosen .fn-name").textContent'
        )
        assert.ok(name)
        await file('Save Project')
        await until('(await window.analysis.projectGet()).state === "Ready"')
        await file('Project Search')
        await evaluate(
          `(() => { const input = document.querySelector('[aria-label="Project search text"]'); input.value = ${JSON.stringify(name)}; input.dispatchEvent(new Event('input', {bubbles:true})) })()`
        )
        await click('Search', '.project-tools form button')
        await until('document.querySelectorAll(".project-search-result").length > 0')
        assert.ok(
          await evaluate(
            'document.querySelector(".project-search-result small").textContent.includes("saved-index")'
          )
        )
        await evaluate(
          `(() => { const select = document.querySelector('[aria-label="Search source"]'); select.value = 'live'; select.dispatchEvent(new Event('change', {bubbles:true})) })()`
        )
        await click('Search', '.project-tools form button')
        await until(
          'Boolean(document.querySelector(".project-search-result small")?.textContent.includes("live"))'
        )
        await evaluate('document.querySelector(".project-search-result").click()')
        await until(
          `Boolean(document.querySelector('.tab-name[data-binary-id="${consumer.id}"][aria-selected="true"]')) && document.querySelectorAll('.instruction-row').length > 0`
        )
        assert.equal(nativeOpens, 1)
        const contexts = await evaluate<WorkspaceContext[]>(
          `window.analysis.workspaceSessions(${JSON.stringify(project.document.id)})`
        )
        assert.equal(contexts.length, 1)

        await click('Resume Live', '.project-bar button')
        await until(
          `document.querySelector('.binary-open[data-binary-id="${consumer.id}"]').closest('li').textContent.includes('Live') && document.querySelectorAll('.instruction-row').length > 0`
        )
        await click('Engines', '.toolbar button')
        await until(
          'document.querySelectorAll(".engine-settings article").length === 4 && !document.querySelector(".engine-settings footer button").disabled'
        )
        await click('Save & Test Connection', '.engine-settings footer button')
        await until(
          'document.querySelector(".engine-settings").textContent.includes("Settings saved.") && !document.querySelector(".engine-settings footer button").disabled'
        )
        await click('Close', '.engine-settings header button')
        await click('Compare Engines', '.workbench-shell button')
        await until(
          'document.querySelectorAll(".compare-toolbar input[type=checkbox]:not(:disabled)").length >= 2'
        )
        await evaluate(
          `(async () => { for (const input of document.querySelectorAll('.compare-toolbar input[type=checkbox]')) { if (input.checked !== ['rizin','radare2'].includes(input.value)) input.click(); await new Promise(done => requestAnimationFrame(done)) } })()`
        )
        await click('Analyze selected', '.compare-toolbar button')
        await until(
          `document.querySelectorAll('.comparison-overview .row:not(.head)').length === 2 && [...document.querySelectorAll('.comparison-overview .row:not(.head) > span:first-child small')].every(node => node.textContent.startsWith('ready'))`
        )
        const nativePids = execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,command='], {
          encoding: 'utf8'
        })
          .split('\n')
          .flatMap((line) => {
            const match = /^(\d+)\s+(\d+)\s+(.*)$/.exec(line.trim())
            return match &&
              Number(match[2]) === process.pid &&
              /\/(?:rizin|radare2)(?:\s|$)/.test(match[3])
              ? [Number(match[1])]
              : []
          })
        assert.equal(nativePids.length, 2)
        await evaluate(
          `document.querySelector('[data-tab-binary-id="${library.id}"] .tab-close').click()`
        )
        await until(`!document.querySelector('[data-tab-binary-id="${library.id}"]')`)
        assert.equal(
          await evaluate(
            'document.querySelectorAll(".comparison-overview .row:not(.head)").length'
          ),
          2,
          'closing an inactive tab preserves the active Compare'
        )
        await evaluate(
          `document.querySelector('[data-tab-binary-id="${consumer.id}"] .tab-close').click()`
        )
        await until(
          `!document.querySelector('[data-tab-binary-id="${consumer.id}"]') && (await window.analysis.workspaceSessions(${JSON.stringify(project.document.id)})).length === 0`
        )
        for (const pid of nativePids) assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
        await file('Close Project')
        if (await evaluate('Boolean(document.querySelector(".project-confirm"))'))
          await click('Discard', '.project-confirm button')
        await until('(await window.analysis.projectGet()) === null')
        await file('Open Project Read Only')
        await until(
          '(await window.analysis.projectGet())?.readOnly === true && document.querySelectorAll(".instruction-row").length > 0'
        )
        await file('Dependencies')
        await click('Inspect dependencies', '.project-tools button')
        await until(
          'document.querySelector(".project-tools").textContent.includes("saved-snapshot")'
        )
        assert.equal(dependencyReport?.failures.length, 0)
        await click('Resolve candidate', '.project-tools button')
        await until(
          'Boolean([...document.querySelectorAll(".project-tools article button")].find(row => row.textContent.includes("studio_increment") && row.textContent.includes("0x")))'
        )
        await click('Close', '.project-tools header button')
        await file('Close Project')
        await until('(await window.analysis.projectGet()) === null')
        console.log(
          JSON.stringify({
            binaries: 6,
            actualFormats: ['ELF', 'PE', 'Mach-O'],
            dependencyEdges: 3,
            uniqueSymbolCandidateClicked: true,
            savedIndexSearch: true,
            liveSessionSearch: true,
            scopedResultClicked: true,
            workspaceOpenRequests: nativeOpens,
            nativePidsReaped: 2,
            inactiveTabPreservesCompare: true,
            activeTabClosesCompare: true,
            readOnlyDependencies: true,
            projectNotes: 1
          })
        )
        clearTimeout(deadline)
        window.destroy()
        app.exit(0)
      } catch (error) {
        console.error(error)
        console.error('Retained tools fixture', directory)
        app.exit(1)
      }
    })
  })
  void import(pathToFileURL(resolve('out/main/index.js')).href).catch((error: unknown) => {
    console.error(error)
    app.exit(1)
  })
}
