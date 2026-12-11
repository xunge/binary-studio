import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  appendFile,
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  writeFile
} from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { app, BrowserWindow, dialog, ipcMain, type OpenDialogOptions } from 'electron'
import type { ProjectHandle } from '../src/shared/project.ts'
import type { WorkspaceContext, WorkspaceOpenResult } from '../src/shared/workspace-session.ts'

const root = resolve(import.meta.dirname, '..')
const step = process.env.BSTUDIO_WORKSPACE_CHECK_STEP
const pause = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms))
const deadline = setTimeout(() => {
  console.error('Workspace Electron check timed out', step ?? 'two-process run')
  app.exit(1)
}, 180_000)

function nativePids(): number[] {
  const rows = execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,args='], { encoding: 'utf8' })
    .split('\n')
    .flatMap((line) => {
      const match = /^(\d+)\s+(\d+)\s+(.*)$/.exec(line.trim())
      return match ? [{ pid: +match[1], parent: +match[2], command: match[3] }] : []
    })
  const owned = new Set([process.pid])
  for (let size = 0; size !== owned.size;) {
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

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw error
  }
}

async function waitFor(
  condition: () => boolean | Promise<boolean>,
  description: string
): Promise<void> {
  const expiry = Date.now() + 25_000
  while (Date.now() < expiry) {
    if (await condition()) return
    await pause(35)
  }
  throw Error('Timed out waiting for ' + description)
}

interface SelectedFunction {
  binaryId: string
  address: string
  name: string
  assembly: string
  bookmarkNote: string
}

interface ExpectedWorkspace {
  writerPid: number
  projectId: string
  selections: SelectedFunction[]
  pinned: string
  active: string
  third: string
}

if (!step) {
  void app.whenReady().then(async () => {
    const directory = await realpath(await mkdtemp(join(tmpdir(), 'binary-studio-workspace-gui-')))
    try {
      await readFile(join(root, 'out/main/index.js'))
      for (const childStep of ['write', 'read']) {
        await new Promise<void>((done, reject) => {
          const child = spawn(process.execPath, [resolve(import.meta.filename)], {
            stdio: 'inherit',
            env: {
              ...process.env,
              BSTUDIO_WORKSPACE_CHECK_STEP: childStep,
              BSTUDIO_WORKSPACE_CHECK_DIR: directory
            }
          })
          child.once('error', reject)
          child.once('exit', (code, signal) =>
            code === 0 ? done() : reject(Error(`Workspace ${childStep} exited ${code ?? signal}`))
          )
        })
      }
      console.log('Actual Electron multi-binary workspace verified across a process restart')
      if (process.env.BSTUDIO_WORKSPACE_CHECK_KEEP !== '1')
        await rm(directory, { recursive: true, force: true })
      else console.log('Fixture directory', directory)
      clearTimeout(deadline)
      app.exit(0)
    } catch (error) {
      console.error(error)
      console.error('Retained workspace fixture directory', directory)
      app.exit(1)
    }
  })
} else {
  assert.ok(step === 'write' || step === 'read')
  const directory = process.env.BSTUDIO_WORKSPACE_CHECK_DIR
  assert.ok(directory)
  app.setPath('userData', join(directory, 'profile'))
  const projectPath = join(directory, 'workspace.bstudio')
  const expectedPath = join(directory, 'expected.json')
  const x86Path = join(directory, 'x86', 'shared.elf')
  const armPath = join(directory, 'arm', 'shared.elf')
  const machPath = join(directory, 'native.macho')
  const relocatedPath = join(directory, 'relocated.macho')
  let pickerCalls = 0
  let openCalls = 0
  let relocateCalls = 0
  let nativeStarts = 0
  const actualOpens: WorkspaceOpenResult[] = []
  const installHandler = ipcMain.handle.bind(ipcMain)
  ipcMain.handle = (channel, handler): void =>
    installHandler(channel, async (event, ...args) => {
      if (
        ['analysis:workspaceOpen', 'analysis:openBinary', 'analysis:analyzeBinary'].includes(
          channel
        )
      )
        nativeStarts++
      const result = await handler(event, ...args)
      if (channel === 'analysis:workspaceOpen') actualOpens.push(result as WorkspaceOpenResult)
      return result
    })
  // The test substitutes only values for native file pickers and the window prompt.
  dialog.showSaveDialog = async () => ({ canceled: false, filePath: projectPath })
  dialog.showOpenDialog = async (
    ...args: [OpenDialogOptions] | [BrowserWindow, OpenDialogOptions]
  ) => {
    const options = args.at(-1) as OpenDialogOptions
    if (options.properties?.includes('multiSelections')) {
      assert.equal(step, 'write')
      assert.match(options.title ?? '', /Add Binaries/)
      pickerCalls++
      return { canceled: false, filePaths: [x86Path, armPath, machPath] }
    }
    if (options.title?.startsWith('Locate original')) {
      assert.equal(step, 'read')
      relocateCalls++
      return { canceled: false, filePaths: [relocatedPath] }
    }
    assert.equal(step, 'read')
    assert.ok(options.filters?.some((filter) => filter.extensions.includes('bstudio')))
    openCalls++
    return { canceled: false, filePaths: [projectPath] }
  }

  if (step === 'write') {
    for (const [source, destination] of [
      ['demo_x86_64.elf', x86Path],
      ['demo_aarch64.elf', armPath],
      ['demo_arm64_O0', machPath]
    ]) {
      await mkdir(dirname(destination), { recursive: true })
      await copyFile(join(root, 'tests/samples/generated', source), destination)
    }
    assert.equal((await readFile(x86Path)).readUInt16LE(18), 62, 'actual x86_64 ELF')
    assert.equal((await readFile(armPath)).readUInt16LE(18), 183, 'actual AArch64 ELF')
    assert.equal((await readFile(machPath)).readUInt32LE(0), 0xfeedfacf, 'actual ARM64 Mach-O')
    await copyFile(machPath, relocatedPath)
  }

  app.once('browser-window-created', (_event, window) => {
    window.webContents.on('console-message', (event) => {
      if (event.level === 'error') console.error('Workspace renderer:', event.message)
    })
    window.webContents.once('did-finish-load', async () => {
      const evaluate = async <T = unknown,>(source: string): Promise<T> => {
        try {
          return (await window.webContents.executeJavaScript(source)) as T
        } catch (error) {
          throw Error(`Workspace renderer evaluation failed: ${source}`, { cause: error })
        }
      }
      const until = (expression: string, description: string): Promise<void> =>
        waitFor(() => evaluate<boolean>(expression), description)
      const project = (): Promise<ProjectHandle | null> => evaluate('window.analysis.projectGet()')
      const sessions = (projectId: string): Promise<WorkspaceContext[]> =>
        evaluate(`window.analysis.workspaceSessions(${JSON.stringify(projectId)})`)
      const selectorClick = async (selector: string): Promise<void> => {
        const target = `document.querySelector(${JSON.stringify(selector)})`
        await until(`Boolean(${target} && !${target}.disabled)`, selector)
        await evaluate(`${target}.click()`)
      }
      const click = async (label: string, selector: string): Promise<void> => {
        const target = `[...document.querySelectorAll(${JSON.stringify(selector)})].find(e=>e.textContent.trim()===${JSON.stringify(label)} && !e.disabled)`
        await until(`Boolean(${target})`, label)
        await evaluate(`${target}.click()`)
      }
      const file = async (label: string): Promise<void> => {
        if (!(await evaluate('Boolean(document.querySelector(".project-bar details[open]"))')))
          await selectorClick('.project-bar details > summary')
        await click(label, '.project-menu button')
        if (await evaluate('Boolean(document.querySelector(".project-bar details[open]"))'))
          await selectorClick('.project-bar details > summary')
      }
      const tab = (id: string): string => `.tab-name[data-binary-id="${id}"]`
      const row = (id: string): string => `.binary-open[data-binary-id="${id}"]`
      const tabSwitch = async (id: string): Promise<void> => {
        await selectorClick(tab(id))
        await until(
          `Boolean(document.querySelector('${tab(id)}[aria-selected="true"]'))`,
          'active tab ' + id
        )
      }
      const menu = async (selector: string, label: string): Promise<void> => {
        await until(`Boolean(document.querySelector(${JSON.stringify(selector)}))`, selector)
        await evaluate(
          `document.querySelector(${JSON.stringify(selector)}).dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, button: 2, clientX: 120, clientY: 65 }))`
        )
        await click(label, '.workspace-menu:popover-open button')
      }
      const expectAssembly = async (selection: SelectedFunction): Promise<void> => {
        await until(
          `document.querySelector('.function-list .chosen .fn-meta span')?.textContent === ${JSON.stringify(selection.address)} && document.querySelector('.instruction-row .ins-code')?.textContent.trim() === ${JSON.stringify(selection.assembly)}`,
          'restored function and instruction ' + selection.name
        )
        assert.equal(await evaluate('document.querySelectorAll(".workbench-shell").length'), 1)
      }
      const chooseFunction = async (
        binaryId: string,
        symbol: string,
        bookmarkNote: string
      ): Promise<SelectedFunction> => {
        await until(
          `Boolean(document.querySelector('${tab(binaryId)}[aria-selected="true"]') && document.querySelector('${row(binaryId)}')?.closest('li').querySelector('.binary-status .live'))`,
          'active live workbench ' + binaryId
        )
        const match = `[...document.querySelectorAll('.function-list button')].find(b=>b.querySelector('.fn-name')?.textContent.endsWith(${JSON.stringify(symbol)}))`
        await until(
          `(() => { const found = ${match}; if (!found) return false; found.click(); return true })()`,
          'real Function row ' + symbol
        )
        await until(
          `document.querySelector('.function-list .chosen .fn-name')?.textContent.endsWith(${JSON.stringify(symbol)}) && !!document.querySelector('.instruction-row .ins-code')?.textContent.trim()`,
          'real instruction rows ' + symbol
        )
        const selected = await evaluate<{ address: string; name: string; assembly: string }>(
          `({
            address: document.querySelector('.function-list .chosen .fn-meta span').textContent,
            name: document.querySelector('.function-list .chosen .fn-name').textContent,
            assembly: document.querySelector('.instruction-row .ins-code').textContent.trim()
          })`
        )
        await click('Bookmark', '.navigation-actions button')
        await click('Bookmarks', '.side-tabs button')
        await evaluate(`void (window.prompt = () => ${JSON.stringify(bookmarkNote)})`)
        await click('Note', '.bookmark-list button')
        await until(
          `document.querySelector('.bookmark-list .bookmark-target small')?.textContent.trim() === ${JSON.stringify(bookmarkNote)}`,
          'visible bookmark note ' + bookmarkNote
        )
        await click('Functions', '.side-tabs button')
        return { binaryId, bookmarkNote, ...selected }
      }
      try {
        await until(
          'Boolean(window.analysis && document.querySelector(".welcome .primary:not(:disabled)"))',
          'initialized real renderer'
        )
        if (step === 'write') {
          await evaluate('void (window.prompt = () => "Real multi-binary workspace")')
          await file('New Project')
          await click('Close', '.project-panel header button')
          await selectorClick('.project-explorer [aria-label="Add Binaries"]')
          await waitFor(
            async () => (await project())?.document.binaries.length === 3,
            'batch metadata import'
          )
          const imported = (await project())!
          const projectId = imported.document.id
          const binaries = imported.document.binaries
          const x86 = binaries.find((item) => item.originalPath === x86Path)!
          const arm = binaries.find((item) => item.originalPath === armPath)!
          const mach = binaries.find((item) => item.originalPath === machPath)!
          assert.ok(x86 && arm && mach)
          assert.equal(x86.info.name, arm.info.name, 'same-name ELF fixtures')
          assert.notEqual(x86.id, arm.id, 'separate identities for the same display name')
          assert.equal(pickerCalls, 1)
          assert.equal(imported.document.schemaVersion, 2)
          assert.equal(imported.document.runs.length, 0)
          assert.deepEqual(nativePids(), [], 'batch import never starts an analysis engine')
          assert.equal(nativeStarts, 0)

          await menu(row(x86.id), 'Analyze')
          const first = await chooseFunction(x86.id, 'sum_values', 'x86 only bookmark note')
          const firstPid = nativePids()
          assert.equal(firstPid.length, 1)
          await menu(row(arm.id), 'Analyze')
          const second = await chooseFunction(arm.id, 'choose', 'AArch64 only bookmark note')
          assert.notEqual(second.assembly, first.assembly)
          assert.notEqual(second.address, first.address)
          const bothPids = nativePids()
          assert.equal(bothPids.length, 2, 'two real independent Rizin processes')
          const contexts = await sessions(projectId)
          assert.deepEqual(
            new Set(contexts.map((item) => item.binaryId)),
            new Set([x86.id, arm.id])
          )
          assert.equal(new Set(contexts.map((item) => item.sessionId)).size, 2)
          assert.ok(contexts.every((item) => item.engineId === 'rizin'))
          for (const opened of actualOpens) {
            const binary = binaries.find((item) => item.id === opened.context.binaryId)
            assert.equal(opened.context.binarySha256, binary?.sha256)
          }
          const switchStarted = performance.now()
          await tabSwitch(x86.id)
          await expectAssembly(first)
          const switchMs = performance.now() - switchStarted
          const rss = (pid: number): number =>
            Number(
              execFileSync('/bin/ps', ['-o', 'rss=', '-p', String(pid)], {
                encoding: 'utf8'
              }).trim()
            ) * 1024
          const guiMetrics = {
            mainRssBytes: rss(process.pid),
            rendererRssBytes: rss(window.webContents.getOSProcessId()),
            analysisTreeRssBytes: bothPids.reduce((total, pid) => total + rss(pid), 0),
            workerRssBytes: null,
            tabSwitchAndVisibleAssemblyMs: switchMs,
            liveBinaries: 2,
            processCount: bothPids.length,
            methodology:
              'One warm actual Electron tab switch and observed assembly; ps RSS in bytes. SQLite Worker shares the Main process RSS.'
          }
          console.log(JSON.stringify({ workspaceGuiMetrics: guiMetrics }))
          if (process.env.BSTUDIO_WORKSPACE_METRICS)
            await writeFile(
              process.env.BSTUDIO_WORKSPACE_METRICS,
              JSON.stringify(guiMetrics, null, 2)
            )
          await click('Engines', '.toolbar button')
          await until(
            "[...document.querySelectorAll('.engine-settings article')].some(article => article.querySelector('strong')?.textContent.startsWith('angr') && article.textContent.includes('Available') && !article.textContent.includes('Not Installed'))",
            'actual angr environment'
          )
          await evaluate(`(() => {
            const article = [...document.querySelectorAll('.engine-settings article')].find(row => row.querySelector('strong')?.textContent.startsWith('angr'))
            const checkbox = article.querySelector('header input[type=checkbox]')
            if (!checkbox.checked) checkbox.click()
          })()`)
          await click('Save & Test Connection', '.engine-settings footer button')
          await until(
            "document.querySelector('.engine-settings')?.textContent.includes('Settings saved.') && !document.querySelector('.engine-settings footer button')?.disabled",
            'saved real engine settings'
          )
          await click('Close', '.engine-settings header button')
          await click(
            'Compare Engines',
            '.workspace-actions button, .toolbar button, .workbench-shell button'
          )
          await until(
            'document.querySelectorAll(".compare-toolbar input[type=checkbox]:not(:disabled)").length === 4',
            'four real available engines'
          )
          await evaluate(`(async () => {
            for (const checkbox of document.querySelectorAll('.compare-toolbar input[type=checkbox]')) {
              if (!checkbox.checked) checkbox.click()
              await new Promise(done => requestAnimationFrame(done))
            }
          })()`)
          await click('Analyze selected', '.compare-toolbar button')
          await until(
            `document.querySelectorAll('.comparison-overview .row:not(.head)').length === 4 && [...document.querySelectorAll('.comparison-overview .row:not(.head) > span:first-child small')].every(node => node.textContent.startsWith('ready'))`,
            'four-engine Compare in the first binary context'
          )
          const comparePids = nativePids()
          assert.ok(comparePids.length >= 4, 'actual four-engine processes')
          await click('Functions', '.compare-actions button')
          await until(
            `Boolean([...document.querySelectorAll('.function-comparison .row')].find(row => row.querySelectorAll('.candidate strong').length === 4 && row.textContent.includes('sum_values')))`,
            'equal-offset real function across four engines'
          )
          await evaluate(
            `[...document.querySelectorAll('.function-comparison .row')].find(row => row.querySelectorAll('.candidate strong').length === 4 && row.textContent.includes('sum_values')).click()`
          )
          await until(
            '[...document.querySelectorAll(".aligned-row")].some(row => row.querySelectorAll(".instructions button").length === 4)',
            'real four-engine comparison assembly'
          )
          await click('Return to Workbench', '.compare-toolbar button')
          await expectAssembly(first)

          await menu(tab(x86.id), 'Pin Tab')
          await until(
            `document.querySelector('${tab(x86.id)}').textContent.includes('Pinned')`,
            'pinned tab indicator'
          )
          await selectorClick(row(mach.id))
          await until(
            `Boolean(document.querySelector('${tab(mach.id)}[aria-selected="true"]'))`,
            'metadata-only third tab'
          )
          assert.deepEqual(
            nativePids().sort(),
            bothPids.sort(),
            'opening metadata-only tab leaves engines unchanged'
          )
          await menu(tab(arm.id), 'Close Other Tabs')
          await until(
            `!document.querySelector('${tab(mach.id)}')`,
            'closed only unpinned other tab'
          )
          assert.ok(await evaluate(`Boolean(document.querySelector('${tab(x86.id)}'))`))
          await expectAssembly(second)
          await selectorClick('[aria-label="Reopen Closed Tab"]')
          await until(
            `Boolean(document.querySelector('${tab(mach.id)}[aria-selected="true"]'))`,
            'reopened closed third tab'
          )
          await tabSwitch(arm.id)
          await expectAssembly(second)
          const layout = await evaluate<{
            sidebarRight: number
            workbenchLeft: number
            tabsBottom: number
            workbenchTop: number
          }>(`({
            sidebarRight: document.querySelector('.project-explorer').getBoundingClientRect().right,
            workbenchLeft: document.querySelector('.workbench-shell').getBoundingClientRect().left,
            tabsBottom: document.querySelector('.binary-tabs').getBoundingClientRect().bottom,
            workbenchTop: document.querySelector('.workbench-shell').getBoundingClientRect().top
          })`)
          assert.ok(
            layout.workbenchLeft >= layout.sidebarRight - 1,
            'Explorer remains beside the Workbench'
          )
          assert.ok(layout.workbenchTop >= layout.tabsBottom - 1, 'tabs remain above the Workbench')
          const screenshot = process.env.BSTUDIO_WORKSPACE_CHECK_SCREENSHOT
          if (screenshot) {
            await evaluate(
              `document.querySelector('${row(arm.id)}').closest('li').querySelector('.run-group').open = true`
            )
            await evaluate(
              "Array.from(document.querySelectorAll('.project-explorer .section > summary')).find(el => el.textContent.includes('Bookmarks')).parentElement.open = true"
            )
            await writeFile(screenshot, (await window.webContents.capturePage()).toPNG())
          }

          await file('Save Project')
          await waitFor(async () => {
            const saved = await project()
            return saved?.path === projectPath && saved.state === 'Ready'
          }, 'saved workspace database')
          const saved = (await project())!
          assert.equal(saved.document.tabs?.activeBinaryId, arm.id)
          assert.equal(
            saved.document.tabs?.tabs.find((item) => item.binaryId === x86.id)?.pinned,
            true
          )
          assert.equal(
            saved.document.runs.length,
            5,
            'two workspace binaries plus three other Compare engines'
          )
          assert.ok(
            saved.document.comparisons.some(
              (row) =>
                row &&
                typeof row === 'object' &&
                !Array.isArray(row) &&
                row.sourceBinaryId === x86.id &&
                row.binarySha256 === x86.sha256
            )
          )
          for (const selection of [first, second]) {
            assert.ok(
              saved.document.runs.some(
                (run) =>
                  run.binaryId === selection.binaryId &&
                  run.functions.some((fn) => fn.address === selection.address)
              )
            )
            assert.ok(
              saved.document.annotations.some(
                (record) =>
                  record.binaryId === selection.binaryId &&
                  record.kind === 'bookmark' &&
                  record.address === selection.address &&
                  record.content === selection.bookmarkNote
              )
            )
          }
          assert.equal(nativeStarts, 2, 'tab operations never start additional engines')
          const expected: ExpectedWorkspace = {
            writerPid: process.pid,
            projectId,
            selections: [first, second],
            pinned: x86.id,
            active: arm.id,
            third: mach.id
          }
          await writeFile(expectedPath, JSON.stringify(expected))
          await menu(tab(arm.id), 'Close All Tabs')
          await until('!document.querySelector("[role=tablist] [role=tab]")', 'all tabs closed')
          await waitFor(
            async () => (await sessions(projectId)).length === 0 && nativePids().length === 0,
            'owned engines released'
          )
          assert.ok(
            comparePids.every((pid) => !alive(pid)),
            'all four Compare engine PIDs reaped'
          )
          assert.ok(
            bothPids.every((pid) => !alive(pid)),
            'both real engine PIDs reaped'
          )
          await file('Close Project')
          if (await evaluate('Boolean(document.querySelector(".project-confirm"))'))
            await click('Discard', '.project-confirm button')
          await waitFor(async () => (await project()) === null, 'project closed')
          // Change exactly one real binary only after closing all native readers.
          await appendFile(machPath, Buffer.from('post-save byte change'))
          console.log(
            JSON.stringify({
              phase: step,
              imported: 3,
              liveAnalyses: 2,
              reapedNativePids: bothPids.length
            })
          )
        } else {
          const expected = JSON.parse(await readFile(expectedPath, 'utf8')) as ExpectedWorkspace
          assert.notEqual(process.pid, expected.writerPid)
          assert.deepEqual(nativePids(), [])
          await file('Open Project')
          await waitFor(
            async () => (await project())?.document.id === expected.projectId,
            'saved project opened via native picker'
          )
          assert.equal(openCalls, 1)
          await expectAssembly(expected.selections[1])
          await until(
            `document.querySelector('${tab(expected.pinned)}')?.textContent.includes('Pinned')`,
            'restored pinned tab'
          )
          await tabSwitch(expected.selections[0].binaryId)
          await expectAssembly(expected.selections[0])
          await click('Compare Engines', '.workbench-shell button')
          await until(
            'document.querySelector(".compare-toolbar")?.textContent.includes("Saved Snapshot")',
            'per-binary cached Compare identity restored'
          )
          await click('Disassembly', '.compare-actions button')
          await until(
            '[...document.querySelectorAll(".aligned-row")].some(row => row.querySelectorAll(".instructions button").length === 4)',
            'four cached Compare assembly panels restored'
          )
          await click('Return to Workbench', '.compare-toolbar button')
          const historical = (await project())!.document.runs.find(
            (run) =>
              run.binaryId === expected.selections[0].binaryId &&
              run.provenance.engineId === 'radare2'
          )!
          assert.ok(historical)
          await evaluate(
            `(() => { const li = document.querySelector('${row(expected.selections[0].binaryId)}').closest('li'); const details = li.querySelector('details'); details.open = true; const button = [...details.querySelectorAll('button')].find(row => row.textContent.trim().startsWith('radare2 ')); if (!button) throw Error('No real radare2 saved run'); button.click() })()`
          )
          await until(
            `document.querySelector('[aria-label="Analysis Engine"]')?.value === 'radare2'`,
            'explicit historical engine identity'
          )
          await tabSwitch(expected.active)
          await expectAssembly(expected.selections[1])
          const restored = (await project())!
          for (const selection of expected.selections) {
            const bookmark = restored.document.annotations.find(
              (record) => record.kind === 'bookmark' && record.binaryId === selection.binaryId
            )
            assert.equal(bookmark?.address, selection.address)
            assert.equal(bookmark?.content, selection.bookmarkNote)
          }
          await evaluate(
            "Array.from(document.querySelectorAll('.project-explorer .section > summary')).find(el => el.textContent.includes('Bookmarks')).parentElement.open = true"
          )
          await click(expected.selections[0].bookmarkNote, '.project-explorer button.text-action')
          await expectAssembly(expected.selections[0])
          await evaluate(
            `window.analysis.projectCheckBinary(${JSON.stringify(expected.projectId)}, ${JSON.stringify(expected.third)})`
          )
          await selectorClick(row(expected.third))
          await until(
            `document.querySelector('${row(expected.third)}')?.closest('li').innerText.includes('Changed')`,
            'changed status scoped to third file'
          )
          await menu(row(expected.third), 'Relocate…')
          await waitFor(async () => {
            const handle = await project()
            return (
              handle?.binaryStates?.[expected.third]?.resolvedPath === relocatedPath &&
              handle.binaryStates[expected.third].status === 'verified'
            )
          }, 'verified relocation for the original identity')
          assert.equal(relocateCalls, 1)
          const checked = (await project())!
          for (const selection of expected.selections)
            assert.notEqual(checked.binaryStates?.[selection.binaryId]?.resolvedPath, relocatedPath)
          assert.deepEqual(await sessions(expected.projectId), [])
          assert.equal(
            nativeStarts,
            0,
            'offline reopen, cached views and relocation never start an engine'
          )
          assert.deepEqual(nativePids(), [])
          console.log(
            JSON.stringify({
              phase: step,
              restoredCachedAnalyses: 2,
              restoredNotes: 2,
              offlineNativeStarts: nativeStarts,
              verifiedRelocations: 1
            })
          )
        }
        clearTimeout(deadline)
        for (const view of BrowserWindow.getAllWindows()) view.destroy()
        app.exit(0)
      } catch (error) {
        console.error(error)
        console.error(
          'Workspace UI:',
          await evaluate('document.body.innerText.slice(0,5000)').catch(String)
        )
        clearTimeout(deadline)
        app.exit(1)
      }
    })
  })
  await import(pathToFileURL(join(root, 'out/main/index.js')).href)
}
