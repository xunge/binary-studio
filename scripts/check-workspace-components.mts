import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { app, BrowserWindow } from 'electron'
import { build } from 'vite'
import vue from '@vitejs/plugin-vue'

const root = resolve(import.meta.dirname, '..')
async function main(): Promise<void> {
  const directory = mkdtempSync(join(tmpdir(), 'bstudio-workspace-components-'))
  let window: BrowserWindow | undefined
  let exitCode = 0
  app.on('window-all-closed', () => {})
  app.once('quit', () => rmSync(directory, { recursive: true, force: true, maxRetries: 3 }))
  const deadline = setTimeout(() => {
    console.error('Workspace component check timed out')
    app.exit(1)
  }, 30_000)
  try {
    const profile = join(directory, 'profile')
    mkdirSync(profile)
    app.setPath('userData', profile)
    const components = join(root, 'src/renderer/src/components')
    await writeFile(
      join(directory, 'index.html'),
      `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'">
</head><body><div id="app"></div><script type="module" src="/entry.ts"></script></body></html>`
    )
    await writeFile(
      join(directory, 'entry.ts'),
      `
import { createApp, h, reactive } from 'vue'
import ProjectExplorer from ${JSON.stringify(join(components, 'ProjectExplorer.vue'))}
import BinaryTabs from ${JSON.stringify(join(components, 'BinaryTabs.vue'))}
import ${JSON.stringify(join(root, 'src/renderer/src/assets/base.css'))}
const name = 'shared-name'
const binaries = [
  { id: 'binary-1', originalPath: '/one/' + name, info: { name, format: 'ELF', arch: 'x86' } },
  { id: 'binary-2', originalPath: '/two/' + name, info: { name, format: 'ELF', arch: 'arm64' } },
  { id: 'binary-3', displayName: 'Third', originalPath: '/three/' + name, info: { name, format: 'Mach-O', arch: 'arm64' } }
]
const state = reactive({
  liveBinaryIds: [],
  liveEngineIds: {},
  dependencies: [],
  activeBinaryId: 'binary-1',
  project: {
    readOnly: false,
    binaryStates: { 'binary-1': { status: 'verified' }, 'binary-2': { status: 'missing' }, 'binary-3': { status: 'changed' } },
    document: {
      id: 'project-1', name: 'A test project', workspace: {}, binaries,
      runs: [
        { id: 'run-1', binaryId: 'binary-1', createdAt: '2026-12-10T00:00:00Z', functions: [], cache: [], provenance: { engineId: 'rizin', engineVersion: '1.0' } },
        { id: 'run-2', binaryId: 'binary-2', createdAt: '2026-12-10T00:00:00Z', functions: [], cache: [], provenance: { engineId: 'ghidra', engineVersion: '2.0' } }
      ],
      annotations: [{ id: 'bookmark-2', binaryId: 'binary-2', runId: 'run-2', kind: 'bookmark', address: '0x1000', addressSpace: 'ram', content: 'Saved target' }],
      comparisons: [{ job: { id: 'cmp-2', path: '/two/' + name, tasks: [{ engineId: 'ghidra' }] } }],
      notes: [{ id: 'note-2', content: '<img id="injected" src="bad">' }]
    }
  },
  tabs: [{ binaryId: 'binary-1', pinned: true }, { binaryId: 'binary-2', pinned: false }]
})
const events = []
const record = name => (...args) => events.push([name, ...args])
createApp({
  render: () => [
    h(ProjectExplorer, {
      project: state.project, activeBinaryId: state.activeBinaryId, liveBinaryIds: state.liveBinaryIds,
      dependencies: state.dependencies, liveEngineIds: state.liveEngineIds,
      onOpen: record('open'), onAnalyze: record('analyze'), onSnapshot: record('snapshot'),
      onRename: record('rename'), onRelocate: record('relocate'), onBookmarkNavigate: record('bookmark')
    }),
    h(BinaryTabs, {
      tabs: state.tabs, binaries, activeBinaryId: state.activeBinaryId, liveBinaryIds: state.liveBinaryIds,
      reopenAvailable: true,
      onActivate: id => { state.activeBinaryId = id; record('activate')(id) },
      onClose: record('close'), onPin: record('pin'), onCloseOthers: record('closeOthers'),
      onCloseAll: record('closeAll'), onReopen: record('reopen')
    })
  ]
}).mount('#app')
window.fixture = { events, state }
`
    )
    await build({
      root: directory,
      configFile: false,
      logLevel: 'error',
      base: './',
      plugins: [vue()],
      resolve: { alias: { vue: join(root, 'node_modules/vue/dist/vue.runtime.esm-bundler.js') } },
      build: { outDir: join(directory, 'dist'), minify: false }
    })

    await app.whenReady()
    window = new BrowserWindow({
      show: false,
      webPreferences: {
        nodeIntegration: false,
        contextIsolation: true,
        sandbox: true,
        partition: 'workspace-component-fixture'
      }
    })
    const errors: string[] = []
    window.webContents.on('console-message', (event) => {
      if (event.level === 'error') errors.push(event.message)
    })
    await window.loadFile(join(directory, 'dist/index.html'))
    const serialized: string = await window.webContents.executeJavaScript(`
    (async () => {
      const { events, state } = window.fixture
      const tick = () => new Promise(resolve => setTimeout(resolve, 0))
      const press = (element, key) => element.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }))
      const option = name => Array.from(document.querySelectorAll(':popover-open button')).find(button => button.textContent.trim() === name)
      const explorer = document.querySelector('[aria-label="Project Explorer"]')
      const text = explorer.innerText
      const initialDependencies = explorer.innerText.includes('Dependencies')
      const sections = Array.from(explorer.querySelectorAll('summary'))
      sections.find(el => el.textContent.includes('Notes')).click()
      const note = explorer.textContent.includes('<img id="injected"') && !document.getElementById('injected')
      const rows = explorer.querySelectorAll('button[data-binary-id]')
      rows[1].click()
      rows[1].dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, clientX: 40, clientY: 40 }))
      await tick()
      const missingAnalyze = option('Analyze')?.disabled ?? !option('Analyze')
      option('Open Saved Snapshot').click()
      sections.find(el => el.textContent.includes('Bookmarks')).click()
      Array.from(explorer.querySelectorAll('button')).find(button => button.textContent.includes('Saved target')).click()
      rows[0].focus()
      press(rows[0], 'ContextMenu')
      await tick()
      option('Resume Live').click()
      press(rows[2], 'ContextMenu')
      await tick()
      option('Rename Display Name…').click()
      await tick()
      const rename = explorer.querySelector('[aria-label="Binary display name"]')
      rename.value = '  Dev label  '
      rename.dispatchEvent(new Event('input', { bubbles: true }))
      rename.closest('form').requestSubmit()
      await tick()
      const tabs = document.querySelectorAll('[role="tab"]')
      const pinned = tabs[0].closest('[data-tab-binary-id]').textContent.includes('Pinned')
      press(tabs[0], 'ArrowRight')
      await tick()
      const selected = tabs[1].getAttribute('aria-selected')
      press(tabs[1], 'Delete')
      press(tabs[0], 'ContextMenu')
      await tick()
      option('Unpin Tab').click()
      press(tabs[1], 'ContextMenu')
      await tick()
      const closeOthersDisabled = option('Close Other Tabs')?.disabled
      option('Close All Tabs').click()
      document.querySelector('[aria-label="Reopen Closed Tab"]').click()
      state.liveBinaryIds.push('binary-1')
      state.liveEngineIds['binary-1'] = 'angr'
      state.dependencies.push({ binaryId: 'binary-2', libraries: ['libsample.so'] })
      await tick()
      Array.from(explorer.querySelectorAll('summary')).find(el => el.textContent.includes('Dependencies')).click()
      return JSON.stringify({ text, note, missingAnalyze, pinned, selected, closeOthersDisabled,
        initialDependencies, live: rows[0].closest('li').innerText, dependencies: explorer.innerText, events })
    })()
  `)
    const result = JSON.parse(serialized)
    for (const label of [
      'A test project',
      'Rizin',
      'Ghidra',
      'Cached',
      'Missing',
      'Changed',
      'arm64'
    ])
      assert.ok(result.text.includes(label), label)
    assert.equal(result.note, true)
    assert.equal(result.missingAnalyze, true)
    assert.equal(result.pinned, true)
    assert.equal(result.selected, 'true')
    assert.equal(result.closeOthersDisabled, true)
    assert.ok(result.live.includes('Live'))
    assert.ok(result.live.includes('angr'))
    assert.ok(!result.live.includes('Rizin'))
    assert.equal(result.initialDependencies, false)
    assert.ok(result.dependencies.includes('libsample.so'))
    assert.deepEqual(
      result.events.map((event: unknown[]) => event.slice(0, 4)),
      [
        ['open', 'binary-2'],
        ['snapshot', 'binary-2', 'run-2'],
        ['bookmark', 'binary-2', '0x1000', 'run-2'],
        ['analyze', 'binary-1'],
        ['rename', 'binary-3', 'Dev label'],
        ['activate', 'binary-2'],
        ['close', 'binary-2'],
        ['pin', 'binary-1', false],
        ['closeAll'],
        ['reopen']
      ]
    )
    assert.equal(result.events[2][4].addressSpace, 'ram')
    assert.deepEqual(errors, [])
    console.log(
      'Actual Electron Explorer/tabs rendering, binary-scoped actions and keyboard controls passed'
    )
  } catch (error) {
    console.error(error)
    exitCode = 1
  } finally {
    clearTimeout(deadline)
    window?.destroy()
    app.exit(exitCode)
  }
}

void main()
