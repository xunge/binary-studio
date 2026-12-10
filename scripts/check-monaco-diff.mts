import { app, BrowserWindow } from 'electron'
import { build } from 'vite'
import vue from '@vitejs/plugin-vue'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { resolve, join } from 'node:path'
import assert from 'node:assert/strict'

// Exercise the actual Vue component and actual Monaco workers, without engine fixtures.
const root = resolve(import.meta.dirname, '..')
interface DiffRegressionResult {
  errors: string[]
  workerReplies: number
  models: Array<{ lines: number; text: string }>
  expected: { original: string; modified: string }
  remainingModels: number
}
async function main(): Promise<void> {
  const directory = await mkdtemp(join(tmpdir(), 'bstudio-monaco-diff-'))
  let window: BrowserWindow | undefined
  let exitCode = 0
  try {
    await writeFile(
      join(directory, 'index.html'),
      "<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; worker-src 'self' blob:; font-src 'self' data:\"></head><body><div id=\"app\"></div><script type=\"module\" src=\"/entry.ts\"></script></body></html>"
    )
    await writeFile(
      join(directory, 'entry.ts'),
      `
import { createApp, h, nextTick, reactive } from 'vue'
import * as monaco from ${JSON.stringify(join(root, 'node_modules/monaco-editor/esm/vs/editor/editor.api.js'))}
import MonacoDiffEditor from ${JSON.stringify(join(root, 'src/renderer/src/components/MonacoDiffEditor.vue'))}
const errors = []
let workerReplies = 0
const NativeWorker = window.Worker
window.Worker = class extends NativeWorker {
  constructor(...args) {
    super(...args)
    const released = new WeakSet()
    this.addEventListener('message', event => {
      if (released.has(event)) return
      event.stopImmediatePropagation()
      workerReplies++
      const delivery = new MessageEvent('message', { data: event.data })
      released.add(delivery)
      setTimeout(() => this.dispatchEvent(delivery), 120)
    })
  }
}
addEventListener('error', event => errors.push(event.error?.stack ?? event.message))
addEventListener('unhandledrejection', event => errors.push(event.reason?.stack ?? String(event.reason)))
const text = (length, variant) => Array.from({ length }, (_, i) => 'int line_' + i + ' = ' + ((i % 7 === 0) ? variant : i) + ';').join('\\n')
const state = reactive({ original: text(80, 1), modified: text(60, 2) })
const mounted = createApp({ render: () => h(MonacoDiffEditor, { ...state }) })
mounted.mount('#app')
document.getElementById('app').style = 'width:1100px;height:650px'
const delay = ms => new Promise(resolve => setTimeout(resolve, ms))
window.runDiffRegression = async () => {
  await delay(250)
  const updates = [[50,40], [31,21], [70,29], [21,45], [95,19], [20,80], [80,20], [29,21]]
  for (let round = 0; round < 10; round++) for (const [a,b] of updates) {
    state.original = text(a, round + 3)
    state.modified = text(b, round + 11)
    await nextTick()
    await delay(round % 3 === 0 ? 1 : 25)
  }
  await delay(500)
  const models = monaco.editor.getModels().map(model => ({ lines: model.getLineCount(), text: model.getValue() }))
  const expected = { original: state.original, modified: state.modified }
  // Also unmount with an actual worker diff outstanding.
  state.original = text(33, 21)
  state.modified = text(11, 22)
  await nextTick()
  mounted.unmount()
  await delay(350)
  return { errors, workerReplies, models, expected, remainingModels: monaco.editor.getModels().length }
}
`
    )
    await build({
      root: directory,
      configFile: false,
      logLevel: 'error',
      base: './',
      plugins: [vue()],
      resolve: { alias: { vue: join(root, 'node_modules/vue/dist/vue.runtime.esm-bundler.js') } },
      build: { outDir: join(directory, 'dist'), emptyOutDir: true, minify: false }
    })
    await app.whenReady()
    window = new BrowserWindow({
      show: false,
      width: 1200,
      height: 800,
      webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false }
    })
    window.webContents.on('console-message', (event) => {
      if (event.level === 'error') console.error(event.message)
    })
    await window.loadFile(join(directory, 'dist/index.html'))
    const result = (await window.webContents.executeJavaScript(
      'window.runDiffRegression()'
    )) as DiffRegressionResult
    console.log(
      JSON.stringify(
        {
          errors: result.errors,
          workerReplies: result.workerReplies,
          models: result.models.map((model) => ({ lines: model.lines })),
          remainingModels: result.remainingModels
        },
        null,
        2
      )
    )
    assert.ok(result.workerReplies > 0, 'Exercise actual Monaco worker messages')
    assert.deepEqual(
      result.errors,
      [],
      'Actual Monaco diff must not throw during model-pair updates'
    )
    assert.equal(result.models.length, 2)
    assert.ok(result.models.some((model) => model.text === result.expected.original))
    assert.ok(result.models.some((model) => model.text === result.expected.modified))
    assert.equal(result.remainingModels, 0, 'Unmount must release both text models')
    console.log('Actual Vue/Monaco rapid paired updates and model cleanup passed')
  } catch (error) {
    console.error(error)
    exitCode = 1
  } finally {
    await rm(directory, { recursive: true, force: true })
    app.exit(exitCode)
  }
}
void main()
