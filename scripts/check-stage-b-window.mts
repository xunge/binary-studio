import { app, BrowserWindow, dialog, ipcMain } from 'electron'
import { checkIRWorkspace } from './check-ir-window.mts'
import { checkSearchWorkspace } from './check-search-window.mts'
import assert from 'node:assert/strict'
import { appendFileSync, copyFileSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
const profile = mkdtempSync(join(tmpdir(), 'binary-studio-stage-b-gui-'))
app.setPath('userData', profile)
const fixture = resolve('tests/samples/generated/demo_x86_64.elf')
const source = join(profile, 'linear-search-overlay.elf')
copyFileSync(fixture, source)
const overlayOffset = `0x${statSync(source).size.toString(16)}`
appendFileSync(source, Buffer.from('BS_UNMAPPED_OVERLAY'))
dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [source] })
const irExportPath = join(profile, 'full-ir.json')
let saveDialogCalls = 0
dialog.showSaveDialog = async () => {
  saveDialogCalls++
  return { canceled: false, filePath: irExportPath }
}
const calls = new Map<string, number>()
let session = ''
const original = ipcMain.handle.bind(ipcMain)
ipcMain.handle = (channel, listener): void =>
  original(channel, async (event, ...args) => {
    calls.set(channel, (calls.get(channel) || 0) + 1)
    const result: unknown = await listener(event, ...args)
    if (
      channel === 'analysis:openBinary' &&
      result &&
      typeof result === 'object' &&
      'sessionId' in result
    )
      session = String(result.sessionId)
    return result
  })
const deadline = setTimeout(() => {
  console.error('Stage B GUI deadline exceeded')
  app.exit(1)
}, 180000)
app.on('quit', () => {
  clearTimeout(deadline)
  rmSync(profile, { recursive: true, force: true })
})
app.once('browser-window-created', (_, window) => {
  const evaluate = (code: string): Promise<unknown> => window.webContents.executeJavaScript(code)
  async function until(code: string): Promise<void> {
    console.log('GUI waiting:', code)
    for (let i = 0; i < 4000; i++) {
      if (await evaluate(code)) return
      await new Promise((resolve) => setTimeout(resolve, 25))
    }
    throw new Error('GUI condition timed out: ' + code)
  }
  const view = (id: string): void => window.webContents.send('app:command', `view:${id}`)
  function setInput(selector: string, value: string): Promise<unknown> {
    return evaluate(
      `{const input=document.querySelector(${JSON.stringify(selector)});input.value=${JSON.stringify(value)};input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));}`
    )
  }
  window.webContents.once('did-finish-load', async () => {
    try {
      await until(
        "document.querySelector('.primary') && !document.querySelector('.primary').disabled"
      )
      await evaluate("document.querySelector('.primary').click()")
      await until("document.querySelectorAll('.instruction-row').length > 0")
      assert.equal(
        await evaluate(
          "document.querySelector('.disassembly-mode button[aria-pressed=true]').textContent.trim()"
        ),
        'Function Mode'
      )
      view('linear')
      await until("document.querySelectorAll('.linear-view .row').length > 0")
      assert.ok((calls.get('analysis:getLinearPage') || 0) > 0)
      await evaluate(
        "[...document.querySelectorAll('.linear-view .toolbar button')].find(b=>b.textContent.trim()==='Next').click()"
      )
      await until("!document.querySelector('.linear-view [role=status]')")
      // An unowned virtual address must clear stale function C and open linear data.
      await evaluate("{window.prompt=()=> '0xfffffffffffffff0';void 0}")
      window.webContents.send('app:command', 'goto')
      await until(
        "document.querySelector('.linear-view input')?.value === '0xfffffffffffffff0' && document.querySelector('.linear-view')?.textContent.includes('unmapped')"
      )
      const decompiles = calls.get('analysis:decompileFunction') || 0
      view('decompiler')
      await until("document.querySelector('.decompiler-view')")
      assert.equal(calls.get('analysis:decompileFunction') || 0, decompiles)
      view('search')
      await until('document.querySelector(\'[aria-label="Search text"]\')')
      await setInput('[aria-label="Search text"]', 'entry')
      await evaluate("document.querySelector('.search-controls').requestSubmit()")
      await until(
        "document.querySelectorAll('.search-result').length > 0 && document.querySelector('.search-view .status')?.textContent.includes('completed')"
      )
      await evaluate("document.querySelector('.search-result').click()")
      // Byte results are file offsets, including numeric values that resemble a VA.
      view('search')
      await setInput('[aria-label="Search category"]', 'bytes')
      await setInput(
        '[aria-label="Search text"]',
        '42 53 5f 55 4e 4d 41 50 50 45 44 5f 4f 56 45 52 4c 41 59'
      )
      await evaluate("document.querySelector('.search-controls').requestSubmit()")
      await until(
        "document.querySelector('.search-view .status')?.textContent.includes('completed') && document.querySelector('.search-result small')?.textContent === 'offset'"
      )
      await evaluate("document.querySelector('.search-result').click()")
      await until(
        "document.querySelector('.hex-view select')?.value === 'offset' && document.querySelectorAll('.hex-byte').length > 0 || document.querySelector('.hex-view select')?.value === 'offset' && document.querySelector('.hex-head')?.textContent.includes('FILE OFFSET')"
      )
      assert.equal(
        await evaluate('document.querySelector(\'[aria-label="Hex address"]\').value'),
        overlayOffset
      )
      assert.ok((calls.get('analysis:getHexData') || 0) > 0)
      view('tasks')
      await until("document.querySelector('.background-tasks article')")
      assert.ok((calls.get('analysis:getBackgroundTasks') || 0) > 0)
      await checkSearchWorkspace({
        evaluate,
        until,
        sessionId: session,
        functionName: 'entry',
        fileOffsetPattern: '42 53 5f 55 4e 4d 41 50 50 45 44 5f 4f 56 45 52 4c 41 59'
      })
      await checkIRWorkspace({
        evaluate,
        until,
        contents: window.webContents,
        exportPath: () => irExportPath,
        saveDialogCalls: () => saveDialogCalls
      })
      // Retried trusted tasks must retain the ordinary source-identity guard.
      const failedTask = await evaluate(`(async()=>{
        const id=${JSON.stringify(session)};
        const functions=await window.analysis.getFunctions(id);
        try { await window.analysis.getIRPage(id, functions[0].address, 'esil', undefined, 2) } catch { /* Ghidra does not provide ESIL. */ }
        const tasks=await window.analysis.getBackgroundTasks(id);
        return tasks.findLast(task=>task.kind==='IR Query'&&task.state==='failed')?.id
      })()`)
      assert.equal(typeof failedTask, 'string')
      appendFileSync(source, Buffer.from('SOURCE_CHANGED_AFTER_ANALYSIS'))
      await assert.rejects(
        evaluate(
          `window.analysis.retryBackgroundTask(${JSON.stringify(session)},${JSON.stringify(failedTask)})`
        ),
        /changed|modified/i
      )
      console.log('Task retry: changed source identity rejected through real Main/preload IPC')
      console.log(
        JSON.stringify({
          stageBGui: 'passed',
          views: ['default-function', 'linear', 'unmapped', 'search', 'offset-hex', 'tasks'],
          realIpcCalls: Object.fromEntries(calls)
        })
      )
      window.webContents.send('app:command', 'close')
      await until("Boolean(document.querySelector('.primary'))")
      assert.ok(session)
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
