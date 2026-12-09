import { app, dialog, BrowserWindow, ipcMain } from 'electron'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { resolve, join } from 'node:path'
import { tmpdir } from 'node:os'
import assert from 'node:assert/strict'
import { checkComparisonWorkspace } from './check-comparison-window.mts'
import { checkAngrWorkspace } from './check-angr-window.mts'

// Observe real Main handlers; do not substitute engine responses.
const openedSessions: { sessionId: string; path: string; engine: string }[] = []
const analyzedSessions: string[] = []
let failGetFunctionsOnceForSession: string | undefined
let injectedSwitchFailures = 0
const originalHandle = ipcMain.handle.bind(ipcMain)
ipcMain.handle = (channel, listener): void =>
  originalHandle(channel, async (event, ...args) => {
    // Inject one transport failure into a real target query; all successful responses remain native.
    if (channel === 'analysis:getFunctions' && args[0] === failGetFunctionsOnceForSession) {
      failGetFunctionsOnceForSession = undefined
      injectedSwitchFailures++
      throw new Error('E2E injected target function query failure')
    }
    const result: unknown = await listener(event, ...args)
    if (
      channel === 'analysis:openBinary' &&
      result &&
      typeof result === 'object' &&
      'sessionId' in result &&
      typeof result.sessionId === 'string' &&
      'info' in result &&
      result.info &&
      typeof result.info === 'object' &&
      'path' in result.info &&
      typeof result.info.path === 'string'
    )
      openedSessions.push({
        sessionId: result.sessionId,
        path: result.info.path,
        engine: String(args[1] ?? 'rizin')
      })
    if (channel === 'analysis:analyzeBinary') analyzedSessions.push(String(args[0]))
    return result
  })
function enginePids(): number[] {
  const rows = execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,args='], { encoding: 'utf8' })
    .split('\n')
    .flatMap((line) => {
      const match = line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/)
      return match ? [{ pid: Number(match[1]), parent: Number(match[2]), command: match[3]! }] : []
    })
  const descendants = new Set([process.pid])
  let changed = true
  while (changed) {
    changed = false
    for (const row of rows)
      if (descendants.has(row.parent) && !descendants.has(row.pid)) {
        descendants.add(row.pid)
        changed = true
      }
  }
  return rows
    .filter(
      (row) =>
        descendants.has(row.pid) &&
        /(?:\/(?:rizin|radare2|java|decompile)(?:\s|$)|engines\/angr\/worker\.py(?:\s|$))/.test(
          row.command
        )
    )
    .map((row) => row.pid)
}
const observedEnginePids = new Set<number>()
const pidObserver = setInterval(() => {
  for (const pid of enginePids()) observedEnginePids.add(pid)
}, 100)
app.on('quit', () => clearInterval(pidObserver))

const profile = mkdtempSync(join(tmpdir(), 'binary-studio-test-'))
app.setPath('userData', profile)
app.on('quit', () => rmSync(profile, { recursive: true, force: true }))
const comparisonExportPath = join(profile, 'real-engine-comparison.jsonl')
let saveDestination = comparisonExportPath
let pickerPath = resolve('tests/samples/generated/demo_arm64_O0')
let saveDialogCalls = 0
dialog.showSaveDialog = async () => {
  saveDialogCalls++
  return { canceled: false, filePath: saveDestination }
}
// Exercise the real Open button, preload, IPC and Rizin. Supply only the picker result.
dialog.showOpenDialog = async () => ({
  canceled: false,
  filePaths: [pickerPath]
})
// Existing three-engine scenario plus a linked ELF/four-engine run, bounded to ten minutes.
const deadline = setTimeout(() => app.exit(1), 600000)
app.once('web-contents-created', (_, contents) => {
  contents.on('console-message', (event) => console.error('renderer:', event.message))
  const evaluate = (source: string): Promise<unknown> => contents.executeJavaScript(source)
  async function until(expression: string): Promise<void> {
    for (let attempt = 0; attempt < 800; attempt++) {
      if (await evaluate(expression)) return
      await new Promise((resolve) => setTimeout(resolve, 100))
    }
    assert.fail(expression)
  }
  contents.once('did-finish-load', async () => {
    try {
      await evaluate(
        "localStorage.setItem('binary-studio-layout', JSON.stringify({grid:{width:1440,height:0}}))"
      )
      await evaluate(
        "Array.from(document.querySelectorAll('button')).find(button => button.textContent.includes('Settings · Analysis Engines')).click()"
      )
      await until("document.querySelectorAll('.engine-settings article').length === 4")
      await until(
        "document.querySelector('.engine-settings')?.textContent.includes('Rizin') && !document.querySelector('.engine-settings footer button')?.disabled"
      )
      await evaluate("document.querySelector('.engine-settings header button').click()")
      console.log('engine settings detected actual installation states')
      // Explicit user consent for this test-owned fixture's path-only legacy records.
      // Only the confirmation choice is supplied; analysis and persisted annotations remain real.
      await evaluate('void (window.confirm = () => true)')
      await evaluate("document.querySelector('.primary').click()")
      await until(
        "document.querySelector('.dock-host')?.clientHeight > 100 && document.querySelectorAll('.fn-name').length > 1"
      )
      await until("document.querySelector('.instruction-row')?.clientHeight > 0")
      await evaluate(
        "const initialOpenView = document.querySelector('select[aria-label=\"Open view\"]'); initialOpenView.value='overview'; initialOpenView.dispatchEvent(new Event('change', {bubbles:true}))"
      )
      await until("document.querySelector('.overview h1')?.textContent.includes('demo_arm64_O0')")
      await until("document.querySelector('.overview dd')?.textContent.length > 20")
      await evaluate(
        "const overviewView = document.querySelector('select[aria-label=\"Open view\"]'); overviewView.value='memorymap'; overviewView.dispatchEvent(new Event('change', {bubbles:true}))"
      )
      await until("document.querySelectorAll('.memory-map .row').length > 0")
      await evaluate("document.querySelector('.memory-map .row button:nth-of-type(2)')?.click()")
      await until("document.querySelector('.inspector')?.textContent.includes('DATA INSPECTOR')")
      console.log('binary overview, memory map, and hex inspector rendered')
      await evaluate(
        "const disassemblyView = document.querySelector('select[aria-label=\"Open view\"]'); disassemblyView.value='disassembly'; disassemblyView.dispatchEvent(new Event('change', {bubbles:true}))"
      )
      await until("document.querySelectorAll('.instruction-row').length === 0")
      await until("document.querySelector('.ir-operation') === null")
      await evaluate(
        "Array.from(document.querySelectorAll('.function-list button')).find(b=>b.textContent.includes('print_result')).click()"
      )
      await until("document.querySelector('.instruction-row')?.clientHeight > 0")
      console.log(
        'workspace rendered; data navigation cleared stale function and explicit function selection restored code'
      )
      await evaluate(
        "Array.from(document.querySelectorAll('.function-list button')).find(b=>b.textContent.includes('print_result')).click()"
      )
      await evaluate('document.querySelector(\'[title="Bookmark current address"]\')?.click()')
      await evaluate(
        "Array.from(document.querySelectorAll('.side-tabs button')).find(button=>button.textContent.trim()==='Bookmarks')?.click()"
      )
      await until("document.querySelector('.bookmark-row')?.textContent.includes('print_result')")
      console.log('bookmark rendered')
      await evaluate(
        "window.prompt = () => 'entry point worth revisiting'; document.querySelector('.bookmark-action').click()"
      )
      await until(
        "document.querySelector('.bookmark-target small')?.textContent.includes('entry point')"
      )
      await evaluate("document.querySelector('.bookmark-target').click()")
      await evaluate(
        "Array.from(document.querySelectorAll('.side-tabs button')).find(button=>button.textContent==='Functions').click()"
      )
      await evaluate(
        "window.__promptIndex = 0; window.prompt = () => ['renamed_print_result', 'formats the result'][window.__promptIndex++]; document.querySelector('.edit-function').click()"
      )
      await until(
        "Array.from(document.querySelectorAll('.fn-name')).some(node=>node.textContent==='renamed_print_result')"
      )
      await until("document.querySelector('.instruction-row')?.clientHeight > 0")
      await evaluate(
        "document.querySelector('.instruction-row').dispatchEvent(new MouseEvent('contextmenu', {bubbles:true, cancelable:true, clientX:30, clientY:30}))"
      )
      await evaluate(
        "window.prompt = () => 'checks the stack frame'; Array.from(document.querySelectorAll('.context-menu button')).find(button=>button.textContent.includes('Add user comment')).click()"
      )
      await until(
        "document.querySelector('.ins-comment')?.textContent.includes('checks the stack frame')"
      )
      await evaluate(
        "const view = document.querySelector('select[aria-label=\"Open view\"]'); view.value='decompiler'; view.dispatchEvent(new Event('change', {bubbles:true}))"
      )
      await until(
        "document.querySelector('.decompiler-view strong')?.textContent.includes('renamed_print_result') && document.querySelector('.monaco-editor')?.textContent.includes('printf')"
      )
      console.log('decompiler rendered')
      const selectedBeforeReferenceClick = await evaluate(
        "document.querySelector('footer span:nth-child(4)')?.textContent"
      )
      contents.debugger.attach()
      try {
        const point = await evaluate(`(() => {
          const lines = [...document.querySelectorAll('.monaco-editor .view-line')];
          const line = lines.find((element) => element.textContent?.includes('printf'));
          if (!line) return null;
          const walker = document.createTreeWalker(line, NodeFilter.SHOW_TEXT);
          while (walker.nextNode()) {
            const text = walker.currentNode;
            const index = text.textContent?.indexOf('printf') ?? -1;
            if (index < 0) continue;
            const range = document.createRange();
            range.setStart(text, index + 2);
            range.setEnd(text, index + 3);
            const rect = range.getBoundingClientRect();
            return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
          }
          return null;
        })()`)
        assert.ok(point && typeof point === 'object', 'find actual printf source text for click')
        await contents.debugger.sendCommand('Input.dispatchMouseEvent', {
          type: 'mousePressed',
          x: point.x,
          y: point.y,
          button: 'left',
          clickCount: 1
        })
        await contents.debugger.sendCommand('Input.dispatchMouseEvent', {
          type: 'mouseReleased',
          x: point.x,
          y: point.y,
          button: 'left',
          clickCount: 1
        })
        await until(
          `document.querySelector('footer span:nth-child(4)')?.textContent !== ${JSON.stringify(selectedBeforeReferenceClick)}`
        )
        console.log('pseudocode function reference click navigated to its real address')
      } finally {
        contents.debugger.detach()
      }
      await until(
        "document.querySelector('.ins-address')?.textContent === document.querySelector('.chosen .fn-meta span')?.textContent"
      )
      await evaluate(
        "Array.from(document.querySelectorAll('.function-list button')).find(b=>b.textContent.includes('renamed_print_result')).click()"
      )
      await evaluate(
        "document.body.dispatchEvent(new KeyboardEvent('keydown', {key:'p', metaKey:true, shiftKey:true, bubbles:true}))"
      )
      await evaluate(
        "document.querySelector('[aria-label=\"Search commands\"]').value='call graph'; document.querySelector('[aria-label=\"Search commands\"]').dispatchEvent(new Event('input', {bubbles:true}))"
      )
      await evaluate(
        "Array.from(document.querySelectorAll('.palette-command')).find(button=>button.textContent.includes('Function Call Graph')).click()"
      )
      await until(
        "document.querySelectorAll('.call-graph-view .vue-flow__node').length > 1 && document.querySelectorAll('.call-graph-view .vue-flow__edge').length > 0"
      )
      console.log('function call graph rendered from Rizin relationships')
      console.log(
        await evaluate(
          "JSON.stringify({dockHeight:document.querySelector('.dock-host').clientHeight,functions:document.querySelectorAll('.fn-name').length,instructions:document.querySelectorAll('.instruction-row').length,selected:document.querySelector('.chosen .fn-name').textContent})"
        )
      )
      // Select an interior instruction before switching, not only a function entry.
      contents.send('app:command', 'view:disassembly')
      await until("document.querySelectorAll('.instruction-row').length > 2")
      await evaluate("document.querySelectorAll('.instruction-row')[2].click()")
      const instructionAddress = await evaluate(
        "document.querySelector('footer span:nth-child(4)').textContent"
      )
      const initialSession = openedSessions[0].sessionId
      async function selectEngine(id: string): Promise<void> {
        await evaluate(
          `(() => { const select = document.querySelector('[aria-label="Analysis Engine"]'); select.value=${JSON.stringify(id)}; select.dispatchEvent(new Event('change', {bubbles:true})); })()`
        )
        await until(
          `document.querySelector('[aria-label="Analysis Engine"]')?.value === ${JSON.stringify(id)} && document.querySelector('.engine-tag')?.textContent.toLowerCase().includes(${JSON.stringify(id)})`
        )
      }
      await selectEngine('radare2')
      assert.equal(
        await evaluate("document.querySelector('footer span:nth-child(4)').textContent"),
        instructionAddress
      )
      await until("document.querySelector('.instruction-row.current') !== null")
      assert.equal(openedSessions.length, 2)
      assert.equal(openedSessions[0].path, openedSessions[1].path)
      // OS process inventories are snapshots. Require two consecutive live
      // observations without issuing an open/retry that could replace a session.
      let pids = enginePids()
      for (
        let attempt = 0, consecutive = pids.length === 2 ? 1 : 0;
        attempt < 20 && consecutive < 2;
        attempt++
      ) {
        await new Promise((resolve) => setTimeout(resolve, 100))
        pids = enginePids()
        consecutive = pids.length === 2 ? consecutive + 1 : 0
      }
      if (pids.length !== 2) {
        console.error(
          'Engine PID diagnostic:',
          execFileSync('/bin/ps', ['-axo', 'pid=,ppid=,comm=,args='], { encoding: 'utf8' })
            .split('\n')
            .filter((line) => /rizin|radare2/.test(line))
            .join('\n')
        )
        console.error(
          'Source session still readable:',
          await evaluate(
            `window.analysis.getFunctions(${JSON.stringify(initialSession)}).then(rows => rows.length, error => String(error))`
          )
        )
      }
      assert.equal(pids.length, 2, 'one persistent process per engine')
      for (const view of ['graph', 'decompiler', 'memorymap', 'hex']) {
        contents.send('app:command', `view:${view}`)
        if (view === 'graph')
          await until("document.querySelectorAll('.graph-view .vue-flow__node').length > 0")
        if (view === 'callgraph')
          await until("document.querySelectorAll('.call-graph-view .vue-flow__node').length > 1")
        if (view === 'decompiler')
          await until("document.querySelector('.monaco-editor')?.textContent.includes('printf')")
        if (view === 'memorymap')
          await until("document.querySelectorAll('.memory-map .row').length > 0")
        if (view === 'hex')
          await until(
            "document.querySelector('.inspector')?.textContent.includes('DATA INSPECTOR')"
          )
      }
      await selectEngine('ghidra')
      await until(
        "document.querySelector('footer')?.textContent.includes('Ready') && document.querySelectorAll('.fn-name').length > 1"
      )
      assert.equal(openedSessions.length, 3)
      assert.equal(openedSessions[2].path, openedSessions[0].path)
      assert.equal(
        await evaluate("document.querySelector('footer span:nth-child(4)').textContent"),
        instructionAddress
      )
      for (const view of ['disassembly', 'graph', 'callgraph', 'decompiler', 'memorymap', 'hex']) {
        contents.send('app:command', `view:${view}`)
        if (view === 'disassembly')
          await until("document.querySelectorAll('.instruction-row').length > 1")
        if (view === 'graph')
          await until("document.querySelectorAll('.graph-view .vue-flow__node').length > 0")
        if (view === 'callgraph')
          await until("document.querySelectorAll('.call-graph-view .vue-flow__node').length > 1")
        if (view === 'decompiler')
          await until("document.querySelector('.monaco-editor')?.textContent.includes('printf')")
        if (view === 'memorymap')
          await until(
            "document.querySelector('.memory-map')?.textContent.includes('Ghidra Memory Blocks')"
          )
        if (view === 'hex')
          await until(
            "document.querySelector('.inspector')?.textContent.includes('DATA INSPECTOR')"
          )
      }
      contents.send('app:command', 'view:decompiler')
      await until("document.querySelector('.monaco-editor')?.textContent.includes('printf')")
      const ghidraBeforeClick = await evaluate(
        "document.querySelector('footer span:nth-child(4)').textContent"
      )
      contents.debugger.attach()
      try {
        const point = await evaluate(`(() => {
          const line=[...document.querySelectorAll('.monaco-editor .view-line')].find(node=>node.textContent?.includes('printf'));
          if(!line)return null;
          const walker=document.createTreeWalker(line,NodeFilter.SHOW_TEXT);
          while(walker.nextNode()){const text=walker.currentNode;const index=text.textContent?.indexOf('printf')??-1;if(index<0)continue;const range=document.createRange();range.setStart(text,index+2);range.setEnd(text,index+3);const rect=range.getBoundingClientRect();return {x:rect.left+rect.width/2,y:rect.top+rect.height/2};}return null;
        })()`)
        assert.ok(point && typeof point === 'object')
        for (const type of ['mousePressed', 'mouseReleased'])
          await contents.debugger.sendCommand('Input.dispatchMouseEvent', {
            type,
            x: point.x,
            y: point.y,
            button: 'left',
            clickCount: 1
          })
        await until(
          `document.querySelector('footer span:nth-child(4)')?.textContent !== ${JSON.stringify(ghidraBeforeClick)}`
        )
        console.log(
          'native Ghidra token click navigated through its real UTF-16 address annotation'
        )
      } finally {
        contents.debugger.detach()
      }
      await evaluate(
        "Array.from(document.querySelectorAll('.function-list button')).find(button=>button.textContent.includes('renamed_print_result')).click()"
      )
      contents.send('app:command', 'view:disassembly')
      await until("document.querySelectorAll('.instruction-row').length > 2")
      await evaluate(
        `Array.from(document.querySelectorAll('.instruction-row')).find(row=>row.querySelector('.ins-address')?.textContent === ${JSON.stringify(instructionAddress)}).click()`
      )
      const ghidraProvenance = await evaluate(
        `window.analysis.getAnalysisProvenance(${JSON.stringify(openedSessions[2].sessionId)})`
      )
      assert.ok(
        ghidraProvenance &&
          typeof ghidraProvenance === 'object' &&
          'engineId' in ghidraProvenance &&
          ghidraProvenance.engineId === 'ghidra'
      )
      console.log('full Ghidra functions, assembly, CFG, native C, memory and provenance rendered')
      await selectEngine('rizin')
      assert.equal(openedSessions[0].sessionId, initialSession)
      assert.equal(openedSessions.length, 3, 'switch back reuses sessions')
      assert.equal(
        analyzedSessions.filter((id) => id === initialSession).length,
        1,
        'no repeated Rizin analysis'
      )
      assert.equal(
        analyzedSessions.filter((id) => id === openedSessions[1].sessionId).length,
        1,
        'no repeated radare2 analysis'
      )
      await selectEngine('ghidra')
      assert.equal(openedSessions.length, 3, 'Ghidra Program session reused')
      assert.equal(
        analyzedSessions.filter((id) => id === openedSessions[2].sessionId).length,
        1,
        'Ghidra is not analyzed again'
      )
      await evaluate(
        `(() => { const select = document.querySelector('[aria-label="Analysis Engine"]'); for(const id of ['radare2','ghidra','rizin']) {select.value=id;select.dispatchEvent(new Event('change',{bubbles:true}));} })()`
      )
      await until(
        "document.querySelector('.engine-tag')?.textContent.includes('rizin') && document.querySelector('footer')?.textContent.includes('Ready')"
      )
      console.log('last engine choice retained during a busy switch')
      await selectEngine('radare2')
      await until(
        "!document.querySelector('[aria-label=\"Analysis Engine\"]').disabled && document.querySelector('.engine-tag')?.textContent.includes('radare2')"
      )
      assert.equal(openedSessions.length, 3, 'rapid switching does not spawn duplicate sessions')
      assert.equal(
        await evaluate("document.querySelector('footer span:nth-child(4)').textContent"),
        instructionAddress
      )
      console.log(
        'real engine switching preserved the instruction, reused sessions, and refreshed views'
      )
      const beforeFailedSwitch = await evaluate(`JSON.stringify({
        engine: document.querySelector('[aria-label="Analysis Engine"]')?.value,
        tag: document.querySelector('.engine-tag')?.textContent,
        address: document.querySelector('footer span:nth-child(4)')?.textContent,
        function: document.querySelector('.chosen .fn-name')?.textContent,
        instruction: document.querySelector('.instruction-row.current')?.textContent
      })`)
      failGetFunctionsOnceForSession = openedSessions[0].sessionId
      await evaluate(`(() => {
        const select = document.querySelector('[aria-label="Analysis Engine"]');
        select.value = 'rizin'; select.dispatchEvent(new Event('change', {bubbles:true}));
      })()`)
      await until("document.querySelector('footer')?.textContent.includes('Engine switch failed')")
      assert.equal(injectedSwitchFailures, 1, 'the real target getFunctions handler failed once')
      assert.equal(
        await evaluate(`JSON.stringify({
        engine: document.querySelector('[aria-label="Analysis Engine"]')?.value,
        tag: document.querySelector('.engine-tag')?.textContent,
        address: document.querySelector('footer span:nth-child(4)')?.textContent,
        function: document.querySelector('.chosen .fn-name')?.textContent,
        instruction: document.querySelector('.instruction-row.current')?.textContent
      })`),
        beforeFailedSwitch,
        'failed target query leaves the old workbench untouched'
      )
      console.log('failed real engine switch preserved engine, function, instruction and address')
      await evaluate(
        "window.prompt = () => '0x0'; Array.from(document.querySelectorAll('.navigation-actions button')).find(button=>button.textContent==='Go to address').click()"
      )
      await until("document.querySelector('footer span:nth-child(4)')?.textContent === '0x0'")
      await selectEngine('rizin')
      await until(
        "document.querySelector('footer')?.textContent.includes('Location could not be restored uniquely')"
      )
      assert.equal(openedSessions.length, 3)
      assert.equal(analyzedSessions.length, 3)
      console.log('unmapped location reports an explicit fallback without approximate matching')

      await checkComparisonWorkspace({
        evaluate,
        until,
        contents,
        exportPath: comparisonExportPath,
        sourcePath: resolve('tests/samples/generated/demo_arm64_O0'),
        sessions: openedSessions,
        saveDialogCalls: () => saveDialogCalls
      })

      contents.send('app:command', 'close')
      await until("Boolean(document.querySelector('.primary'))")
      for (const pid of new Set([...pids, ...observedEnginePids]))
        assert.throws(
          () => process.kill(pid, 0),
          { code: 'ESRCH' },
          'closed file releases every observed engine PID'
        )
      assert.equal(enginePids().length, 0, 'no JVM, native decompiler or analysis process remains')
      console.log('all observed Rizin, radare2, JVM and native decompiler PIDs exited after close')

      pickerPath = resolve('tests/samples/generated/demo_x86_64.elf')
      await checkAngrWorkspace({
        evaluate,
        until,
        contents,
        sourcePath: pickerPath,
        sessions: openedSessions,
        analyzedSessions,
        exportPath: (format) => {
          saveDestination = join(profile, `real-four-engine-comparison.${format}`)
          return saveDestination
        },
        saveDialogCalls: () => saveDialogCalls
      })
      contents.send('app:command', 'close')
      await until("Boolean(document.querySelector('.primary'))")
      assert.equal(
        enginePids().length,
        0,
        'ELF close releases Python Worker and all native engines'
      )
      for (const pid of observedEnginePids)
        assert.throws(
          () => process.kill(pid, 0),
          { code: 'ESRCH' },
          'closed ELF leaves no observed engine PID'
        )
      console.log('angr ELF/four-engine scenario closed without worker or native process leaks')

      // Chromium supplies a disk-backed File, as it does for a Finder drop.
      contents.debugger.attach()
      let debuggerAttached = true
      try {
        await evaluate(
          "const input = document.createElement('input'); input.type='file'; input.id='drop-test-file'; document.body.append(input); void 0"
        )
        const { root } = await contents.debugger.sendCommand('DOM.getDocument')
        const { nodeId } = await contents.debugger.sendCommand('DOM.querySelector', {
          nodeId: root.nodeId,
          selector: '#drop-test-file'
        })
        await contents.debugger.sendCommand('DOM.setFileInputFiles', {
          nodeId,
          files: [resolve('tests/samples/generated/demo_x86_64_O0')]
        })
        await evaluate(
          "const data = new DataTransfer(); data.items.add(document.querySelector('#drop-test-file').files[0]); document.querySelector('.welcome').dispatchEvent(new DragEvent('drop', {dataTransfer:data, bubbles:true, cancelable:true}))"
        )
        await until("document.querySelector('footer')?.textContent.includes('demo_x86_64_O0')")
        contents.send('app:command', 'view:disassembly')
        await until("document.querySelector('.instruction-row')?.clientHeight > 0")
        console.log('Dropped x86-64 sample displayed disassembly')
        contents.debugger.detach()
        debuggerAttached = false
        const activeWindow = BrowserWindow.getAllWindows()[0]
        assert.ok(activeWindow, 'analysis window should still be open')
        const closed = new Promise<void>((resolve) => activeWindow.once('closed', resolve))
        activeWindow.close()
        await closed
        await new Promise((resolve) => setTimeout(resolve, 100))
        assert.equal(enginePids().length, 0, 'window close releases the final analysis process')
        console.log(
          'BrowserWindow closed with an active analysis session without a main-process exception'
        )
      } finally {
        if (debuggerAttached) contents.debugger.detach()
      }
      clearTimeout(deadline)
      app.quit()
    } catch (error) {
      console.error(error, await evaluate('document.body.innerText').catch(String))
      app.exit(1)
    }
  })
})
await import('../out/main/index.js')
