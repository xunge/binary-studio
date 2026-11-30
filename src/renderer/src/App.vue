<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import 'dockview-vue/dist/styles/dockview.css'
import * as monaco from 'monaco-editor'
import EditorWorker from '../../../node_modules/monaco-editor/esm/vs/editor/editor.worker.js?worker'
import type { BinaryFunction, Instruction, BinaryInfo } from '../../shared/types'
;(self as unknown as { MonacoEnvironment: { getWorker: () => Worker } }).MonacoEnvironment = {
  getWorker: () => new EditorWorker()
}
const status = ref('Ready'),
  engine = ref('Rizin — checking'),
  info = shallowRef<BinaryInfo | null>(null),
  sid = ref(''),
  funcs = shallowRef<BinaryFunction[]>([]),
  instructions = shallowRef<Instruction[]>([]),
  selected = shallowRef<BinaryFunction | null>(null),
  query = ref(''),
  active = ref('Disassembly'),
  logs = ref<string[]>([]),
  error = ref(''),
  code = ref('// Select a function to decompile'),
  busy = ref(false),
  nav = ref('Functions'),
  table = shallowRef<any[]>([])
const filtered = computed(() =>
  funcs.value.filter(
    (f) =>
      f.name.toLowerCase().includes(query.value.toLowerCase()) || f.address.includes(query.value)
  )
)
let editor: monaco.editor.IStandaloneCodeEditor | undefined,
  disposeLog: (() => void) | undefined,
  epoch = 0
async function open(path?: string) {
  try {
    error.value = ''
    busy.value = true
    status.value = 'Opening'
    const opened = await window.analysis.openBinary(path)
    sid.value = opened.sessionId
    info.value = opened.info
    status.value = 'Analyzing'
    logs.value.push(`Opened ${opened.info.name} · ${opened.info.format} · ${opened.info.arch}`)
    await window.analysis.analyzeBinary(sid.value)
    status.value = 'Ready'
    await loadFunctions()
  } catch (e) {
    error.value = String(e)
    status.value = 'Error'
  } finally {
    busy.value = false
  }
}
async function loadFunctions() {
  if (!sid.value) return
  funcs.value = await window.analysis.getFunctions(sid.value)
}
async function selectFunction(f: BinaryFunction) {
  selected.value = f
  active.value = 'Disassembly'
  const current = ++epoch
  try {
    const [dis, dec] = await Promise.all([
      window.analysis.getDisassembly(sid.value, f.address),
      window.analysis.decompileFunction(sid.value, f.address).catch(() => null)
    ])
    if (current !== epoch) return
    instructions.value = dis
    if (dec?.code) {
      code.value = dec.code
      editor?.setValue(dec.code)
    } else {
      code.value = '// rz-ghidra unavailable'
      editor?.setValue(code.value)
    }
  } catch (e) {
    error.value = String(e)
  }
}
async function loadTable(kind: string) {
  if (!sid.value) return
  nav.value = kind
  const map: any = {
    Strings: 'getStrings',
    Symbols: 'getSymbols',
    Imports: 'getImports',
    Exports: 'getExports',
    Sections: 'getSections'
  }
  try {
    table.value = await (window.analysis as any)[map[kind]](sid.value)
  } catch (e) {
    error.value = String(e)
  }
}
function jump() {
  const a = prompt('Go to address (hex)')
  if (a && /^0x[\da-f]+$/i.test(a)) {
    const f = funcs.value.find((x) => x.address.toLowerCase() === a.toLowerCase())
    if (f) selectFunction(f)
    else window.analysis.getDisassembly(sid.value, a).then((x) => (instructions.value = x))
  }
}
function openFile() {
  void open()
}
function stopAnalysis() {
  if (sid.value) void window.analysis.cancelAnalysis(sid.value)
}
onMounted(async () => {
  const e = await window.analysis.checkEngine()
  engine.value = e.available
    ? `${e.version}${e.decompilerAvailable ? ' · rz-ghidra' : ' · no rz-ghidra'}`
    : 'Rizin unavailable'
  disposeLog = window.analysis.onLog((e) => logs.value.push(e.message))
  const host = document.querySelector('.editor-host')
  if (host)
    editor = monaco.editor.create(host as HTMLElement, {
      value: code.value,
      language: 'c',
      theme: 'vs-dark',
      readOnly: true,
      minimap: { enabled: false },
      fontSize: 12,
      automaticLayout: true,
      scrollBeyondLastLine: false
    })
})
onUnmounted(() => {
  disposeLog?.()
  editor?.dispose()
  if (sid.value) void window.analysis.closeBinary(sid.value)
})
</script>
<template>
  <div class="app-shell">
    <header class="toolbar">
      <div class="brand"><span class="brand-mark">B</span><b>BINARY STUDIO</b></div>
      <div class="tool-sep" />
      <button @click="openFile">▣ Open</button
      ><button :disabled="!sid || busy" @click="open(info?.path)">⟳ Analyze</button
      ><button :disabled="!busy" @click="stopAnalysis">■ Stop</button>
      <div class="tool-sep" />
      <button @click="jump">↪ Go to</button
      ><button :disabled="!selected" @click="active = 'Decompiler'">⌘ Decompile</button
      ><button :disabled="!selected" @click="active = 'Graph View'">⑂ Graph</button>
      <div class="toolbar-spacer" />
      <span class="engine-tag"><i />{{ engine }}</span>
    </header>
    <div
      v-if="!info"
      class="welcome"
      @dragover.prevent
      @drop.prevent="open(($event.dataTransfer?.files[0] as any)?.path)"
    >
      <div class="welcome-grid" />
      <div class="welcome-content">
        <div class="welcome-symbol">⬡</div>
        <div class="eyebrow">BINARY ANALYSIS WORKSPACE</div>
        <h1>Understand what<br /><span>the machine sees.</span></h1>
        <p>Static analysis for native binaries, powered by Rizin.</p>
        <button class="primary" @click="openFile">Open a binary <kbd>⌘ O</kbd></button>
        <div class="drop-note">or drop a file anywhere in this window</div>
        <div class="welcome-foot">{{ engine }} <span>·</span> macOS ARM64</div>
      </div>
    </div>
    <div v-else class="workbench">
      <aside class="sidebar">
        <div class="side-tabs">
          <button
            v-for="n in ['Functions', 'Symbols', 'Strings', 'Sections', 'Imports', 'Exports']"
            :key="n"
            :class="{ sel: nav === n }"
            @click="n === 'Functions' ? (nav = n) : loadTable(n)"
          >
            {{ n }}
          </button>
        </div>
        <div v-if="nav === 'Functions'" class="function-pane">
          <div class="pane-heading">
            FUNCTIONS <span>{{ filtered.length }}</span>
          </div>
          <input v-model="query" class="search" placeholder="⌕  Filter functions" />
          <div class="function-list">
            <button
              v-for="f in filtered"
              :key="f.address"
              :class="{ chosen: selected?.address === f.address }"
              @click="selectFunction(f)"
            >
              <span class="fn-name">{{ f.name }}</span><span class="fn-meta"
                ><span>{{ f.address }}</span
                ><span>{{ f.size }} B</span></span
              >
            </button>
            <div v-if="!filtered.length" class="empty">No functions</div>
          </div>
        </div>
        <div v-else class="data-list">
          <div class="pane-heading">
            {{ nav.toUpperCase() }} <span>{{ table.length }}</span>
          </div>
          <div v-for="(row, i) in table" :key="i" class="data-row">
            {{ row.name || row.string || row.flagname || JSON.stringify(row) }}
          </div>
        </div>
      </aside>
      <main class="center">
        <div class="tabs">
          <button
            v-for="t in ['Disassembly', 'Graph View', 'Hex View']"
            :key="t"
            :class="{ active: active === t }"
            @click="active = t"
          >
            {{ t }}</button><span class="tab-file">{{ info.name }}</span>
        </div>
        <section v-if="active === 'Disassembly'" class="disasm">
          <div class="col-head"><span>ADDRESS</span><span>BYTES</span><span>INSTRUCTION</span></div>
          <div class="ins-list">
            <div
              v-for="i in instructions"
              :key="i.address"
              class="instruction"
              @dblclick="
                i.jump &&
                selectFunction(
                  funcs.find((f) => f.address === i.jump) || {
                    name: i.jump,
                    address: i.jump,
                    size: '0',
                    bits: 0,
                    type: 'fcn'
                  }
                )
              "
            >
              <span class="addr">{{ i.address }}</span><span class="bytes">{{ i.bytes }}</span
              ><span
                ><b :class="{ branch: /^(j|b|call|bl)/i.test(i.mnemonic) }">{{ i.mnemonic }}</b>
                <em>{{ i.operands }}</em><small v-if="i.comment"> ; {{ i.comment }}</small></span
              >
            </div>
            <div v-if="!instructions.length" class="empty">Select a function to inspect</div>
          </div>
        </section>
        <section v-else-if="active === 'Decompiler'" class="editor-host" />
        <section v-else-if="active === 'Graph View'" class="graph">
          <div v-for="b in selected ? [] : []" :key="b" class="graph-node">{{ b }}</div>
          <div class="graph-empty">Select a function and generate its control flow graph</div>
        </section>
        <section v-else class="hex">
          <div class="empty">Select an address to read bytes on demand</div>
        </section>
      </main>
      <aside class="decompiler">
        <div class="panel-title">
          DECOMPILER <span>{{ info.decompilerAvailable ? 'GHIDRA' : 'UNAVAILABLE' }}</span>
        </div>
        <div v-if="!info.decompilerAvailable" class="disabled-note">
          rz-ghidra plugin not detected.<br />Assembly analysis remains available.
        </div>
        <div v-else class="editor-host" />
      </aside>
    </div>
    <footer>
      <div><span class="status-dot" />{{ status }}</div>
      <div>{{ info?.name || 'No file' }}</div>
      <div>{{ info?.format || '—' }} · {{ info?.arch || '—' }} · {{ info?.bits || '—' }} bit</div>
      <div>{{ selected?.address || info?.entry || '—' }}</div>
      <div class="footer-engine">{{ engine }}</div>
    </footer>
    <div v-if="error" class="error-toast" @click="error = ''">{{ error }}　×</div>
  </div>
</template>
