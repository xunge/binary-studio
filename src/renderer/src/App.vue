<script setup lang="ts">
import { onMounted, onUnmounted, ref, shallowRef } from 'vue'
import type {
  BinaryFunction,
  BinaryInfo,
  BinaryOverview,
  ControlFlowGraph,
  FunctionCallGraph,
  Instruction
} from '../../shared/types'
import Workbench from './components/Workbench.vue'
import CompareWorkspace from './views/compare/CompareWorkspace.vue'
const compareOpen = ref(false)
const compareMounted = ref(false)
const compareWorkspace = shallowRef<InstanceType<typeof CompareWorkspace>>()
function comparisonClosed(): void {
  compareOpen.value = false
  compareMounted.value = false
}
function openCompare(): void {
  if (!sessionId.value || busy.value) return
  compareMounted.value = true
  compareOpen.value = true
}
import EngineSettings from './components/EngineSettings.vue'
import { builtinEngines, type EngineId, type EngineInfo } from '../../shared/engines'
import { prepareEngineSwitch } from './lib/prepare-engine-switch'
const initializing = ref(true)
let pendingInitialOpen: { path?: string } | undefined
const engineId = ref<EngineId>('rizin')
const analysisModes = ref<Record<EngineId, 'fast' | 'full'>>({
  rizin: localStorage.getItem('binary-studio-mode:rizin') === 'fast' ? 'fast' : 'full',
  radare2: localStorage.getItem('binary-studio-mode:radare2') === 'fast' ? 'fast' : 'full',
  angr: 'fast',
  ghidra: 'full'
})
const engines = shallowRef<EngineInfo[]>([])
const engineSettingsOpen = ref(false)
const engineSessions = new Map<EngineId, { sessionId: string; info: BinaryInfo }>()
async function refreshEngines(): Promise<void> {
  engines.value = await window.analysis.detectEngines()
  if (!info.value && !busy.value) {
    const settings = await window.analysis.getEngineSettings()
    if (!info.value && !busy.value) {
      engineId.value = settings.defaultEngine
      analysisMode.value = analysisModes.value[engineId.value]
    }
  }
}
let pendingEngine: EngineId | null = null
function drainPendingEngine(): void {
  if (busy.value || !info.value) return
  const next = pendingEngine
  pendingEngine = null
  if (next && next !== engineId.value) void switchEngine(next)
}
async function switchEngine(id: EngineId): Promise<void> {
  if (busy.value) {
    pendingEngine = id
    return
  }
  if (!info.value || id === engineId.value) return
  const currentPath = info.value.path
  const switching = ++openRequest
  const previousEngine = engineId.value
  const previousSession = sessionId.value
  const previousInfo = info.value
  const previousAddress = navigation.currentAddress
  const sourceFunction = selected.value?.address
  busy.value = true
  status.value = `Switching to ${id}…`
  error.value = ''
  try {
    let opened = engineSessions.get(id)
    if (!opened) {
      opened = await window.analysis.openBinary(currentPath, id, analysisModes.value[id])
      try {
        await window.analysis.analyzeBinary(opened.sessionId, analysisModes.value[id])
      } catch (cause) {
        await window.analysis.closeBinary(opened.sessionId)
        throw cause
      }
      engineSessions.set(id, opened)
    }
    if (switching !== openRequest) {
      await window.analysis.closeBinary(opened.sessionId).catch(() => {})
      engineSessions.delete(id)
      return
    }
    const prepared = await prepareEngineSwitch(
      analysis,
      {
        sessionId: previousSession,
        info: previousInfo,
        functionAddress: sourceFunction,
        functionByteAddress: selected.value?.byteAddress,
        addressByteAddress: instructions.value.find((op) => op.address === previousAddress)
          ?.byteAddress,
        address: previousAddress
      },
      opened
    )
    if (switching !== openRequest || (pendingEngine && pendingEngine !== id)) {
      status.value = 'Ready'
      return
    }
    // Commit only after all target requests succeeded; failures leave the old workbench intact.
    request++
    graphRequest++
    callGraphRequest++
    engineId.value = id
    analysisMode.value = analysisModes.value[id]
    sessionId.value = opened.sessionId
    info.value = prepared.info
    functions.value = prepared.functions
    selected.value = prepared.fn
    instructions.value = prepared.instructions
    navigation.setSession(opened.sessionId)
    if (prepared.fn) navigation.navigateToFunction(prepared.fn.address)
    if (prepared.address) navigation.selectInstruction(prepared.address)
    analysisRevision.value++
    graph.value = null
    callGraph.value = null
    overview.value = null
    graphFor = ''
    callGraphFor = ''
    graphLoading.value = false
    callGraphLoading.value = false
    const locationNotice = prepared.restored
      ? 'Ready'
      : 'Ready · Location could not be restored uniquely; showing function entry'
    if (!prepared.restored) appendLog(locationNotice)
    overviewLoading.value = true
    const overviewSession = opened.sessionId
    const overviewRevision = analysisRevision.value
    void window.analysis
      .getBinaryOverview(overviewSession)
      .then((value) => {
        if (sessionId.value === overviewSession && analysisRevision.value === overviewRevision)
          overview.value = value
      })
      .catch((cause: unknown) => {
        if (sessionId.value === overviewSession && analysisRevision.value === overviewRevision)
          overviewError.value = String(cause)
      })
      .finally(() => {
        if (sessionId.value === overviewSession && analysisRevision.value === overviewRevision)
          overviewLoading.value = false
      })
    engine.value = `${id === 'ghidra' ? 'Ghidra ' : ''}${opened.info.engineVersion} · ${opened.info.decompilerAvailable ? (id === 'rizin' ? 'rz-ghidra' : id === 'radare2' ? 'r2ghidra' : id === 'angr' ? 'angr decompiler' : 'native decompiler') : 'decompiler unavailable'}`
    status.value = locationNotice
  } catch (cause) {
    if (switching !== openRequest) return
    engineId.value = previousEngine
    sessionId.value = previousSession
    info.value = previousInfo
    error.value = String(cause)
    status.value = 'Ready · Engine switch failed'
  } finally {
    busy.value = false
    drainPendingEngine()
  }
}
import CommandPalette from './components/CommandPalette.vue'
import { useNavigationStore } from './stores/navigation'
import { resolveNavigationTarget, type NavigationView } from './lib/navigation-target'
const navigation = useNavigationStore()
const analysis = window.analysis
const info = shallowRef<BinaryInfo | null>(null),
  overview = shallowRef<BinaryOverview | null>(null),
  overviewLoading = ref(false),
  overviewError = ref(''),
  analysisRevision = ref(0),
  sessionId = ref(''),
  functions = shallowRef<BinaryFunction[]>([]),
  selected = shallowRef<BinaryFunction | null>(null),
  instructions = shallowRef<Instruction[]>([]),
  graph = shallowRef<ControlFlowGraph | null>(null),
  callGraph = shallowRef<FunctionCallGraph | null>(null),
  graphLoading = ref(false),
  graphError = ref(''),
  callGraphLoading = ref(false),
  callGraphError = ref(''),
  commandPaletteOpen = ref(false),
  recentFiles = ref<string[]>([]),
  logs = ref<string[]>([]),
  error = ref(''),
  engine = ref('Rizin checking'),
  status = ref('Ready'),
  busy = ref(false),
  analysisMode = ref<'fast' | 'full'>(
    localStorage.getItem('binary-studio-analysis-mode') === 'fast' ? 'fast' : 'full'
  )
let request = 0,
  openRequest = 0,
  graphRequest = 0,
  callGraphRequest = 0,
  graphFor = '',
  callGraphFor = '',
  disposeLog: (() => void) | undefined,
  disposeCommand: (() => void) | undefined
function appendLog(message: string): void {
  logs.value.push(message)
  if (logs.value.length > 1000) logs.value.splice(0, logs.value.length - 1000)
}
function readRecentFiles(): string[] {
  try {
    const value: unknown = JSON.parse(localStorage.getItem('binary-studio-recent') || '[]')
    return Array.isArray(value)
      ? value.filter((path): path is string => typeof path === 'string').slice(0, 8)
      : []
  } catch {
    return []
  }
}
async function open(path?: string): Promise<void> {
  if (initializing.value) {
    pendingInitialOpen = { path }
    status.value = 'Loading analysis engine settings'
    return
  }
  if (busy.value) return
  let opening = openRequest
  try {
    if (sessionId.value) await closeFile()
    opening = ++openRequest
    busy.value = true
    analysisMode.value = analysisModes.value[engineId.value]
    status.value = 'Opening'
    error.value = ''
    const opened = await window.analysis.openBinary(
      path,
      engineId.value,
      analysisModes.value[engineId.value]
    )
    if (opening !== openRequest) {
      await window.analysis.closeBinary(opened.sessionId).catch(() => {})
      return
    }
    sessionId.value = opened.sessionId
    info.value = opened.info
    engineSessions.set(engineId.value, opened)
    navigation.setSession(opened.sessionId)
    appendLog(`Opened ${opened.info.name} · ${opened.info.format} · ${opened.info.arch}`)
    recentFiles.value = [
      opened.info.path,
      ...recentFiles.value.filter((recentPath) => recentPath !== opened.info.path)
    ].slice(0, 8)
    localStorage.setItem('binary-studio-recent', JSON.stringify(recentFiles.value))
    status.value = 'Analyzing'
    await window.analysis.analyzeBinary(opened.sessionId, analysisMode.value)
    if (opening !== openRequest || sessionId.value !== opened.sessionId) return
    analysisRevision.value++
    const openedFunctions = await window.analysis.getFunctions(opened.sessionId)
    if (opening !== openRequest || sessionId.value !== opened.sessionId) return
    functions.value = openedFunctions
    status.value = 'Ready'
    if (functions.value[0]) await selectFunction(functions.value[0])
    if (opening !== openRequest || sessionId.value !== opened.sessionId) return
    overviewLoading.value = true
    const overviewSession = sessionId.value
    void window.analysis
      .getBinaryOverview(overviewSession)
      .then((value) => {
        if (sessionId.value === overviewSession) overview.value = value
      })
      .catch((cause: unknown) => {
        if (sessionId.value === overviewSession) {
          overviewError.value = String(cause)
          appendLog(`Overview unavailable: ${String(cause)}`)
        }
      })
      .finally(() => {
        if (sessionId.value === overviewSession) overviewLoading.value = false
      })
  } catch (cause) {
    if (opening !== openRequest) return
    const message = String(cause)
    if (sessionId.value) await closeFile().catch(() => {})
    error.value = message
    status.value = 'Error'
    busy.value = false
  } finally {
    if (opening === openRequest) {
      busy.value = false
      drainPendingEngine()
    }
  }
}
function openDroppedFile(event: DragEvent): void {
  const file = event.dataTransfer?.files[0]
  if (busy.value || initializing.value || !file) return
  const path = analysis.getDroppedFilePath(file)
  if (path) void open(path)
  else error.value = 'Drop a file from the filesystem.'
}
async function selectFunction(fn: BinaryFunction, record = true): Promise<void> {
  if (!sessionId.value) return
  selected.value = fn
  instructions.value = []
  if (record) navigation.navigateToFunction(fn.address)
  const current = ++request
  graphRequest++
  graphFor = ''
  graph.value = null
  graphLoading.value = false
  graphError.value = ''
  callGraphRequest++
  callGraphFor = ''
  callGraph.value = null
  callGraphLoading.value = false
  callGraphError.value = ''
  status.value = 'Loading function'
  try {
    const dis = await window.analysis.getDisassembly(sessionId.value, fn.address)
    if (current !== request) return
    instructions.value = dis
    status.value = 'Ready'
  } catch (cause) {
    if (current === request) {
      error.value = String(cause)
      status.value = 'Error'
    }
  }
}
async function loadGraph(): Promise<void> {
  const fn = selected.value
  const activeSession = sessionId.value
  if (!fn || !activeSession || graphFor === `${activeSession}:${fn.address}` || graphLoading.value)
    return
  const current = ++graphRequest
  const key = `${activeSession}:${fn.address}`
  graphLoading.value = true
  graphError.value = ''
  try {
    const value = await window.analysis.getControlFlowGraph(activeSession, fn.address)
    if (
      current !== graphRequest ||
      sessionId.value !== activeSession ||
      selected.value?.address !== fn.address
    )
      return
    graph.value = value
    graphFor = key
  } catch (cause) {
    if (current === graphRequest) graphError.value = String(cause)
  } finally {
    if (current === graphRequest) graphLoading.value = false
  }
}
async function loadCallGraph(): Promise<void> {
  const fn = selected.value
  const activeSession = sessionId.value
  if (!fn || !activeSession || callGraphFor === `${activeSession}:${fn.address}`) return
  const current = ++callGraphRequest
  const key = `${activeSession}:${fn.address}`
  callGraph.value = null
  callGraphLoading.value = true
  callGraphError.value = ''
  try {
    const value = await window.analysis.getFunctionCallGraph(activeSession, fn.address)
    if (current !== callGraphRequest || sessionId.value !== activeSession) return
    callGraph.value = value
    callGraphFor = key
  } catch (cause) {
    if (current === callGraphRequest) callGraphError.value = String(cause)
  } finally {
    if (current === callGraphRequest) callGraphLoading.value = false
  }
}
async function navigate(
  address: string,
  record = true,
  requestedView?: NavigationView
): Promise<void> {
  if (!sessionId.value || !/^0x[\da-f]+$/i.test(address)) return
  const target = resolveNavigationTarget(
    functions.value,
    address,
    info.value?.addressSpace,
    requestedView
  )
  const fn = target.fn
  if (!fn) {
    request++
    graphRequest++
    callGraphRequest++
    selected.value = null
    instructions.value = []
    graph.value = null
    callGraph.value = null
    graphFor = ''
    callGraphFor = ''
    graphLoading.value = false
    callGraphLoading.value = false
    graphError.value = ''
    callGraphError.value = ''
    navigation.focusFunction(undefined)
    if (record) navigation.navigateToAddress(address, 'manual')
    status.value = 'Ready'
    window.dispatchEvent(new CustomEvent('binary-studio:show-panel', { detail: target.view }))
    return
  }
  if (fn && selected.value?.address !== fn.address) {
    const expectedRequest = request + 1
    const activeSession = sessionId.value
    await selectFunction(fn, false)
    if (request !== expectedRequest || sessionId.value !== activeSession) return
    navigation.focusFunction(fn.address)
    if (record) navigation.navigateToAddress(address, 'manual')
    if (target.view)
      window.dispatchEvent(new CustomEvent('binary-studio:show-panel', { detail: target.view }))
    return
  }
  if (target.view)
    window.dispatchEvent(new CustomEvent('binary-studio:show-panel', { detail: target.view }))
  navigation.focusFunction(fn?.address)
  if (record) navigation.navigateToAddress(address, 'manual')
  const current = ++request
  const activeSession = sessionId.value
  try {
    const dis = await window.analysis.getDisassembly(activeSession, fn?.address ?? address)
    if (current !== request || sessionId.value !== activeSession) return
    selected.value = fn ?? null
    instructions.value = dis
  } catch (cause) {
    if (current === request) error.value = String(cause)
  }
}
function navigateFromWorkbench(address: string, view?: NavigationView): void {
  void navigate(address, true, view)
}
async function closeFile(): Promise<void> {
  pendingInitialOpen = undefined
  pendingEngine = null
  busy.value = false
  openRequest++
  request++
  graphRequest++
  callGraphRequest++
  graphFor = ''
  callGraphFor = ''
  await compareWorkspace.value?.close()
  compareOpen.value = false
  compareMounted.value = false
  await Promise.allSettled(
    [...engineSessions.values()].map((value) => window.analysis.closeBinary(value.sessionId))
  )
  engineSessions.clear()
  sessionId.value = ''
  info.value = null
  overview.value = null
  overviewLoading.value = false
  overviewError.value = ''
  selected.value = null
  functions.value = []
  instructions.value = []
  graph.value = null
  callGraph.value = null
  graphLoading.value = false
  callGraphLoading.value = false
  graphError.value = ''
  callGraphError.value = ''
  navigation.setSession('')
  status.value = 'Ready'
}
function navigateHistory(direction: 'back' | 'forward'): void {
  if (direction === 'back') navigation.goBack()
  else navigation.goForward()
  const address = navigation.currentAddress
  if (address) void navigate(address, false)
}
async function analyze(mode: 'fast' | 'full' = analysisMode.value): Promise<void> {
  if (!sessionId.value || busy.value) return
  const activeSession = sessionId.value,
    activeRequest = openRequest
  const valid = (): boolean => sessionId.value === activeSession && activeRequest === openRequest
  mode = builtinEngines
    .find((engine) => engine.id === engineId.value)!
    .analysisModes.some((supported) => supported === mode)
    ? mode
    : builtinEngines.find((engine) => engine.id === engineId.value)!.defaultAnalysisMode
  analysisMode.value = mode
  analysisModes.value[engineId.value] = builtinEngines
    .find((engine) => engine.id === engineId.value)!
    .analysisModes.some((supported) => supported === mode)
    ? mode
    : builtinEngines.find((engine) => engine.id === engineId.value)!.defaultAnalysisMode
  localStorage.setItem(`binary-studio-mode:${engineId.value}`, analysisModes.value[engineId.value])
  localStorage.setItem('binary-studio-analysis-mode', mode)
  busy.value = true
  status.value = 'Analyzing'
  try {
    await window.analysis.analyzeBinary(activeSession, mode)
    if (!valid()) return
    const updatedFunctions = await window.analysis.getFunctions(activeSession)
    if (!valid()) return
    analysisRevision.value++
    functions.value = updatedFunctions
    graph.value = null
    callGraph.value = null
    graphFor = ''
    callGraphFor = ''
    if (selected.value)
      await selectFunction(
        functions.value.find((fn) => fn.address === selected.value?.address) ??
          functions.value[0] ??
          selected.value
      )
    if (!valid()) return
    overviewLoading.value = true
    overviewError.value = ''
    const overviewSession = sessionId.value
    void window.analysis
      .getBinaryOverview(overviewSession)
      .then((value) => {
        if (sessionId.value === overviewSession) overview.value = value
      })
      .catch((cause: unknown) => {
        if (sessionId.value === overviewSession) overviewError.value = String(cause)
      })
      .finally(() => {
        if (sessionId.value === overviewSession) overviewLoading.value = false
      })
    status.value = 'Ready'
  } catch (cause) {
    if (valid()) error.value = String(cause)
  } finally {
    if (valid()) {
      busy.value = false
      drainPendingEngine()
    }
  }
}
function setAnalysisMode(mode: 'fast' | 'full'): void {
  mode = builtinEngines
    .find((engine) => engine.id === engineId.value)!
    .analysisModes.some((supported) => supported === mode)
    ? mode
    : builtinEngines.find((engine) => engine.id === engineId.value)!.defaultAnalysisMode
  analysisMode.value = mode
  analysisModes.value[engineId.value] = builtinEngines
    .find((engine) => engine.id === engineId.value)!
    .analysisModes.some((supported) => supported === mode)
    ? mode
    : builtinEngines.find((engine) => engine.id === engineId.value)!.defaultAnalysisMode
  localStorage.setItem(`binary-studio-mode:${engineId.value}`, analysisModes.value[engineId.value])
  localStorage.setItem('binary-studio-analysis-mode', mode)
}
async function stopAnalysis(): Promise<void> {
  if (!sessionId.value) return
  const activeSession = sessionId.value
  busy.value = false
  status.value = 'Stopping analysis'
  try {
    await window.analysis.cancelAnalysis(activeSession)
  } finally {
    await closeFile()
    error.value = 'Analysis stopped. Reopen the file to start a new session.'
    status.value = 'Stopped'
  }
}
function goTo(): void {
  const address = prompt('Virtual address (hex)')
  if (address) void navigate(address)
}
function handleAppCommand(command: string): void {
  if (command === 'engine-settings') engineSettingsOpen.value = true
  else if (command === 'compare-engines') openCompare()
  else if (command === 'open') void open()
  else if (command === 'close') void closeFile()
  else if (command === 'analyze') void analyze()
  else if (command === 'stop') void stopAnalysis()
  else if (command === 'goto') goTo()
  else if (command === 'bookmark')
    window.dispatchEvent(new CustomEvent('binary-studio:add-bookmark'))
  else if (command === 'command-palette') commandPaletteOpen.value = true
  else if (command === 'history:back') navigateHistory('back')
  else if (command === 'history:forward') navigateHistory('forward')
  else if (command === 'check-engine') void checkEngine()
  else if (command === 'view:reset')
    window.dispatchEvent(new CustomEvent('binary-studio:reset-layout'))
  else if (command.startsWith('view:'))
    window.dispatchEvent(new CustomEvent('binary-studio:show-panel', { detail: command.slice(5) }))
}
function runPaletteCommand(command: string): void {
  commandPaletteOpen.value = false
  if (command === 'compare-engines') openCompare()
  else if (command === 'open-binary') void open()
  else if (command === 'close-binary') void closeFile()
  else if (command === 'analyze-full') void analyze('full')
  else if (command === 'analyze-fast') void analyze('fast')
  else if (command === 'stop-analysis') void stopAnalysis()
  else if (command === 'go-to-address') goTo()
  else {
    const panel = command.startsWith('view-') ? command.slice(5) : ''
    if (panel)
      window.dispatchEvent(
        new CustomEvent('binary-studio:show-panel', {
          detail: panel === 'callgraph' ? 'callgraph' : panel
        })
      )
    else window.dispatchEvent(new CustomEvent(`binary-studio:${command}`))
  }
}
async function checkEngine(): Promise<void> {
  try {
    const capability = await window.analysis.checkEngine(engineId.value)
    engine.value =
      engineId.value === 'ghidra' || engineId.value === 'angr'
        ? capability.available
          ? `${engineId.value} ${capability.version} · native decompiler`
          : `${engineId.value} unavailable · ${capability.error ?? capability.diagnostic ?? ''}`
        : capability.available
          ? `${capability.version}${capability.pluginLoaded ? (engineId.value === 'rizin' ? ' · rz-ghidra loaded' : ' · r2ghidra loaded') : ' · decompiler unavailable'}`
          : 'Rizin unavailable'
  } catch (cause) {
    engine.value = 'Rizin check failed'
    error.value = String(cause)
  }
}
function onKey(event: KeyboardEvent): void {
  const target = event.target as HTMLElement | null
  if (
    target?.matches('input,textarea,[contenteditable="true"]') ||
    target?.closest('.monaco-editor')
  )
    return
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'o') {
    event.preventDefault()
    void open()
    return
  }
  if ((event.metaKey || event.ctrlKey) && event.shiftKey && event.key.toLowerCase() === 'p') {
    event.preventDefault()
    commandPaletteOpen.value = true
    return
  }
  if (compareOpen.value) return
  if (event.key.toLowerCase() === 'g') {
    event.preventDefault()
    goTo()
    return
  }
  if (event.key === 'Escape') {
    event.preventDefault()
    navigation.goBack()
    const entry = navigation.navigationHistory[navigation.currentHistoryIndex]
    if (entry) {
      selected.value =
        functions.value.find((fn) => fn.address === entry.functionAddress) ?? selected.value
      void navigate(entry.address, false)
    }
    return
  }
  if (event.key === ' ') {
    event.preventDefault()
    const graphPanel = document.querySelector('[data-dockview-panel="graph"]')
    if (graphPanel) graphPanel.dispatchEvent(new MouseEvent('dblclick', { bubbles: true }))
    return
  }
  if (event.key === 'F5') {
    event.preventDefault()
    if (selected.value) {
      document.querySelector<HTMLButtonElement>('.decompiler-view header button')?.click()
    }
  }
}
onMounted(async () => {
  // Subscribe before settings or engine detection can yield: early menu commands must not be lost.
  disposeLog = window.analysis.onLog((event) => {
    if (event.sessionId === sessionId.value) appendLog(event.message)
  })
  disposeCommand = window.analysis.onAppCommand(handleAppCommand)
  window.addEventListener('keydown', onKey)
  recentFiles.value = readRecentFiles()
  try {
    const settings = await window.analysis.getEngineSettings()
    if (!info.value && !busy.value) engineId.value = settings.defaultEngine
  } catch (cause) {
    error.value = String(cause)
  } finally {
    initializing.value = false
  }
  if (pendingInitialOpen) {
    const pending = pendingInitialOpen
    pendingInitialOpen = undefined
    void open(pending.path)
  }
  try {
    await refreshEngines()
  } catch (cause) {
    error.value = String(cause)
  }
  await checkEngine()
})
onUnmounted(() => {
  disposeLog?.()
  disposeCommand?.()
  window.removeEventListener('keydown', onKey)
  for (const value of engineSessions.values()) void window.analysis.closeBinary(value.sessionId)
})
</script>
<template>
  <EngineSettings
    v-if="engineSettingsOpen"
    @close="engineSettingsOpen = false"
    @changed="refreshEngines"
  />
  <div v-if="!info" class="welcome" @dragover.prevent @drop.prevent="openDroppedFile">
    <div class="welcome-grid" />
    <div class="welcome-content">
      <div class="welcome-symbol">⬡</div>
      <div class="eyebrow">BINARY ANALYSIS WORKSPACE</div>
      <h1>Understand what<br /><span>the machine sees.</span></h1>
      <p>Static analysis with Rizin, radare2, Ghidra and angr.</p>
      <div class="welcome-actions">
        <button class="primary" :disabled="busy || initializing" @click="open()">
          {{ busy ? 'Opening…' : 'Open a binary' }} <kbd>⌘ O</kbd>
        </button>
        <button class="welcome-settings" @click="engineSettingsOpen = true">
          Settings · Analysis Engines
        </button>
      </div>
      <p v-if="error" role="alert">{{ error }}</p>
      <div class="drop-note">or drop a file anywhere in this window</div>
      <div v-if="recentFiles.length" class="recent-files">
        <span>RECENT FILES</span>
        <button
          v-for="path in recentFiles"
          :key="path"
          :disabled="busy || initializing"
          @click="open(path)"
        >
          {{ path.split(/[\\/]/).pop() }}
        </button>
      </div>
      <div class="welcome-foot">{{ engine }} · macOS ARM64</div>
    </div>
  </div>
  <Workbench
    v-if="info"
    v-show="!compareOpen"
    :key="sessionId"
    :active="!compareOpen"
    :engines="engines"
    :engine-id="engineId"
    :api="analysis"
    :session-id="sessionId"
    :info="info"
    :overview="overview"
    :overview-loading="overviewLoading"
    :overview-error="overviewError"
    :analysis-revision="analysisRevision"
    :functions="functions"
    :instructions="instructions"
    :graph="graph"
    :call-graph="callGraph"
    :graph-loading="graphLoading"
    :graph-error="graphError"
    :call-graph-loading="callGraphLoading"
    :call-graph-error="callGraphError"
    :selected="selected"
    :busy="busy"
    :analysis-mode="analysisMode"
    :status="status"
    :logs="logs"
    :engine="engine"
    :error="error"
    @compare="openCompare"
    @engine-change="switchEngine"
    @engine-settings="engineSettingsOpen = true"
    @select="selectFunction"
    @navigate="navigateFromWorkbench"
    @close="closeFile"
    @analyze="analyze"
    @analysis-mode-change="setAnalysisMode"
    @stop="stopAnalysis"
    @clear-error="error = ''"
    @open="open()"
    @history="navigateHistory"
    @graph-request="loadGraph"
    @call-graph-request="loadCallGraph"
    @command-palette="commandPaletteOpen = true"
  />
  <CompareWorkspace
    v-if="info && compareMounted"
    v-show="compareOpen"
    ref="compareWorkspace"
    :api="analysis"
    :source-session-id="sessionId"
    :engines="engines"
    :active="compareOpen"
    @back="compareOpen = false"
    @close="comparisonClosed"
  />
  <CommandPalette
    :open="commandPaletteOpen"
    :has-binary="Boolean(info)"
    @close="commandPaletteOpen = false"
    @select="runPaletteCommand"
  />
</template>
<style>
@import './assets/main.css';
.welcome {
  height: 100vh;
  position: relative;
  display: grid;
  place-items: center;
  overflow: hidden;
  background: radial-gradient(ellipse at 50% 45%, #1b1e25 0, #111318 60%);
  color: #d7dce5;
  font:
    12px Inter,
    -apple-system,
    BlinkMacSystemFont,
    'Segoe UI',
    sans-serif;
}
.welcome-grid {
  position: absolute;
  inset: 0;
  opacity: 0.14;
  background-image:
    linear-gradient(#323640 1px, transparent 1px),
    linear-gradient(90deg, #323640 1px, transparent 1px);
  background-size: 48px 48px;
  mask-image: radial-gradient(ellipse, #000, transparent 70%);
}
.welcome-content {
  position: relative;
  text-align: center;
  margin-top: -30px;
}
.welcome-actions {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}
.welcome-actions .primary {
  min-width: 220px;
}
.welcome-settings {
  height: 30px;
  padding: 0 12px;
  border: 1px solid #343a46;
  border-radius: 3px;
  background: transparent;
  color: #9ba4b3;
  font-size: 11px;
  cursor: pointer;
}
.welcome-settings:hover {
  border-color: #505b6d;
  background: #20252e;
  color: #d7dce5;
}
.welcome-actions button:focus-visible {
  outline: 2px solid #d57b4c;
  outline-offset: 3px;
}
.welcome-symbol {
  font-size: 38px;
  color: #d57b4c;
  margin-bottom: 26px;
}
.eyebrow {
  font-size: 9px;
  letter-spacing: 0.2em;
  color: #8b929e;
}
.welcome h1 {
  font-size: 40px;
  line-height: 1.18;
  letter-spacing: -0.04em;
  font-weight: 550;
  margin: 15px 0;
}
.welcome h1 span {
  color: #d57b4c;
}
.welcome p {
  color: #858c98;
  font-size: 12px;
  margin: 0 0 30px;
}
.primary {
  height: 36px;
  padding: 0 14px;
  background: #bd693f;
  border: 1px solid #d08056;
  border-radius: 3px;
  color: white;
}
.drop-note {
  color: #666d78;
  font-size: 10px;
  margin-top: 13px;
}
.welcome-foot {
  margin-top: 36px;
  color: #777e89;
  font-size: 10px;
}
.recent-files {
  display: grid;
  gap: 5px;
  margin: 20px auto 0;
  width: min(420px, 80vw);
  text-align: left;
}
.recent-files span {
  color: #777e89;
  font-size: 9px;
  letter-spacing: 0.12em;
}
.recent-files button {
  padding: 5px 8px;
  border: 1px solid #30343e;
  background: #181a20;
  text-align: left;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
