<script setup lang="ts">
import { hexWorkspace } from '../lib/workbench-state'
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { DockviewVue, themeDark, type DockviewApi, type DockviewReadyEvent } from 'dockview-vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import 'dockview-vue/dist/styles/dockview.css'
import { builtinEngines, type EngineId, type EngineInfo } from '../../../shared/engines'
import type {
  AnalysisApi,
  BinaryFunction,
  BinaryInfo,
  BinaryOverview,
  Instruction,
  ControlFlowGraph,
  FunctionCallGraph,
  CrossReference
} from '../../../shared/types'
import type { ProjectAnnotation } from '../../../shared/project'
import { useNavigationStore } from '../stores/navigation'
import DisassemblyView from '../views/DisassemblyView.vue'
import LinearDisassemblyView from '../views/LinearDisassemblyView.vue'
import SearchView from '../views/SearchView.vue'
import BackgroundTasksView from '../views/BackgroundTasksView.vue'
import type { SearchAnnotation } from '../../../shared/search'
import type { NavigationView } from '../lib/navigation-target'
import GraphView from '../views/GraphView.vue'
import FunctionCallGraphView from '../views/FunctionCallGraphView.vue'
import HexView from '../views/HexView.vue'
import IntermediateRepresentationView from '../views/IntermediateRepresentationView.vue'
import DecompilerView from '../views/DecompilerView.vue'
import BinaryOverviewView from '../views/BinaryOverview.vue'
import MemoryMapView from '../views/MemoryMapView.vue'
import {
  emptyProjectAnnotations,
  loadProjectAnnotations,
  saveProjectAnnotations,
  setBookmarkNote,
  setFunctionAnnotation,
  setInstructionComment,
  type ProjectAnnotations
} from '../lib/project-annotations'
const props = defineProps<{
  active?: boolean
  engines?: EngineInfo[]
  engineId?: EngineId
  api: AnalysisApi
  projectWorkspace?: Record<string, unknown>
  projectMode?: boolean
  projectReadOnly?: boolean
  sessionId: string
  info: BinaryInfo
  overview: BinaryOverview | null
  overviewLoading: boolean
  overviewError: string
  functions: BinaryFunction[]
  instructions: Instruction[]
  graph: ControlFlowGraph | null
  callGraph: FunctionCallGraph | null
  graphLoading: boolean
  graphError: string
  callGraphLoading: boolean
  callGraphError: string
  selected: BinaryFunction | null
  busy: boolean
  analysisMode: 'fast' | 'full'
  status: string
  analysisRevision?: number
  logs: string[]
  engine: string
  error: string
}>()
const emit = defineEmits<{
  compare: []
  engineChange: [id: EngineId]
  engineSettings: []
  select: [fn: BinaryFunction]
  navigate: [address: string, view?: NavigationView]
  close: []
  analyze: [mode: 'fast' | 'full']
  analysisModeChange: [mode: 'fast' | 'full']
  stop: []
  clearError: []
  open: []
  history: [direction: 'back' | 'forward']
  graphRequest: []
  callGraphRequest: []
  commandPalette: []
  workspaceChanged: []
}>()
const navigation = useNavigationStore()
const searchRef = shallowRef<InstanceType<typeof SearchView>>()
const decompilerRef = shallowRef<InstanceType<typeof DecompilerView>>()
const irViewerRef = shallowRef<InstanceType<typeof IntermediateRepresentationView>>()
const disassemblyMode = ref<'function' | 'linear'>(
  props.projectWorkspace?.disassemblyMode === 'linear' ? 'linear' : 'function'
)
const hexTarget = ref<{ address: string; mode: 'virtual' | 'offset'; revision: number } | null>(
  hexWorkspace(props.projectWorkspace?.hexTarget)
)
const searchAnnotations = computed<SearchAnnotation[]>(() => {
  const entries = new Map<string, SearchAnnotation>()
  const add = (address: string, comment?: string, bookmark?: string): void => {
    const previous = entries.get(address) || { address }
    entries.set(address, {
      address,
      comment: [previous.comment, comment].filter(Boolean).join('\n') || undefined,
      bookmark: bookmark || previous.bookmark
    })
  }
  for (const [address, value] of Object.entries(annotations.value.functions))
    add(address, [value.name, value.comment].filter(Boolean).join(' · '))
  for (const [address, comment] of Object.entries(annotations.value.instructions))
    add(address, comment)
  for (const bookmark of bookmarks.value)
    add(
      bookmark.address,
      undefined,
      [bookmark.label, annotations.value.bookmarkNotes[bookmark.address]]
        .filter(Boolean)
        .join(' · ')
    )
  return [...entries.values()]
})
function navigateSearch(address: string, mode: 'virtual' | 'offset'): void {
  if (mode === 'offset') {
    hexTarget.value = { address, mode, revision: (hexTarget.value?.revision ?? 0) + 1 }
    openSelectedView('hex')
  } else {
    hexTarget.value = null
    emit('navigate', address)
  }
}
function navigateToView(address: string, view: NavigationView): void {
  if (view === 'hex')
    hexTarget.value = { address, mode: 'virtual', revision: (hexTarget.value?.revision ?? 0) + 1 }
  emit('navigate', address, view)
  if (view === 'xrefs') void loadXrefs(address)
}
watch(
  () => navigation.currentAddress,
  () => {
    if (hexTarget.value?.mode === 'virtual') hexTarget.value = null
  }
)
interface Bookmark {
  address: string
  label: string
}
const nav = ref('Functions'),
  xrefs = shallowRef<CrossReference[]>([]),
  xrefsLoading = ref(false),
  xrefsError = ref(''),
  query = ref(
    typeof props.projectWorkspace?.functionQuery === 'string'
      ? props.projectWorkspace.functionQuery
      : ''
  ),
  table = shallowRef<unknown[]>([]),
  tableLoading = ref(false),
  tableError = ref(''),
  dockApi = shallowRef<DockviewApi>(),
  activePanelId = ref('disassembly'),
  functionSort = ref<'address' | 'name' | 'size'>(
    props.projectWorkspace?.functionSort === 'name'
      ? 'name'
      : props.projectWorkspace?.functionSort === 'size'
        ? 'size'
        : 'address'
  ),
  bookmarks = ref<Bookmark[]>([]),
  annotations = shallowRef<ProjectAnnotations>(emptyProjectAnnotations()),
  functionViewport = ref<HTMLElement | null>(null),
  xrefViewport = ref<HTMLElement | null>(null)
const tableViewport = ref<HTMLElement | null>(null)
const visibleFunctions = computed(() => {
  const needle = query.value.toLowerCase().trim()
  const filtered = props.functions.filter(
    (fn) =>
      !needle ||
      fn.name.toLowerCase().includes(needle) ||
      displayFunctionName(fn).toLowerCase().includes(needle) ||
      fn.address.toLowerCase().includes(needle)
  )
  return [...filtered].sort((a, b) => {
    if (functionSort.value === 'name')
      return displayFunctionName(a).localeCompare(displayFunctionName(b))
    const left = BigInt(functionSort.value === 'address' ? a.address : a.size)
    const right = BigInt(functionSort.value === 'address' ? b.address : b.size)
    return left < right ? -1 : left > right ? 1 : 0
  })
})
const functionVirtualizer = useVirtualizer(
  computed(() => ({
    count: visibleFunctions.value.length,
    getScrollElement: () => functionViewport.value,
    estimateSize: () => 47,
    overscan: 10
  }))
)
const functionRows = computed(() => functionVirtualizer.value.getVirtualItems())
const hexAddress = computed(() => {
  const selectedAddress = navigation.currentAddress
  const op = props.instructions.find((op) => op.address === selectedAddress)
  return (
    op?.byteAddress ??
    (selectedAddress === props.selected?.address ? props.selected?.byteAddress : undefined) ??
    selectedAddress
  )
})
const navigationSegments = computed(() => props.overview?.segments ?? [])
const navigationRange = computed(() => {
  if (!navigationSegments.value.length) return null
  const starts = navigationSegments.value.map((segment) => BigInt(segment.address))
  const ends = navigationSegments.value.map(
    (segment) => BigInt(segment.address) + BigInt(segment.virtualSize)
  )
  const min = starts.reduce((a, b) => (a < b ? a : b))
  const max = ends.reduce((a, b) => (a > b ? a : b))
  return max > min ? { min, max, span: max - min } : null
})
const navigationMarker = computed(() => {
  if (!navigation.currentAddress || !navigationRange.value) return null
  try {
    const point = BigInt(navigation.currentAddress)
    const { min, max, span } = navigationRange.value
    if (point < min || point > max) return null
    return Number(((point - min) * 10000n) / span) / 100
  } catch {
    return null
  }
})
const tableVirtualizer = useVirtualizer(
  computed(() => ({
    count: tableLoading.value || tableError.value ? 0 : table.value.length,
    getScrollElement: () => tableViewport.value,
    estimateSize: () => 42,
    overscan: 12
  }))
)
const xrefVirtualizer = useVirtualizer(
  computed(() => ({
    count: xrefs.value.length,
    getScrollElement: () => xrefViewport.value,
    estimateSize: () => 24,
    overscan: 16
  }))
)
watch(
  () => props.selected?.address,
  () => {
    if (activePanelId.value === 'graph') emit('graphRequest')
    if (activePanelId.value === 'callgraph') emit('callGraphRequest')
  }
)
const annotatedInstructions = computed(() =>
  props.instructions.map((instruction) => ({
    ...instruction,
    comment: annotations.value.instructions[instruction.address] || instruction.comment
  }))
)
const selectedFunctionComment = computed(() =>
  props.selected ? annotations.value.functions[props.selected.address]?.comment || '' : ''
)
const annotatedCallGraph = computed<FunctionCallGraph | null>(() => {
  if (!props.callGraph) return null
  return {
    ...props.callGraph,
    nodes: props.callGraph.nodes.map((node) => ({
      ...node,
      name: annotations.value.functions[node.address]?.name || node.name
    }))
  }
})
watch(
  () => props.info.path,
  (path) => {
    if (props.projectMode) {
      const saved = props.projectWorkspace?.annotations as ProjectAnnotations | undefined
      annotations.value = saved || emptyProjectAnnotations()
      bookmarks.value = (props.projectWorkspace?.bookmarks as Bookmark[] | undefined) || []
      return
    }
    const hasLegacy =
      localStorage.getItem(`binary-studio-annotations:${path}`) ||
      localStorage.getItem(`binary-studio-bookmarks:${path}`)
    if (
      hasLegacy &&
      !confirm(
        'Legacy annotations are identified only by file path, without SHA256. Confirm these records belong to this binary before importing them. The original local data will be preserved.'
      )
    ) {
      annotations.value = emptyProjectAnnotations()
      bookmarks.value = []
      return
    }
    annotations.value = loadProjectAnnotations(localStorage, path)
    try {
      const saved: unknown = JSON.parse(
        localStorage.getItem(`binary-studio-bookmarks:${path}`) || '[]'
      )
      bookmarks.value = Array.isArray(saved)
        ? saved.filter(
            (item): item is Bookmark =>
              typeof item === 'object' &&
              item !== null &&
              'address' in item &&
              typeof item.address === 'string' &&
              'label' in item &&
              typeof item.label === 'string'
          )
        : []
    } catch {
      bookmarks.value = []
    }
  },
  { immediate: true }
)
async function loadTable(kind: string): Promise<void> {
  nav.value = kind
  tableError.value = ''
  tableLoading.value = true
  const loaders = {
    Strings: props.api.getStrings,
    Symbols: props.api.getSymbols,
    Sections: props.api.getSections,
    Imports: props.api.getImports,
    Exports: props.api.getExports
  }
  const loader = loaders[kind as keyof typeof loaders]
  table.value = []
  try {
    if (loader) table.value = await loader(props.sessionId)
  } catch (cause) {
    tableError.value = String(cause)
  } finally {
    tableLoading.value = false
  }
}
function onRenameFunction(): void {
  const fn = props.selected
  if (!fn) return
  const current = annotations.value.functions[fn.address]
  const name = prompt('Function name', current?.name || fn.name)
  if (name !== null)
    persistAnnotations(setFunctionAnnotation(annotations.value, fn.address, { name }))
}
function onCommentFunction(): void {
  const fn = props.selected
  if (!fn) return
  const current = annotations.value.functions[fn.address]
  const comment = prompt('Function comment', current?.comment || '')
  if (comment !== null)
    persistAnnotations(setFunctionAnnotation(annotations.value, fn.address, { comment }))
}
function onCommentInstruction(): void {
  if (navigation.currentAddress) editInstructionComment(navigation.currentAddress)
}
function onBookmarkNote(): void {
  const address = navigation.currentAddress || props.selected?.address
  if (address) editBookmarkNote(address)
}
onMounted(() => {
  window.addEventListener('binary-studio:toggle-graph', toggleGraph)
  window.addEventListener('binary-studio:show-xrefs', showXrefs)
  window.addEventListener('binary-studio:show-panel', handleShowPanel)
  window.addEventListener('binary-studio:reset-layout', resetLayout)
  window.addEventListener('binary-studio:add-bookmark', addBookmark)
  window.addEventListener('binary-studio:rename-function', onRenameFunction)
  window.addEventListener('binary-studio:comment-function', onCommentFunction)
  window.addEventListener('binary-studio:comment-instruction', onCommentInstruction)
  window.addEventListener('binary-studio:bookmark-note', onBookmarkNote)
})
onUnmounted(() => {
  window.removeEventListener('binary-studio:toggle-graph', toggleGraph)
  window.removeEventListener('binary-studio:show-xrefs', showXrefs)
  window.removeEventListener('binary-studio:show-panel', handleShowPanel)
  window.removeEventListener('binary-studio:reset-layout', resetLayout)
  window.removeEventListener('binary-studio:add-bookmark', addBookmark)
  window.removeEventListener('binary-studio:rename-function', onRenameFunction)
  window.removeEventListener('binary-studio:comment-function', onCommentFunction)
  window.removeEventListener('binary-studio:comment-instruction', onCommentInstruction)
  window.removeEventListener('binary-studio:bookmark-note', onBookmarkNote)
})
function handleShowPanel(event: Event): void {
  const panel = (event as CustomEvent<string>).detail
  if (panel === 'disassembly') dockApi.value?.getPanel(panel)?.api.setActive()
  else openSelectedView(panel)
}
function selectFunctionAt(index: number): void {
  const fn = visibleFunctions.value[index]
  if (fn) emit('select', fn)
}
function openPanel(id: string, title: string): void {
  const existing = dockApi.value?.getPanel(id)
  if (existing) {
    existing.api.setActive()
    return
  }
  dockApi.value?.addPanel({
    id,
    component: id,
    title,
    position: { referencePanel: 'disassembly', direction: 'within' }
  })
}
function openSelectedView(id: string): void {
  if (id === 'linear') {
    disassemblyMode.value = 'linear'
    dockApi.value?.getPanel('disassembly')?.api.setActive()
    return
  }
  if (id === 'disassembly') {
    dockApi.value?.getPanel('disassembly')?.api.setActive()
    return
  }
  const titles: Record<string, string> = {
    search: 'Global Search',
    tasks: 'Background Tasks',
    ir: 'IR Viewer',
    overview: 'Overview',
    memorymap: 'Memory Map',
    graph: 'Graph View',
    callgraph: 'Function Call Graph',
    hex: 'Hex View',
    decompiler: 'Decompiler',
    xrefs: 'Xrefs',
    output: 'Output'
  }
  const title = titles[id]
  if (title) openPanel(id, title)
}
function addBookmark(): void {
  if (props.projectReadOnly) return
  const address = navigation.currentAddress || props.selected?.address
  if (!address || bookmarks.value.some((bookmark) => bookmark.address === address)) return
  const fn = props.functions.find((item) => item.address === address) || props.selected
  bookmarks.value = [...bookmarks.value, { address, label: displayFunctionName(fn) || address }]
  emit('workspaceChanged')
  if (!props.projectMode)
    localStorage.setItem(
      `binary-studio-bookmarks:${props.info.path}`,
      JSON.stringify(bookmarks.value)
    )
}
function persistAnnotations(value: ProjectAnnotations): void {
  if (props.projectReadOnly) return
  annotations.value = value
  if (!props.projectMode) saveProjectAnnotations(localStorage, props.info.path, value)
  emit('workspaceChanged')
}
function displayFunctionName(fn: BinaryFunction | null | undefined): string {
  if (!fn) return ''
  return annotations.value.functions[fn.address]?.name || fn.name
}
function editFunctionAnnotation(fn: BinaryFunction | null | undefined): void {
  if (props.projectReadOnly) return
  if (!fn) return
  const current = annotations.value.functions[fn.address]
  const name = prompt('Function name', current?.name || fn.name)
  if (name === null) return
  const comment = prompt('Function comment', current?.comment || '')
  if (comment === null) return
  persistAnnotations(setFunctionAnnotation(annotations.value, fn.address, { name, comment }))
}
function editSelectedFunction(): void {
  editFunctionAnnotation(props.selected)
}
function editInstructionComment(address: string): void {
  if (props.projectReadOnly) return
  const current = annotations.value.instructions[address] || ''
  const comment = prompt(`Comment for ${address}`, current)
  if (comment === null) return
  persistAnnotations(setInstructionComment(annotations.value, address, comment))
}
function editBookmarkNote(address: string): void {
  if (props.projectReadOnly) return
  let bookmark = bookmarks.value.find((item) => item.address === address)
  if (!bookmark) {
    const fn = props.functions.find((item) => item.address === address)
    bookmark = { address, label: displayFunctionName(fn) || address }
    bookmarks.value = [...bookmarks.value, bookmark]
    emit('workspaceChanged')
    if (!props.projectMode)
      localStorage.setItem(
        `binary-studio-bookmarks:${props.info.path}`,
        JSON.stringify(bookmarks.value)
      )
  }
  const note = prompt(
    `Bookmark note for ${bookmark.label}`,
    annotations.value.bookmarkNotes[address] || ''
  )
  if (note === null) return
  persistAnnotations(setBookmarkNote(annotations.value, address, note))
}
function removeBookmark(address: string): void {
  if (props.projectReadOnly) return
  bookmarks.value = bookmarks.value.filter((bookmark) => bookmark.address !== address)
  emit('workspaceChanged')
  if (!props.projectMode)
    localStorage.setItem(
      `binary-studio-bookmarks:${props.info.path}`,
      JSON.stringify(bookmarks.value)
    )
}
function bookmarkLabel(bookmark: Bookmark): string {
  const fn = props.functions.find((item) => item.address === bookmark.address)
  return displayFunctionName(fn) || bookmark.label
}
function goToAddress(): void {
  const value = prompt('Virtual address (hex)')
  if (value) emit('navigate', value)
}
let xrefRequest = 0
async function loadXrefs(address = navigation.currentAddress): Promise<void> {
  if (!address) return
  const current = ++xrefRequest
  const session = props.sessionId
  xrefsLoading.value = true
  xrefsError.value = ''
  xrefs.value = []
  try {
    const result = await props.api.getXrefsTo(session, address)
    if (current === xrefRequest && session === props.sessionId) xrefs.value = result
  } catch (cause) {
    if (current === xrefRequest) xrefsError.value = String(cause)
  } finally {
    if (current === xrefRequest) xrefsLoading.value = false
  }
}
async function showXrefs(): Promise<void> {
  openPanel('xrefs', 'Xrefs')
  await loadXrefs()
}
function toggleGraph(): void {
  const active = dockApi.value?.activePanel?.id
  dockApi.value?.getPanel(active === 'graph' ? 'disassembly' : 'graph')?.api.setActive()
}
function onReady(event: DockviewReadyEvent): void {
  const api = event.api
  dockApi.value = api
  const saved = props.projectWorkspace?.layout
    ? JSON.stringify(props.projectWorkspace.layout)
    : localStorage.getItem('binary-studio-layout')
  if (saved) {
    try {
      const layout = JSON.parse(saved)
      if (layout?.grid?.height > 0 && layout?.grid?.width > 0) api.fromJSON(layout)
    } catch {
      api.clear()
      // Preserve legacy data for recovery.
    }
  }
  if (!api.totalPanels) addDefaultPanels(api)
  else if (!api.getPanel('functions') || !api.getPanel('disassembly')) addDefaultPanels(api)
  activePanelId.value = api.activePanel?.id ?? 'disassembly'
  api.onDidActivePanelChange((event) => {
    activePanelId.value = event.panel?.id ?? ''
    if (activePanelId.value === 'graph') emit('graphRequest')
    if (activePanelId.value === 'callgraph') emit('callGraphRequest')
  })
  api.onDidLayoutChange(() => {
    if (!props.projectMode)
      localStorage.setItem('binary-studio-layout', JSON.stringify(api.toJSON()))
    emit('workspaceChanged')
  })
  if (activePanelId.value === 'graph') emit('graphRequest')
  if (activePanelId.value === 'callgraph') emit('callGraphRequest')
}
function addDefaultPanels(api: DockviewApi): void {
  if (!api.getPanel('functions'))
    api.addPanel({ id: 'functions', component: 'functions', title: 'Functions', initialWidth: 275 })
  if (!api.getPanel('disassembly'))
    api.addPanel({
      id: 'disassembly',
      component: 'disassembly',
      title: 'Disassembly',
      position: { referencePanel: 'functions', direction: 'right' },
      initialWidth: 800
    })
  if (!api.getPanel('overview'))
    api.addPanel({
      id: 'overview',
      component: 'overview',
      title: 'Overview',
      position: { referencePanel: 'disassembly', direction: 'within' }
    })
  if (!api.getPanel('graph'))
    api.addPanel({
      id: 'graph',
      component: 'graph',
      title: 'Graph View',
      position: { referencePanel: 'disassembly', direction: 'within' }
    })
  if (!api.getPanel('callgraph'))
    api.addPanel({
      id: 'callgraph',
      component: 'callgraph',
      title: 'Function Call Graph',
      position: { referencePanel: 'disassembly', direction: 'within' }
    })
  if (!api.getPanel('hex'))
    api.addPanel({
      id: 'hex',
      component: 'hex',
      title: 'Hex View',
      position: { referencePanel: 'disassembly', direction: 'within' }
    })
  if (!api.getPanel('decompiler'))
    api.addPanel({
      id: 'decompiler',
      component: 'decompiler',
      title: 'Decompiler',
      position: { referencePanel: 'disassembly', direction: 'right' },
      initialWidth: 470
    })
  if (!api.getPanel('xrefs'))
    api.addPanel({
      id: 'xrefs',
      component: 'xrefs',
      title: 'Xrefs',
      position: { referencePanel: 'disassembly', direction: 'below' },
      initialHeight: 160
    })
  if (!api.getPanel('output'))
    api.addPanel({
      id: 'output',
      component: 'output',
      title: 'Output',
      position: { referencePanel: 'disassembly', direction: 'below' },
      initialHeight: 160
    })
  const width = Math.max(900, api.width)
  api.getPanel('functions')?.api.setSize({ width: props.projectMode ? 220 : 275 })
  api.getPanel('decompiler')?.api.setSize({ width: Math.round(width * 0.32) })
  api.getPanel('disassembly')?.api.setActive()
}
async function saveIR(data: unknown): Promise<void> {
  try {
    await props.api.saveAnalysisData(
      JSON.parse(JSON.stringify({ sessionId: props.sessionId, data })),
      'json'
    )
  } catch (cause) {
    alert(String(cause))
  }
}
function resetLayout(): void {
  // Legacy layout remains available as a backup.
  dockApi.value?.clear()
  if (dockApi.value) addDefaultPanels(dockApi.value)
}
defineExpose({
  navigateSearch,
  importLegacy: () => {
    if (
      props.projectReadOnly ||
      !confirm(
        'Import legacy annotations and bookmarks identified only by this file path? Confirm the original records belong to the SHA256-verified binary currently shown. Local backups will be retained.'
      )
    )
      return
    annotations.value = loadProjectAnnotations(localStorage, props.info.path)
    try {
      const saved: unknown = JSON.parse(
        localStorage.getItem(`binary-studio-bookmarks:${props.info.path}`) || '[]'
      )
      bookmarks.value = Array.isArray(saved)
        ? saved.filter(
            (row): row is Bookmark =>
              row &&
              typeof row.address === 'string' &&
              /^0x[\da-f]+$/i.test(row.address) &&
              typeof row.label === 'string'
          )
        : []
    } catch {
      bookmarks.value = []
    }
    emit('workspaceChanged')
  },
  applyRecords: (records: ProjectAnnotation[], binaryId?: string) => {
    if (!binaryId) return
    const next = emptyProjectAnnotations()
    const marks: Bookmark[] = []
    for (const row of records.filter((row) => row.binaryId === binaryId && row.address)) {
      const address = row.address!
      if (row.kind === 'function-name')
        next.functions[address] = { ...next.functions[address], name: row.content }
      if (row.kind === 'function-comment')
        next.functions[address] = { ...next.functions[address], comment: row.content }
      if (row.kind === 'instruction-comment') next.instructions[address] = row.content
      if (row.kind === 'bookmark') {
        marks.push({ address, label: row.content })
        next.bookmarkNotes[address] = row.content
      }
    }
    annotations.value = next
    bookmarks.value = marks
  },
  exportWorkspace: () => ({
    disassemblyMode: disassemblyMode.value,
    hexTarget: hexTarget.value,
    functionQuery: query.value,
    functionSort: functionSort.value,
    decompiler: decompilerRef.value?.exportWorkspace() ?? props.projectWorkspace?.decompiler,
    search: searchRef.value?.exportWorkspace() ?? props.projectWorkspace?.search,
    ir: irViewerRef.value?.exportWorkspace() ?? props.projectWorkspace?.ir,
    annotations: annotations.value,
    bookmarks: bookmarks.value,
    layout: dockApi.value?.toJSON() ?? props.projectWorkspace?.layout ?? null
  })
})
</script>
<template>
  <div class="workbench-shell">
    <header class="toolbar">
      <div class="brand"><span class="brand-mark">B</span><b>BINARY STUDIO</b></div>
      <div class="toolbar-group file-actions">
        <button class="primary-tool" title="Open binary (⌘O)" @click="emit('open')">Open</button>
        <button title="Back" :disabled="!navigation.canGoBack" @click="emit('history', 'back')">
          ←
        </button>
        <button
          title="Forward"
          :disabled="!navigation.canGoForward"
          @click="emit('history', 'forward')"
        >
          →
        </button>
      </div>
      <div class="tool-sep" />
      <div class="toolbar-group analysis-actions">
        <select
          aria-label="Analysis Engine"
          :value="engineId"
          :disabled="!engines?.length"
          @change="emit('engineChange', ($event.target as HTMLSelectElement).value as EngineId)"
        >
          <option v-if="!engines?.some((item) => item.id === engineId)" :value="engineId">
            {{ builtinEngines.find((item) => item.id === engineId)?.name ?? engineId }} ·
            {{ info.engineVersion }}
          </option>
          <option
            v-for="item in engines"
            :key="item.id"
            :value="item.id"
            :disabled="!item.available || !item.enabled"
          >
            {{ item.name }} · {{ item.available ? item.version : 'Unavailable' }}
          </option>
        </select>
        <button title="Settings: Analysis Engines" @click="emit('engineSettings')">Engines</button>
        <select
          :value="analysisMode"
          :disabled="busy"
          aria-label="Analysis mode"
          @change="
            emit(
              'analysisModeChange',
              ($event.target as HTMLSelectElement).value as 'fast' | 'full'
            )
          "
        >
          <option
            value="fast"
            :disabled="
              !builtinEngines
                .find((engine) => engine.id === engineId)
                ?.analysisModes.some((mode) => mode === 'fast')
            "
          >
            Fast
          </option>
          <option
            value="full"
            :disabled="
              !builtinEngines
                .find((engine) => engine.id === engineId)
                ?.analysisModes.some((mode) => mode === 'full')
            "
          >
            Full
          </option>
        </select>
        <button class="primary-tool" :disabled="busy" @click="emit('analyze', analysisMode)">
          {{ busy ? 'Analyzing…' : 'Analyze' }}
        </button>
        <button title="Stop analysis" :disabled="!busy" @click="emit('stop')">Stop</button>
      </div>
      <div class="tool-sep" />
      <div class="toolbar-group navigation-actions">
        <button @click="goToAddress">Go to address</button>
        <button
          :disabled="!selected && !navigation.currentAddress"
          title="Bookmark current address"
          @click="addBookmark"
        >
          Bookmark
        </button>
      </div>
      <div class="toolbar-group view-actions">
        <select
          aria-label="Open view"
          @change="
            openSelectedView(($event.target as HTMLSelectElement).value)
            ;($event.target as HTMLSelectElement).value = ''
          "
        >
          <option value="">Open view…</option>
          <option value="disassembly">Disassembly</option>
          <option value="linear">Linear Disassembly</option>
          <option value="search">Global Search</option>
          <option value="tasks">Background Tasks</option>
          <option value="overview">Overview</option>
          <option value="memorymap">Memory Map</option>
          <option value="graph">Graph</option>
          <option value="callgraph">Function Calls</option>
          <option value="hex">Hex</option>
          <option value="ir">IR Viewer</option>
          <option value="decompiler">Decompiler</option>
          <option value="xrefs">Xrefs</option>
          <option value="output">Output</option>
        </select>
        <button title="Restore the default workspace layout" @click="resetLayout">
          Reset layout
        </button>
        <button :disabled="busy" @click="emit('compare')">Compare Engines</button>
        <button title="Open command palette (⌘⇧P)" @click="emit('commandPalette')">Commands</button>
      </div>
      <div class="toolbar-spacer" />
      <span class="engine-tag"><i />{{ engine }}</span>
    </header>
    <div class="dock-host">
      <DockviewVue style="height: 100%; width: 100%" :theme="themeDark" @ready="onReady">
        <template #panel-functions
          ><div class="function-pane">
            <div class="side-tabs">
              <button
                v-for="kind in [
                  'Functions',
                  'Bookmarks',
                  'Symbols',
                  'Strings',
                  'Sections',
                  'Imports',
                  'Exports'
                ]"
                :key="kind"
                :class="{ sel: nav === kind }"
                @click="kind === 'Functions' ? (nav = kind) : loadTable(kind)"
              >
                {{ kind }}
              </button>
            </div>
            <template v-if="nav === 'Functions'"
              ><div class="pane-heading">
                FUNCTIONS <span>{{ visibleFunctions.length }}</span>
                <button
                  class="edit-function"
                  :disabled="!selected"
                  title="Rename or comment on the selected function"
                  @click="editSelectedFunction"
                >
                  Edit
                </button>
              </div>
              <input v-model="query" class="search" placeholder="Filter functions" />
              <select v-model="functionSort" class="function-sort" aria-label="Sort functions">
                <option value="address">Sort by address</option>
                <option value="name">Sort by name</option>
                <option value="size">Sort by size</option>
              </select>
              <div v-if="selectedFunctionComment" class="function-annotation-note">
                {{ selectedFunctionComment }}
              </div>
              <div ref="functionViewport" class="function-list">
                <div
                  class="function-virtual-space"
                  :style="{ height: `${functionVirtualizer.getTotalSize()}px` }"
                >
                  <button
                    v-for="row in functionRows"
                    :key="visibleFunctions[row.index]?.address"
                    :ref="(el) => functionVirtualizer.measureElement(el as Element)"
                    :data-index="row.index"
                    :style="{ transform: `translateY(${row.start}px)` }"
                    :class="{ chosen: selected?.address === visibleFunctions[row.index]?.address }"
                    :title="
                      annotations.functions[visibleFunctions[row.index]?.address || '']?.comment ||
                      visibleFunctions[row.index]?.name
                    "
                    @click="selectFunctionAt(row.index)"
                    @contextmenu.prevent="editFunctionAnnotation(visibleFunctions[row.index])"
                  >
                    <span class="fn-name">{{
                      displayFunctionName(visibleFunctions[row.index])
                    }}</span><span class="fn-meta"
                      ><span>{{ visibleFunctions[row.index]?.address }}</span
                      ><span>{{ visibleFunctions[row.index]?.size }} B</span></span
                    >
                  </button>
                </div>
              </div></template
            >
            <div v-else-if="nav === 'Bookmarks'" class="table-list bookmark-list">
              <div v-for="bookmark in bookmarks" :key="bookmark.address" class="bookmark-row">
                <button class="bookmark-target" @click="emit('navigate', bookmark.address)">
                  <span>{{ bookmarkLabel(bookmark) }}</span><code>{{ bookmark.address }}</code>
                  <small v-if="annotations.bookmarkNotes[bookmark.address]">
                    {{ annotations.bookmarkNotes[bookmark.address] }}
                  </small>
                </button>
                <button
                  class="bookmark-action"
                  :title="annotations.bookmarkNotes[bookmark.address] ? 'Edit note' : 'Add note'"
                  @click="editBookmarkNote(bookmark.address)"
                >
                  Note
                </button>
                <button
                  class="remove-bookmark"
                  title="Remove bookmark"
                  @click="removeBookmark(bookmark.address)"
                >
                  ×
                </button>
              </div>
              <div v-if="!bookmarks.length" class="table-state">No bookmarks yet</div>
            </div>
            <div v-else ref="tableViewport" class="table-list">
              <div v-if="tableLoading" class="table-state">Loading {{ nav.toLowerCase() }}…</div>
              <div v-else-if="tableError" class="table-state error-line">{{ tableError }}</div>
              <div v-else-if="!table.length" class="table-state">
                No {{ nav.toLowerCase() }} found
              </div>
              <div
                v-else
                class="table-virtual-space"
                :style="{ height: `${tableVirtualizer.getTotalSize()}px` }"
              >
                <div
                  v-for="row in tableVirtualizer.getVirtualItems()"
                  :key="row.index"
                  class="table-row"
                  :style="{ transform: `translateY(${row.start}px)` }"
                >
                  {{ JSON.stringify(table[row.index]) }}
                </div>
              </div>
            </div>
          </div></template
        >
        <template #panel-disassembly>
          <div class="disassembly-container">
            <div class="disassembly-mode" role="group" aria-label="Disassembly mode">
              <button
                :aria-pressed="disassemblyMode === 'function'"
                @click="disassemblyMode = 'function'"
              >
                Function Mode
              </button>
              <button
                :aria-pressed="disassemblyMode === 'linear'"
                @click="disassemblyMode = 'linear'"
              >
                Linear Mode
              </button>
            </div>
            <DisassemblyView
              v-if="disassemblyMode === 'function'"
              :instructions="annotatedInstructions"
              :current-address="navigation.currentAddress"
              :function-name="displayFunctionName(selected)"
              @navigate="emit('navigate', $event)"
              @select="navigation.selectInstruction($event.address)"
              @edit-comment="editInstructionComment"
            />
            <LinearDisassemblyView
              v-else
              :api="api"
              :session-id="sessionId"
              :engine-id="engineId || 'rizin'"
              :current-address="navigation.currentAddress"
              :functions="functions"
              @navigate="emit('navigate', $event)"
              @select="navigation.selectInstruction($event.address)"
              @hex="navigateToView($event, 'hex')"
              @xrefs="navigateToView($event, 'xrefs')"
              @decompile="navigateToView($event, 'decompiler')"
            />
          </div>
        </template>
        <template #panel-search
          ><SearchView
            ref="searchRef"
            :workspace="projectWorkspace?.search"
            :api="api"
            :session-id="sessionId"
            :engine-id="engineId"
            :current-address="navigation.currentAddress"
            :annotations="searchAnnotations"
            @navigate="navigateSearch"
        /></template>
        <template #panel-tasks><BackgroundTasksView :api="api" :session-id="sessionId" /></template>
        <template #panel-overview
          ><BinaryOverviewView
            :overview="overview"
            :loading="overviewLoading"
            :error="overviewError"
            @navigate="emit('navigate', $event)"
        /></template>
        <template #panel-memorymap
          ><MemoryMapView
            :api="api"
            :session-id="sessionId"
            :endian="info.endian"
            @navigate="emit('navigate', $event)"
            @hex="navigateToView($event, 'hex')"
        /></template>
        <template #panel-graph
          ><GraphView
            :graph="graph"
            :current-address="navigation.currentAddress"
            :loading="graphLoading"
            :error="graphError"
            @navigate="emit('navigate', $event)"
        /></template>
        <template #panel-callgraph
          ><FunctionCallGraphView
            :graph="annotatedCallGraph"
            :address-space="info.addressSpace"
            :current-address="selected?.address"
            :loading="callGraphLoading"
            :error="callGraphError"
            @navigate="emit('navigate', $event)"
        /></template>
        <template #panel-hex
          ><HexView
            :api="api"
            :session-id="sessionId"
            :address="hexTarget?.address || hexAddress"
            :address-mode="hexTarget?.mode || 'virtual'"
            :navigation-revision="hexTarget?.revision"
            :endian="info.endian"
            @navigate="emit('navigate', $event)"
        /></template>
        <template #panel-decompiler
          ><DecompilerView
            ref="decompilerRef"
            :workspace="projectWorkspace?.decompiler"
            :engine-id="engineId"
            :api="api"
            :session-id="sessionId"
            :fn="selected"
            :current-address="navigation.currentAddress"
            :analysis-revision="analysisRevision"
            :display-name="displayFunctionName(selected)"
            :function-comment="selected ? annotations.functions[selected.address]?.comment : ''"
            :enabled="active !== false && activePanelId === 'decompiler'"
            @navigate="emit('navigate', $event)"
        /></template>
        <template #panel-ir>
          <IntermediateRepresentationView
            ref="irViewerRef"
            :workspace="projectWorkspace?.ir"
            :api="api"
            :session-id="sessionId"
            :fn="selected"
            :engine-id="engineId"
            :current-address="navigation.currentAddress"
            :analysis-revision="analysisRevision"
            :enabled="active !== false && activePanelId === 'ir'"
            @navigate="emit('navigate', $event)"
            @export="saveIR"
          />
        </template>
        <template #panel-xrefs
          ><div ref="xrefViewport" class="output-panel">
            <div v-if="xrefsLoading">Loading cross references…</div>
            <div v-else-if="xrefsError" class="error-line">{{ xrefsError }}</div>
            <div
              v-else
              class="xref-virtual-space"
              :style="{ height: `${xrefVirtualizer.getTotalSize()}px` }"
            >
              <button
                v-for="row in xrefVirtualizer.getVirtualItems()"
                :key="row.index"
                class="xref-row"
                :style="{ transform: `translateY(${row.start}px)` }"
                @click="emit('navigate', xrefs[row.index]!.from)"
              >
                {{ xrefs[row.index]!.type }} · {{ xrefs[row.index]!.from }} →
                {{ xrefs[row.index]!.to }} {{ xrefs[row.index]!.flag || '' }}
              </button>
            </div>
            <div v-if="!xrefsLoading && !xrefsError && !xrefs.length">
              No references for current address (press X)
            </div>
          </div></template
        >
        <template #panel-output
          ><div class="output-panel">
            <div v-for="(line, index) in logs" :key="index">{{ line }}</div>
            <div v-if="error" class="error-line">{{ error }}</div>
            <div class="output-actions"><button @click="emit('clearError')">Clear</button></div>
          </div></template
        >
      </DockviewVue>
    </div>
    <div
      v-if="navigationSegments.length"
      class="navigation-band"
      aria-label="Binary navigation band"
    >
      <button
        v-for="(segment, index) in navigationSegments"
        :key="`${segment.name}:${index}`"
        :title="`${segment.name} · ${segment.address} · ${segment.permissions || 'Unknown'}`"
        :style="{
          flexGrow: Math.max(
            1,
            Number(
              BigInt(segment.virtualSize) > 1000000n ? BigInt(segment.virtualSize) / 1000000n : 1n
            )
          )
        }"
        @click="emit('navigate', segment.address)"
      />
      <i v-if="navigationMarker !== null" :style="{ left: `${navigationMarker}%` }" />
    </div>
    <footer>
      <span>{{ status }}</span><span>{{ info.name }}</span
      ><span>{{ info.format }} · {{ info.arch }} · {{ info.bits }} bit</span
      ><span>{{ navigation.currentAddress || info.entry }}</span
      ><span>{{ functions.length }} functions</span>
    </footer>
  </div>
</template>
<style scoped>
.disassembly-container {
  height: 100%;
  min-height: 0;
  display: flex;
  flex-direction: column;
}
.disassembly-container > .disassembly-view,
.disassembly-container > .linear-view {
  flex: 1;
  min-height: 0;
}
.disassembly-mode {
  display: flex;
  gap: 6px;
  padding: 4px 10px;
  background: #181b22;
  border-bottom: 1px solid #2a2e38;
}
.disassembly-mode button {
  border: 1px solid #363d48;
  background: #20242d;
  color: #9ba6b6;
  padding: 3px 8px;
  cursor: pointer;
  font-size: 10px;
}
.disassembly-mode button[aria-pressed='true'] {
  border-color: #d57b4c;
  color: #dfa76b;
}

.workbench-shell {
  min-width: 0;
  overflow: hidden;
  height: 100%;
  display: flex;
  flex-direction: column;
  background: var(--bs-canvas);
  color: var(--bs-text);
}
.toolbar {
  height: 44px;
  min-height: 44px;
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 0 14px;
  background: #181a20;
  border-bottom: 1px solid #292c35;
}
.brand {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-right: 10px;
  font-size: 10px;
  letter-spacing: 0.1em;
}
.brand-mark {
  display: grid;
  place-items: center;
  width: 21px;
  height: 21px;
  background: #bd693f;
  color: white;
  font-size: 14px;
  font-weight: bold;
}
.tool-sep {
  height: 18px;
  border-left: 1px solid #343741;
  margin: 0 5px;
}
.toolbar button {
  background: transparent;
  border: 0;
  color: #aeb4c0;
  padding: 6px 10px;
  font-size: 11px;
  white-space: nowrap;
}
.toolbar-group {
  display: flex;
  align-items: center;
  gap: 3px;
}
.toolbar-group select {
  height: 28px;
  padding: 0 7px;
  border: 1px solid #343944;
  background: #20232b;
  color: #bfc5cf;
  font-size: 10px;
}
.toolbar button.primary-tool {
  background: #a95735;
  color: #fff;
}
.toolbar button.primary-tool:hover:not(:disabled) {
  background: #c36a43;
}
.toolbar button:hover {
  background: #292d36;
  color: #fff;
}
.toolbar button:disabled {
  opacity: 0.4;
}
.toolbar-spacer {
  flex: 1;
}
.engine-tag {
  font-size: 10px;
  color: #858d9b;
  white-space: nowrap;
}
.engine-tag i {
  display: inline-block;
  width: 6px;
  height: 6px;
  background: #75b98b;
  border-radius: 50%;
  margin-right: 6px;
}
.dock-host {
  flex: 1;
  min-height: 0;
}
.navigation-band {
  height: 8px;
  flex: none;
  display: flex;
  position: relative;
  background: #1b1f27;
  border-top: 1px solid #2c313b;
  border-bottom: 1px solid #2c313b;
}
.navigation-band button {
  min-width: 2px;
  border: 0;
  border-right: 1px solid #16191f;
  padding: 0;
  background: #8a583f;
  opacity: 0.8;
}
.navigation-band button:nth-child(3n) {
  background: #557b91;
}
.navigation-band button:hover {
  opacity: 1;
  background: #df9466;
}
.navigation-band i {
  position: absolute;
  top: -3px;
  bottom: -3px;
  width: 2px;
  background: #f3e9d5;
  box-shadow: 0 0 4px #fff;
  pointer-events: none;
}
.function-pane {
  height: 100%;
  display: flex;
  flex-direction: column;
  background: #14161c;
  color: #d6dbe4;
}
.side-tabs {
  display: flex;
  flex-wrap: nowrap;
  overflow-x: auto;
  border-bottom: 1px solid #292d36;
  padding: 4px;
}
.side-tabs button {
  background: none;
  border: 0;
  color: #848c99;
  font-size: 10px;
  padding: 6px 7px;
  white-space: nowrap;
}
.side-tabs button.sel {
  color: #fff;
  border-bottom: 1px solid #d57b4c;
}
.pane-heading {
  padding: 9px 11px;
  color: #8d95a2;
  font-size: 9px;
  letter-spacing: 0.1em;
}
.pane-heading span {
  float: right;
}
.edit-function {
  float: right;
  padding: 2px 6px;
  border: 1px solid #373d48;
  background: #20242c;
  color: #aeb6c3;
  font-size: 9px;
}
.edit-function:disabled {
  opacity: 0.4;
}
.search {
  margin: 0 8px 8px;
  padding: 7px;
  background: #1c1f26;
  border: 1px solid #30343e;
  color: #e0e4eb;
}
.function-list,
.table-list {
  overflow: auto;
  flex: 1;
}
.function-sort {
  margin: 0 8px 7px;
  padding: 5px 7px;
  background: #1c1f26;
  border: 1px solid #30343e;
  color: #aeb4c0;
  font-size: 10px;
}
.function-annotation-note {
  margin: 0 8px 7px;
  padding: 6px 7px;
  border-left: 2px solid #9b8b69;
  background: #1c201f;
  color: #aeb69e;
  font-size: 10px;
  overflow-wrap: anywhere;
}
.bookmark-row {
  display: grid;
  grid-template-columns: minmax(60px, 1fr) auto 18px;
  align-items: center;
  gap: 8px;
  padding: 0 9px;
  border-bottom: 1px solid #282d36;
  color: #c1c7d1;
  text-align: left;
  font-size: 10px;
}
.bookmark-row:hover {
  background: #20242c;
}
.bookmark-target {
  display: flex;
  min-width: 0;
  flex-direction: column;
  align-items: flex-start;
  gap: 3px;
  padding: 8px 0;
  border: 0;
  background: transparent;
  color: inherit;
  text-align: left;
}
.bookmark-target > span,
.bookmark-target small {
  overflow: hidden;
  max-width: 100%;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.bookmark-target small {
  color: #98a78b;
}
.bookmark-target code {
  color: #8b9cb6;
  font:
    10px ui-monospace,
    monospace;
}
.bookmark-action,
.remove-bookmark {
  border: 0;
  background: transparent;
  color: #8d95a2;
  font-size: 9px;
}
.bookmark-action:hover,
.remove-bookmark:hover {
  color: #e1e5ed;
}
.remove-bookmark {
  font-size: 15px;
  text-align: center;
}
.function-virtual-space {
  position: relative;
}
.function-list button {
  position: absolute;
  inset: 0 0 auto;
  height: 47px;
  width: 100%;
  display: flex;
  flex-direction: column;
  text-align: left;
  padding: 5px 10px;
  border: 0;
  border-left: 2px solid transparent;
  background: transparent;
}
.function-list button:hover {
  background: #1e222a;
}
.function-list button.chosen {
  background: #272b34;
  border-left-color: #d57b4c;
}
.fn-name {
  color: #d2d8e2;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.fn-meta {
  display: flex;
  justify-content: space-between;
  margin-top: 4px;
  color: #788292;
  font:
    10px ui-monospace,
    monospace;
}
.table-row {
  position: absolute;
  inset: 0 0 auto;
  height: 42px;
  padding: 6px 9px;
  border-bottom: 1px solid #282d36;
  color: #aeb5c0;
  overflow-wrap: anywhere;
}
.table-virtual-space {
  position: relative;
}
.table-state {
  padding: 12px;
  color: #858d9b;
}
.output-panel {
  height: 100%;
  overflow: auto;
  background: #101217;
  color: #939baa;
  padding: 9px 12px;
  font:
    10px ui-monospace,
    monospace;
}
.error-line {
  color: #e49a8a;
}
.output-actions {
  position: absolute;
  right: 10px;
  bottom: 27px;
}
.xref-row {
  position: absolute;
  inset: 0 0 auto;
  height: 24px;
  display: block;
  width: 100%;
  padding: 4px;
  text-align: left;
  border: 0;
  background: transparent;
  color: #a7b6cf;
  font:
    10px ui-monospace,
    monospace;
}
.xref-virtual-space {
  position: relative;
}
.xref-row:hover {
  background: #222731;
}
.output-actions button {
  background: #262b34;
  border: 1px solid #454b57;
  color: #abb3bf;
}
footer {
  height: 23px;
  display: flex;
  align-items: center;
  gap: 18px;
  padding: 0 10px;
  background: #bd693f;
  color: white;
  font-size: 9px;
}
</style>
