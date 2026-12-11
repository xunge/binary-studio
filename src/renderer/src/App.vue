<script setup lang="ts">
import { nextTick, onMounted, onUnmounted, ref, shallowRef, triggerRef, watch } from 'vue'
import type {
  JsonValue,
  BinaryFunction,
  BinaryInfo,
  BinaryOverview,
  ControlFlowGraph,
  FunctionCallGraph,
  Instruction
} from '../../shared/types'
import { useWorkspaceController } from './composables/useWorkspaceController'
import { createWorkspaceAnalysis } from './lib/workspace-api'
import type { WorkspaceContext, WorkspaceOpenResult } from '../../shared/workspace-session'
import ProjectTools from './components/ProjectTools.vue'
import type { ProjectSearchResult } from '../../shared/project-search'
import ProjectNotes from './components/ProjectNotes.vue'
import ProjectExplorer from './components/ProjectExplorer.vue'
import BinaryTabs from './components/BinaryTabs.vue'
import Workbench from './components/Workbench.vue'
import ProjectSettings from './components/ProjectSettings.vue'
import ProjectPanel from './components/ProjectPanel.vue'
import type {
  ProjectHandle,
  ProjectCacheFilter,
  ProjectAnnotation,
  ProjectExportTask,
  ProjectSnapshotTask
} from '../../shared/project'
import { createProjectAnalysis, snapshotSession } from './lib/project-api'
import {
  mergeWorkspaceAnnotations,
  selectWorkspaceRun,
  canRestoreWorkspaceNavigation,
  type ProjectRunSelection
} from './lib/project-workspace'
const presentedBinaryId = ref<string | null>(null)
const activeProjectRun = shallowRef<ProjectRunSelection>()
import { useComparisonStore } from './stores/comparison'
const project = shallowRef<ProjectHandle | null>(null)
const exportTask = shallowRef<ProjectExportTask | null>(null)
const projectPanelOpen = ref(false)
const projectSettingsOpen = ref(false)
const projectNotesOpen = ref(false)
const projectToolsOpen = ref<'search' | 'dependencies' | null>(null)
const snapshotTask = shallowRef<ProjectSnapshotTask>()
const projectClosePrompt = ref(false)
const offline = ref(false)
const recentProjects = ref<string[]>([])
const workbench = shallowRef<InstanceType<typeof Workbench>>()
const comparison = useComparisonStore()
const workspaceDirty = ref(false)
let workspaceContextFor: (sid: string) => WorkspaceContext | undefined = () => undefined
let rememberWorkspaceSession: (result: WorkspaceOpenResult) => void = () => {}
let forgetWorkspaceSession: (context: WorkspaceContext) => void = () => {}
const analysis = createWorkspaceAnalysis(
  createProjectAnalysis(
    window.analysis,
    () => project.value,
    () => offline.value,
    (sid) => !!workspaceContextFor(sid)
  ),
  (sid) => workspaceContextFor(sid),
  (result) => rememberWorkspaceSession(result),
  (context) => forgetWorkspaceSession(context)
)
const json = <T,>(value: T): JsonValue => JSON.parse(JSON.stringify(value)) as JsonValue
async function navigateProjectResult(result: ProjectSearchResult): Promise<void> {
  projectToolsOpen.value = null
  await activateBinary(result.binaryId, result.runId)
  if (presentedBinaryId.value !== result.binaryId || !sessionId.value || !info.value) {
    error.value = 'Open an analysis record for this binary before navigating'
    return
  }
  if (result.engineId && engineId.value !== result.engineId) {
    error.value = 'Search result belongs to another engine record'
    return
  }
  if (result.addressSpace && info.value.addressSpace !== result.addressSpace) {
    error.value = 'Search result address space differs from the active record'
    return
  }
  if (result.navigation === 'offset' && result.fileOffset) {
    workbench.value?.navigateSearch(result.fileOffset, 'offset')
    return
  }
  if (result.navigation === 'virtual' && result.address) await navigate(result.address)
  else projectPanelOpen.value = true
}
async function navigateDependencyCandidate(binaryId: string, address?: string): Promise<void> {
  projectToolsOpen.value = null
  await activateBinary(binaryId)
  if (!address) return
  const binary = project.value?.document.binaries.find((b) => b.id === binaryId)
  if (presentedBinaryId.value !== binaryId || !info.value || !binary) {
    error.value = 'Analyze the candidate binary explicitly to locate its export'
    return
  }
  if (binary.info.base && info.value.base && binary.info.base !== info.value.base) {
    error.value =
      'Candidate uses the file virtual address space; select an analysis with the matching image base'
    return
  }
  await navigate(address)
}
function comparisonSettings(): Record<string, JsonValue> | undefined {
  const value = (presentedBinaryId.value ? workspaceView.value : project.value?.document.workspace)
    ?.comparisonSettings
  return value && typeof value === 'object' && !Array.isArray(value) ? value : undefined
}
function workspace(): Record<string, JsonValue> {
  const history = project.value?.document.comparisons ?? []
  const currentComparison = comparison.job
    ? json({
        sourceBinaryId: presentedBinaryId.value,
        binarySha256: project.value?.document.binaries.find((b) => b.id === presentedBinaryId.value)
          ?.sha256,
        job: comparison.job,
        selected: comparison.selected,
        queried: comparison.queried,
        view: comparison.view
      })
    : ((presentedBinaryId.value ? workspaceView.value : project.value?.document.workspace)
        ?.comparison ?? null)
  const comparisons = comparison.job
    ? [
        ...history.filter(
          (row) =>
            !(
              row &&
              typeof row === 'object' &&
              !Array.isArray(row) &&
              row.job &&
              typeof row.job === 'object' &&
              !Array.isArray(row.job) &&
              row.job.id === comparison.job?.id
            )
        ),
        currentComparison!
      ]
    : history
  return {
    ...(presentedBinaryId.value ? workspaceView.value : project.value?.document.workspace),
    ...(json(workbench.value?.exportWorkspace() ?? {}) as Record<string, JsonValue>),
    navigation: json(navigation.serializeWorkspace()),
    activeAnalysis: json(activeProjectRun.value ?? null),
    comparisons,
    comparisonSettings: json(
      compareWorkspace.value?.exportWorkspace() ??
        project.value?.document.workspace.comparisonSettings ??
        {}
    ),
    comparison: currentComparison
  }
}
async function stageWorkspace(): Promise<void> {
  if (!project.value || project.value.readOnly) return
  if (project.value.document.schemaVersion === 2) {
    await stageBinary()
    await binaryWorkspace.persistTabs()
    return
  }
  const provenance = sessionId.value
    ? await analysis.getAnalysisProvenance(sessionId.value)
    : undefined
  project.value = await analysis.projectGet()
  if (!project.value) return
  if (provenance) {
    const identity: ProjectRunSelection = {
      engineId: provenance.engineId,
      engineVersion: provenance.engineVersion,
      binarySha256: provenance.binarySha256,
      analysisRevision: provenance.analysisRevision,
      analysisConfigHash: provenance.analysisConfigHash,
      addressSpace: provenance.addressSpace
    }
    const run = selectWorkspaceRun(project.value.document.runs, identity)
    activeProjectRun.value = { ...identity, runId: run?.id, binaryId: run?.binaryId }
  }
  const value = workspace()
  const binary =
    project.value.document.binaries.find((row) => row.info.path === info.value?.path) ??
    project.value.document.binaries[0]
  const saved = workbench.value?.exportWorkspace()
  const annotations =
    saved && binary
      ? mergeWorkspaceAnnotations(
          project.value.document.annotations,
          binary.id,
          info.value?.addressSpace,
          saved
        )
      : project.value.document.annotations
  project.value = await analysis.projectUpdate(value, annotations)
}
async function saveProject(saveAs = false): Promise<boolean> {
  try {
    if (!project.value) project.value = await analysis.projectCreate(info.value?.name ?? 'Untitled')
    await stageWorkspace()
    const saved = saveAs
      ? await analysis.projectSaveAs()
      : await analysis.projectSave(
          project.value?.document.schemaVersion === 2 ? undefined : workspace()
        )
    if (!saved) return false
    project.value = saved
    workspaceDirty.value = false
    recentProjects.value = await analysis.projectRecent()
    return true
  } catch (cause) {
    error.value = String(cause)
    return false
  }
}
let pendingProjectOpen: { path?: string; readOnly: boolean } | null = null
async function closeProject(disposition?: 'save' | 'discard' | 'cancel'): Promise<boolean> {
  if (!project.value) return true
  if (!disposition && (workspaceDirty.value || project.value.state === 'Dirty')) {
    projectClosePrompt.value = true
    return false
  }
  if (disposition === 'cancel') {
    projectClosePrompt.value = false
    pendingProjectOpen = null
    return false
  }
  if (disposition === 'save' && !(await saveProject())) return false
  await suspendWorkspace()
  try {
    if (!(await analysis.projectClose(disposition ?? 'discard'))) return false
  } finally {
    resumeWorkspace()
  }
  projectClosePrompt.value = false
  projectNotesOpen.value = false
  projectToolsOpen.value = null
  clearPresentation()
  engineSessions = new Map()
  project.value = null
  binaryWorkspace.reset()
  exportTask.value = null
  offline.value = false
  activeProjectRun.value = undefined
  snapshotTask.value = undefined
  workspaceDirty.value = false
  comparison.reset()
  const pending = pendingProjectOpen
  pendingProjectOpen = null
  if (pending) await openProject(pending.path, pending.readOnly)
  return true
}
async function newProject(): Promise<void> {
  if (!(await closeProject())) return
  const name = prompt('Project name', info.value?.name ?? 'Untitled')
  if (!name) return
  try {
    project.value = await analysis.projectCreate(name)
    projectPanelOpen.value = true
  } catch (cause) {
    error.value = String(cause)
  }
}
async function restoreProject(handle: ProjectHandle, runId?: string): Promise<void> {
  await closeFile(false)
  project.value = handle
  if (handle.document.schemaVersion === 2) {
    binaryWorkspace.reset()
    binaryWorkspace.restoreTabs(handle)
    const active = handle.document.tabs?.activeBinaryId
    if (active) await activateBinary(active, runId)
    return
  }
  workspaceDirty.value = false
  const savedIdentity = handle.document.workspace.activeAnalysis as ProjectRunSelection | undefined
  const run = selectWorkspaceRun(handle.document.runs, savedIdentity ?? undefined, runId)
  const binary =
    handle.document.binaries.find((row) => row.id === run?.binaryId) ?? handle.document.binaries[0]
  if (!binary || !run) {
    projectPanelOpen.value = true
    return
  }
  const restoreNavigation = canRestoreWorkspaceNavigation(savedIdentity ?? undefined, run)
  activeProjectRun.value = {
    runId: run.id,
    binaryId: run.binaryId,
    binarySha256: run.provenance.binarySha256,
    engineId: run.provenance.engineId,
    engineVersion: run.provenance.engineVersion,
    analysisRevision: run.provenance.analysisRevision,
    analysisConfigHash: run.provenance.analysisConfigHash,
    addressSpace: run.provenance.addressSpace
  }
  offline.value = true
  sessionId.value = snapshotSession(run.id)
  if (!binary.info.entry) throw Error('Saved metadata has no entry point')
  info.value = { ...binary.info, entry: binary.info.entry }
  functions.value = run.functions
  engineId.value = run.provenance.engineId
  engine.value = `${run.provenance.engineId} ${run.provenance.engineVersion} · Saved Snapshot · ${run.createdAt} · Reanalysis Required`
  navigation.setSession(sessionId.value)
  await nextTick()
  const stored = (restoreNavigation ? handle.document.workspace.navigation : undefined) as
    | {
        address?: string
        functionAddress?: string
        history?: import('./stores/navigation').NavigationEntry[]
        index?: number
      }
    | undefined
  const fn =
    functions.value.find((row) => row.address === stored?.functionAddress) ?? functions.value[0]
  if (fn) await selectFunction(fn)
  if (stored) navigation.restoreWorkspace(stored, sessionId.value)
  const savedCompare = handle.document.workspace.comparison as unknown as
    | {
        job: typeof comparison.job
        selected: typeof comparison.selected
        queried: typeof comparison.queried
        view: string
      }
    | undefined
  if (savedCompare?.job) {
    comparison.job = savedCompare.job
    comparison.selected = savedCompare.selected
    comparison.queried = savedCompare.queried || {}
    comparison.view = savedCompare.view || 'overview'
  }
  status.value = 'Offline · Saved Snapshot · Reanalysis Required'
  workspaceDirty.value = false
}
async function openProject(path?: string, readOnly = false): Promise<void> {
  if (!(await closeProject())) {
    if (projectClosePrompt.value) pendingProjectOpen = { path, readOnly }
    return
  }
  try {
    const handle = await analysis.projectOpen(path, readOnly)
    if (handle) {
      await restoreProject(handle)
      recentProjects.value = await analysis.projectRecent()
    }
  } catch (cause) {
    error.value = String(cause)
  }
}
async function resumeLive(): Promise<void> {
  if (activeBinaryId.value) {
    await analyzeWorkspaceBinary(activeBinaryId.value)
    return
  }
  if (!project.value) return
  try {
    // Main verifies SHA256 before this explicit transition can start an engine.
    project.value = await analysis.projectGet()
    if (!project.value) return
    if (project.value.binaryStatus !== 'verified') project.value = await analysis.projectRelocate()
    if (project.value.binaryStatus !== 'verified')
      throw new Error('Binary identity must be verified before Resume Live')
    const path =
      project.value.resolvedBinaryPath ?? project.value.document.binaries[0]?.originalPath
    if (path) {
      await stageWorkspace()
      offline.value = false
      await open(path)
    }
  } catch (cause) {
    error.value = String(cause)
  }
}
async function projectAction(command: string): Promise<void> {
  if (command === 'project-new') return newProject()
  if (command === 'project-open' || command === 'project-open-readonly')
    return openProject(undefined, command.endsWith('readonly'))
  if (command === 'project-save' || command === 'project-save-as') {
    await saveProject(command.endsWith('as'))
    return
  }
  if (command === 'project-close') {
    await closeProject()
    return
  }
  if (command === 'project-recent') {
    const menu = document.querySelector<HTMLDetailsElement>('.project-bar details')
    if (menu) menu.open = true
    return
  }
  if (
    ['project-settings', 'project-portable-export', 'project-portable-import'].includes(command)
  ) {
    projectSettingsOpen.value = true
    return
  }
  if (!project.value) return
  projectPanelOpen.value = true
}
async function snapshotChanged(task: ProjectSnapshotTask): Promise<void> {
  snapshotTask.value = task
  if (task.state === 'running') return
  try {
    const updated = await analysis.projectGet()
    if (updated) {
      project.value = updated
      workspaceDirty.value = true
    }
  } catch (cause) {
    error.value = String(cause)
  }
}
async function exportProject(kind: 'snapshot' | 'annotations' | 'cache'): Promise<void> {
  try {
    const job = await analysis.projectExportStart(kind)
    if (!job) return
    exportTask.value = job
    projectPanelOpen.value = true
  } catch (cause) {
    error.value = String(cause)
  }
}
async function cancelProjectExport(): Promise<void> {
  if (exportTask.value) exportTask.value = await analysis.projectExportCancel(exportTask.value.id)
}

async function updateRecords(value: ProjectAnnotation[]): Promise<void> {
  try {
    if (project.value) {
      workbench.value?.applyRecords(
        value,
        presentedBinaryId.value ??
          (project.value.document.binaries.length === 1
            ? project.value.document.binaries[0]?.id
            : undefined)
      )
      project.value = await analysis.projectUpdate(workspace(), value)
      workspaceDirty.value = true
    }
  } catch (cause) {
    error.value = String(cause)
  }
}
async function browseRun(id: string): Promise<void> {
  if (project.value?.document.schemaVersion === 2) {
    const run = project.value.document.runs.find((r) => r.id === id)
    if (run) await activateBinary(run.binaryId, id)
    return
  }
  try {
    await stageWorkspace()
    if (project.value) await restoreProject(project.value, id)
  } catch (cause) {
    error.value = String(cause)
  }
}
async function relocateProject(): Promise<void> {
  if (project.value?.document.schemaVersion === 2 && activeBinaryId.value) {
    await relocateWorkspaceBinary(activeBinaryId.value)
    return
  }
  try {
    project.value = await analysis.projectRelocate()
  } catch (cause) {
    error.value = String(cause)
  }
}
async function recoverProject(): Promise<void> {
  try {
    await restoreProject(await analysis.projectRecover())
  } catch (cause) {
    error.value = String(cause)
  }
}
async function openNewBinary(): Promise<void> {
  if (!(await closeProject())) return
  projectSettingsOpen.value = false
  await open()
}
async function clearProjectCache(engine?: EngineId, filter?: ProjectCacheFilter): Promise<void> {
  try {
    const selected =
      project.value?.document.runs
        .filter((run) => !engine || run.provenance.engineId === engine)
        .flatMap((run) => run.cache)
        .filter(
          (entry) =>
            (!filter?.methods?.length || filter.methods.includes(entry.method)) &&
            (!filter?.before || entry.createdAt < filter.before)
        ) ?? []
    const bytes = new TextEncoder().encode(JSON.stringify(selected)).byteLength
    if (
      confirm(
        `Clear up to ${selected.length} cached results (${bytes.toLocaleString()} logical JSON bytes; allocated disk space Unknown)?${filter?.budgetBytes !== undefined ? ` Retain a ${filter.budgetBytes}-byte payload budget.` : ''} User annotations, renames, bookmarks, edit history, workspace and historical comparisons are preserved. Save explicitly to persist.`
      )
    )
      project.value = await analysis.projectClearCache(engine, filter)
  } catch (cause) {
    error.value = String(cause)
  }
}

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
let engineSessions = new Map<EngineId, { sessionId: string; info: BinaryInfo }>()
async function refreshEngines(): Promise<void> {
  engines.value = await analysis.detectEngines()
  if (!info.value && !busy.value) {
    const settings = await analysis.getEngineSettings()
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
  if (activeBinaryId.value) {
    await analyzeWorkspaceBinary(activeBinaryId.value, id)
    return
  }
  if (offline.value) {
    error.value = 'Saved Snapshot: Resume Live before switching engines'
    return
  }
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
      opened = await analysis.openBinary(currentPath, id, analysisModes.value[id])
      try {
        await analysis.analyzeBinary(opened.sessionId, analysisModes.value[id])
      } catch (cause) {
        await analysis.closeBinary(opened.sessionId)
        throw cause
      }
      engineSessions.set(id, opened)
    }
    if (switching !== openRequest) {
      await analysis.closeBinary(opened.sessionId).catch(() => {})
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
    void analysis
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
  engine = ref('Analysis Engines · open Settings to detect'),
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
  disposeCommand: (() => void) | undefined,
  disposePrepareClose: (() => void) | undefined
function appendLog(message: string): void {
  logs.value.push(message)
  if (logs.value.length > 1000) logs.value.splice(0, logs.value.length - 1000)
}
const {
  binaryWorkspace,
  activeBinaryId,
  liveEngineIds,
  workspaceView,
  workspaceSwitching,
  stageBinary,
  suspendWorkspace,
  resumeWorkspace,
  clearPresentation,
  activateBinary,
  analyzeWorkspaceBinary,
  addWorkspaceBinaries,
  workspaceTabAction,
  relocateWorkspaceBinary,
  renameWorkspaceBinary,
  removeWorkspaceBinary,
  navigateWorkspaceBookmark
} = useWorkspaceController({
  api: analysis,
  project,
  presentedBinaryId,
  activeProjectRun,
  workbench,
  compareWorkspace,
  comparison,
  navigation,
  analysisModes,
  workspaceDirty,
  projectPanelOpen,
  compareOpen,
  compareMounted,
  info,
  sessionId,
  engineId,
  offline,
  functions,
  selected,
  instructions,
  graph,
  callGraph,
  overview,
  analysisRevision,
  engine,
  status,
  logs,
  error,
  busy,
  overviewLoading,
  graphLoading,
  callGraphLoading,
  graphError,
  callGraphError,
  overviewError,
  workspace,
  selectFunction,
  navigate,
  closeFile,
  invalidateRequests: () => {
    request++
    openRequest++
    graphRequest++
    callGraphRequest++
    graphFor = ''
    callGraphFor = ''
    pendingEngine = null
  },
  setEngineSessions: (map) => {
    engineSessions = map
  }
})
workspaceContextFor = binaryWorkspace.context
rememberWorkspaceSession = (result) => binaryWorkspace.rememberContext(result.context, result.info)
forgetWorkspaceSession = (context) => {
  const runtime = binaryWorkspace.runtime(context.binaryId)
  if (runtime.contexts.get(context.sessionId)?.requestGeneration !== context.requestGeneration)
    return
  runtime.contexts.delete(context.sessionId)
  runtime.sessions.delete(context.engineId)
  triggerRef(binaryWorkspace.tabs)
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
  if (project.value?.document.schemaVersion === 2) {
    await addWorkspaceBinaries(path ? [path] : undefined)
    return
  }
  if (initializing.value) {
    pendingInitialOpen = { path }
    status.value = 'Loading analysis engine settings'
    return
  }
  if (busy.value) return
  let opening = openRequest
  try {
    if (sessionId.value) await closeFile()
    offline.value = false
    opening = ++openRequest
    busy.value = true
    analysisMode.value = analysisModes.value[engineId.value]
    status.value = 'Opening'
    error.value = ''
    if (!engines.value.length) await refreshEngines()
    const opened = await analysis.openBinary(
      path,
      engineId.value,
      analysisModes.value[engineId.value]
    )
    if (opening !== openRequest) {
      await analysis.closeBinary(opened.sessionId).catch(() => {})
      return
    }
    sessionId.value = opened.sessionId
    info.value = opened.info
    engine.value = `${builtinEngines.find((entry) => entry.id === engineId.value)?.name ?? engineId.value} ${opened.info.engineVersion}`
    engineSessions.set(engineId.value, opened)
    navigation.setSession(opened.sessionId)
    appendLog(`Opened ${opened.info.name} · ${opened.info.format} · ${opened.info.arch}`)
    recentFiles.value = [
      opened.info.path,
      ...recentFiles.value.filter((recentPath) => recentPath !== opened.info.path)
    ].slice(0, 8)
    localStorage.setItem('binary-studio-recent', JSON.stringify(recentFiles.value))
    status.value = 'Analyzing'
    await analysis.analyzeBinary(opened.sessionId, analysisMode.value)
    if (opening !== openRequest || sessionId.value !== opened.sessionId) return
    analysisRevision.value++
    const openedFunctions = await analysis.getFunctions(opened.sessionId)
    if (opening !== openRequest || sessionId.value !== opened.sessionId) return
    functions.value = openedFunctions
    status.value = 'Ready'
    if (functions.value[0]) await selectFunction(functions.value[0])
    if (opening !== openRequest || sessionId.value !== opened.sessionId) return
    overviewLoading.value = true
    const overviewSession = sessionId.value
    void analysis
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
  const files = Array.from(event.dataTransfer?.files ?? [])
  if (busy.value || initializing.value || !files.length) return
  const paths = files.map((file) => analysis.getDroppedFilePath(file)).filter(Boolean)
  if (!paths.length) error.value = 'Drop files from the filesystem.'
  else if (project.value || paths.length > 1) void addWorkspaceBinaries(paths)
  else void open(paths[0])
}

function onFileDragOver(event: DragEvent): void {
  if (event.dataTransfer?.types.includes('Files')) event.preventDefault()
}
function onWindowFileDrop(event: DragEvent): void {
  if (event.defaultPrevented || !event.dataTransfer?.files.length) return
  event.preventDefault()
  openDroppedFile(event)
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
    const dis = await analysis.getDisassembly(sessionId.value, fn.address)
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
    const value = await analysis.getControlFlowGraph(activeSession, fn.address)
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
    const value = await analysis.getFunctionCallGraph(activeSession, fn.address)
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
    const dis = await analysis.getDisassembly(activeSession, fn?.address ?? address)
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
async function closeFile(persist = true): Promise<void> {
  if (activeBinaryId.value && persist) {
    await workspaceTabAction('close', activeBinaryId.value)
    return
  }
  if (persist && project.value && workbench.value && !project.value.readOnly) {
    try {
      await stageWorkspace()
    } catch (cause) {
      error.value = String(cause)
      throw cause
    }
  }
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
    [...engineSessions.values()].map((value) => analysis.closeBinary(value.sessionId))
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
  offline.value = false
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
    await analysis.analyzeBinary(activeSession, mode)
    if (!valid()) return
    const updatedFunctions = await analysis.getFunctions(activeSession)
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
    void analysis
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
    await analysis.cancelAnalysis(activeSession)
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
  if (command.startsWith('project-')) {
    void projectAction(command)
    return
  }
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
  if (command.startsWith('project-')) {
    void projectAction(command)
    return
  }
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
    const capability = await analysis.checkEngine(engineId.value)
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
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 's') {
    event.preventDefault()
    void saveProject(event.shiftKey)
    return
  }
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
  // Native close must stage local edits before Main decides whether the project is dirty.
  disposePrepareClose = analysis.onProjectPrepareClose?.(async () => {
    if (project.value && !project.value.readOnly && workspaceDirty.value) await stageWorkspace()
  })
  // Subscribe before settings or engine detection can yield: early menu commands must not be lost.
  disposeLog = analysis.onLog((event) => {
    if (event.sessionId === sessionId.value) appendLog(event.message)
  })
  disposeCommand = analysis.onAppCommand(handleAppCommand)
  window.addEventListener('keydown', onKey)
  window.addEventListener('dragover', onFileDragOver)
  window.addEventListener('drop', onWindowFileDrop)
  recentFiles.value = readRecentFiles()
  recentProjects.value = await analysis.projectRecent().catch(() => [])
  try {
    const settings = await analysis.getEngineSettings()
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
  // Cold startup and project browsing must not execute native engine probes.
  // Detection is requested by explicit Open Binary or Analysis Engines actions.
})
onUnmounted(() => {
  disposeLog?.()
  disposeCommand?.()
  disposePrepareClose?.()
  window.removeEventListener('keydown', onKey)
  window.removeEventListener('dragover', onFileDragOver)
  window.removeEventListener('drop', onWindowFileDrop)
  for (const value of engineSessions.values()) void analysis.closeBinary(value.sessionId)
})
watch(
  () => [navigation.currentAddress, comparison.queried, comparison.selected, comparison.view],
  () => {
    if (project.value && !project.value.readOnly) workspaceDirty.value = true
  }
)
let exportTimer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  exportTimer = setInterval(() => {
    if (exportTask.value?.state === 'running')
      void analysis
        .projectExportGet(exportTask.value.id)
        .then((value) => {
          exportTask.value = value
        })
        .catch((cause) => {
          error.value = String(cause)
        })
  }, 750)
})
onUnmounted(() => clearInterval(exportTimer))
let autosaveTimer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  autosaveTimer = setInterval(() => {
    if (project.value)
      void analysis
        .projectGet()
        .then((value) => {
          if (value) project.value = value
        })
        .catch((cause) => {
          error.value = String(cause)
        })
    if (workspaceDirty.value && project.value && !project.value.readOnly)
      void stageWorkspace().catch((cause) => {
        error.value = String(cause)
      })
  }, 15000)
})
onUnmounted(() => {
  if (autosaveTimer) clearInterval(autosaveTimer)
})
</script>
<template>
  <div class="project-bar">
    <details>
      <summary>File · Project</summary>
      <div class="project-menu">
        <button @click="newProject">New Project</button
        ><button @click="openProject()">Open Project</button
        ><button @click="openProject(undefined, true)">Open Project Read Only</button
        ><button @click="saveProject()">Save Project</button
        ><button @click="saveProject(true)">Save Project As</button
        ><button :disabled="!project" @click="closeProject()">Close Project</button
        ><button :disabled="!project" @click="projectPanelOpen = true">
          Project Properties / Export</button
        ><button @click="projectSettingsOpen = true">Project Settings</button
        ><button :disabled="!project" @click="projectToolsOpen = 'search'">Project Search</button
        ><button :disabled="!project" @click="projectToolsOpen = 'dependencies'">
          Dependencies</button
        ><span>Recent Projects</span
        ><button v-for="path in recentProjects" :key="path" @click="openProject(path)">
          {{ path }}
        </button>
      </div>
    </details>
    <span
      >{{ project?.document.name || 'No Project' }} ·
      {{ workspaceDirty || project?.state === 'Dirty' ? 'Unsaved' : 'Saved' }} ·
      {{ offline ? 'Offline · Saved Snapshot' : 'Live' }}</span
    ><button v-if="offline" @click="resumeLive">Resume Live</button
    ><span v-if="project"
      >{{
        presentedBinaryId
          ? (project.binaryStates?.[presentedBinaryId]?.status ?? 'unchecked')
          : project.binaryStatus
      }}
      · {{ activeProjectRun?.runId ?? 'No active analysis' }}</span
    >
  </div>
  <div v-if="project" class="workspace-chrome">
    <ProjectExplorer
      :live-engine-ids="liveEngineIds"
      :project="project"
      :active-binary-id="activeBinaryId"
      :live-binary-ids="binaryWorkspace.liveBinaryIds.value"
      :busy="workspaceSwitching"
      @notes="projectNotesOpen = true"
      @add="addWorkspaceBinaries()"
      @open="activateBinary"
      @analyze="analyzeWorkspaceBinary"
      @snapshot="activateBinary"
      @relocate="relocateWorkspaceBinary"
      @rename="renameWorkspaceBinary"
      @remove="removeWorkspaceBinary"
      @properties="
        async (id) => {
          await activateBinary(id)
          projectPanelOpen = true
        }
      "
      @bookmark-navigate="navigateWorkspaceBookmark"
    />
    <BinaryTabs
      :tabs="binaryWorkspace.tabs.value.tabs"
      :binaries="project.document.binaries"
      :active-binary-id="activeBinaryId"
      :live-binary-ids="binaryWorkspace.liveBinaryIds.value"
      :reopen-available="!!binaryWorkspace.tabs.value.closed.length"
      @activate="activateBinary"
      @close="(id) => workspaceTabAction('close', id)"
      @pin="(id, pinned) => workspaceTabAction('pin', id, pinned)"
      @close-others="(id) => workspaceTabAction('others', id)"
      @close-all="workspaceTabAction('all')"
      @reopen="workspaceTabAction('reopen')"
    />
  </div>
  <ProjectNotes
    v-if="project && projectNotesOpen"
    :api="analysis"
    :project="project"
    @close="projectNotesOpen = false"
    @changed="(value) => (project = value)"
  />
  <ProjectTools
    v-if="project && projectToolsOpen"
    :project="project"
    :api="analysis"
    :active-binary-id="activeBinaryId"
    :open-binary-ids="binaryWorkspace.tabs.value.tabs.map((t) => t.binaryId)"
    :initial="projectToolsOpen"
    @close="projectToolsOpen = null"
    @changed="async () => (project = await analysis.projectGet())"
    @result="navigateProjectResult"
    @candidate="navigateDependencyCandidate"
  />
  <ProjectSettings
    v-if="projectSettingsOpen"
    :project="project"
    :api="analysis"
    @new-binary="openNewBinary"
    @close="projectSettingsOpen = false"
    @imported="
      (path) => {
        projectSettingsOpen = false
        void openProject(path)
      }
    "
    @changed="
      async () => {
        project = await analysis.projectGet()
      }
    "
  />
  <ProjectPanel
    v-if="project && projectPanelOpen"
    :binary-id="activeBinaryId"
    :project="project"
    :api="analysis"
    :session-id="sessionId"
    :export-task="exportTask"
    :snapshot-task="snapshotTask"
    :offline="offline"
    @cancel-export="cancelProjectExport"
    @snapshot-changed="snapshotChanged"
    @close="projectPanelOpen = false"
    @save="saveProject()"
    @resume="resumeLive"
    @relocate="relocateProject"
    @recover="recoverProject"
    @export="exportProject"
    @annotations="updateRecords"
    @import-legacy="workbench?.importLegacy()"
    @run="browseRun"
    @clear-cache="clearProjectCache"
  />
  <div v-if="error && !info && project" class="workspace-error" role="alert">{{ error }}</div>
  <div v-if="projectClosePrompt" class="project-confirm" role="dialog" aria-label="Unsaved project">
    <p>Save changes before closing this project?</p>
    <button @click="closeProject('save')">Save</button
    ><button @click="closeProject('discard')">Discard</button
    ><button @click="closeProject('cancel')">Cancel</button>
  </div>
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
    id="active-binary-workbench"
    ref="workbench"
    :key="`${activeBinaryId ?? 'legacy'}:${sessionId}`"
    role="tabpanel"
    :project-mode="Boolean(project)"
    :project-read-only="project?.readOnly"
    :project-workspace="activeBinaryId ? workspaceView : project?.document.workspace"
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
    @workspace-changed="workspaceDirty = !project?.readOnly"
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
    :offline="offline"
    :saved-settings="comparisonSettings()"
    @workspace-changed="workspaceDirty = !project?.readOnly"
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
.workspace-chrome {
  position: relative;
  z-index: 90;
}
.workspace-chrome > :first-child {
  position: fixed;
  left: 0;
  top: 29px;
  bottom: 0;
  width: 230px;
  z-index: 91;
}
body:has(.workspace-chrome) .workbench-shell,
body:has(.workspace-chrome) .welcome,
body:has(.workspace-chrome) .compare-workspace {
  margin-left: 230px;
  width: calc(100% - 230px);
}
.workspace-chrome > :nth-child(2) {
  margin-left: 230px;
}
.project-bar {
  height: 29px;
  display: flex;
  gap: 14px;
  align-items: center;
  padding: 0 10px;
  background: #181a20;
  color: #c1c5cf;
  font: 11px system-ui;
  border-bottom: 1px solid #593c2a;
  position: relative;
  z-index: 100;
}
.project-bar button,
.project-confirm button {
  background: #282b32;
  color: #ddd;
  border: 1px solid #48413c;
  padding: 4px 9px;
  cursor: pointer;
}
.project-menu {
  position: absolute;
  top: 28px;
  left: 0;
  background: #1e2026;
  display: grid;
  padding: 8px;
  gap: 4px;
  width: 340px;
  max-height: 65vh;
  overflow: auto;
}
.project-menu button {
  text-align: left;
}
.project-menu span {
  padding: 8px;
}
.project-confirm {
  position: fixed;
  z-index: 2000;
  top: 40%;
  left: 35%;
  padding: 24px;
  background: #202229;
  color: #eee;
  border: 1px solid #ba7044;
}
.welcome,
.workbench,
.compare-workspace {
  max-height: calc(100vh - 30px);
}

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
