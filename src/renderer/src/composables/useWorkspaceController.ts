import { comparisonSnapshot } from '../lib/comparison-snapshot'
import { cachedBinaryInfo } from '../../../shared/binary-info'
import { computed, nextTick, ref, shallowRef, triggerRef, type Ref, type ComputedRef } from 'vue'
import type {
  AnalysisApi,
  BinaryInfo,
  BinaryFunction,
  Instruction,
  ControlFlowGraph,
  FunctionCallGraph,
  BinaryOverview,
  JsonValue
} from '../../../shared/types'
import type { ProjectHandle, ProjectAnnotation } from '../../../shared/project'
import type { EngineId } from '../../../shared/engines'
import type Workbench from '../components/Workbench.vue'
import type CompareWorkspace from '../views/compare/CompareWorkspace.vue'
import type { useNavigationStore } from '../stores/navigation'
import type { useComparisonStore } from '../stores/comparison'
import {
  mergeWorkspaceAnnotations,
  canRestoreWorkspaceNavigation,
  type ProjectRunSelection
} from '../lib/project-workspace'
import { snapshotSession } from '../lib/project-api'
import { useBinaryWorkspace, type BinaryPresentation } from './useBinaryWorkspace'
interface Bindings {
  api: AnalysisApi
  project: Ref<ProjectHandle | null>
  presentedBinaryId: Ref<string | null>
  activeProjectRun: Ref<ProjectRunSelection | undefined>
  workbench: Ref<InstanceType<typeof Workbench> | undefined>
  compareWorkspace: Ref<InstanceType<typeof CompareWorkspace> | undefined>
  comparison: ReturnType<typeof useComparisonStore>
  navigation: ReturnType<typeof useNavigationStore>
  analysisModes: Ref<Record<EngineId, 'fast' | 'full'>>
  workspaceDirty: Ref<boolean>
  projectPanelOpen: Ref<boolean>
  compareOpen: Ref<boolean>
  compareMounted: Ref<boolean>
  info: Ref<BinaryInfo | null>
  sessionId: Ref<string>
  engineId: Ref<EngineId>
  offline: Ref<boolean>
  functions: Ref<BinaryFunction[]>
  selected: Ref<BinaryFunction | null>
  instructions: Ref<Instruction[]>
  graph: Ref<ControlFlowGraph | null>
  callGraph: Ref<FunctionCallGraph | null>
  overview: Ref<BinaryOverview | null>
  analysisRevision: Ref<number>
  engine: Ref<string>
  status: Ref<string>
  logs: Ref<string[]>
  error: Ref<string>
  busy: Ref<boolean>
  overviewLoading: Ref<boolean>
  graphLoading: Ref<boolean>
  callGraphLoading: Ref<boolean>
  graphError: Ref<string>
  callGraphError: Ref<string>
  overviewError: Ref<string>
  workspace: () => Record<string, JsonValue>
  selectFunction: (fn: BinaryFunction) => Promise<void>
  navigate: (address: string) => Promise<void>
  closeFile: () => Promise<void>
  invalidateRequests: () => void
  setEngineSessions: (map: Map<EngineId, { sessionId: string; info: BinaryInfo }>) => void
}
interface WorkspaceController {
  binaryWorkspace: ReturnType<typeof useBinaryWorkspace>
  activeBinaryId: ComputedRef<string | null>
  liveEngineIds: ComputedRef<Record<string, EngineId | undefined>>
  workspaceView: Ref<Record<string, JsonValue> | undefined>
  workspaceSwitching: Ref<boolean>
  stageBinary: () => Promise<void>
  suspendWorkspace: () => Promise<void>
  resumeWorkspace: () => void
  clearPresentation: () => void
  activateBinary: (binaryId: string, runId?: string) => Promise<void>
  analyzeWorkspaceBinary: (binaryId: string, engineId?: EngineId) => Promise<void>
  addWorkspaceBinaries: (paths?: string[]) => Promise<void>
  workspaceTabAction: (
    operation: 'close' | 'others' | 'all' | 'pin' | 'reopen',
    binaryId?: string,
    pinned?: boolean
  ) => Promise<void>
  relocateWorkspaceBinary: (binaryId: string) => Promise<void>
  renameWorkspaceBinary: (binaryId: string, name: string) => Promise<void>
  removeWorkspaceBinary: (binaryId: string) => Promise<void>
  navigateWorkspaceBookmark: (
    binaryId: string,
    address: string,
    runId?: string,
    annotation?: ProjectAnnotation
  ) => Promise<void>
}
export function useWorkspaceController(bindings: Bindings): WorkspaceController {
  const {
    api,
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
    invalidateRequests,
    setEngineSessions
  } = bindings
  const analysis = api
  const binaryWorkspace = useBinaryWorkspace(api, () => project.value)
  const activeBinaryId = binaryWorkspace.activeBinaryId
  const liveEngineIds = computed(() => {
    void binaryWorkspace.tabs.value
    return Object.fromEntries(
      [...binaryWorkspace.runtimes].map(([id, row]) => [
        id,
        [...row.contexts.values()].at(-1)?.engineId
      ])
    )
  })
  const workspaceView = shallowRef<Record<string, JsonValue>>()
  const workspaceSwitching = ref(false)
  let workspaceGeneration = 0
  let suspended = false
  const pendingStages = new Set<Promise<void>>()
  async function suspendWorkspace(): Promise<void> {
    suspended = true
    workspaceGeneration++
    invalidateRequests()
    await Promise.allSettled([...pendingStages])
  }
  function resumeWorkspace(): void {
    suspended = false
  }
  function stageBinary(): Promise<void> {
    const task = performStage().finally(() => pendingStages.delete(task))
    pendingStages.add(task)
    return task
  }
  function capturePresentation(): BinaryPresentation {
    return {
      info: info.value,
      sessionId: sessionId.value,
      engineId: engineId.value,
      offline: offline.value,
      functions: functions.value,
      instructions: instructions.value,
      selected: selected.value,
      graph: graph.value,
      callGraph: callGraph.value,
      overview: overview.value,
      analysisRevision: analysisRevision.value,
      engine: engine.value,
      status: status.value,
      logs: logs.value,
      view: workspace()
    }
  }
  async function performStage(): Promise<void> {
    if (suspended) return
    const h = project.value,
      bid = presentedBinaryId.value
    if (!h || !bid) return
    const presentation = capturePresentation()
    binaryWorkspace.runtime(bid).presentation = presentation
    workspaceView.value = presentation.view
    if (h.readOnly) return
    const saved = workbench.value?.exportWorkspace()
    const annotations = saved
      ? mergeWorkspaceAnnotations(
          h.document.annotations,
          bid,
          info.value?.addressSpace,
          saved
        ).filter((a) => a.binaryId === bid)
      : h.document.annotations.filter((a) => a.binaryId === bid)
    const generation = workspaceGeneration
    const updated = await api.projectSetBinaryWorkspace(
      h.document.id,
      {
        binaryId: bid,
        engineId: engineId.value,
        runId: activeProjectRun.value?.runId,
        view: presentation.view
      },
      annotations
    )
    if (
      project.value?.document.id !== h.document.id ||
      project.value.projectEpoch !== h.projectEpoch ||
      generation !== workspaceGeneration
    )
      return
    project.value = updated
    await binaryWorkspace.persistTabs()
  }
  function clearPresentation(): void {
    invalidateRequests()
    busy.value = false
    sessionId.value = ''
    info.value = null
    functions.value = []
    selected.value = null
    instructions.value = []
    graph.value = null
    callGraph.value = null
    overview.value = null
    graphLoading.value = false
    callGraphLoading.value = false
    overviewLoading.value = false
    graphError.value = ''
    callGraphError.value = ''
    overviewError.value = ''
    error.value = ''
    logs.value = []
    compareOpen.value = false
    compareMounted.value = false
    comparison.reset()
    activeProjectRun.value = undefined
    navigation.setSession('')
    presentedBinaryId.value = null
    offline.value = true
    status.value = 'No active binary'
    workspaceView.value = undefined
  }
  function restoreComparison(view: Record<string, JsonValue>, binaryId: string): void {
    const binary = project.value?.document.binaries.find((row) => row.id === binaryId)
    const saved = binary && comparisonSnapshot(view.comparison, binaryId, binary.sha256)
    if (saved) {
      comparison.job = saved.job
      comparison.selected = saved.selected
      comparison.queried = saved.queried
      comparison.view = saved.view
    }
  }
  function applyPresentation(value: BinaryPresentation): void {
    info.value = value.info
    sessionId.value = value.sessionId
    engineId.value = value.engineId
    offline.value = value.offline
    functions.value = value.functions
    instructions.value = value.instructions
    selected.value = value.selected
    graph.value = value.graph
    callGraph.value = value.callGraph
    overview.value = value.overview
    analysisRevision.value = value.analysisRevision
    engine.value = value.engine
    status.value = value.status
    logs.value = value.logs
    workspaceView.value = value.view
    if (presentedBinaryId.value) restoreComparison(value.view, presentedBinaryId.value)
    navigation.setSession(value.sessionId)
    const saved = value.view.navigation
    if (saved && typeof saved === 'object' && !Array.isArray(saved))
      navigation.restoreWorkspace(saved, value.sessionId)
    const identity = value.view.activeAnalysis
    if (identity && typeof identity === 'object' && !Array.isArray(identity))
      activeProjectRun.value = identity as ProjectRunSelection
  }
  async function activateBinary(binaryId: string, runId?: string): Promise<void> {
    if (suspended) return
    const h = project.value
    if (!h || !h.document.binaries.some((b) => b.id === binaryId)) return
    const generation = ++workspaceGeneration
    workspaceSwitching.value = true
    try {
      await stageBinary()
      if (generation !== workspaceGeneration) return
      await compareWorkspace.value?.close()
      if (generation !== workspaceGeneration || project.value?.document.id !== h.document.id) return
      clearPresentation()
      project.value = await api.projectGet()
      if (
        !project.value ||
        project.value.document.id !== h.document.id ||
        generation !== workspaceGeneration
      )
        return
      await binaryWorkspace.changeTabs('open', binaryId)
      await api.workspaceActivate(h.document.id, binaryId)
      if (generation !== workspaceGeneration) return
      presentedBinaryId.value = binaryId
      const runtime = binaryWorkspace.runtime(binaryId)
      const alive = await api.workspaceSessions(h.document.id)
      if (generation !== workspaceGeneration || project.value?.document.id !== h.document.id) return
      for (const [sid, context] of runtime.contexts)
        if (
          !alive.some(
            (row) => row.sessionId === sid && row.requestGeneration === context.requestGeneration
          )
        ) {
          runtime.contexts.delete(sid)
          runtime.sessions.delete(context.engineId)
        }
      setEngineSessions(runtime.sessions)
      if (
        runtime.presentation &&
        (!runtime.presentation.selected || runtime.presentation.instructions.length > 0) &&
        (runtime.presentation.info || !runtime.contexts.size) &&
        !runId &&
        (runtime.presentation.offline || runtime.contexts.has(runtime.presentation.sessionId))
      ) {
        applyPresentation(runtime.presentation)
        return
      }
      const document = project.value.document,
        binary = document.binaries.find((b) => b.id === binaryId)!
      const saved = document.binaryWorkspaces?.find((w) => w.binaryId === binaryId)
      workspaceView.value = saved?.view ?? {}
      restoreComparison(workspaceView.value, binaryId)
      if (!runId && runtime.contexts.size) {
        const live =
          [...runtime.contexts.values()].find((row) => row.engineId === saved?.engineId) ??
          [...runtime.contexts.values()].at(-1)
        if (live) {
          workspaceSwitching.value = false
          await analyzeWorkspaceBinary(binaryId, live.engineId)
          return
        }
      }
      const runs = document.runs.filter((r) => r.binaryId === binaryId)
      const run = runId
        ? runs.find((r) => r.id === runId)
        : saved?.runId
          ? runs.find((r) => r.id === saved.runId)
          : runs.at(-1)
      engineId.value = run?.provenance.engineId ?? saved?.engineId ?? 'rizin'
      if (!run) {
        status.value = `${binary.displayName ?? binary.info.name} · Unanalyzed`
        return
      }
      const savedInfo = run.cache.find(
        (c) =>
          c.method === 'getBinaryInfo' &&
          c.value &&
          typeof c.value === 'object' &&
          !Array.isArray(c.value)
      )?.value
      const candidate = cachedBinaryInfo(savedInfo ?? binary.info)
      if (!candidate) {
        status.value = 'Cached binary metadata is unavailable or invalid'
        return
      }
      info.value = {
        ...candidate,
        path: binary.originalPath,
        name: binary.displayName ?? candidate.name
      }
      sessionId.value = snapshotSession(run.id)
      functions.value = run.functions
      offline.value = true
      analysisRevision.value = run.provenance.analysisRevision
      activeProjectRun.value = {
        runId: run.id,
        binaryId,
        engineId: run.provenance.engineId,
        binarySha256: binary.sha256,
        analysisRevision: run.provenance.analysisRevision,
        analysisConfigHash: run.provenance.analysisConfigHash
      }
      engine.value = `${run.provenance.engineId} ${run.provenance.engineVersion} · Saved Snapshot`
      status.value = 'Offline · Saved Snapshot · Reanalysis Required'
      navigation.setSession(sessionId.value)
      await nextTick()
      if (generation !== workspaceGeneration) return
      const savedIdentity = workspaceView.value?.activeAnalysis
      const restoreNavigation = canRestoreWorkspaceNavigation(
        savedIdentity && typeof savedIdentity === 'object' && !Array.isArray(savedIdentity)
          ? (savedIdentity as ProjectRunSelection)
          : undefined,
        run
      )
      const nav = restoreNavigation ? workspaceView.value?.navigation : undefined
      const cachedFunctions = new Set(
        run.cache
          .filter(
            (entry) =>
              entry.method === 'getDisassembly' &&
              Array.isArray(entry.value) &&
              entry.value.length > 0 &&
              typeof entry.args[0] === 'string'
          )
          .map((entry) => entry.args[0])
      )
      const fn =
        functions.value.find(
          (f) =>
            nav &&
            typeof nav === 'object' &&
            !Array.isArray(nav) &&
            f.address === nav.functionAddress
        ) ??
        functions.value.find((fn) => cachedFunctions.has(fn.address)) ??
        functions.value[0]
      if (fn) await selectFunction(fn)
      if (generation !== workspaceGeneration) return
      if (nav && typeof nav === 'object' && !Array.isArray(nav))
        navigation.restoreWorkspace(nav, sessionId.value)
    } catch (cause) {
      if (generation === workspaceGeneration) error.value = String(cause)
    } finally {
      if (generation === workspaceGeneration) {
        workspaceSwitching.value = false
        workspaceDirty.value = false
      }
    }
  }
  async function analyzeWorkspaceBinary(
    binaryId: string,
    id: EngineId = engineId.value
  ): Promise<void> {
    if (suspended) return
    if (activeBinaryId.value !== binaryId) await activateBinary(binaryId)
    const h = project.value
    if (!h || activeBinaryId.value !== binaryId) return
    const generation = ++workspaceGeneration
    invalidateRequests()
    const selectionBefore = selected.value
    busy.value = true
    status.value = `Analyzing ${id}`
    error.value = ''
    try {
      await api.workspaceActivate(h.document.id, binaryId)
      const opened = await api.workspaceOpen(h.document.id, binaryId, id, analysisModes.value[id])
      if (
        project.value?.document.id !== h.document.id ||
        !project.value.document.binaries.some((b) => b.id === binaryId) ||
        !binaryWorkspace.tabs.value.tabs.some((t) => t.binaryId === binaryId)
      )
        return
      binaryWorkspace.rememberContext(opened.context, opened.info)
      if (generation !== workspaceGeneration || activeBinaryId.value !== binaryId) return
      setEngineSessions(binaryWorkspace.runtime(binaryId).sessions)
      sessionId.value = opened.context.sessionId
      info.value = opened.info
      engineId.value = id
      offline.value = false
      analysisRevision.value = opened.context.analysisRevision
      engine.value = `${id} ${opened.info.engineVersion}`
      navigation.setSession(opened.context.sessionId)
      const actual = await analysis.getFunctions(opened.context.sessionId)
      if (generation !== workspaceGeneration || activeBinaryId.value !== binaryId) return
      functions.value = actual
      const latest = await api.projectGet()
      if (generation !== workspaceGeneration || latest?.document.id !== h.document.id) return
      project.value = latest
      const run = project.value?.document.runs.findLast(
        (r) =>
          r.binaryId === binaryId &&
          r.provenance.engineId === id &&
          r.provenance.analysisRevision === opened.context.analysisRevision
      )
      activeProjectRun.value = {
        binaryId,
        runId: run?.id,
        engineId: id,
        binarySha256: opened.context.binarySha256,
        analysisRevision: opened.context.analysisRevision,
        analysisConfigHash: opened.context.analysisConfigHash
      }
      await nextTick()
      if (generation !== workspaceGeneration) return
      if (selected.value === selectionBefore) {
        const target = actual.find((fn) => fn.address === selectionBefore?.address) ?? actual[0]
        if (target) await selectFunction(target)
      }
      if (generation !== workspaceGeneration) return
      status.value = 'Ready'
      await stageBinary()
    } catch (cause) {
      if (generation === workspaceGeneration) error.value = String(cause)
    } finally {
      if (generation === workspaceGeneration) busy.value = false
    }
  }
  async function addWorkspaceBinaries(paths?: string[]): Promise<void> {
    try {
      if (!project.value) {
        if (sessionId.value) await closeFile()
        project.value = await analysis.projectCreate('Untitled workspace')
      }
      await stageBinary()
      project.value = await analysis.projectAddBinaries(project.value.document.id, paths)
      projectPanelOpen.value = false
      const binary = project.value.document.binaries.find(
        (b) => !binaryWorkspace.tabs.value.tabs.some((t) => t.binaryId === b.id)
      )
      if (binary) await activateBinary(binary.id)
    } catch (cause) {
      error.value = String(cause)
    }
  }
  async function workspaceTabAction(
    operation: 'close' | 'others' | 'all' | 'pin' | 'reopen',
    binaryId?: string,
    pinned?: boolean
  ): Promise<void> {
    try {
      await stageBinary()
      const before = binaryWorkspace.tabs.value.tabs
      const next = await binaryWorkspace.changeTabs(operation, binaryId, pinned)
      const retained = new Set(binaryWorkspace.tabs.value.tabs.map((t) => t.binaryId))
      if (operation === 'pin') return
      const keepPresentation = next === presentedBinaryId.value
      if (!keepPresentation) await compareWorkspace.value?.close()
      for (const tab of before)
        if (!retained.has(tab.binaryId)) {
          await analysis.workspaceCloseBinary(project.value!.document.id, tab.binaryId)
          const runtime = binaryWorkspace.runtime(tab.binaryId)
          runtime.contexts.clear()
          runtime.sessions.clear()
          if (runtime.presentation) runtime.presentation = undefined
        }
      triggerRef(binaryWorkspace.tabs)
      if (keepPresentation) return
      clearPresentation()
      if (next) await activateBinary(next)
    } catch (cause) {
      error.value = String(cause)
    }
  }
  async function navigateWorkspaceBookmark(
    binaryId: string,
    address: string,
    runId?: string,
    annotation?: ProjectAnnotation
  ): Promise<void> {
    await activateBinary(binaryId, runId)
    if (presentedBinaryId.value !== binaryId || !info.value || !sessionId.value) return
    if (annotation?.addressSpace && info.value.addressSpace !== annotation.addressSpace) {
      error.value = 'Bookmark address space does not match this analysis context'
      return
    }
    await navigate(address)
  }
  async function relocateWorkspaceBinary(binaryId: string): Promise<void> {
    try {
      if (project.value)
        project.value = await analysis.projectRelocateBinary(project.value.document.id, binaryId)
    } catch (cause) {
      error.value = String(cause)
    }
  }
  async function renameWorkspaceBinary(binaryId: string, name: string): Promise<void> {
    try {
      if (project.value)
        project.value = await analysis.projectRenameBinary(
          project.value.document.id,
          binaryId,
          name
        )
    } catch (cause) {
      error.value = String(cause)
    }
  }
  async function removeWorkspaceBinary(binaryId: string): Promise<void> {
    const h = project.value
    if (!h) return
    try {
      if (presentedBinaryId.value === binaryId) await stageBinary()
      const impact = await analysis.projectRemoveImpact(h.document.id, binaryId)
      if (
        !confirm(
          `Remove this project record? ${impact.annotations} user records, ${impact.runs} analysis runs and ${impact.comparisons} comparisons are affected. The original file is retained.`
        )
      )
        return
      if (activeBinaryId.value === binaryId) {
        await compareWorkspace.value?.close()
      }
      project.value = await analysis.projectRemoveBinary(h.document.id, binaryId, impact.token)
      const wasActive = presentedBinaryId.value === binaryId
      binaryWorkspace.runtimes.delete(binaryId)
      binaryWorkspace.restoreTabs(project.value)
      if (wasActive) {
        clearPresentation()
        const next = binaryWorkspace.activeBinaryId.value
        if (next) await activateBinary(next)
      }
    } catch (cause) {
      error.value = String(cause)
    }
  }

  return {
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
  }
}
