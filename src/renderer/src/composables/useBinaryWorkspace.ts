import { computed, shallowRef, triggerRef, type ShallowRef, type ComputedRef } from 'vue'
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
import type { EngineId } from '../../../shared/engines'
import type { ProjectHandle } from '../../../shared/project'
import type { WorkspaceState } from '../../../shared/workspace'
import type { WorkspaceContext } from '../../../shared/workspace-session'
import {
  emptyTabs,
  openTab,
  closeTab,
  closeOtherTabs,
  closeAllTabs,
  pinTab,
  reopenTab,
  type BinaryTabsState
} from '../lib/workspace-tabs'
export interface BinaryPresentation {
  info: BinaryInfo | null
  sessionId: string
  engineId: EngineId
  offline: boolean
  functions: BinaryFunction[]
  instructions: Instruction[]
  selected: BinaryFunction | null
  graph: ControlFlowGraph | null
  callGraph: FunctionCallGraph | null
  overview: BinaryOverview | null
  analysisRevision: number
  engine: string
  status: string
  logs: string[]
  view: Record<string, JsonValue>
}
export interface BinaryRuntime {
  binaryId: string
  sessions: Map<EngineId, { sessionId: string; info: BinaryInfo }>
  contexts: Map<string, WorkspaceContext>
  presentation?: BinaryPresentation
}
/** One active DOM workspace; inactive tabs retain only data and owned session identities. */
export function useBinaryWorkspace(
  api: AnalysisApi,
  project: () => ProjectHandle | null
): {
  tabs: ShallowRef<BinaryTabsState>
  activeBinaryId: ComputedRef<string | null>
  liveBinaryIds: ComputedRef<string[]>
  runtimes: Map<string, BinaryRuntime>
  runtime: (binaryId: string) => BinaryRuntime
  context: (sid: string) => WorkspaceContext | undefined
  rememberContext: (context: WorkspaceContext, info: BinaryInfo) => void
  restoreTabs: (handle: ProjectHandle) => void
  changeTabs: (
    operation: 'open' | 'close' | 'others' | 'all' | 'pin' | 'reopen',
    binaryId?: string,
    pinned?: boolean
  ) => Promise<string | null>
  persistTabs: () => Promise<void>
  reset: () => void
} {
  const tabs = shallowRef<BinaryTabsState>(emptyTabs())
  const runtimes = new Map<string, BinaryRuntime>()
  const activeBinaryId = computed(() => tabs.value.activeBinaryId)
  const liveBinaryIds = computed(() => {
    void tabs.value
    return [...runtimes.values()].filter((r) => r.contexts.size).map((r) => r.binaryId)
  })
  function runtime(binaryId: string): BinaryRuntime {
    let value = runtimes.get(binaryId)
    if (!value) {
      value = { binaryId, sessions: new Map(), contexts: new Map() }
      runtimes.set(binaryId, value)
    }
    return value
  }
  function context(sid: string): WorkspaceContext | undefined {
    for (const value of runtimes.values()) {
      const entry = value.contexts.get(sid)
      if (entry) return entry
    }
    return undefined
  }
  function rememberContext(entry: WorkspaceContext, info: BinaryInfo): void {
    const h = project()
    if (
      !h ||
      h.document.id !== entry.projectId ||
      h.projectEpoch !== entry.projectEpoch ||
      !h.document.binaries.some((b) => b.id === entry.binaryId)
    )
      return
    const value = runtime(entry.binaryId)
    const latest = [...value.contexts.values()].find((old) => old.engineId === entry.engineId)
    if (latest && latest.requestGeneration > entry.requestGeneration) return
    for (const [sid, old] of value.contexts)
      if (old.engineId === entry.engineId) value.contexts.delete(sid)
    value.contexts.set(entry.sessionId, entry)
    value.sessions.set(entry.engineId, { sessionId: entry.sessionId, info })
    triggerRef(tabs)
  }
  function restoreTabs(handle: ProjectHandle): void {
    const saved = handle.document.tabs
    tabs.value = saved
      ? { ...structuredClone(saved), closed: saved.closed.map((row, index) => ({ ...row, index })) }
      : emptyTabs()
  }
  async function persistTabs(): Promise<void> {
    const h = project()
    if (!h || h.readOnly) return
    const value: WorkspaceState = {
      version: 1,
      tabs: tabs.value.tabs,
      activeBinaryId: tabs.value.activeBinaryId,
      mru: tabs.value.mru,
      closed: tabs.value.closed.map(({ binaryId, pinned }) => ({ binaryId, pinned }))
    }
    await api.projectSetTabs(h.document.id, JSON.parse(JSON.stringify(value)))
  }
  async function changeTabs(
    operation: 'open' | 'close' | 'others' | 'all' | 'pin' | 'reopen',
    binaryId?: string,
    pinned?: boolean
  ): Promise<string | null> {
    const current = tabs.value
    tabs.value =
      operation === 'open' && binaryId
        ? openTab(current, binaryId)
        : operation === 'close' && binaryId
          ? closeTab(current, binaryId)
          : operation === 'others' && binaryId
            ? closeOtherTabs(current, binaryId)
            : operation === 'all'
              ? closeAllTabs(current)
              : operation === 'pin' && binaryId
                ? pinTab(current, binaryId, !!pinned)
                : operation === 'reopen'
                  ? reopenTab(current)
                  : current
    await persistTabs()
    return tabs.value.activeBinaryId
  }
  function reset(): void {
    runtimes.clear()
    tabs.value = emptyTabs()
  }
  return {
    tabs,
    activeBinaryId,
    liveBinaryIds,
    runtimes,
    runtime,
    context,
    rememberContext,
    restoreTabs,
    changeTabs,
    persistTabs,
    reset
  }
}
