export interface BinaryTab {
  binaryId: string
  pinned: boolean
}
export interface BinaryTabsState {
  tabs: BinaryTab[]
  activeBinaryId: string | null
  mru: string[]
  closed: Array<BinaryTab & { index: number }>
}
export const emptyTabs = (): BinaryTabsState => ({
  tabs: [],
  activeBinaryId: null,
  mru: [],
  closed: []
})
export function activateTab(state: BinaryTabsState, binaryId: string): BinaryTabsState {
  if (!state.tabs.some((tab) => tab.binaryId === binaryId)) throw Error('Unknown tab')
  return {
    ...state,
    activeBinaryId: binaryId,
    mru: [binaryId, ...state.mru.filter((id) => id !== binaryId)]
  }
}
export function openTab(state: BinaryTabsState, binaryId: string): BinaryTabsState {
  if (state.tabs.some((tab) => tab.binaryId === binaryId)) return activateTab(state, binaryId)
  if (state.tabs.length >= 32) throw Error('Workspace tab limit reached (32)')
  return activateTab(
    {
      ...state,
      tabs: [...state.tabs, { binaryId, pinned: false }],
      closed: state.closed.filter((tab) => tab.binaryId !== binaryId)
    },
    binaryId
  )
}
export function closeTab(state: BinaryTabsState, binaryId: string): BinaryTabsState {
  const index = state.tabs.findIndex((tab) => tab.binaryId === binaryId)
  if (index < 0) return state
  const tabs = state.tabs.filter((tab) => tab.binaryId !== binaryId),
    mru = state.mru.filter((id) => id !== binaryId)
  return {
    tabs,
    mru,
    activeBinaryId:
      state.activeBinaryId === binaryId
        ? (mru[0] ?? tabs[0]?.binaryId ?? null)
        : state.activeBinaryId,
    closed: [
      { ...state.tabs[index], index },
      ...state.closed.filter((tab) => tab.binaryId !== binaryId)
    ].slice(0, 32)
  }
}
export function pinTab(state: BinaryTabsState, binaryId: string, pinned: boolean): BinaryTabsState {
  return {
    ...state,
    tabs: state.tabs.map((tab) => (tab.binaryId === binaryId ? { ...tab, pinned } : tab))
  }
}
export function closeOtherTabs(state: BinaryTabsState, binaryId: string): BinaryTabsState {
  let next = state
  for (const tab of state.tabs)
    if (tab.binaryId !== binaryId && !tab.pinned) next = closeTab(next, tab.binaryId)
  return next.tabs.some((tab) => tab.binaryId === binaryId) ? activateTab(next, binaryId) : next
}
export function closeAllTabs(state: BinaryTabsState): BinaryTabsState {
  let next = state
  for (const tab of state.tabs) next = closeTab(next, tab.binaryId)
  return next
}
export function reopenTab(state: BinaryTabsState): BinaryTabsState {
  const [tab, ...closed] = state.closed
  if (!tab) return state
  if (state.tabs.some((entry) => entry.binaryId === tab.binaryId))
    return activateTab({ ...state, closed }, tab.binaryId)
  const tabs = [...state.tabs]
  tabs.splice(Math.min(tab.index, tabs.length), 0, { binaryId: tab.binaryId, pinned: tab.pinned })
  return activateTab({ ...state, tabs, closed }, tab.binaryId)
}
