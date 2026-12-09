import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

export type NavigationSource =
  'function' | 'instruction' | 'graph' | 'hex' | 'decompiler' | 'xref' | 'manual' | 'history'
export interface NavigationEntry {
  sessionId: string
  functionAddress?: string
  address: string
  blockAddress?: string
  source: NavigationSource
}

export const useNavigationStore = defineStore('navigation', () => {
  const sessionId = ref('')
  const currentFunctionAddress = ref<string>()
  const currentAddress = ref<string>()
  const currentBasicBlockAddress = ref<string>()
  const navigationHistory = ref<NavigationEntry[]>([])
  const currentHistoryIndex = ref(-1)
  const currentSource = ref<NavigationSource>('manual')
  const canGoBack = computed(() => currentHistoryIndex.value > 0)
  const canGoForward = computed(
    () => currentHistoryIndex.value < navigationHistory.value.length - 1
  )
  function navigateToAddress(address: string, source: NavigationSource = 'manual'): void {
    if (!/^0x[\da-f]+$/i.test(address)) return
    const entry = {
      sessionId: sessionId.value,
      functionAddress: currentFunctionAddress.value,
      address,
      source
    }
    if (navigationHistory.value[currentHistoryIndex.value]?.address === address) return
    navigationHistory.value = [
      ...navigationHistory.value.slice(0, currentHistoryIndex.value + 1),
      entry
    ]
    currentHistoryIndex.value = navigationHistory.value.length - 1
    currentAddress.value = address
    currentBasicBlockAddress.value = undefined
    currentSource.value = source
  }
  function navigateToFunction(address: string): void {
    currentFunctionAddress.value = address
    navigateToAddress(address, 'function')
  }
  function focusFunction(address: string | undefined): void {
    currentFunctionAddress.value = address
  }
  function selectInstruction(address: string): void {
    navigateToAddress(address, 'instruction')
  }
  function selectBasicBlock(address: string): void {
    navigateToAddress(address, 'graph')
    currentBasicBlockAddress.value = address
    const entry = navigationHistory.value[currentHistoryIndex.value]
    if (entry) entry.blockAddress = address
  }
  function applyHistory(index: number): void {
    const entry = navigationHistory.value[index]
    if (!entry) return
    currentHistoryIndex.value = index
    sessionId.value = entry.sessionId
    currentFunctionAddress.value = entry.functionAddress
    currentAddress.value = entry.address
    currentBasicBlockAddress.value = entry.blockAddress
    currentSource.value = 'history'
  }
  function goBack(): void {
    if (canGoBack.value) applyHistory(currentHistoryIndex.value - 1)
  }
  function goForward(): void {
    if (canGoForward.value) applyHistory(currentHistoryIndex.value + 1)
  }
  function setSession(id: string): void {
    sessionId.value = id
    currentFunctionAddress.value = undefined
    currentAddress.value = undefined
    currentBasicBlockAddress.value = undefined
    navigationHistory.value = []
    currentHistoryIndex.value = -1
  }
  function serializeWorkspace(): Record<string, unknown> {
    return {
      history: navigationHistory.value.map((entry) => ({
        address: entry.address,
        functionAddress: entry.functionAddress,
        blockAddress: entry.blockAddress,
        source: entry.source
      })),
      index: currentHistoryIndex.value,
      address: currentAddress.value,
      functionAddress: currentFunctionAddress.value,
      blockAddress: currentBasicBlockAddress.value
    }
  }
  function restoreWorkspace(value: unknown, id: string): void {
    setSession(id)
    if (!value || typeof value !== 'object' || Array.isArray(value)) return
    const saved = value as Record<string, unknown>
    const validAddress = (address: unknown): address is string =>
      typeof address === 'string' && /^0x[\da-f]{1,16}$/i.test(address)
    if (Array.isArray(saved.history))
      navigationHistory.value = saved.history.slice(-1000).flatMap((row) => {
        if (!row || typeof row !== 'object' || !validAddress(row.address)) return []
        return [
          {
            sessionId: id,
            address: row.address,
            functionAddress: validAddress(row.functionAddress) ? row.functionAddress : undefined,
            blockAddress: validAddress(row.blockAddress) ? row.blockAddress : undefined,
            source: 'history' as const
          }
        ]
      })
    const index =
      typeof saved.index === 'number' && Number.isInteger(saved.index)
        ? saved.index
        : navigationHistory.value.length - 1
    if (navigationHistory.value.length)
      applyHistory(Math.min(Math.max(0, index), navigationHistory.value.length - 1))
    if (validAddress(saved.address)) currentAddress.value = saved.address
    if (validAddress(saved.functionAddress)) currentFunctionAddress.value = saved.functionAddress
    if (validAddress(saved.blockAddress)) currentBasicBlockAddress.value = saved.blockAddress
  }
  return {
    serializeWorkspace,
    restoreWorkspace,
    sessionId,
    currentFunctionAddress,
    currentAddress,
    currentBasicBlockAddress,
    navigationHistory,
    currentHistoryIndex,
    currentSource,
    canGoBack,
    canGoForward,
    navigateToAddress,
    navigateToFunction,
    focusFunction,
    selectInstruction,
    selectBasicBlock,
    goBack,
    goForward,
    setSession
  }
})
