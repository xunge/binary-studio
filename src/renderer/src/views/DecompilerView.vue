<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { editorPositionSchema } from '../lib/workbench-state'
import MonacoEditor from '../components/MonacoEditor.vue'
import type { AnalysisApi, BinaryFunction, DecompileResult } from '../../../shared/types'
import { buildDecompileSourceIndex } from '../../../shared/analysis-data'
import { LruCache } from '../../../shared/lru-cache'
const props = defineProps<{
  workspace?: unknown
  engineId?: string
  api: AnalysisApi
  sessionId: string
  fn: BinaryFunction | null
  displayName?: string
  functionComment?: string
  currentAddress?: string
  analysisRevision?: number
  enabled?: boolean
  theme?: 'vs-dark' | 'vs'
}>()
const emit = defineEmits<{ navigate: [address: string] }>()
const editorRef = shallowRef<InstanceType<typeof MonacoEditor>>()
const savedPosition = computed(() => {
  const value = props.workspace
  if (
    !value ||
    typeof value !== 'object' ||
    !('engineId' in value) ||
    !('functionAddress' in value) ||
    !('position' in value) ||
    value.engineId !== props.engineId ||
    value.functionAddress !== props.fn?.address
  )
    return undefined
  const saved = editorPositionSchema.safeParse(value.position)
  return saved.success ? saved.data : undefined
})
const code = ref(''),
  result = shallowRef<DecompileResult | null>(null),
  loading = ref(false),
  error = ref(''),
  elapsed = ref(0),
  revision = ref(0)
const cache = new LruCache<string, DecompileResult>(24)
let request = 0
const key = computed(() =>
  props.fn
    ? `${props.sessionId}:${props.analysisRevision ?? 0}:${props.fn.address}:${props.engineId ?? 'rizin'}`
    : ''
)
const sourceIndex = computed(() =>
  result.value ? buildDecompileSourceIndex(result.value.code, result.value.annotations) : null
)
const decorations = computed(() => {
  if (!sourceIndex.value) return []
  const syntax = sourceIndex.value.ranges
    .filter(
      (range) => range.annotation.type === 'syntax_highlight' && range.annotation.syntaxHighlight
    )
    .map((range) => ({
      ...range,
      className: `rz-syntax-${range.annotation.syntaxHighlight!.replace(/[^a-z0-9_-]/gi, '-')}`
    }))
  const addressRanges = props.currentAddress
    ? sourceIndex.value.rangesForAddress(props.currentAddress, props.fn?.addressSpace)
    : []
  return [
    ...syntax,
    ...addressRanges.map((range) => ({ ...range, className: 'rz-address-highlight' }))
  ]
})
async function decompile(refresh = false): Promise<void> {
  if (!props.fn || !props.sessionId || props.enabled === false) return
  const id = ++request
  const cacheKey = key.value
  error.value = ''
  const hit = !refresh ? cache.get(cacheKey) : undefined
  if (hit) {
    result.value = hit
    code.value = hit.code
    loading.value = false
    revision.value++
    return
  }
  loading.value = true
  const start = performance.now()
  try {
    const value = await props.api.decompileFunction(props.sessionId, props.fn.address)
    if (id !== request) return
    result.value = value
    code.value = value.code
    cache.set(cacheKey, value)
    elapsed.value = performance.now() - start
    revision.value++
  } catch (cause) {
    if (id === request) {
      error.value = String(cause)
      result.value = null
      code.value = ''
    }
  } finally {
    if (id === request) loading.value = false
  }
}
function copyCode(): void {
  void navigator.clipboard.writeText(code.value)
}
function navigateSource(position: { offset: number }): void {
  const matching = (sourceIndex.value?.annotationsAtOffset(position.offset) ?? []).filter(
    (range) =>
      !range.annotation.addressSpace || range.annotation.addressSpace === props.fn?.addressSpace
  )
  const target =
    matching.find(
      (range) => range.annotation.type === 'function_name' && range.annotation.offset
    ) ?? matching.find((range) => range.annotation.offset)
  if (target?.annotation.offset) emit('navigate', target.annotation.offset)
}
watch(
  () => `${key.value}:${props.enabled !== false}`,
  () => {
    request++
    result.value = null
    code.value = ''
    loading.value = false
    error.value = ''
    if (key.value && props.enabled !== false) void decompile()
  },
  { immediate: true }
)
watch(
  () => `${props.sessionId}:${props.analysisRevision ?? 0}`,
  () => cache.clear()
)
defineExpose({
  decompile,
  exportWorkspace: () => ({
    engineId: props.engineId,
    functionAddress: props.fn?.address,
    position: editorRef.value?.exportPosition()
  })
})
</script>
<template>
  <div class="decompiler-view">
    <header>
      <div>
        <strong>{{ displayName || fn?.name || 'Decompiler' }}</strong><span>{{
          fn?.address || ''
        }}</span
        ><small v-if="elapsed">{{ elapsed.toFixed(0) }} ms</small>
      </div>
      <span v-if="functionComment" class="function-comment" :title="functionComment">ⓘ</span>
      <button
        :disabled="!fn || loading"
        title="Refresh decompilation (F5)"
        @click="decompile(true)"
      >
        Refresh</button
      ><button :disabled="!code" @click="copyCode">Copy</button>
    </header>
    <div v-if="loading" class="decompile-state">
      Decompiling with
      {{ engineId === 'ghidra' ? 'Ghidra' : engineId === 'radare2' ? 'r2ghidra' : 'rz-ghidra' }}…
    </div>
    <div v-else-if="error" class="decompile-state error">{{ error }}</div>
    <div v-else-if="!fn" class="decompile-state">Select a function to decompile</div>
    <div v-else-if="enabled === false && !code" class="decompile-state">
      Activate Decompiler to load pseudocode.
    </div>
    <MonacoEditor
      v-else
      ref="editorRef"
      :key="revision"
      v-model="code"
      :initial-position="savedPosition"
      :theme="theme"
      :read-only="true"
      :decorations="decorations"
      @source-click="navigateSource"
    />
  </div>
</template>
<style scoped>
.decompiler-view {
  height: 100%;
  display: flex;
  flex-direction: column;
  min-height: 0;
  background: #14161c;
}
.decompiler-view header {
  height: 34px;
  flex: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 8px;
  border-bottom: 1px solid #292d36;
  color: #9da6b4;
  font:
    10px Inter,
    sans-serif;
}
.decompiler-view header div {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}
.decompiler-view header strong {
  max-width: 160px;
  overflow: hidden;
  text-overflow: ellipsis;
  color: #cfd5df;
  font-weight: 500;
}
.decompiler-view header span,
.decompiler-view header small {
  font:
    10px ui-monospace,
    monospace;
  color: #737e8e;
}
.decompiler-view header button {
  margin-left: 5px;
  background: #252a33;
  border: 1px solid #414754;
  color: #bbc3cf;
  padding: 4px 8px;
  font:
    10px Inter,
    sans-serif;
}
.decompiler-view header .function-comment {
  overflow: hidden;
  max-width: 180px;
  margin-left: auto;
  color: #a7b995;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.decompiler-state {
  flex: 1;
  display: grid;
  place-items: center;
  padding: 16px;
  color: #828b99;
  font:
    11px Inter,
    sans-serif;
}
.decompiler-state.error {
  color: #dc9588;
}
</style>
