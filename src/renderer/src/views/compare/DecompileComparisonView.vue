<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useElementSize } from '@vueuse/core'
import MonacoEditor from '../../components/MonacoEditor.vue'
import MonacoDiffEditor from '../../components/MonacoDiffEditor.vue'
import { buildDecompileSourceIndex } from '../../../../shared/analysis-data'
import type { DecompileSourceRange } from '../../../../shared/types'
import type { EngineId } from '../../../../shared/engines'
import type { ComparisonPanel } from './types'
const props = defineProps<{
  panels: ComparisonPanel[]
  currentAddresses?: Partial<Record<EngineId, string>>
}>()
const emit = defineEmits<{
  navigate: [engineId: EngineId, address: string]
  refresh: [engineId: EngineId]
  export: [value: unknown]
}>()
const container = ref<HTMLElement | null>(null)
const { width } = useElementSize(container)
const mode = ref<'auto' | 'two' | 'three' | 'four' | 'tabs' | 'diff'>('auto')
const effectiveMode = computed(() =>
  mode.value === 'auto' ? (width.value >= props.panels.length * 420 ? 'four' : 'tabs') : mode.value
)
const left = ref<EngineId>('rizin'),
  right = ref<EngineId>('radare2'),
  active = ref<EngineId>('rizin')
const feedback = ref('')
const syncScroll = ref(true)
const editors = new Map<EngineId, InstanceType<typeof MonacoEditor>>()
let scrolling = false
function scroll(engine: EngineId, ratio: number): void {
  if (!syncScroll.value || scrolling) return
  scrolling = true
  for (const [id, editor] of editors) if (id !== engine) editor.setScrollRatio(ratio)
  requestAnimationFrame(() => {
    scrolling = false
  })
}
watch(
  () => props.panels.map((p) => p.engineId),
  (ids) => {
    if (!ids.includes(left.value)) left.value = ids[0] ?? 'rizin'
    if (!ids.includes(right.value) || right.value === left.value)
      right.value = ids.find((id) => id !== left.value) ?? left.value
    if (!ids.includes(active.value)) active.value = ids[0] ?? 'rizin'
  },
  { immediate: true }
)
const leftPanel = computed(() => props.panels.find((p) => p.engineId === left.value))
const rightPanel = computed(() => props.panels.find((p) => p.engineId === right.value))
const visible = computed(() =>
  effectiveMode.value === 'tabs'
    ? props.panels.filter((p) => p.engineId === active.value)
    : effectiveMode.value === 'two'
      ? props.panels.filter((p) => p.engineId === left.value || p.engineId === right.value)
      : props.panels.slice(0, effectiveMode.value === 'three' ? 3 : 4)
)
const indexes = computed(
  () =>
    new Map(
      props.panels.flatMap((p) =>
        p.decompile
          ? [
              [
                p.engineId,
                buildDecompileSourceIndex(p.decompile.code, p.decompile.annotations)
              ] as const
            ]
          : []
      )
    )
)
function navigate(panel: ComparisonPanel, offset: number): void {
  const matches =
    indexes.value
      .get(panel.engineId)
      ?.annotationsAtOffset(offset)
      .filter(
        (r) => !r.annotation.addressSpace || r.annotation.addressSpace === panel.fn?.addressSpace
      ) ?? []
  const target =
    matches.find((r) => r.annotation.type === 'function_name' && r.annotation.offset) ??
    matches.find((r) => r.annotation.offset)
  if (target?.annotation.offset) emit('navigate', panel.engineId, target.annotation.offset)
}
function decorations(panel: ComparisonPanel): (DecompileSourceRange & { className: string })[] {
  const address = props.currentAddresses?.[panel.engineId]
  return address
    ? (
        indexes.value.get(panel.engineId)?.rangesForAddress(address, panel.fn?.addressSpace) ?? []
      ).map((range) => ({ ...range, className: 'rz-address-highlight' }))
    : []
}
function raw(panel?: ComparisonPanel): string {
  return panel?.decompile?.rawCode ?? panel?.decompile?.code ?? ''
}
function diffNavigate(side: 'original' | 'modified', position: { offset: number }): void {
  const panel = side === 'original' ? leftPanel.value : rightPanel.value
  if (panel && raw(panel) === panel.decompile?.code) navigate(panel, position.offset)
}
async function copy(panel: ComparisonPanel): Promise<void> {
  try {
    await navigator.clipboard.writeText(raw(panel))
    feedback.value = `${panel.engineName} source copied`
  } catch {
    feedback.value = 'Could not access clipboard'
  }
}
</script>
<template>
  <div ref="container" class="comparison">
    <div class="toolbar">
      <strong>DECOMPILATION</strong>
      <button
        v-for="item in ['auto', 'two', 'three', 'four', 'tabs', 'diff'] as const"
        :key="item"
        :class="{ selected: mode === item }"
        @click="mode = item"
      >
        {{
          {
            auto: 'Auto',
            two: 'Two panels',
            three: 'Three panels',
            four: 'Four panels',
            tabs: 'Tabs',
            diff: 'Text diff'
          }[item]
        }}
      </button>
      <template v-if="effectiveMode === 'two' || effectiveMode === 'diff'">
        <select v-model="left" aria-label="Original engine">
          <option v-for="p in panels" :key="p.engineId" :value="p.engineId">
            {{ p.engineName }}
          </option>
        </select>
        <span>↔</span
        ><select v-model="right" aria-label="Compared engine">
          <option v-for="p in panels" :key="p.engineId" :value="p.engineId">
            {{ p.engineName }}
          </option>
        </select>
      </template>
      <label><input v-model="syncScroll" type="checkbox" />Sync viewport scroll</label>
      <button class="export" @click="emit('export', panels)">Export</button>
    </div>
    <div class="lineage">
      angr uses its own decompiler. Ghidra, rz-ghidra and r2ghidra share Ghidra decompiler
      technology. Text agreement does not imply independent validation.
    </div>
    <div v-if="effectiveMode === 'tabs'" class="toolbar tabs">
      <button
        v-for="p in panels"
        :key="p.engineId"
        :class="{ selected: active === p.engineId }"
        @click="active = p.engineId"
      >
        {{ p.engineName }} · {{ p.status }}
      </button>
    </div>
    <template v-if="effectiveMode === 'diff'">
      <div class="diff-label">
        <span
          >{{ leftPanel?.engineName }} ·
          {{ leftPanel?.fn ? leftPanel.status : 'Function Not Matched' }}
          {{ leftPanel?.error }}</span
        ><span
          >{{ rightPanel?.engineName }} ·
          {{ rightPanel?.fn ? rightPanel.status : 'Function Not Matched' }}
          {{ rightPanel?.error }}</span
        >
      </div>
      <div class="lineage">
        Raw source text diff; differences in formatting and names are included. No semantic line
        correspondence is inferred.
      </div>
      <MonacoDiffEditor
        v-if="leftPanel?.decompile && rightPanel?.decompile"
        :original="raw(leftPanel)"
        :modified="raw(rightPanel)"
        @source-click="diffNavigate"
      />
      <div v-else class="empty">
        Both selected engines need decompilation output to compute a text diff.
      </div>
    </template>
    <div
      v-else
      class="panels"
      :style="{
        gridTemplateColumns: `repeat(${Math.max(1, visible.length)}, minmax(${effectiveMode === 'tabs' ? '0' : '420px'},1fr))`
      }"
    >
      <section v-for="panel in visible" :key="panel.engineId" class="panel">
        <header>
          <strong
            >{{ panel.engineName }} <small>{{ panel.version }}</small></strong
          ><button :disabled="!panel.fn" @click="emit('refresh', panel.engineId)">Refresh</button
          ><button :disabled="!panel.decompile" @click="copy(panel)">Copy</button>
        </header>
        <div class="metadata">
          {{ panel.decompiler || 'Decompiler unknown' }} ·
          {{ panel.decompilerVersion || 'version unknown'
          }}<span v-if="panel.elapsedMs !== undefined"> · {{ panel.elapsedMs.toFixed(0) }} ms</span
          ><span v-if="panel.cacheHit"> · cached</span>
        </div>
        <div class="metadata mono">
          {{ panel.fn?.name }} {{ panel.fn?.address
          }}<span v-if="panel.normalizedAddress"> · file {{ panel.normalizedAddress }}</span> ·
          {{ panel.status }}
        </div>
        <div v-if="!panel.fn" class="empty">Function Not Matched</div>
        <div v-else-if="panel.error" class="empty error">{{ panel.error }}</div>
        <MonacoEditor
          v-else-if="panel.decompile"
          :ref="
            (instance) => {
              if (instance)
                editors.set(panel.engineId, instance as InstanceType<typeof MonacoEditor>)
              else editors.delete(panel.engineId)
            }
          "
          :model-value="panel.decompile.code"
          :decorations="decorations(panel)"
          @viewport-scroll="scroll(panel.engineId, $event)"
          @source-click="navigate(panel, $event.offset)"
        />
        <div v-else class="empty">{{ panel.status }}</div>
      </section>
    </div>
    <div v-if="feedback" class="metadata" role="status">{{ feedback }}</div>
  </div>
</template>
<style scoped>
.comparison {
  height: 100%;
  min-height: 0;
  display: flex;
  flex-direction: column;
  background: var(--bg-primary, #14161c);
  color: var(--text-primary, #cfd5df);
  font:
    11px Inter,
    sans-serif;
}
.toolbar {
  display: flex;
  align-items: center;
  gap: 5px;
  padding: 7px 9px;
  border-bottom: 1px solid #2a2e38;
  flex-wrap: wrap;
}
.toolbar strong {
  font-size: 10px;
  letter-spacing: 0.08em;
  margin-right: 8px;
}
button,
select {
  background: #252a33;
  border: 1px solid #3c4350;
  color: #bbc3cf;
  font:
    10px Inter,
    sans-serif;
  padding: 4px 7px;
  cursor: pointer;
}
button.selected {
  color: #ecb181;
  border-color: #a8714c;
  background: #382b25;
}
button:disabled {
  opacity: 0.4;
  cursor: default;
}
.export {
  margin-left: auto;
}
.lineage {
  padding: 6px 10px;
  font-size: 10px;
  color: #8f9aaa;
  border-bottom: 1px solid #282c35;
  line-height: 1.5;
}
.panels {
  flex: 1;
  min-height: 0;
  display: grid;
  overflow: auto;
}
.panel {
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  border-right: 1px solid #303541;
}
header {
  display: flex;
  align-items: center;
  gap: 5px;
  padding: 8px;
  border-bottom: 1px solid #292d36;
}
header strong {
  flex: 1;
  font-size: 11px;
}
small {
  color: #8490a1;
  font-weight: 400;
  font-size: 10px;
}
.metadata {
  font-size: 10px;
  padding: 5px 9px;
  color: #8895a7;
  overflow-wrap: anywhere;
}
.mono {
  font-family: ui-monospace, monospace;
}
.empty {
  flex: 1;
  display: grid;
  place-content: center;
  text-align: center;
  color: #8c98aa;
  padding: 20px;
  overflow-wrap: anywhere;
}
.error {
  color: #df9a87;
}
.diff-label {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 20px;
  padding: 7px 10px;
  font-size: 10px;
  color: #a7b1bf;
}
.diff-host {
  flex: 1;
}
.monaco-host {
  flex: 1;
}
</style>
