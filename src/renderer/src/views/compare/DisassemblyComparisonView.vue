<script setup lang="ts">
import { computed, ref } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import DisassemblyView from '../DisassemblyView.vue'
import type { EngineId } from '../../../../shared/engines'
import type { InstructionComparison } from '../../../../shared/comparison'
import type { ComparisonPanel } from './types'
const props = defineProps<{
  panels: ComparisonPanel[]
  currentAddresses?: Partial<Record<EngineId, string>>
  comparison?: InstructionComparison
}>()
const emit = defineEmits<{
  navigate: [engineId: EngineId, address: string]
  refresh: [engineId: EngineId]
  export: [value: unknown]
}>()
const aligned = ref(true),
  onlyDifferences = ref(false),
  syncScroll = ref(true)
const viewport = ref<HTMLElement | null>(null)
const differenceIndex = ref(-1)
const rows = computed(() =>
  (props.comparison?.rows ?? []).filter((r) => !onlyDifferences.value || r.differences.length > 0)
)
const grid = computed(() => ({
  gridTemplateColumns: `150px repeat(${Math.max(1, props.panels.length)},minmax(260px,1fr))`
}))
const virtualizer = useVirtualizer(
  computed(() => ({
    count: rows.value.length,
    getScrollElement: () => viewport.value,
    estimateSize: (index: number) =>
      Math.max(1, ...Object.values(rows.value[index]?.candidates ?? {}).map((cs) => cs.length)) *
        37 +
      12,
    overscan: 8
  }))
)
const items = computed(() => virtualizer.value.getVirtualItems())
function nextDifference(direction: number): void {
  const indices = rows.value.flatMap((r, index) => (r.differences.length ? [index] : []))
  if (!indices.length) return
  differenceIndex.value = (differenceIndex.value + direction + indices.length) % indices.length
  virtualizer.value.scrollToIndex(indices[differenceIndex.value], { align: 'center' })
}
const expectedScrolls = new WeakMap<HTMLElement, number>()
function synchronize(event: Event): void {
  const target = event.target
  if (
    !syncScroll.value ||
    !(target instanceof HTMLElement) ||
    !target.classList.contains('instruction-viewport')
  )
    return
  const expected = expectedScrolls.get(target)
  if (expected !== undefined && Math.abs(target.scrollTop - expected) < 1) {
    expectedScrolls.delete(target)
    return
  }
  const ratio = target.scrollTop / Math.max(1, target.scrollHeight - target.clientHeight)
  const container = target.closest('.panels')
  container?.querySelectorAll<HTMLElement>('.instruction-viewport').forEach((other) => {
    if (other === target) return
    const position = ratio * Math.max(0, other.scrollHeight - other.clientHeight)
    expectedScrolls.set(other, position)
    other.scrollTop = position
  })
}
</script>
<template>
  <div class="comparison">
    <div class="tools">
      <strong>DISASSEMBLY</strong
      ><label v-if="comparison"
        ><input v-model="aligned" type="checkbox" />File interval alignment</label
      ><label v-if="comparison && aligned"
        ><input v-model="onlyDifferences" type="checkbox" />Differences only</label
      ><template v-if="comparison && aligned"
        ><button @click="nextDifference(-1)">Previous difference</button
        ><button @click="nextDifference(1)">Next difference</button></template
      ><label v-else><input v-model="syncScroll" type="checkbox" />Sync scroll position</label
      ><button class="export" @click="emit('export', { panels, comparison })">Export</button>
    </div>
    <div v-if="comparison && aligned" class="summary">
      {{ comparison.differences.length }} differences ·
      {{ comparison.unmappable.length }} instructions without a unique file mapping · boundary,
      missing instruction, byte and text differences are distinguished.
    </div>
    <div v-else class="summary">
      Independent engine instructions. Scroll synchronization follows viewport position; matching
      uses file addresses, never row numbers.
    </div>
    <div v-if="comparison && aligned" class="aligned">
      <div class="aligned-head" :style="grid">
        <span>FILE INTERVAL</span
        ><span v-for="panel in panels" :key="panel.engineId"
          >{{ panel.engineName }} {{ panel.version }} ·
          {{ panel.fn ? panel.status : 'Function Not Matched' }}</span
        >
      </div>
      <div ref="viewport" class="aligned-scroll">
        <div
          :style="{
            height: `${virtualizer.getTotalSize()}px`,
            position: 'relative',
            minWidth: 'max-content'
          }"
        >
          <div
            v-for="item in items"
            :key="String(item.key)"
            :ref="(el) => virtualizer.measureElement(el as Element)"
            :data-index="item.index"
            class="aligned-row"
            :class="{ different: rows[item.index].differences.length }"
            :style="{ ...grid, transform: `translateY(${item.start}px)` }"
          >
            <div class="range">
              {{ rows[item.index].range.start }}–{{ rows[item.index].range.end
              }}<small>{{ rows[item.index].differences.join(' · ') || 'Agreement' }}</small>
            </div>
            <div v-for="panel in panels" :key="panel.engineId" class="instructions">
              <template v-if="rows[item.index].candidates[panel.engineId]?.length"
                ><button
                  v-for="candidate in rows[item.index].candidates[panel.engineId]"
                  :key="`${candidate.addressSpace}:${candidate.instruction.address}`"
                  :class="{
                    current: currentAddresses?.[panel.engineId] === candidate.instruction.address
                  }"
                  @click="emit('navigate', panel.engineId, candidate.instruction.address)"
                >
                  <span>{{ candidate.instruction.address }}</span>
                  <b>{{ candidate.instruction.mnemonic }}</b> {{ candidate.instruction.operands
                  }}<small>{{ candidate.instruction.bytes }}</small>
                </button></template
              ><span v-else class="missing">{{
                panel.fn ? 'No instruction in interval' : 'Function Not Matched'
              }}</span>
            </div>
          </div>
        </div>
        <div v-if="!rows.length" class="empty">No mapped instruction intervals to display</div>
      </div>
      <div v-if="comparison.unmappable.length" class="unmapped">
        <details>
          <summary>Unmappable instructions ({{ comparison.unmappable.length }})</summary>
          <button
            v-for="(candidate, index) in comparison.unmappable"
            :key="index"
            @click="emit('navigate', candidate.engineId, candidate.instruction.address)"
          >
            {{ candidate.engineId }} · {{ candidate.addressSpace }}:{{
              candidate.instruction.address
            }}
            · {{ candidate.instruction.mnemonic }} {{ candidate.instruction.operands }}
          </button>
        </details>
      </div>
    </div>
    <div
      v-else
      class="panels"
      :style="{ gridTemplateColumns: `repeat(${Math.max(1, panels.length)},minmax(380px,1fr))` }"
      @scroll.capture="synchronize"
    >
      <section v-for="panel in panels" :key="panel.engineId">
        <header>
          <strong
            >{{ panel.engineName }} <small>{{ panel.version }}</small></strong
          ><span>{{ panel.status }}</span
          ><button :disabled="!panel.fn" @click="emit('refresh', panel.engineId)">Refresh</button>
        </header>
        <div class="identity">
          {{ panel.fn?.name }} {{ panel.fn?.address
          }}<span v-if="panel.normalizedAddress"> · file {{ panel.normalizedAddress }}</span>
        </div>
        <div v-if="!panel.fn" class="empty">Function Not Matched</div>
        <div v-else-if="panel.error" class="empty error">{{ panel.error }}</div>
        <DisassemblyView
          v-else-if="panel.instructions"
          :instructions="panel.instructions"
          :current-address="currentAddresses?.[panel.engineId]"
          :function-name="panel.fn.name"
          @navigate="emit('navigate', panel.engineId, $event)"
          @select="emit('navigate', panel.engineId, $event.address)"
        />
        <div v-else class="empty">{{ panel.status }}</div>
      </section>
    </div>
  </div>
</template>
<style scoped>
.comparison {
  height: 100%;
  min-height: 0;
  display: flex;
  flex-direction: column;
  background: #14161c;
  color: #cfd5df;
  font:
    11px Inter,
    sans-serif;
}
.tools {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 7px 9px;
  border-bottom: 1px solid #2c333e;
  flex-wrap: wrap;
}
.tools strong {
  font-size: 10px;
  letter-spacing: 0.08em;
}
label {
  font-size: 10px;
  color: #96a4b6;
  display: flex;
  align-items: center;
  gap: 4px;
}
button {
  background: #252b35;
  border: 1px solid #3e4858;
  color: #c0cad8;
  font:
    10px Inter,
    sans-serif;
  padding: 4px 7px;
  cursor: pointer;
}
button:disabled {
  opacity: 0.4;
}
.export {
  margin-left: auto;
}
.summary {
  padding: 7px 10px;
  color: #8697ad;
  font-size: 10px;
  border-bottom: 1px solid #2c333e;
}
.panels {
  flex: 1;
  min-height: 0;
  display: grid;
  overflow: auto;
}
section {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  border-right: 1px solid #303947;
}
header {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px;
  border-bottom: 1px solid #29303c;
}
header strong {
  flex: 1;
}
header span,
small {
  font-size: 10px;
  color: #8292a8;
}
small {
  font-weight: 400;
}
.identity {
  padding: 6px 9px;
  font:
    10px ui-monospace,
    monospace;
  color: #90a1b8;
  overflow-wrap: anywhere;
}
.disassembly-view {
  flex: 1;
  min-height: 0;
}
.empty {
  flex: 1;
  display: grid;
  place-content: center;
  padding: 20px;
  color: #8393a9;
  text-align: center;
}
.error {
  color: #df9a87;
}
.aligned {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 0;
  overflow: auto;
}
.aligned-head,
.aligned-row {
  display: grid;
  gap: 10px;
  padding: 7px 10px;
  min-width: max-content;
  box-sizing: border-box;
}
.aligned-head {
  font-size: 10px;
  color: #99abc2;
  background: #1e242e;
  border-bottom: 1px solid #333e4d;
}
.aligned-scroll {
  flex: 1;
  min-height: 0;
  overflow: auto;
}
.aligned-row {
  position: absolute;
  inset: 0 0 auto;
  border-bottom: 1px solid #2c3441;
}
.aligned-row.different {
  background: #30271f77;
}
.range {
  color: #9aacc3;
  font:
    10px/1.5 ui-monospace,
    monospace;
}
.range small {
  display: block;
  color: #d4a97c;
  margin-top: 4px;
}
.instructions {
  min-width: 0;
}
.instructions button {
  display: block;
  min-height: 37px;
  width: 100%;
  text-align: left;
  border: 0;
  background: transparent;
  font:
    11px ui-monospace,
    monospace;
  white-space: pre;
}
.instructions button > span {
  color: #8fabc7;
}
.instructions button > b {
  color: #b6a5df;
}
.instructions button small {
  display: block;
  color: #6d829b;
}
.instructions button.current {
  background: #3a3d47;
  box-shadow: inset 2px 0 #dc9b60;
}
.missing {
  font-size: 10px;
  color: #78879a;
}
.unmapped {
  flex: none;
  max-height: 130px;
  overflow: auto;
  padding: 6px 10px;
  color: #9ba9bc;
  font-size: 10px;
}
.unmapped button {
  display: block;
  margin-top: 4px;
}
</style>
