<script setup lang="ts">
import GraphView from '../GraphView.vue'
import type { EngineId } from '../../../../shared/engines'
import type { CFGComparison } from '../../../../shared/comparison'
import type { ComparisonPanel } from './types'
defineProps<{
  panels: ComparisonPanel[]
  currentAddresses?: Partial<Record<EngineId, string>>
  comparison?: CFGComparison
}>()
const emit = defineEmits<{
  navigate: [engineId: EngineId, address: string]
  refresh: [engineId: EngineId]
  export: [value: unknown]
}>()
</script>
<template>
  <div class="cfg-comparison">
    <div class="tools">
      <strong>CONTROL FLOW</strong
      ><span>Independent engine graphs · block and edge counts reflect each engine's output</span
      ><button @click="emit('export', { panels, comparison })">Export</button>
    </div>
    <details v-if="comparison" class="range-summary">
      <summary>
        File range comparison ·
        {{ comparison.blocks.filter((b) => b.relation !== 'one-to-one').length }} block groups
        differ · {{ comparison.edges.filter((e) => e.status === 'different').length }} edge groups
        differ · {{ comparison.unresolved.length }} unresolved edges
      </summary>
      <div class="details-body">
        <div v-for="block in comparison.blocks" :key="block.id" class="detail-row">
          <strong>{{ block.relation }}</strong><span v-for="panel in panels" :key="panel.engineId"
            ><button
              v-for="candidate in block.candidates[panel.engineId]"
              :key="candidate.block.address"
              @click="emit('navigate', panel.engineId, candidate.block.address)"
            >
              {{ panel.engineName }} {{ candidate.block.address }} ·
              {{ candidate.ranges.map((r) => `${r.start}–${r.end}`).join(', ') || 'Unmappable' }}
            </button></span
          >
        </div>
        <div v-for="(edge, index) in comparison.edges" :key="`edge-${index}`" class="detail-row">
          <strong>{{ edge.status }} edge</strong
          ><span>{{ edge.sourceFileOffset }} → {{ edge.targetFileOffset }} · {{ edge.kind }}</span
          ><span>{{ Object.keys(edge.candidates).join(', ') }}</span>
        </div>
        <div
          v-for="(edge, index) in comparison.unresolved"
          :key="`unresolved-${index}`"
          class="detail-row"
        >
          <strong>Unresolved</strong
          ><button @click="emit('navigate', edge.engineId, edge.edge.source)">
            {{ edge.engineId }} {{ edge.edge.source }} → {{ edge.edge.target || '?' }}</button
          ><span>{{ edge.reason }}</span>
        </div>
      </div>
    </details>
    <div
      class="panels"
      :style="{ gridTemplateColumns: `repeat(${Math.max(1, panels.length)},minmax(380px,1fr))` }"
    >
      <section v-for="panel in panels" :key="panel.engineId">
        <header>
          <strong
            >{{ panel.engineName }} <small>{{ panel.version }}</small></strong
          ><span>{{ panel.status }}</span
          ><button :disabled="!panel.fn" @click="emit('refresh', panel.engineId)">Refresh</button>
        </header>
        <div class="identity">
          {{ panel.fn?.name || 'Function Not Matched' }}<br />{{ panel.fn?.address
          }}<span v-if="panel.normalizedAddress"> · file {{ panel.normalizedAddress }}</span>
        </div>
        <div class="metrics">
          <span
            >Blocks <b>{{ panel.graph?.blocks.length ?? '—' }}</b></span
          ><span
            >Edges <b>{{ panel.graph?.edges.length ?? '—' }}</b></span
          ><span
            >Unresolved
            <b>{{ panel.graph ? panel.graph.edges.filter((e) => !e.target).length : '—' }}</b></span
          >
        </div>
        <div v-if="!panel.fn" class="empty">Function Not Matched</div>
        <div v-else-if="panel.error" class="empty error">{{ panel.error }}</div>
        <GraphView
          v-else-if="panel.graph"
          :graph="panel.graph"
          :current-address="currentAddresses?.[panel.engineId]"
          @navigate="emit('navigate', panel.engineId, $event)"
        />
        <div v-else class="empty">{{ panel.status }}</div>
      </section>
    </div>
    <div class="footnote">
      A different block count alone does not establish an analysis error. Unresolved edges are
      retained in the counts.
    </div>
  </div>
</template>
<style scoped>
.cfg-comparison {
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
  padding: 8px 10px;
  border-bottom: 1px solid #2d333e;
  display: flex;
  gap: 12px;
  align-items: center;
}
.tools strong {
  font-size: 10px;
  letter-spacing: 0.08em;
}
.tools span {
  font-size: 10px;
  color: #8390a3;
  flex: 1;
}
button {
  background: #262c35;
  color: #bdc7d5;
  border: 1px solid #404958;
  font:
    10px Inter,
    sans-serif;
  padding: 4px 8px;
  cursor: pointer;
}
button:disabled {
  opacity: 0.4;
}
.panels {
  flex: 1;
  min-height: 0;
  display: grid;
  overflow: auto;
}
.panels section {
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  border-right: 1px solid #313742;
}
header {
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 9px;
  border-bottom: 1px solid #282e39;
}
header strong {
  flex: 1;
}
header span,
small {
  font-size: 10px;
  color: #8190a5;
}
small {
  font-weight: 400;
}
.identity {
  padding: 7px 10px;
  font:
    10px/1.6 ui-monospace,
    monospace;
  color: #96a5ba;
  overflow-wrap: anywhere;
}
.metrics {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  padding: 7px 10px;
  border-block: 1px solid #2c333e;
  font-size: 10px;
  color: #8593a7;
}
.metrics b {
  color: #ccd5e1;
  font-weight: 500;
  margin-left: 5px;
}
.graph-view {
  flex: 1;
  min-height: 0;
}
.empty {
  flex: 1;
  display: grid;
  place-content: center;
  color: #8896a9;
  text-align: center;
  padding: 16px;
  overflow-wrap: anywhere;
}
.error {
  color: #dfa28f;
}
.footnote {
  padding: 7px 10px;
  border-top: 1px solid #2b323d;
  font-size: 10px;
  color: #8090a5;
}
.range-summary {
  flex: none;
  max-height: 210px;
  overflow: auto;
  padding: 8px 10px;
  border-bottom: 1px solid #313a49;
  color: #96a7bd;
  font-size: 10px;
}
.range-summary summary {
  cursor: pointer;
}
.details-body {
  margin-top: 8px;
}
.detail-row {
  display: flex;
  gap: 14px;
  align-items: center;
  flex-wrap: wrap;
  padding: 5px 0;
  border-top: 1px solid #29313e;
}
.detail-row strong {
  min-width: 100px;
  font-weight: 500;
  color: #d1ac7c;
}
.detail-row button {
  font:
    10px ui-monospace,
    monospace;
  margin: 2px 4px 2px 0;
}
</style>
