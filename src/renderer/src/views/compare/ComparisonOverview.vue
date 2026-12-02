<script setup lang="ts">
import type { ComparisonJob, ComparisonFunctionData } from '../../../../shared/comparison-api'
import type { comparisonStatistics } from '../../../../shared/comparison'
const props = defineProps<{
  job: ComparisonJob | null
  statistics: ReturnType<typeof comparisonStatistics>
  queries?: ComparisonFunctionData[]
}>()
function lastQuery(engine: string): ComparisonFunctionData | undefined {
  return props.queries?.filter((query) => query.engineId === engine).at(-1)
}
const emit = defineEmits<{ cancel: [engine: string]; retry: [engine: string] }>()
</script>

<template>
  <div class="comparison-overview">
    <h3>Analysis results · consistency, not accuracy</h3>
    <p>
      Intersection {{ statistics.intersection }} · Union {{ statistics.union }} · only unique
      file-backed entries from completed engines participate. Excluded / unmappable groups
      {{ statistics.excluded }}
    </p>
    <div class="overview-table">
      <div class="row head">
        <span>ENGINE / STATE</span><span>MODE / FUNCTIONS</span><span>STRINGS / SYMBOLS</span
        ><span>IMPORT / ANALYSIS</span><span>CACHE / WARNINGS</span><span>ACTIONS</span>
      </div>
      <div v-for="task in job?.tasks" :key="task.engineId" class="row">
        <span
          >{{ task.engineId }} {{ task.result?.provenance.engineVersion || 'Unknown'
          }}<small
            >{{ task.status }} ·
            {{ task.result?.provenance.decompilerId || 'Unknown decompiler' }}</small
          ></span
        >
        <span
          >{{ task.mode }}<small>{{ task.result?.counts.functions ?? 'Unknown' }} functions</small
          ><small
            >Normalized {{ statistics.perEngine[task.engineId] ?? 'Unknown' }} · Unique
            {{ statistics.perEngineUnique[task.engineId] ?? 'Unknown' }}</small
          ></span
        >
        <span
          >{{ task.result?.counts.strings ?? 'Unknown' }} strings<small
            >{{ task.result?.counts.symbols ?? 'Unknown' }} symbols</small
          ></span
        >
        <span
          >{{ task.result?.provenance.timings.import?.toFixed(1) ?? 'Unknown' }} ms<small
            >{{ task.result?.provenance.timings.analysis?.toFixed(1) ?? 'Unknown' }} ms</small
          ><small
            >Latest query {{ lastQuery(task.engineId)?.elapsedMs.toFixed(1) ?? 'Unknown' }} ms ·
            {{
              lastQuery(task.engineId)?.cacheHit ? 'query cached' : 'no query cache claim'
            }}</small
          ></span
        >
        <span
          >{{
            task.result?.cacheHit
              ? 'Session reused'
              : task.status === 'ready'
                ? 'Cold analysis'
                : 'Pending'
          }}<small>{{ task.result?.provenance.warnings.join('; ') }}</small></span
        >
        <span
          ><button
            :disabled="task.status === 'cancelled' || task.status === 'failed'"
            @click="emit('cancel', task.engineId)"
          >
            Cancel / Release</button
          ><button
            :disabled="task.status !== 'failed' && task.status !== 'cancelled'"
            @click="emit('retry', task.engineId)"
          >
            Retry
          </button></span
        >
        <details v-if="task.result?.fieldStatus" class="log">
          <summary>Field availability</summary>
          <p v-for="(field, name) in task.result.fieldStatus" :key="name">
            {{ name }}: {{ field.status }}<span v-if="field.error"> · {{ field.error }}</span
            ><span v-if="field.warnings?.length"> · {{ field.warnings.join('; ') }}</span>
          </p>
        </details>
        <details v-if="lastQuery(task.engineId)?.fieldStatus" class="log">
          <summary>Latest query fields</summary>
          <p v-for="(field, name) in lastQuery(task.engineId)?.fieldStatus" :key="name">
            {{ name }}: {{ field?.status }}<span v-if="field?.error"> · {{ field.error }}</span
            ><span v-if="field?.warnings?.length"> · {{ field.warnings.join('; ') }}</span>
          </p>
        </details>
        <pre v-if="task.error" class="error">{{ task.error }}</pre>
        <details class="log">
          <summary>Task log</summary>
          <pre>{{ task.logs.join('') }}</pre>
        </details>
      </div>
    </div>
    <p v-for="pair in statistics.pairwiseJaccard" :key="pair.left + pair.right">
      {{ pair.left }} ↔ {{ pair.right }}: Jaccard
      {{ pair.jaccard === null ? 'Unknown' : pair.jaccard.toFixed(4) }} ·
      {{ pair.intersection }} shared entries / {{ pair.union }} union
    </p>
  </div>
</template>
<style scoped>
.comparison-overview {
  height: 100%;
  overflow: auto;
  padding: 12px;
  box-sizing: border-box;
  background: var(--bs-canvas, #14161c);
  font-size: 12px;
}
.row {
  display: grid;
  grid-template-columns: 1.2fr 1fr 1fr 1fr 1.8fr 1.3fr;
  gap: 10px;
  padding: 10px 6px;
  border-bottom: 1px solid #303641;
}
.head {
  color: #8391a6;
  font-size: 10px;
}
.row small {
  display: block;
  font-size: 11px;
  color: #8e9aac;
  margin-top: 5px;
  overflow-wrap: anywhere;
}
.error,
.log {
  grid-column: 1/-1;
}
.error {
  color: #f39090;
}
.row button {
  background: #262d39;
  color: #ccd4df;
  border: 1px solid #414b5e;
  font-size: 11px;
  padding: 4px;
  margin: 2px;
}
pre {
  white-space: pre-wrap;
  font:
    11px ui-monospace,
    monospace;
  max-height: 200px;
  overflow: auto;
}
</style>
