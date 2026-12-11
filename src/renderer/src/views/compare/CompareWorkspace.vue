<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, watch } from 'vue'
import { DockviewVue, themeDark, type DockviewApi, type DockviewReadyEvent } from 'dockview-vue'
import type { AnalysisApi, JsonValue } from '../../../../shared/types'
import { builtinEngines, type EngineId, type EngineInfo } from '../../../../shared/engines'
import type {
  ComparisonExportProgress,
  DifferenceDimension
} from '../../../../shared/comparison-api'
import {
  compareInstructions,
  compareControlFlowGraphs,
  type FunctionMatch
} from '../../../../shared/comparison'
import { normalizeEngineAddress, restoreFileAddress } from '../../../../shared/engine-address'
import { useComparisonStore } from '../../stores/comparison'
import ComparisonOverview from './ComparisonOverview.vue'
import FunctionComparisonView from './FunctionComparisonView.vue'
import DisassemblyComparisonView from './DisassemblyComparisonView.vue'
import DecompileComparisonView from './DecompileComparisonView.vue'
import CFGComparisonView from './CFGComparisonView.vue'
import IntermediateRepresentationView from '../IntermediateRepresentationView.vue'
import type { ComparisonPanel } from './types'
const props = defineProps<{
  api: AnalysisApi
  sourceSessionId: string
  engines: EngineInfo[]
  active: boolean
  offline?: boolean
  savedSettings?: Record<string, JsonValue>
}>()
const emit = defineEmits<{ back: []; close: []; workspaceChanged: [] }>()
const state = useComparisonStore()
const cached = computed(() => Boolean(props.offline || state.job?.closed))
const chosen = ref<EngineId[]>((props.savedSettings?.chosen as EngineId[]) ?? []),
  concurrency = ref(Number(props.savedSettings?.concurrency) || 2),
  error = ref(''),
  starting = ref(false),
  exportFormat = ref<'json' | 'jsonl' | 'csv'>(
    (props.savedSettings?.exportFormat as 'json' | 'jsonl' | 'csv') ?? 'jsonl'
  ),
  exportScope = ref<'queried' | 'all'>(
    (props.savedSettings?.exportScope as 'queried' | 'all') ?? 'queried'
  ),
  differencesOnly = ref(props.savedSettings?.differencesOnly === true)
const dimensions = ref<DifferenceDimension[]>(
  (props.savedSettings?.dimensions as DifferenceDimension[]) ?? []
)
const differenceDimensions: { value: DifferenceDimension; label: string }[] = [
  { value: 'function', label: 'Function differences' },
  { value: 'instructions', label: 'Instruction differences' },
  { value: 'cfg', label: 'CFG differences' },
  { value: 'pseudocode', label: 'Pseudocode differences' },
  { value: 'ir', label: 'IR differences' },
  { value: 'missing', label: 'Missing results' },
  { value: 'unsupported', label: 'Unsupported results' }
]
let selectionInitialized = chosen.value.length > 0
const catalog = computed(() =>
  builtinEngines.map((entry) => ({
    ...entry,
    available: false,
    enabled: false,
    ...props.engines.find((engine) => engine.id === entry.id)
  }))
)
watch(
  catalog,
  (engines) => {
    if (props.offline) return
    const available = engines
      .filter((engine) => engine.available && engine.enabled)
      .map((engine) => engine.id)
    if (!selectionInitialized && available.length) {
      chosen.value = available.slice(0, 2)
      selectionInitialized = true
    } else chosen.value = chosen.value.filter((id) => available.includes(id))
  },
  { immediate: true }
)
const irEngine = ref<EngineId | ''>((props.savedSettings?.irEngine as EngineId | '') ?? '')
const irPanels = computed(() => panels.value.filter((panel) => panel.engineId === irEngine.value))
const exporting = shallowRef<ComparisonExportProgress | null>(null)
const addresses = shallowRef<Partial<Record<EngineId, string>>>({})
const dock = shallowRef<DockviewApi>()
let timer: ReturnType<typeof setTimeout> | undefined,
  generation = 0,
  disposed = false,
  lifecycle = 0
const titles: Record<string, string> = {
  overview: 'Overview',
  functions: 'Functions',
  disassembly: 'Disassembly',
  decompiler: 'Decompiler',
  cfg: 'CFG',
  ir: 'IR'
}
const panels = computed<ComparisonPanel[]>(
  () =>
    state.job?.tasks.map((task) => {
      const candidates = state.selected?.candidates[task.engineId] ?? [],
        fn = task.status === 'ready' && candidates.length === 1 ? candidates[0]!.function : null,
        data = fn ? state.queried[`${task.engineId}:${fn.address}`] : undefined
      const field =
        state.view === 'decompiler'
          ? 'decompile'
          : state.view === 'cfg'
            ? 'graph'
            : state.view === 'ir'
              ? 'ir'
              : 'instructions'
      const failure = data?.errors[field]
      const source = props.engines.find((engine) => engine.id === task.engineId)
      return {
        engineId: task.engineId,
        engineName: source?.name ?? task.engineId,
        version: task.result?.provenance.engineVersion ?? 'Unknown',
        decompiler: task.result?.provenance.decompilerId ?? source?.decompiler ?? undefined,
        decompilerVersion: task.result?.provenance.decompilerVersion,
        sessionId: task.sessionId,
        fn,
        normalizedAddress: state.selected?.fileOffset,
        status:
          task.status !== 'ready'
            ? task.status
            : !fn
              ? 'Function Not Matched'
              : failure?.includes('unsupported capability')
                ? 'Unsupported'
                : failure
                  ? 'Failed'
                  : data && data[field] !== undefined
                    ? 'Ready'
                    : 'Loading',
        error: failure ?? task.error,
        ...(data
          ? {
              instructions: data.instructions,
              graph: data.graph,
              decompile: data.decompile,
              ir: data.ir,
              elapsedMs: data.elapsedMs,
              cacheHit: data.cacheHit
            }
          : {})
      }
    }) ?? []
)
const instructionComparison = computed(() =>
  compareInstructions(
    panels.value.flatMap((panel) => {
      const input = state.inputs.find((input) => input.engineId === panel.engineId)
      return input && panel.instructions
        ? [
            {
              engineId: panel.engineId,
              info: input.info,
              segments: input.segments,
              instructions: panel.instructions
            }
          ]
        : []
    })
  )
)
const graphComparison = computed(() =>
  compareControlFlowGraphs(
    panels.value.flatMap((panel) => {
      const input = state.inputs.find((input) => input.engineId === panel.engineId)
      return input && panel.graph
        ? [
            {
              engineId: panel.engineId,
              info: input.info,
              segments: input.segments,
              graph: panel.graph
            }
          ]
        : []
    })
  )
)
async function poll(): Promise<void> {
  if (timer) clearTimeout(timer)
  if (!state.job || disposed || cached.value) return
  const job = state.job.id,
    epoch = lifecycle
  const current = (): boolean => !disposed && state.job?.id === job && epoch === lifecycle
  try {
    const next = await props.api.getComparison(job, state.job.version)
    if (!current()) return
    state.ingest(next)
    const exportingId = exporting.value?.status === 'running' ? exporting.value.id : undefined
    if (exportingId) {
      const progress = await props.api.getComparisonExport(job, exportingId)
      if (current() && exporting.value?.id === exportingId) exporting.value = progress
    }
  } catch (cause) {
    if (current()) error.value = String(cause)
  }
  if (current() && props.active) timer = setTimeout(() => void poll(), 500)
}
async function start(): Promise<void> {
  if (props.offline) {
    error.value = 'Saved Snapshot · Reanalysis Required. Resume Live to start a new comparison.'
    return
  }
  if (starting.value || chosen.value.length < 2) return
  starting.value = true
  error.value = ''
  try {
    await close(false)
    const startingGeneration = lifecycle
    const job = await props.api.createComparison(
      props.sourceSessionId,
      [...chosen.value],
      concurrency.value
    )
    if (disposed || startingGeneration !== lifecycle) {
      await props.api.closeComparison(job.id)
      return
    }
    state.ingest(job)
    state.view = 'overview'
    activate('overview')
    void poll()
  } catch (cause) {
    error.value = String(cause)
  } finally {
    starting.value = false
  }
}
async function close(notify = true): Promise<void> {
  generation++
  lifecycle++
  if (timer) clearTimeout(timer)
  const id = state.job?.id
  const wasSnapshot = state.job?.closed
  if (!props.offline && exporting.value?.status === 'running' && id)
    await props.api.cancelComparisonExport(id, exporting.value.id).catch(() => {})
  state.reset()
  exporting.value = null
  addresses.value = {}
  if (id && !props.offline && !wasSnapshot)
    await props.api.closeComparison(id).catch((cause: unknown) => {
      error.value = String(cause)
    })
  if (notify) emit('close')
}
function ready(event: DockviewReadyEvent): void {
  dock.value = event.api
  for (const [id, title] of Object.entries(titles))
    event.api.addPanel({
      id,
      component: id,
      title,
      ...(id === 'overview'
        ? {}
        : { position: { referencePanel: 'overview', direction: 'within' as const } })
    })
  event.api.getPanel(state.view)?.api.setActive()
  event.api.onDidActivePanelChange((event) => {
    if (event.panel) {
      state.view = event.panel.id
      void loadCurrent()
    }
  })
}
function activate(id: string): void {
  state.view = id
  dock.value?.getPanel(id)?.api.setActive()
  void loadCurrent()
}
function select(row: FunctionMatch): void {
  state.selected = row
  addresses.value = Object.fromEntries(
    Object.entries(row.candidates).flatMap(([id, candidates]) =>
      candidates.length === 1 ? [[id, candidates[0]!.function.address]] : []
    )
  )
  activate('disassembly')
}
async function loadCurrent(only?: EngineId, refresh = false): Promise<void> {
  if (!state.job || !state.selected || !props.active) return
  const fields: ('instructions' | 'graph' | 'decompile' | 'ir')[] =
    state.view === 'decompiler'
      ? ['instructions', 'decompile']
      : state.view === 'cfg'
        ? ['instructions', 'graph']
        : state.view === 'ir'
          ? ['instructions', 'ir']
          : state.view === 'disassembly'
            ? ['instructions']
            : []
  if (!fields.length) return
  const job = state.job.id,
    selected = state.selected.id,
    id = ++generation
  await Promise.all(
    panels.value
      .filter(
        (panel) => panel.fn && panel.status !== 'failed' && (!only || panel.engineId === only)
      )
      .map(async (panel) => {
        try {
          if (props.offline || state.job?.closed) {
            const saved = state.queried[`${panel.engineId}:${panel.fn!.address}`]
            const missing = fields.filter((field) => saved?.[field] === undefined)
            if (refresh || missing.length)
              throw new Error(
                `Not Cached: ${missing.join(', ') || 'refresh'} · Saved Snapshot · Resume Live`
              )
            return
          }
          const result = await props.api.queryComparison(
            job,
            panel.engineId,
            panel.fn!.address,
            fields,
            refresh
          )
          if (
            id !== generation ||
            disposed ||
            state.job?.id !== job ||
            state.selected?.id !== selected
          )
            return
          state.remember(result)
        } catch (cause) {
          if (id === generation) error.value = String(cause)
        }
      })
  )
}
function navigate(engine: EngineId, address: string): void {
  const source = state.inputs.find((input) => input.engineId === engine)
  if (!source) return
  const mapped = normalizeEngineAddress(
    address,
    source.segments,
    source.info.base,
    source.info.addressSpace
  )
  if (mapped.length !== 1 || mapped[0]!.kind !== 'file-offset') {
    error.value = 'Address has no unique file mapping; no cross-engine location inferred'
    return
  }
  const next: Partial<Record<EngineId, string>> = { [engine]: address }
  for (const target of state.inputs) {
    const points = restoreFileAddress(
      mapped[0]!,
      target.segments.filter(
        (s) =>
          !target.info.addressSpace ||
          !s.addressSpace ||
          s.addressSpace === target.info.addressSpace
      )
    )
    if (points.length === 1) next[target.engineId] = points[0]
  }
  const targetFunction = state.matches.find((row) =>
    row.candidates[engine]?.some((candidate) => candidate.function.address === address)
  )
  if (targetFunction && targetFunction.id !== state.selected?.id) select(targetFunction)
  addresses.value = next
  if (state.view !== 'disassembly') activate('disassembly')
}
async function cancel(engine: string): Promise<void> {
  if (state.job && !cached.value) {
    await props.api.cancelComparisonTask(state.job.id, engine as EngineId)
    void poll()
  }
}
async function retry(engine: string): Promise<void> {
  if (state.job && !cached.value) {
    await props.api.retryComparisonTask(state.job.id, engine as EngineId)
    void poll()
  }
}
async function exportData(): Promise<void> {
  if (!state.job) return
  if (cached.value) {
    await savePayload({ job: state.job, queried: state.queried, label: 'Saved Snapshot' })
    return
  }
  try {
    exporting.value = await props.api.exportComparison(state.job.id, {
      format: exportFormat.value,
      scope: exportScope.value,
      differencesOnly: differencesOnly.value,
      ...(differencesOnly.value && dimensions.value.length
        ? { dimensions: [...dimensions.value] }
        : {})
    })
    void poll()
  } catch (cause) {
    error.value = String(cause)
  }
}
async function savePayload(data: unknown): Promise<void> {
  try {
    await props.api.saveAnalysisData(
      JSON.parse(JSON.stringify({ comparisonId: state.job?.id, data })),
      'json'
    )
  } catch (cause) {
    error.value = String(cause)
  }
}
async function cancelExport(): Promise<void> {
  if (state.job && exporting.value)
    await props.api.cancelComparisonExport(state.job.id, exporting.value.id)
}
watch(
  () => panels.value.map((panel) => panel.engineId),
  (ids) => {
    if (!ids.some((id) => id === irEngine.value)) irEngine.value = ids[0] ?? ''
  },
  { immediate: true }
)
watch(
  () => state.selected,
  () => {
    void loadCurrent()
  }
)
watch(
  () => props.active,
  (active) => {
    if (active) {
      void poll()
      void loadCurrent()
    } else {
      generation++
      if (timer) clearTimeout(timer)
    }
  }
)
watch(
  () => [
    chosen.value,
    concurrency.value,
    exportFormat.value,
    exportScope.value,
    differencesOnly.value,
    dimensions.value,
    irEngine.value
  ],
  () => emit('workspaceChanged'),
  { deep: true }
)
onUnmounted(() => {
  disposed = true
  void close(false)
})
defineExpose({
  close: () => close(false),
  exportWorkspace: () => ({
    chosen: chosen.value,
    concurrency: concurrency.value,
    exportFormat: exportFormat.value,
    exportScope: exportScope.value,
    differencesOnly: differencesOnly.value,
    dimensions: dimensions.value,
    irEngine: irEngine.value
  })
})
</script>
<template>
  <section class="compare-workspace">
    <header class="compare-toolbar">
      <strong
        >COMPARE ENGINES
        {{ offline || state.job?.closed ? '· Saved Snapshot · Reanalysis Required' : '' }}</strong
      ><label v-for="engine in catalog" :key="engine.id"
        ><input
          v-model="chosen"
          type="checkbox"
          :value="engine.id"
          :disabled="!engine.available || !engine.enabled"
        />{{ engine.name }}</label
      ><label
        >Concurrency
        <select v-model.number="concurrency">
          <option :value="1">1</option>
          <option :value="2">2</option>
        </select></label
      ><button :disabled="starting || chosen.length < 2" @click="start">Analyze selected</button
      ><button @click="emit('back')">Return to Workbench</button
      ><button @click="close()">Close Compare</button>
    </header>
    <div class="compare-actions">
      <button
        v-for="(title, id) in titles"
        :key="id"
        :class="{ active: state.view === id }"
        @click="activate(String(id))"
      >
        {{ title }}</button><span class="spacer" /><select
        v-model="exportFormat"
        aria-label="Comparison export format"
      >
        <option value="jsonl">JSONL</option>
        <option value="json">JSON</option>
        <option value="csv">CSV</option></select
      ><select v-model="exportScope" aria-label="Comparison export scope">
        <option value="queried">Known results only</option>
        <option value="all">Explicit full export (query all functions)</option></select
      ><label><input v-model="differencesOnly" type="checkbox" />Differences only</label
      ><button :disabled="!state.job || exporting?.status === 'running'" @click="exportData">
        Export Dataset
      </button>
    </div>
    <details v-if="differencesOnly" class="difference-filters">
      <summary>
        Filter export dimensions ·
        {{
          dimensions.length
            ? `${dimensions.length} selected`
            : 'all differences and unknown results'
        }}
      </summary>
      <label v-for="dimension in differenceDimensions" :key="dimension.value"
        ><input v-model="dimensions" type="checkbox" :value="dimension.value" />{{
          dimension.label
        }}</label
      >
      <span>Different IR languages or analysis stages are Not Comparable.</span>
    </details>
    <p v-if="error" class="comparison-error" role="alert">{{ error }}</p>
    <div v-if="exporting" class="export-progress">
      Export {{ exporting.status }} · {{ exporting.completed }} / {{ exporting.total
      }}<span v-if="exporting.error">{{ exporting.error }}</span
      ><button v-if="exporting.status === 'running'" @click="cancelExport">Cancel Export</button>
    </div>
    <div v-if="!state.job" class="comparison-empty">
      Select two to four available engines and Analyze selected. Only actual engine results will
      appear; no full-file instruction/decompiler sweep runs by default.
    </div>
    <div class="compare-dock">
      <DockviewVue style="width: 100%; height: 100%" :theme="themeDark" @ready="ready">
        <template #panel-overview
          ><ComparisonOverview
            :job="state.job"
            :statistics="state.statistics"
            :queries="Object.values(state.queried)"
            @cancel="cancel"
            @retry="retry"
        /></template>
        <template #panel-functions
          ><FunctionComparisonView
            :rows="state.matches"
            :engines="state.job?.tasks.map((task) => task.engineId)"
            :selected-id="state.selected?.id"
            @select="select"
            @export="savePayload"
        /></template>
        <template #panel-disassembly
          ><DisassemblyComparisonView
            :panels="panels"
            :current-addresses="addresses"
            :comparison="instructionComparison"
            @navigate="navigate"
            @refresh="loadCurrent($event, true)"
            @export="savePayload"
        /></template>
        <template #panel-decompiler
          ><DecompileComparisonView
            :panels="panels"
            :current-addresses="addresses"
            @navigate="navigate"
            @refresh="loadCurrent($event, true)"
            @export="savePayload"
        /></template>
        <template #panel-cfg
          ><CFGComparisonView
            :panels="panels"
            :current-addresses="addresses"
            :comparison="graphComparison"
            @navigate="navigate"
            @refresh="loadCurrent($event, true)"
            @export="savePayload"
        /></template>
        <template #panel-ir
          ><div class="compare-ir">
            <nav class="ir-engine-tabs" aria-label="IR engine">
              <button
                v-for="panel in panels"
                :key="panel.engineId"
                :aria-pressed="irEngine === panel.engineId"
                @click="irEngine = panel.engineId"
              >
                {{ panel.engineName }} · {{ panel.status }}
              </button>
            </nav>
            <p class="ir-compatibility">
              IR comparison is Not Comparable across different languages or analysis stages. Inspect
              each engine's original representation.
            </p>
            <article v-for="panel in irPanels" :key="panel.engineId">
              <header>{{ panel.engineName }} · IR</header>
              <pre v-if="cached && panel.ir" class="snapshot-ir">{{
                JSON.stringify(panel.ir, null, 2)
              }}</pre>
              <div v-else-if="cached">Not Cached · Saved Snapshot · Resume Live to query IR</div>
              <IntermediateRepresentationView
                v-else-if="panel.fn && panel.sessionId"
                :api="api"
                :session-id="panel.sessionId"
                :fn="panel.fn"
                :engine-id="panel.engineId"
                :analysis-revision="
                  state.job?.tasks.find((task) => task.engineId === panel.engineId)?.result
                    ?.provenance.analysisRevision
                "
                :current-address="addresses[panel.engineId]"
                :enabled="active && state.view === 'ir'"
                @navigate="navigate(panel.engineId, $event)"
                @export="savePayload"
              />
              <div v-else>Function Not Matched · {{ panel.error || panel.status }}</div>
            </article>
          </div></template
        >
      </DockviewVue>
    </div>
  </section>
</template>
<style scoped>
.snapshot-ir {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  padding: 12px;
  max-height: 65vh;
  overflow: auto;
}
.compare-workspace {
  height: 100%;
  display: flex;
  flex-direction: column;
  background: var(--bs-canvas, #14161c);
  color: #c4cddd;
  font: 12px system-ui;
  min-height: 0;
}
.compare-toolbar,
.compare-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 7px 10px;
  border-bottom: 1px solid #303744;
  flex: none;
  flex-wrap: wrap;
}
.compare-toolbar strong {
  font-size: 11px;
  color: #85b5ff;
  letter-spacing: 0.07em;
}
.compare-toolbar label,
.compare-actions label {
  display: flex;
  align-items: center;
  gap: 5px;
}
.compare-workspace button,
.compare-workspace select {
  font: 11px system-ui;
  background: #222a36;
  border: 1px solid #414d61;
  color: #cbd5e4;
  padding: 5px 8px;
}
.compare-actions .active {
  border-color: #6c9ee7;
  color: #9ec5ff;
}
.difference-filters {
  padding: 6px 10px;
  border-bottom: 1px solid #303744;
  color: #8e9db5;
}
.difference-filters label {
  display: inline-flex;
  gap: 5px;
  align-items: center;
  margin: 8px 14px 4px 0;
}
.difference-filters span {
  display: block;
  font-size: 11px;
}
.compare-dock {
  flex: 1;
  min-height: 0;
}
.spacer {
  flex: 1;
}
.comparison-error {
  margin: 0;
  padding: 6px 12px;
  color: #ff9a9a;
}
.comparison-empty,
.export-progress {
  padding: 10px;
  color: #8e9db5;
}
.compare-ir {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-width: 0;
  overflow: auto;
}
.compare-ir article {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  min-height: 0;
  border-right: 1px solid #353c49;
}
.ir-engine-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 7px;
}
.ir-engine-tabs button[aria-pressed='true'] {
  border-color: #6c9ee7;
  color: #9ec5ff;
}
.ir-compatibility {
  color: #8e9db5;
  font-size: 11px;
  margin: 4px 10px 8px;
}
.compare-ir article > header {
  padding: 7px;
  background: #1f2530;
}
.compare-ir article > :nth-child(2) {
  flex: 1;
  min-height: 0;
}
</style>
