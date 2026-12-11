<script setup lang="ts">
import { searchWorkspace } from '../lib/workbench-state'
import { computed, ref, watch, onBeforeUnmount } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import type { EngineId } from '../../../shared/engines'
import {
  searchKinds,
  type SearchApi,
  type SearchQuery,
  type SearchAnnotation,
  type SearchPage,
  type SearchResult,
  type CIndexJob
} from '../../../shared/search'
const props = defineProps<{
  workspace?: unknown
  api: SearchApi
  sessionId: string
  currentAddress?: string
  engineId?: EngineId
  annotations?: SearchAnnotation[]
}>()
const emit = defineEmits<{ navigate: [address: string, navigation: 'virtual' | 'offset'] }>()
const query = ref<SearchQuery>(
    searchWorkspace(props.workspace) ?? {
      kind: 'functions',
      text: '',
      maxResults: 1000,
      cScope: 'observed'
    }
  ),
  page = ref<SearchPage>(),
  index = ref<CIndexJob>(),
  error = ref(''),
  busy = ref(false),
  offset = ref(0),
  warningOpen = ref(false),
  allFunctions = ref(false),
  scroll = ref<HTMLElement>()
let epoch = 0,
  timer: ReturnType<typeof setTimeout> | undefined
const rows = computed(() => page.value?.results || [])
const virtualizer = useVirtualizer(
  computed(() => ({
    count: rows.value.length,
    getScrollElement: (): HTMLElement | null => scroll.value || null,
    estimateSize: (): number => 78,
    overscan: 5
  }))
)
const visible = computed(() => virtualizer.value.getVirtualItems())
const indexBusy = computed(
  () => index.value?.state === 'running' || index.value?.state === 'cancelling'
)
function fail(cause: unknown): void {
  error.value = String(cause instanceof Error ? cause.message : cause)
}
function schedule(): void {
  clearTimeout(timer)
  if (page.value?.state === 'running' || indexBusy.value) timer = setTimeout(() => void poll(), 300)
}
async function poll(): Promise<void> {
  const version = epoch,
    session = props.sessionId
  try {
    if (page.value?.state === 'running') {
      const next = await props.api.getSearchPage(session, page.value.id, offset.value, 100)
      if (version === epoch) page.value = next
    }
    if (index.value && indexBusy.value) {
      const next = await props.api.getCIndex(session, index.value.id)
      if (version === epoch) index.value = next
    }
  } catch (cause) {
    if (version === epoch) {
      fail(cause)
      if (page.value?.state === 'running') page.value.state = 'failed'
      if (indexBusy.value && index.value) index.value.state = 'failed'
    }
  } finally {
    if (version === epoch) schedule()
  }
}
async function start(): Promise<void> {
  const version = ++epoch,
    session = props.sessionId
  busy.value = true
  error.value = ''
  clearTimeout(timer)
  try {
    if (page.value?.state === 'running') await props.api.cancelSearch(session, page.value.id)
    const clean = { ...query.value }
    for (const key of ['start', 'end', 'section', 'segment'] as const)
      if (!clean[key]) delete clean[key]
    const job = await props.api.startSearch(session, clean, props.annotations || [])
    if (version !== epoch) {
      await props.api.cancelSearch(session, job.id)
      return
    }
    offset.value = 0
    const result = await props.api.getSearchPage(session, job.id, 0, 100)
    if (version !== epoch) return
    page.value = result
    schedule()
  } catch (cause) {
    if (version === epoch) fail(cause)
  } finally {
    if (version === epoch) busy.value = false
  }
}
function navigate(result: SearchResult): void {
  if (result.address && result.navigation !== 'none')
    emit('navigate', result.address, result.navigation)
}
async function go(next: number): Promise<void> {
  if (!page.value) return
  const version = epoch
  try {
    const result = await props.api.getSearchPage(props.sessionId, page.value.id, next, 100)
    if (version === epoch) {
      offset.value = next
      page.value = result
      if (scroll.value) scroll.value.scrollTop = 0
    }
  } catch (cause) {
    fail(cause)
  }
}
async function cancel(): Promise<void> {
  try {
    if (page.value) await props.api.cancelSearch(props.sessionId, page.value.id)
    await poll()
  } catch (cause) {
    fail(cause)
  }
}
async function buildIndex(): Promise<void> {
  warningOpen.value = false
  error.value = ''
  const version = epoch
  try {
    const result = await props.api.startCIndex(
      props.sessionId,
      allFunctions.value ? {} : { maxFunctions: 32 }
    )
    if (version === epoch) {
      index.value = result
      schedule()
    }
  } catch (cause) {
    fail(cause)
  }
}
async function cancelIndex(): Promise<void> {
  try {
    if (index.value) {
      await props.api.cancelCIndex(props.sessionId, index.value.id)
      index.value = await props.api.getCIndex(props.sessionId, index.value.id)
      schedule()
    }
  } catch (cause) {
    fail(cause)
  }
}
watch(
  () => query.value.kind,
  (kind): void => {
    if (kind === 'bytes') query.value.regex = false
  }
)
watch(
  () => props.sessionId,
  (_session, old): void => {
    epoch++
    clearTimeout(timer)
    if (page.value?.state === 'running')
      void props.api.cancelSearch(old, page.value.id).catch(() => {})
    if (indexBusy.value && index.value)
      void props.api.cancelCIndex(old, index.value.id).catch(() => {})
    page.value = undefined
    index.value = undefined
    busy.value = false
    error.value = ''
  }
)
onBeforeUnmount(() => {
  epoch++
  clearTimeout(timer)
  if (page.value?.state === 'running')
    void props.api.cancelSearch(props.sessionId, page.value.id).catch(() => {})
})
defineExpose({ exportWorkspace: (): SearchQuery => ({ ...query.value }) })
</script>
<template>
  <section class="search-view">
    <form class="search-controls" @submit.prevent="start">
      <select v-model="query.kind" aria-label="Search category">
        <option v-for="kind in searchKinds" :key="kind" :value="kind">{{ kind }}</option>
      </select>
      <input
        v-model="query.text"
        required
        aria-label="Search text"
        :placeholder="
          query.kind === 'bytes'
            ? 'AB C? ?? 12'
            : query.kind === 'sequence'
              ? 'mov x0, x1; ret'
              : 'Search analysis data'
        "
      />
      <button :disabled="busy || !query.text">Search</button
      ><button v-if="page?.state === 'running'" type="button" @click="cancel">Cancel</button>
      <label><input v-model="query.caseSensitive" type="checkbox" />Case sensitive</label
      ><label
        ><input
          v-model="query.regex"
          type="checkbox"
          :disabled="query.kind === 'bytes'"
        />Regex</label
      >
      <input
        v-model="query.start"
        aria-label="Start address"
        placeholder="Start VA (inclusive)"
      /><input v-model="query.end" aria-label="End address" placeholder="End VA (exclusive)" />
      <button type="button" :disabled="!currentAddress" @click="query.start = currentAddress">
        From selection
      </button>
      <input
        v-model="query.section"
        aria-label="Section name"
        placeholder="Exact section name"
      /><input v-model="query.segment" aria-label="Segment name" placeholder="Exact segment name" />
      <label
        >Limit <input v-model.number="query.maxResults" type="number" min="1" max="10000"
      /></label>
    </form>
    <div v-if="query.kind === 'cached-c'" class="index-controls">
      <label
        >Scope
        <select v-model="query.cScope">
          <option value="observed">Observed decompiler cache (default)</option>
          <option value="indexed">Explicit disk index</option>
        </select></label
      >
      <button :disabled="indexBusy" @click="warningOpen = true">Build C index…</button>
      <button v-if="indexBusy" @click="cancelIndex">Cancel index</button>
      <span v-if="index"
        >{{ index.state }} · {{ index.completedFunctions }}/{{ index.totalFunctions }} functions ·
        {{ index.failedFunctions }} failed · {{ (index.bytes / 1048576).toFixed(1) }} MiB{{
          index.partial ? ' · partial' : ''
        }}</span
      >
    </div>
    <div
      v-if="warningOpen"
      class="resource-warning"
      role="alertdialog"
      aria-label="C index resource warning"
    >
      <p>
        Indexing decompiles real functions sequentially and may take minutes or hours. It uses
        engine CPU/RAM and up to 256 MiB temporary disk space. Limits: 20,000 functions and 2 MiB
        per function. Cancellation waits for the current native query. Coverage and failures remain
        visible.
      </p>
      <label
        ><input v-model="allFunctions" type="checkbox" />Index all discovered functions within these
        budgets (default: first 32)</label
      >
      <button @click="buildIndex">Confirm and start indexing</button
      ><button @click="warningOpen = false">Dismiss</button>
    </div>
    <p v-if="error || page?.error || index?.error" class="error" role="alert">
      {{ error || page?.error || index?.error }}
    </p>
    <p v-if="page" class="status">
      {{ page.state }} · {{ page.count }} results{{
        page.truncated ? ' · limited / partial' : ''
      }}
      · {{ Math.round(page.elapsedMs) }} ms · {{ engineId }}
    </p>
    <p v-for="message in page?.warnings" :key="message" class="warning">{{ message }}</p>
    <p v-for="message in index?.warnings.slice(-4)" :key="message" class="warning">{{ message }}</p>
    <div ref="scroll" class="search-results">
      <div :style="{ height: `${virtualizer.getTotalSize()}px`, position: 'relative' }">
        <button
          v-for="item in visible"
          :key="item.key.toString()"
          class="search-result"
          :style="{
            position: 'absolute',
            top: 0,
            left: 0,
            width: '100%',
            height: `${item.size}px`,
            transform: `translateY(${item.start}px)`
          }"
          @click="navigate(rows[item.index])"
        >
          <span
            ><b>{{ rows[item.index].category }}</b>
            <code>{{ rows[item.index].address || 'No address' }}</code>
            <small>{{ rows[item.index].navigation }}</small></span
          >
          <strong>{{ rows[item.index].text }}</strong><small>{{ rows[item.index].context }}</small>
        </button>
      </div>
      <p v-if="page && !rows.length && page.state !== 'running'">No matches in this scope.</p>
    </div>
    <footer v-if="page">
      <button :disabled="offset === 0" @click="go(Math.max(0, offset - 100))">Previous</button
      ><span>{{ offset + 1 }}–{{ offset + rows.length }} / {{ page.count }}</span
      ><button :disabled="page.nextOffset === undefined" @click="go(page.nextOffset!)">Next</button>
    </footer>
  </section>
</template>
<style scoped>
.search-view {
  display: flex;
  flex-direction: column;
  height: 100%;
  min-height: 0;
  padding: 12px;
  gap: 8px;
  color: var(--text-primary, #ddd);
  background: var(--bg-primary, #171717);
}
.search-controls,
.index-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.search-controls input:not([type='checkbox']) {
  width: 150px;
}
.search-controls input[aria-label='Search text'] {
  flex: 1;
  min-width: 200px;
}
input,
select,
button {
  color: inherit;
  background: #242424;
  border: 1px solid #484848;
  border-radius: 4px;
  padding: 6px;
}
button {
  cursor: pointer;
}
button:hover {
  border-color: #f89838;
}
button:disabled {
  opacity: 0.45;
  cursor: default;
}
label {
  display: flex;
  gap: 4px;
  align-items: center;
  font-size: 12px;
}
.search-controls input[type='number'] {
  width: 75px;
}
.search-results {
  flex: 1;
  min-height: 160px;
  overflow: auto;
}
.search-result {
  text-align: left;
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 7px 10px;
  overflow: hidden;
  border-radius: 0;
}
.search-result strong,
.search-result small {
  font-weight: normal;
  white-space: nowrap;
  text-overflow: ellipsis;
  overflow: hidden;
  max-width: 100%;
}
.search-result b {
  color: #f89838;
  font-size: 11px;
}
.search-result code {
  margin: 0 10px;
}
.warning,
.status {
  font-size: 12px;
  margin: 0;
  color: #aaa;
}
.error {
  color: #f88;
}
.resource-warning {
  border: 1px solid #f89838;
  padding: 10px;
  font-size: 13px;
}
.resource-warning button {
  margin: 8px 8px 0 0;
}
footer {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 12px;
}
</style>
