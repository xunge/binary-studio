<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import { VueFlow, type Node, type Edge } from '@vue-flow/core'
import type { AnalysisApi } from '../../../shared/types'
import type { ProjectHandle } from '../../../shared/project'
import type { ProjectSearchPage, ProjectSearchResult } from '../../../shared/project-search'
import type { ProjectDependencyReport } from '../../../shared/project-dependencies'
import type { SymbolCandidateResolution } from '../../../shared/dependencies'
import { PROJECT_INDEX_CATEGORIES, type ProjectIndexCategory } from '../../../shared/project-index'
const props = defineProps<{
  api: AnalysisApi
  project: ProjectHandle
  activeBinaryId: string | null
  openBinaryIds: string[]
  initial: 'search' | 'dependencies'
}>()
const emit = defineEmits<{
  changed: []
  close: []
  result: [result: ProjectSearchResult]
  candidate: [binaryId: string, address?: string]
}>()
const searchSource = ref<'saved-index' | 'live'>('saved-index')
const activeTask = ref<'search' | 'dependencies'>('search')
const tab = ref(props.initial),
  text = ref(''),
  scope = ref<'current' | 'open' | 'project'>('project'),
  kind = ref<ProjectIndexCategory | 'all'>('all'),
  error = ref(''),
  busy = ref(false)
const page = shallowRef<ProjectSearchPage>(),
  report = shallowRef<ProjectDependencyReport>(),
  symbols = shallowRef<SymbolCandidateResolution>()
const selected = ref(props.activeBinaryId ?? ''),
  importQuery = ref(''),
  importIndex = ref(0),
  viewport = ref<HTMLElement>()
let alive = true,
  sequence = 0,
  jobId: string | undefined,
  timer: ReturnType<typeof setTimeout> | undefined
const virtual = useVirtualizer({
  get count() {
    return page.value?.results.length ?? 0
  },
  getScrollElement: () => viewport.value ?? null,
  estimateSize: () => 94,
  overscan: 5
})
const items = computed(() => virtual.value.getVirtualItems()),
  height = computed(() => virtual.value.getTotalSize())
const source = computed(() => report.value?.binaries.find((b) => b.binaryId === selected.value))
const imports = computed(
  () =>
    source.value?.info.imports
      .map((value, index) => ({ value, index }))
      .filter(
        (row) =>
          !importQuery.value ||
          `${row.value.name ?? ''} ${row.value.library ?? ''} ${row.value.ordinal ?? ''}`
            .toLowerCase()
            .includes(importQuery.value.toLowerCase())
      )
      .slice(0, 1000) ?? []
)
const nodes = computed<Node[]>(
  () =>
    report.value?.binaries.map((b, i) => ({
      id: b.binaryId,
      label:
        props.project.document.binaries.find((row) => row.id === b.binaryId)?.displayName ?? b.name,
      position: { x: (i % 3) * 290, y: Math.floor(i / 3) * 150 }
    })) ?? []
)
const edges = computed<Edge[]>(
  () =>
    report.value?.edges.map((e, i) => ({
      id: String(i),
      source: e.sourceBinaryId,
      target: e.targetBinaryId,
      label: e.dependency.name,
      style: {
        stroke: e.status === 'UniqueCandidate' ? '#c68150' : '#8c99bc',
        strokeDasharray: e.status === 'MultipleCandidates' ? '6 3' : undefined
      }
    })) ?? []
)
async function fetchPage(offset = 0): Promise<void> {
  if (!jobId) return
  const current = sequence
  try {
    const value = await props.api.projectSearchPage(props.project.document.id, jobId, offset, 50)
    if (!alive || current !== sequence) return
    page.value = value
    if (value.state === 'running') timer = setTimeout(() => void fetchPage(offset), 150)
    else {
      busy.value = false
      if (value.error) error.value = value.error
    }
  } catch (cause) {
    if (alive && current === sequence) {
      error.value = String(cause)
      busy.value = false
    }
  }
}
async function search(): Promise<void> {
  if (busy.value) return
  busy.value = true
  activeTask.value = 'search'
  error.value = ''
  sequence++
  page.value = undefined
  try {
    const target =
      scope.value === 'current'
        ? { kind: 'current' as const, binaryId: props.activeBinaryId ?? '' }
        : scope.value === 'open'
          ? { kind: 'open' as const, binaryIds: props.openBinaryIds }
          : { kind: 'project' as const }
    const job = await props.api.projectSearchStart(props.project.document.id, {
      text: text.value,
      scope: target,
      kinds: kind.value === 'all' ? undefined : [kind.value],
      source: searchSource.value
    })
    if (!alive) return
    jobId = job.id
    await fetchPage()
  } catch (cause) {
    if (alive) {
      error.value = String(cause)
      busy.value = false
    }
  }
}
async function inspect(refresh = false): Promise<void> {
  if (busy.value) return
  busy.value = true
  error.value = ''
  symbols.value = undefined
  activeTask.value = 'dependencies'
  try {
    const value = await props.api.projectDependencies(props.project.document.id, refresh)
    if (alive) {
      report.value = value
      emit('changed')
      if (!value.binaries.some((b) => b.binaryId === selected.value))
        selected.value = value.binaries[0]?.binaryId ?? ''
    }
  } catch (cause) {
    if (alive) error.value = String(cause)
  } finally {
    if (alive) busy.value = false
  }
}
async function cancel(): Promise<void> {
  try {
    if (activeTask.value === 'search' && jobId)
      await props.api.projectSearchCancel(props.project.document.id, jobId)
    else await props.api.projectDependenciesCancel(props.project.document.id)
  } catch (cause) {
    error.value = String(cause)
  }
}
async function resolveSymbol(): Promise<void> {
  if (!source.value) return
  try {
    symbols.value = await props.api.projectResolveImport(
      props.project.document.id,
      source.value.binaryId,
      importIndex.value
    )
  } catch (cause) {
    error.value = String(cause)
  }
}
onUnmounted(() => {
  alive = false
  sequence++
  clearTimeout(timer)
  if (busy.value) void cancel()
})
</script>
<template>
  <div class="project-tools-shade" @click.self="emit('close')">
    <section class="project-tools" role="dialog" aria-label="Project analysis tools">
      <header>
        <strong>{{ project.document.name }}</strong>
        <nav>
          <button :class="{ active: tab === 'search' }" @click="tab = 'search'">
            Project Search</button
          ><button :class="{ active: tab === 'dependencies' }" @click="tab = 'dependencies'">
            Dependencies
          </button>
        </nav>
        <button @click="emit('close')">Close</button>
      </header>
      <p v-if="error" role="alert">{{ error }}</p>
      <div v-if="tab === 'search'">
        <p>
          Saved index searches use the last saved project. Live searches query existing sessions
          only; cached pseudocode is searched without starting decompilation.
        </p>
        <form @submit.prevent="search">
          <input
            v-model="text"
            placeholder="Search functions, symbols, strings, user records…"
            aria-label="Project search text"
          /><select v-model="searchSource" aria-label="Search source">
            <option value="saved-index">Saved index</option>
            <option value="live">Live sessions</option></select
          ><select v-model="scope" aria-label="Search scope">
            <option value="current" :disabled="!activeBinaryId">Current Binary</option>
            <option value="open">Open Binaries</option>
            <option value="project">Entire Project</option></select
          ><select v-model="kind" aria-label="Search category">
            <option value="all">All indexed categories</option>
            <option v-for="k in PROJECT_INDEX_CATEGORIES" :key="k" :value="k">
              {{ k }}
            </option></select
          ><button :disabled="busy || !text.trim()">Search</button
          ><button v-if="busy" type="button" @click="cancel">Cancel</button>
        </form>
        <progress v-if="busy" />
        <p v-if="page">
          {{ page.state }} · {{ page.count }} matches
          {{ page.truncated ? '· result limit reached' : '' }} · {{ page.elapsedMs.toFixed(1) }} ms
        </p>
        <p v-for="warning in page?.warnings" :key="warning">{{ warning }}</p>
        <div ref="viewport" class="project-search-results">
          <div :style="{ height: height + 'px', position: 'relative' }">
            <button
              v-for="item in items"
              :key="String(item.key)"
              class="project-search-result"
              :style="{
                position: 'absolute',
                top: item.start + 'px',
                height: item.size + 'px',
                left: 0,
                right: 0
              }"
              @click="emit('result', page!.results[item.index])"
            >
              <strong
                >{{ page!.results[item.index].binaryName }} ·
                {{ page!.results[item.index].kind }}</strong
              ><small
                >{{ page!.results[item.index].engineId ?? 'User data' }} ·
                {{ page!.results[item.index].addressSpace ?? 'No address space' }} ·
                {{
                  page!.results[item.index].address ??
                  page!.results[item.index].fileOffset ??
                  'No scoped address'
                }}
                · {{ page!.results[item.index].completeness }} ·
                {{ page!.results[item.index].source }}</small
              ><code>{{ page!.results[item.index].text }}</code>
            </button>
          </div>
        </div>
        <button
          v-if="page?.nextOffset !== undefined"
          :disabled="busy"
          @click="fetchPage(page!.nextOffset)"
        >
          Next page
        </button>
      </div>
      <div v-else>
        <p>
          Static library and symbol candidates with format, architecture and declared-name evidence.
          These are not runtime-confirmed calls or bindings.
        </p>
        <button :disabled="busy" @click="inspect()">Inspect dependencies</button
        ><button :disabled="busy" @click="inspect(true)">Refresh from original files</button
        ><button v-if="busy" @click="cancel">Cancel</button><progress v-if="busy" />
        <template v-if="report"
          ><p>{{ report.source }} · {{ report.binaries.length }} inspected binaries</p>
          <p v-for="failure in report.failures" :key="failure.binaryId">
            {{ project.document.binaries.find((b) => b.id === failure.binaryId)?.info.name }} ·
            {{ failure.error }}
          </p>
          <p v-for="warning in report.warnings" :key="warning">{{ warning }}</p>
          <div class="dependency-graph">
            <VueFlow
              :nodes="nodes"
              :edges="edges"
              fit-view-on-init
              @node-double-click="({ node }) => emit('candidate', node.id)"
            />
          </div>
          <select v-model="selected" aria-label="Dependency source binary">
            <option
              v-for="binary in report.binaries"
              :key="binary.binaryId"
              :value="binary.binaryId"
            >
              {{ binary.name }}
            </option>
          </select>
          <template v-if="source"
            ><p>
              {{ source.info.format }} · {{ source.info.architecture }} ·
              {{ source.info.completeness }} ·
              {{ source.info.identityName ?? 'No declared library identity' }}
            </p>
            <p>
              RPATH {{ source.info.rpath.join(':') || 'Unavailable' }} · RUNPATH
              {{ source.info.runpath.join(':') || 'Unavailable' }}
            </p>
            <p v-for="warning in source.info.warnings" :key="warning">{{ warning }}</p>
            <article v-for="(library, i) in report.libraries[selected]" :key="i">
              <strong>{{ library.dependency.name }} · {{ library.status }}</strong>
              <p>{{ library.dependency.evidence }}</p>
              <button
                v-for="(candidate, n) in library.candidates"
                :key="n"
                @click="emit('candidate', candidate.binaryId)"
              >
                {{ candidate.name }}
              </button>
            </article>
            <h3>Imported symbol candidates</h3>
            <input v-model="importQuery" placeholder="Filter imported names or libraries" />
            <p>{{ source.info.imports.length }} imports · up to 1,000 filtered options shown</p>
            <select v-model.number="importIndex" aria-label="Imported symbol">
              <option v-for="row in imports" :key="row.index" :value="row.index">
                {{ row.value.library ?? 'Declared dependency set' }} ·
                {{ row.value.name ?? '#' + row.value.ordinal }} {{ row.value.version }}
              </option></select
            ><button @click="resolveSymbol">Resolve candidate</button>
            <article v-if="symbols">
              <strong>{{ symbols.status }}</strong>
              <p v-for="(candidate, i) in symbols.candidates" :key="i">
                <button @click="emit('candidate', candidate.binaryId, candidate.symbol?.address)">
                  {{ candidate.name }} {{ candidate.symbol?.name ?? candidate.symbol?.ordinal }}
                  {{ candidate.symbol?.address }}</button
                ><span v-for="(e, n) in candidate.evidence" :key="n">
                  · {{ e.kind }}: {{ e.detail }}</span
                ><span v-if="candidate.symbol?.forwarder">
                  · Forwarded to {{ candidate.symbol.forwarder }}</span
                >
              </p>
            </article>
          </template>
        </template>
      </div>
    </section>
  </div>
</template>
<style scoped>
.project-tools-shade {
  position: fixed;
  inset: 0;
  background: #0009;
  z-index: 1230;
  display: grid;
  place-items: center;
}
.project-tools {
  background: var(--bs-canvas);
  color: var(--bs-text);
  border: 1px solid var(--bs-accent);
  width: min(1100px, 94vw);
  max-height: 92vh;
  overflow: auto;
  padding: 14px;
  font-size: 12px;
}
.project-tools header,
nav,
form {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}
.project-tools header {
  justify-content: space-between;
  border-bottom: 1px solid var(--bs-border);
  padding-bottom: 10px;
}
.project-tools button,
input,
select {
  background: var(--bs-panel-raised);
  color: inherit;
  border: 1px solid var(--bs-border);
  padding: 6px 9px;
}
.project-tools button:disabled {
  opacity: 0.45;
}
.project-tools .active {
  color: #e4a26c;
}
.project-tools p {
  color: var(--bs-muted);
  line-height: 1.5;
  overflow-wrap: anywhere;
}
.project-tools [role='alert'] {
  color: var(--bs-error);
}
.project-search-results {
  height: 380px;
  overflow: auto;
}
.project-search-result {
  text-align: left;
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 4px;
  overflow: hidden;
}
.project-search-result code {
  white-space: pre-wrap;
  overflow: hidden;
  font-size: 11px;
}
.project-search-result small {
  color: var(--bs-muted);
}
.dependency-graph {
  height: 300px;
  border: 1px solid var(--bs-border);
  margin: 12px 0;
}
.project-tools article {
  padding: 8px;
  border-bottom: 1px solid var(--bs-border);
}
.project-tools select {
  max-width: 100%;
}
</style>
