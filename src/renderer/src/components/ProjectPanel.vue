<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import type {
  ProjectApi,
  ProjectCacheFilter,
  ProjectHandle,
  ProjectAnnotation,
  ProjectSnapshotTask,
  ProjectExportTask
} from '../../../shared/project'
const props = defineProps<{
  binaryId?: string | null
  project: ProjectHandle
  offline: boolean
  api: ProjectApi
  sessionId: string
  exportTask?: ProjectExportTask | null
  snapshotTask?: ProjectSnapshotTask
}>()
const emit = defineEmits<{
  snapshotChanged: [task: ProjectSnapshotTask]
  cancelExport: []
  importLegacy: []
  run: [id: string]
  close: []
  save: []
  resume: []
  relocate: []
  recover: []
  export: [kind: 'snapshot' | 'annotations' | 'cache']
  annotations: [value: ProjectAnnotation[]]
  clearCache: [
    engine: 'rizin' | 'radare2' | 'ghidra' | 'angr' | undefined,
    filter: ProjectCacheFilter
  ]
}>()
const cacheEngine = ref<'' | 'rizin' | 'radare2' | 'ghidra' | 'angr'>('')
const cacheMethod = ref(''),
  cacheBefore = ref(''),
  cacheBudget = ref('')
function clearSelected(): void {
  emit('clearCache', cacheEngine.value || undefined, {
    methods: cacheMethod.value ? [cacheMethod.value] : undefined,
    before: cacheBefore.value ? new Date(cacheBefore.value).toISOString() : undefined,
    budgetBytes: cacheBudget.value ? Math.floor(Number(cacheBudget.value) * 1048576) : undefined
  })
}
const recordBinaryId = ref(
  props.binaryId ??
    (props.project.document.schemaVersion === 1 && props.project.document.binaries.length === 1
      ? props.project.document.binaries[0].id
      : '')
)
watch(
  () => [
    props.binaryId,
    props.project.document.schemaVersion,
    props.project.document.binaries.map((row) => row.id).join(',')
  ],
  () => {
    const legacy =
      props.project.document.schemaVersion === 1 && props.project.document.binaries.length === 1
        ? props.project.document.binaries[0].id
        : ''
    if (props.binaryId || legacy) recordBinaryId.value = props.binaryId ?? legacy
    else if (!props.project.document.binaries.some((row) => row.id === recordBinaryId.value))
      recordBinaryId.value = ''
  }
)
const selectedBinary = computed(() =>
  props.project.document.binaries.find((binary) => binary.id === props.binaryId)
)
const text = ref(''),
  group = ref(''),
  query = ref('')
const kind = ref<'note' | 'tag' | 'bookmark'>('note')
const snapshot = ref<ProjectSnapshotTask | undefined>(props.snapshotTask)
const snapshotDecompile = ref(false),
  snapshotIR = ref(false),
  snapshotLimit = ref(100)
const snapshotError = ref(''),
  snapshotStarting = ref(false)
const snapshotRunning = computed(() => snapshot.value?.state === 'running')
let snapshotTimer: ReturnType<typeof setTimeout> | undefined
let snapshotEpoch = 0
let disposed = false
function receiveSnapshot(task: ProjectSnapshotTask): void {
  if (snapshotTimer) clearTimeout(snapshotTimer)
  snapshotTimer = undefined
  snapshot.value = task
  emit('snapshotChanged', task)
  if (task.state === 'running' && !disposed) {
    snapshotTimer = setTimeout(() => void pollSnapshot(task.id), 750)
  }
}
async function pollSnapshot(id: string): Promise<void> {
  const epoch = snapshotEpoch
  try {
    const task = await props.api.projectSnapshotGet(id)
    if (!disposed && epoch === snapshotEpoch) receiveSnapshot(task)
  } catch (cause) {
    if (!disposed && epoch === snapshotEpoch) snapshotError.value = String(cause)
  }
}
async function startSnapshot(): Promise<void> {
  if (
    props.offline ||
    props.project.readOnly ||
    !props.sessionId ||
    snapshotRunning.value ||
    snapshotStarting.value
  )
    return
  if (
    !confirm(
      'Build an analysis snapshot by querying this live session? This explicit task is bounded to 32 MiB, 120 seconds, 1000 functions and 480 cached results. Optional C and IR queries may take substantial CPU and memory. Partial results are retained; cancellation waits for the current native query. The project will not be saved automatically.'
    )
  )
    return
  snapshotStarting.value = true
  snapshotError.value = ''
  snapshotEpoch++
  try {
    const task = await props.api.projectSnapshot(props.sessionId, {
      maxFunctions: Math.min(1000, Math.max(1, Math.floor(snapshotLimit.value || 100))),
      decompile: snapshotDecompile.value,
      ir: snapshotIR.value
    })
    if (!disposed) receiveSnapshot(task)
  } catch (cause) {
    if (!disposed) snapshotError.value = String(cause)
  } finally {
    snapshotStarting.value = false
  }
}
async function cancelSnapshot(): Promise<void> {
  if (!snapshot.value || !snapshotRunning.value) return
  try {
    receiveSnapshot(await props.api.projectSnapshotCancel(snapshot.value.id))
  } catch (cause) {
    snapshotError.value = String(cause)
  }
}
watch(
  () => props.snapshotTask,
  (task) => {
    if (!task) return
    snapshot.value = task
    if (task.state === 'running' && !snapshotTimer)
      snapshotTimer = setTimeout(() => void pollSnapshot(task.id), 750)
  },
  { immediate: true }
)
onUnmounted(() => {
  disposed = true
  snapshotEpoch++
  if (snapshotTimer) clearTimeout(snapshotTimer)
})

const savedSearch = ref<Array<{ kind: string; id: string; text: string }>>([])
const searchError = ref('')
async function searchSaved(): Promise<void> {
  try {
    searchError.value = ''
    savedSearch.value = await props.api.projectSearch(query.value)
  } catch (cause) {
    searchError.value = String(cause)
  }
}
function add(): void {
  const binary = props.project.document.binaries.find((row) => row.id === recordBinaryId.value)
  if (!binary || !text.value.trim()) return
  const now = new Date().toISOString()
  emit('annotations', [
    ...props.project.document.annotations,
    {
      id: crypto.randomUUID(),
      binaryId: binary.id,
      kind: kind.value,
      content: text.value.trim(),
      group: group.value.trim(),
      createdAt: now,
      updatedAt: now
    }
  ])
  text.value = ''
}
function edit(item: ProjectAnnotation): void {
  const content = prompt('Edit analysis record', item.content)
  if (content === null) return
  emit(
    'annotations',
    props.project.document.annotations.map((row) =>
      row.id === item.id ? { ...row, content, updatedAt: new Date().toISOString() } : row
    )
  )
}
</script>
<template>
  <div class="project-shade" @click.self="emit('close')">
    <section class="project-panel" role="dialog" aria-label="Project Properties">
      <header>
        <strong>{{ project.document.name }}</strong><button @click="emit('close')">Close</button>
      </header>
      <div v-if="exportTask" class="project-export-state" role="status">
        Export {{ exportTask.kind }} · {{ exportTask.state }}
        <progress v-if="exportTask.state === 'running'" />
        <span v-if="exportTask.bytes">{{ exportTask.bytes }} bytes</span
        ><span>{{ exportTask.path }}</span>
        <span v-for="warning in exportTask.warnings" :key="warning">{{ warning }}</span><span>{{
          exportTask.error
        }}</span>
        <button v-if="exportTask.state === 'running'" @click="emit('cancelExport')">
          Cancel export
        </button>
      </div>

      <p>
        {{ project.path || 'Unsaved project' }} · {{ project.state }}
        {{ project.readOnly ? '· Read only' : '' }}
      </p>
      <p>{{ offline ? 'Offline · Saved Snapshot' : 'Live' }} · Binary {{ project.binaryStatus }}</p>
      <p>
        Schema {{ project.document.schemaVersion }} ·
        {{ project.document.binaries.length }} binaries ·
        {{ project.document.runs.length }} analysis runs
      </p>
      <dl v-if="selectedBinary" class="binary-properties">
        <dt>Binary</dt>
        <dd>{{ selectedBinary.displayName ?? selectedBinary.info.name }}</dd>
        <dt>Path</dt>
        <dd>{{ selectedBinary.originalPath }}</dd>
        <dt>Identity</dt>
        <dd>{{ selectedBinary.id }}</dd>
        <dt>SHA256</dt>
        <dd>{{ selectedBinary.sha256 }}</dd>
        <dt>Format / Architecture</dt>
        <dd>
          {{ selectedBinary.info.format }} · {{ selectedBinary.info.arch }} ·
          {{ selectedBinary.info.bits }}-bit
        </dd>
        <dt>Size</dt>
        <dd>{{ selectedBinary.size }} bytes</dd>
        <dt>Status</dt>
        <dd>{{ project.binaryStates?.[selectedBinary.id]?.status ?? 'unchecked' }}</dd>
      </dl>
      <p>Native engine state: Reanalysis Required. Original binaries remain external references.</p>
      <div class="project-actions">
        <button :disabled="project.readOnly" @click="emit('save')">Save Project</button
        ><button @click="emit('relocate')">Relocate Binary</button
        ><button v-if="offline" @click="emit('resume')">Resume Live</button
        ><button v-if="project.recoveryAvailable" @click="emit('recover')">Recover Autosave</button>
      </div>
      <section
        v-if="!offline && sessionId && !project.readOnly"
        aria-label="Build analysis snapshot"
      >
        <h3>Build analysis snapshot</h3>
        <p>
          Explicit live queries · 32 MiB / 120 seconds / 1000 functions / 480 results maximum.
          Partial results are retained; save the project explicitly when ready.
        </p>
        <div class="project-actions">
          <label
            >Function limit
            <input
              v-model.number="snapshotLimit"
              type="number"
              min="1"
              max="1000"
              :disabled="snapshotRunning || snapshotStarting"
          /></label>
          <label
            ><input
              v-model="snapshotDecompile"
              type="checkbox"
              :disabled="snapshotRunning || snapshotStarting"
            />Include C (optional)</label
          >
          <label
            ><input
              v-model="snapshotIR"
              type="checkbox"
              :disabled="snapshotRunning || snapshotStarting"
            />Include IR (optional)</label
          >
          <button :disabled="snapshotRunning || snapshotStarting" @click="startSnapshot">
            Build analysis snapshot…
          </button>
          <button
            v-if="snapshotRunning"
            :disabled="snapshot?.cancelRequested"
            @click="cancelSnapshot"
          >
            {{ snapshot?.cancelRequested ? 'Cancellation requested…' : 'Cancel snapshot' }}
          </button>
        </div>
      </section>
      <article v-if="snapshot" aria-live="polite" aria-label="Snapshot progress">
        <strong>Snapshot · {{ snapshot.state }}</strong>
        <p>
          {{ snapshot.functionsCompleted }} / {{ snapshot.functionsSelected }} selected functions
          processed ({{ snapshot.functionsTotal }} total) · {{ snapshot.queriesCompleted }} queries
          · {{ snapshot.bytesSaved.toLocaleString() }} bytes saved
        </p>
        <progress
          :value="snapshot.functionsCompleted"
          :max="Math.max(1, snapshot.functionsSelected)"
        />
        <p
          v-if="
            snapshot.state === 'completed' &&
            snapshot.functionsCompleted === snapshot.functionsTotal
          "
        >
          Requested snapshot completed for all listed functions.
        </p>
        <p v-else-if="snapshot.state !== 'running'">
          Coverage may be partial. Saved query status and warnings describe available data.
        </p>
        <p v-for="(warning, index) in snapshot.warnings" :key="index">{{ warning }}</p>
      </article>
      <p v-if="snapshotError" role="alert">{{ snapshotError }}</p>
      <h3>Saved analysis records</h3>
      <article v-for="run in project.document.runs" :key="run.id">
        <button @click="emit('run', run.id)">Browse Snapshot</button>
        <strong>{{ run.provenance.engineId }} · Saved Snapshot</strong>
        <p>{{ run.createdAt }} · {{ run.provenance.engineVersion }} · Run {{ run.id }}</p>
        <p>
          Configuration {{ run.provenance.analysisConfigHash }} · {{ run.cache.length }} cached
          queries
        </p>
        <small v-for="entry in run.cache" :key="entry.id"
          >{{ entry.method }}: {{ entry.status }} {{ entry.warnings.join('; ') }}<br
        /></small>
      </article>
      <h3>Notes, tags and bookmark groups</h3>
      <button :disabled="project.readOnly" @click="emit('importLegacy')">
        Import legacy records (requires identity confirmation)
      </button>
      <input
        v-model="query"
        placeholder="Search saved project / filter user records"
        @keydown.enter="searchSaved"
      />
      <button @click="searchSaved">Search Saved Project</button>
      <p v-if="searchError">{{ searchError }}</p>
      <article v-for="(result, index) in savedSearch" :key="index">
        <small>{{ result.kind }} · {{ result.id }}</small>
        <p>{{ result.text }}</p>
      </article>
      <article
        v-for="item in project.document.annotations.filter((row) =>
          `${row.content} ${row.group || ''} ${row.address || ''}`
            .toLowerCase()
            .includes(query.toLowerCase())
        )"
        :key="item.id"
      >
        <small>{{ item.kind }} · {{ item.group }} · {{ item.address }}</small>
        <p>{{ item.content }}</p>
        <button :disabled="project.readOnly" @click="edit(item)">Edit</button
        ><button
          :disabled="project.readOnly"
          @click="
            emit(
              'annotations',
              project.document.annotations.filter((row) => row.id !== item.id)
            )
          "
        >
          Delete
        </button>
      </article>
      <div v-if="!project.readOnly" class="project-actions">
        <select v-model="recordBinaryId" aria-label="User record binary">
          <option value="" disabled>Select a binary</option>
          <option v-for="binary in project.document.binaries" :key="binary.id" :value="binary.id">
            {{ binary.displayName ?? binary.info.name }}
          </option>
        </select>
        <select v-model="kind">
          <option value="note">Analysis Note</option>
          <option value="tag">Tag</option>
          <option value="bookmark">Bookmark group</option></select
        ><input v-model="group" placeholder="Group" /><textarea
          v-model="text"
          placeholder="User analysis record"
        /><button :disabled="!recordBinaryId || !text.trim()" @click="add">Add record</button>
      </div>
      <h3>Cache retention</h3>
      <div class="project-actions">
        <select v-model="cacheEngine" aria-label="Cache engine">
          <option value="">All engines</option>
          <option
            v-for="engine in ['rizin', 'radare2', 'ghidra', 'angr']"
            :key="engine"
            :value="engine"
          >
            {{ engine }}
          </option>
        </select>
        <select v-model="cacheMethod" aria-label="Cache result type">
          <option value="">All result types</option>
          <option
            v-for="method in [
              ...new Set(
                project.document.runs.flatMap((run) => run.cache.map((entry) => entry.method))
              )
            ]"
            :key="method"
          >
            {{ method }}
          </option>
        </select>
        <input v-model="cacheBefore" type="datetime-local" aria-label="Cache before time" /><input
          v-model="cacheBudget"
          type="number"
          min="0"
          max="64"
          placeholder="Keep MiB (optional)"
          aria-label="Cache disk budget"
        />
      </div>
      <h3>Export</h3>
      <div class="project-actions">
        <button @click="emit('export', 'snapshot')">Project snapshot</button
        ><button @click="emit('export', 'annotations')">User records</button
        ><button @click="emit('export', 'cache')">Cached results</button
        ><button :disabled="project.readOnly" @click="clearSelected">Clear analysis cache</button>
      </div>
    </section>
  </div>
</template>
<style scoped>
.project-shade {
  position: fixed;
  inset: 0;
  background: #0009;
  z-index: 1200;
  display: grid;
  place-items: center;
}
.project-panel {
  background: #181b21;
  border: 1px solid #70503a;
  color: #d7dce5;
  width: min(760px, 90vw);
  max-height: 85vh;
  overflow: auto;
  padding: 20px;
  font: 12px system-ui;
}
.project-panel header,
.project-actions {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}
.project-panel header {
  justify-content: space-between;
}
.project-panel article {
  border: 1px solid #343840;
  padding: 10px;
  margin: 8px 0;
}
.project-panel p {
  overflow-wrap: anywhere;
  color: #aab0ba;
}
.project-panel button,
.project-panel input,
.project-panel select,
.project-panel textarea {
  background: #262a32;
  border: 1px solid #424752;
  color: #ddd;
  padding: 6px;
}
.project-panel button {
  cursor: pointer;
}
.project-panel h3 {
  color: #d08056;
}
</style>

<style scoped>
.binary-properties {
  display: grid;
  grid-template-columns: 130px 1fr;
  gap: 5px 10px;
}
.binary-properties dd {
  margin: 0;
  overflow-wrap: anywhere;
  font-family: monospace;
}
</style>
