<script setup lang="ts">
import { onMounted, onUnmounted, ref, shallowRef } from 'vue'
import type { EngineInfo } from '../../../shared/engines'
import type { AnalysisApi } from '../../../shared/types'
import type { ProjectApi, ProjectHandle } from '../../../shared/project'
import type {
  ProjectIndexCategory,
  ProjectIndexStatus,
  ProjectIndexRequest
} from '../../../shared/project-index'
import { PROJECT_INDEX_CATEGORIES } from '../../../shared/project-index'
import type { ArchivePreview, ArchiveTask } from '../../../shared/archive'
import type {
  ProjectResources,
  ResourceImpact,
  ResourceAction
} from '../../../shared/project-tools'
import BackgroundTasksView from '../views/BackgroundTasksView.vue'
const props = defineProps<{
  api: ProjectApi & Pick<AnalysisApi, 'detectEngines'>
  project: ProjectHandle | null
}>()
const emit = defineEmits<{ close: []; imported: [path: string]; changed: []; newBinary: [] }>()
const tab = ref('Index Management'),
  error = ref(''),
  busy = ref(false),
  verifying = ref(false)
const status = shallowRef<ProjectIndexStatus>(),
  resources = shallowRef<ProjectResources>()
const preview = shallowRef<ArchivePreview>(),
  archive = shallowRef<ArchiveTask>(),
  impact = shallowRef<ResourceImpact>()
const detected = shallowRef<EngineInfo[]>([])
const binaryMode = ref<'all' | 'selected'>('all'),
  selectedBinaries = ref<string[]>([])
const cleanupIndex = ref<ProjectIndexCategory | null>(null)
const category = ref<ProjectIndexCategory>('functions'),
  includeBinary = ref(false),
  includeNative = ref(false)
const indexActive = ref(false)
let alive = true,
  polling = false
let timer: ReturnType<typeof setInterval> | undefined
const size = (bytes: number | null | undefined): string =>
  bytes === null || bytes === undefined
    ? 'Unknown'
    : bytes < 1024
      ? `${bytes} B`
      : bytes < 1048576
        ? `${(bytes / 1024).toFixed(1)} KiB`
        : `${(bytes / 1048576).toFixed(2)} MiB`
async function refresh(): Promise<void> {
  if (!props.project?.path) return
  const tasks = await props.api.projectTasks()
  if (!alive) return
  indexActive.value = tasks.some(
    (task) => task.kind === 'Indexing' && ['running', 'cancelling'].includes(task.state)
  )
  status.value = await props.api.projectIndexStatus()
  if (!indexActive.value) {
    const usage = await props.api.projectResources()
    if (alive) resources.value = usage
  }
}
async function action(run: () => Promise<unknown>): Promise<void> {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    await run()
  } catch (cause) {
    if (alive) error.value = String(cause)
  } finally {
    if (alive) busy.value = false
  }
}
async function rebuild(mode: ProjectIndexRequest['mode']): Promise<void> {
  await action(async () => {
    await props.api.projectIndexStart({
      mode,
      categories: ['category', 'cleanup'].includes(mode) ? [category.value] : undefined
    })
    indexActive.value = true
  })
}
function confirmIndexCleanup(): void {
  const selected = cleanupIndex.value
  if (!selected) return
  cleanupIndex.value = null
  void action(async () => {
    await props.api.projectIndexStart({ mode: 'cleanup', categories: [selected] })
    indexActive.value = true
  })
}
async function exportArchive(): Promise<void> {
  await action(async () => {
    const job = await props.api.projectArchiveExport({
      includeOriginalBinary: includeBinary.value,
      binaryIds:
        includeBinary.value && binaryMode.value === 'selected'
          ? [...selectedBinaries.value]
          : undefined,
      skipMissingBinaries: includeBinary.value && binaryMode.value === 'all',
      includeEngineResources: includeNative.value
    })
    if (alive && job) archive.value = job
  })
}
async function chooseArchive(): Promise<void> {
  verifying.value = true
  preview.value = undefined
  await action(async () => {
    const value = await props.api.projectArchivePreview()
    if (alive && value) preview.value = value
  })
  verifying.value = false
}
async function importArchive(): Promise<void> {
  if (!preview.value) return
  const token = preview.value.token
  await action(async () => {
    const job = await props.api.projectArchiveImport(token)
    if (alive && job) {
      archive.value = job
      preview.value = undefined
    }
  })
}
async function cancelArchive(): Promise<void> {
  if (!archive.value) return
  try {
    archive.value = await props.api.projectArchiveCancel(archive.value.id)
  } catch (cause) {
    error.value = String(cause)
  }
}
async function cancelPreview(): Promise<void> {
  try {
    await props.api.projectArchiveCancelPreview()
  } catch (cause) {
    error.value = String(cause)
  }
}
async function cleanup(actionName: ResourceAction): Promise<void> {
  await action(async () => {
    impact.value = await props.api.projectResourcePreview(actionName)
  })
}
async function confirmCleanup(): Promise<void> {
  if (!impact.value) return
  const approval = impact.value
  await action(async () => {
    await props.api.projectResourceClean(approval.token)
    impact.value = undefined
    if (approval.action === 'index') indexActive.value = true
    emit('changed')
    await refresh()
  })
}
async function poll(): Promise<void> {
  if (polling || !alive) return
  polling = true
  try {
    if (archive.value?.state === 'running') {
      const value = await props.api.projectArchiveGet(archive.value.id)
      if (alive) archive.value = value
    }
    if (indexActive.value) {
      const jobs = await props.api.projectTasks()
      if (
        !jobs.some(
          (job) => job.kind === 'Indexing' && ['running', 'cancelling'].includes(job.state)
        )
      ) {
        indexActive.value = false
        await refresh()
      }
    }
  } catch (cause) {
    if (alive) error.value = String(cause)
  } finally {
    polling = false
  }
}
onMounted(() => {
  void action(refresh)
  timer = setInterval(() => void poll(), 400)
})
onUnmounted(() => {
  alive = false
  clearInterval(timer)
})
</script>
<template>
  <div class="settings-shade" @click.self="emit('close')">
    <section class="project-settings" role="dialog" aria-label="Project Settings">
      <header>
        <strong>Project Settings · {{ project?.document.name || 'Portable import' }}</strong
        ><button @click="emit('close')">Close</button>
      </header>
      <nav>
        <button
          v-for="name in ['Index Management', 'Portable Archive', 'Resources', 'Background Tasks']"
          :key="name"
          :class="{ active: tab === name }"
          @click="tab = name"
        >
          {{ name }}
        </button>
      </nav>
      <p v-if="error" role="alert">{{ error }}</p>
      <button v-if="/SHA256|size mismatch|hash mismatch/i.test(error)" @click="emit('newBinary')">
        Open changed binary as new analysis
      </button>
      <p v-if="busy" role="status">Working… <progress /></p>
      <div v-show="tab === 'Index Management'" class="settings-content">
        <p>
          Index explicitly saved project records only. Unsaved edits and unobserved pseudocode are
          excluded. No native analysis is started.
        </p>
        <p v-if="!project?.path">Save a project to manage its index.</p>
        <template v-if="status">
          <p class="index-status">
            {{ status.state }} · Index v{{ status.version }} ·
            {{ status.count.toLocaleString() }} records · {{ size(status.bytes) }} ·
            {{ status.fts5 ? 'FTS5' : 'LIKE fallback (FTS5 unavailable)' }}
          </p>
          <p>Updated {{ status.updatedAt || 'Never' }} · {{ status.bytesMethod }}</p>
          <p v-for="reason in status.reasons" :key="reason">{{ reason }}</p>
          <table>
            <thead>
              <tr>
                <th>Category</th>
                <th>Records</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="name in PROJECT_INDEX_CATEGORIES" :key="name">
                <td>{{ name === 'pseudocode' ? 'Observed pseudocode' : name }}</td>
                <td>{{ status.categories[name].count }}</td>
                <td>{{ status.categories[name].updatedAt || 'Unknown' }}</td>
              </tr>
            </tbody>
          </table>
        </template>
        <div class="actions">
          <button
            :disabled="busy || indexActive || !project?.path || project.readOnly"
            @click="rebuild('full')"
          >
            Rebuild all</button
          ><button
            :disabled="busy || indexActive || !project?.path || project.readOnly"
            @click="rebuild('incremental')"
          >
            Incremental update</button
          ><button
            :disabled="busy || indexActive || !project?.path || project.readOnly"
            @click="rebuild('recover')"
          >
            Recover index</button
          ><button :disabled="busy" @click="action(refresh)">Refresh status</button>
        </div>
        <div class="actions">
          <select v-model="category" aria-label="Index category">
            <option v-for="name in PROJECT_INDEX_CATEGORIES" :key="name" :value="name">
              {{ name }}
            </option></select
          ><button
            :disabled="busy || indexActive || !project?.path || project.readOnly"
            @click="rebuild('category')"
          >
            Rebuild category</button
          ><button
            :disabled="busy || indexActive || !project?.path || project.readOnly"
            @click="cleanupIndex = category"
          >
            Clear selected index
          </button>
        </div>
        <article v-if="cleanupIndex">
          <p>
            Remove regenerable {{ cleanupIndex }} index:
            {{ status?.categories[cleanupIndex].count ?? 'Unknown' }} records. Estimated space
            Unknown (category allocation unavailable). User records, caches, workspace and history
            remain.
          </p>
          <button @click="confirmIndexCleanup">Confirm index cleanup</button
          ><button @click="cleanupIndex = null">Cancel</button>
        </article>
        <BackgroundTasksView :api="api" session-id="" project-only />
      </div>
      <div v-show="tab === 'Portable Archive'" class="settings-content">
        <h3>Export Portable Project</h3>
        <p>
          Project Database Only by default · .bstudiox · explicitly saved version. Recovery data is
          excluded. Embedded files are verified and never executed.
        </p>
        <div class="actions">
          <label><input v-model="includeBinary" type="checkbox" />Include Original Binary</label
          ><label
            ><input v-model="includeNative" type="checkbox" />Include Available Engine
            Resources</label
          >
        </div>
        <div v-if="includeBinary" class="archive-binary-selection">
          <select v-model="binaryMode" aria-label="Archive binaries">
            <option value="all">All available originals (missing files listed)</option>
            <option value="selected">Selected originals</option></select
          ><template v-if="binaryMode === 'selected'"
            ><label v-for="binary in project?.document.binaries" :key="binary.id"
              ><input v-model="selectedBinaries" type="checkbox" :value="binary.id" />{{
                binary.displayName ?? binary.info.name
              }}</label
            ></template
          >
        </div>
        <p>
          Current native sessions are ephemeral. Only previously imported, managed resource files
          can be included; all engines remain Reanalysis Required.
        </p>
        <button
          :disabled="busy || archive?.state === 'running' || !project?.path"
          @click="exportArchive"
        >
          Export Portable Project
        </button>
        <h3>Import Portable Project</h3>
        <div class="actions">
          <button :disabled="busy || archive?.state === 'running'" @click="chooseArchive">
            Choose archive / verify</button
          ><button v-if="verifying" @click="cancelPreview">Cancel preview</button>
        </div>
        <article v-if="preview" class="archive-preview">
          <button
            :disabled="busy"
            @click="
              action(async () => {
                detected = await api.detectEngines()
              })
            "
          >
            Check local engine dependencies
          </button>
          <p v-for="engine in detected" :key="engine.id">
            {{ engine.id }} ·
            {{ engine.available && engine.enabled ? 'Available' : 'Missing / unavailable' }} ·
            {{ engine.version }} · {{ engine.diagnostic }}
          </p>
          <strong>Resource verification · {{ preview.verification }} · SHA256 verified</strong>
          <p>
            Format v{{ preview.manifest.version }} · Schema
            {{ preview.manifest.projectSchemaVersion }} · Project {{ preview.manifest.projectId }}
          </p>
          <p>
            Database {{ size(preview.databaseBytes) }} · Binaries {{ size(preview.binaryBytes) }} ·
            Engine resources {{ size(preview.engineBytes) }} · Extracted
            {{ size(preview.totalBytes) }}
          </p>
          <p v-for="warning in preview.warnings" :key="warning">{{ warning }}</p>
          <p v-for="binary in preview.manifest.binaries" :key="binary.id">
            {{ binary.originalFilename }} · {{ binary.format }} · {{ binary.architecture }} · SHA256
            {{ binary.sha256 }}
          </p>
          <button :disabled="busy" @click="importArchive">Import verified project</button>
        </article>
        <article v-if="archive" class="archive-state" role="status">
          <strong>{{ archive.kind }} · {{ archive.state }}</strong
          ><progress
            v-if="archive.state === 'running'"
            :value="archive.totalBytes ? archive.completedBytes : undefined"
            :max="archive.totalBytes || undefined"
          />
          <p>
            {{ size(archive.completedBytes) }} /
            {{ archive.totalBytes ? size(archive.totalBytes) : 'Discovering resources' }} ·
            {{ archive.path }}
          </p>
          <p>{{ archive.error }}</p>
          <p v-for="warning in archive.warnings" :key="warning">{{ warning }}</p>
          <button
            v-if="archive.state === 'running'"
            :disabled="archive.cancelRequested"
            @click="cancelArchive"
          >
            Cancel archive task</button
          ><button
            v-if="
              archive.state === 'completed' && archive.kind === 'archive-import' && archive.path
            "
            @click="emit('imported', archive.path)"
          >
            Open imported project
          </button>
        </article>
      </div>
      <div v-show="tab === 'Resources'" class="settings-content">
        <p>
          Cleanup requires an impact preview and confirmation. User records and historical
          comparisons are preserved.
        </p>
        <template v-if="resources"
          ><table>
            <tbody>
              <tr v-for="(bytes, name) in resources.categories" :key="name">
                <td>{{ name }}</td>
                <td>{{ size(bytes) }}</td>
              </tr>
              <tr
                v-for="name in [
                  'snapshots',
                  'nativeResources',
                  'temporary',
                  'databaseBytes',
                  'walBytes',
                  'shmBytes'
                ] as const"
                :key="name"
              >
                <td>{{ name }}</td>
                <td>{{ size(resources[name]) }}</td>
              </tr>
            </tbody>
          </table>
          <p v-for="note in resources.notes" :key="note">{{ note }}</p></template
        >
        <div class="actions">
          <button :disabled="busy || !project?.path || project.readOnly" @click="cleanup('cache')">
            Clear Regenerable Cache</button
          ><button
            :disabled="busy || indexActive || !project?.path || project.readOnly"
            @click="cleanup('index')"
          >
            Rebuild Search Index</button
          ><button
            :disabled="busy || !project?.path || project.readOnly"
            @click="cleanup('temporary')"
          >
            Remove Temporary Files
          </button>
        </div>
        <article v-if="impact" class="resource-impact">
          <strong>Cleanup impact · {{ impact.action }}</strong>
          <p>{{ impact.count }} records/files · estimated {{ size(impact.bytes) }}</p>
          <p v-for="effect in impact.effects" :key="effect">{{ effect }}</p>
          <button :disabled="busy" @click="confirmCleanup">Confirm cleanup</button
          ><button :disabled="busy" @click="impact = undefined">Cancel cleanup</button>
        </article>
      </div>
      <div v-if="tab === 'Background Tasks'" class="settings-content">
        <BackgroundTasksView :api="api" session-id="" project-only />
      </div>
    </section>
  </div>
</template>
<style scoped>
.settings-shade {
  position: fixed;
  inset: 0;
  background: #0009;
  z-index: 1250;
  display: grid;
  place-items: center;
}
.project-settings {
  width: min(980px, 94vw);
  max-height: 90vh;
  overflow: auto;
  border: 1px solid var(--accent, #b86c3c);
  background: var(--surface, #181b21);
  color: var(--text, #d7dce5);
  font: 12px system-ui;
}
header {
  display: flex;
  justify-content: space-between;
  padding: 12px;
  align-items: center;
  border-bottom: 1px solid #383c45;
}
nav {
  display: flex;
  gap: 0;
  border-bottom: 1px solid #383c45;
}
nav button {
  border: 0;
  border-right: 1px solid #383c45;
  padding: 10px 15px;
}
nav .active {
  color: #eea56a;
  box-shadow: inset 0 -2px #dd873f;
}
.settings-content {
  padding: 14px;
}
button,
select {
  background: #262a32;
  border: 1px solid #424752;
  color: inherit;
  padding: 6px 9px;
  cursor: pointer;
}
button:disabled {
  opacity: 0.45;
  cursor: default;
}
.actions {
  display: flex;
  gap: 8px;
  margin: 10px 0;
  flex-wrap: wrap;
  align-items: center;
}
p {
  color: #afb7c5;
  overflow-wrap: anywhere;
  line-height: 1.5;
}
[role='alert'] {
  color: #f08c78;
  padding: 0 14px;
}
table {
  border-collapse: collapse;
  width: 100%;
  font-variant-numeric: tabular-nums;
}
th,
td {
  padding: 6px 10px;
  border-bottom: 1px solid #333945;
  text-align: left;
}
article {
  border: 1px solid #424752;
  padding: 12px;
  margin: 12px 0;
}
h3 {
  color: #de995f;
  font-size: 13px;
}
</style>
