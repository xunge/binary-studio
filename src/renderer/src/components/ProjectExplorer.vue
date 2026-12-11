<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { ArrowRight, Document, FolderOpened, MoreFilled, Plus } from '@element-plus/icons-vue'
import { builtinEngines, isEngineId, type EngineId } from '../../../shared/engines'
import type {
  ProjectAnnotation,
  ProjectBinary,
  ProjectHandle,
  ProjectRun
} from '../../../shared/project'
import type { JsonValue } from '../../../shared/types'
import { opensWorkspaceMenu, useWorkspaceMenu } from '../lib/workspace-menu'
import '../assets/workspace-menu.css'

interface DependencySummary {
  binaryId: string
  libraries: string[]
}
const props = defineProps<{
  project: ProjectHandle
  activeBinaryId?: string | null
  liveBinaryIds?: string[]
  liveEngineIds?: Partial<Record<string, EngineId>>
  activeRuns?: Partial<Record<string, string>>
  dependencies?: DependencySummary[]
  busy?: boolean
}>()

const emit = defineEmits<{
  notes: []
  add: []
  open: [binaryId: string]
  analyze: [binaryId: string]
  snapshot: [binaryId: string, runId: string]
  relocate: [binaryId: string]
  rename: [binaryId: string, name: string]
  remove: [binaryId: string]
  properties: [binaryId: string]
  bookmarkNavigate: [
    binaryId: string,
    address: string,
    runId: string | undefined,
    bookmark: ProjectAnnotation
  ]
}>()

const engineName = (id: EngineId): string =>
  builtinEngines.find((engine) => engine.id === id)?.name ?? id
const binaryName = (binary: ProjectBinary): string => binary.displayName || binary.info.name
const binaries = computed(() => props.project.document.binaries)
const names = computed(
  () => new Map(binaries.value.map((binary) => [binary.id, binaryName(binary)]))
)
const runs = computed(() => {
  const byBinary = new Map<string, ProjectRun[]>()
  for (const run of props.project.document.runs) {
    const sameBinary = byBinary.get(run.binaryId) ?? []
    sameBinary.push(run)
    byBinary.set(run.binaryId, sameBinary)
  }
  for (const sameBinary of byBinary.values())
    sameBinary.sort((left, right) => right.createdAt.localeCompare(left.createdAt))
  return byBinary
})
const workspaces = computed(
  () => new Map(props.project.document.binaryWorkspaces?.map((item) => [item.binaryId, item]))
)
const rows = computed(() =>
  binaries.value.map((binary) => {
    const binaryRuns = runs.value.get(binary.id) ?? []
    const workspace = workspaces.value.get(binary.id)
    const selectedRunId = props.activeRuns?.[binary.id] ?? workspace?.runId
    const run = binaryRuns.find((item) => item.id === selectedRunId) ?? binaryRuns[0]
    const live = props.liveBinaryIds?.includes(binary.id) ?? false
    const engine = live ? props.liveEngineIds?.[binary.id] : run?.provenance.engineId
    const status =
      props.project.binaryStates?.[binary.id]?.status ??
      (binaries.value.length === 1 ? props.project.binaryStatus : 'unchecked')
    return { binary, binaryRuns, run, live, engine, status }
  })
)
const bookmarkFilter = ref('')
const bookmarks = computed(() =>
  props.project.document.annotations.filter(
    (annotation) =>
      annotation.kind === 'bookmark' &&
      `${annotation.content} ${annotation.group ?? ''} ${names.value.get(annotation.binaryId) ?? ''}`
        .toLowerCase()
        .includes(bookmarkFilter.value.toLowerCase())
  )
)
const notes = computed(() => [
  ...(props.project.document.notes ?? []),
  ...props.project.document.annotations.filter((annotation) => annotation.kind === 'note')
])
const dependencies = computed(() => {
  const saved = props.project.document.workspace?.dependencyIndex
  const entries: DependencySummary[] =
    props.dependencies ??
    (Array.isArray(saved)
      ? saved.flatMap((row) => {
          if (
            !row ||
            typeof row !== 'object' ||
            Array.isArray(row) ||
            typeof row.binaryId !== 'string'
          )
            return []
          const info = row.info
          if (
            !info ||
            typeof info !== 'object' ||
            Array.isArray(info) ||
            !Array.isArray(info.dependencies)
          )
            return []
          return [
            {
              binaryId: row.binaryId,
              libraries: info.dependencies.flatMap((dep) =>
                dep &&
                typeof dep === 'object' &&
                !Array.isArray(dep) &&
                typeof dep.name === 'string'
                  ? [dep.name]
                  : []
              )
            }
          ]
        })
      : [])
  return entries.filter((entry) => names.value.has(entry.binaryId) && entry.libraries.length)
})
const record = (value: JsonValue | undefined): Record<string, JsonValue> | undefined =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : undefined
const comparisons = computed(() =>
  props.project.document.comparisons.map((value, index) => {
    const job = record(record(value)?.job) ?? record(value)
    const path = typeof job?.path === 'string' ? job.path : ''
    const engines = Array.isArray(job?.tasks)
      ? job.tasks
          .map((task) => record(task)?.engineId)
          .filter(isEngineId)
          .map(engineName)
          .join(' · ')
      : ''
    return { index, name: path.split(/[\\/]/).pop() || `Comparison ${index + 1}`, path, engines }
  })
)

const pageSize = 50
const bookmarkPage = ref(0)
const notePage = ref(0)
const lastPage = (count: number): number => Math.max(0, Math.ceil(count / pageSize) - 1)
watch(bookmarks, (items) => {
  bookmarkPage.value = Math.min(bookmarkPage.value, lastPage(items.length))
})
watch(notes, (items) => {
  notePage.value = Math.min(notePage.value, lastPage(items.length))
})

const menuElement = ref<HTMLElement | null>(null)
const { target, show, close, onKeydown } = useWorkspaceMenu(menuElement)
const menuRow = computed(() => rows.value.find((row) => row.binary.id === target.value))
const writable = computed(() => !props.project.readOnly && !props.busy)
interface BinaryAction {
  label: string
  disabled?: boolean
  run: () => void
}
const menuActions = computed<BinaryAction[]>(() => {
  const row = menuRow.value
  if (!row) return []
  const { binary, run, live, status } = row
  const busy = props.busy
  const actions: BinaryAction[] = [{ label: 'Open', run: () => emit('open', binary.id) }]
  if (!live && status !== 'missing' && status !== 'changed')
    actions.push({
      label: run ? 'Resume Live' : 'Analyze',
      disabled: busy,
      run: () => emit('analyze', binary.id)
    })
  if (run)
    actions.push({
      label: 'Open Saved Snapshot',
      disabled: busy,
      run: () => emit('snapshot', binary.id, run.id)
    })
  if (!props.project.readOnly)
    actions.push(
      { label: 'Relocate…', disabled: busy, run: () => emit('relocate', binary.id) },
      { label: 'Rename Display Name…', disabled: busy, run: () => void startRename(binary) }
    )
  actions.push({ label: 'Properties', run: () => emit('properties', binary.id) })
  if (!props.project.readOnly)
    actions.push({
      label: 'Remove From Project…',
      disabled: busy,
      run: () => emit('remove', binary.id)
    })
  return actions
})
function activateAction(action: () => void): void {
  close()
  action()
}

const editingId = ref<string | null>(null)
const displayName = ref('')
const renameInput = ref<HTMLInputElement[] | null>(null)
let renameInvoker: HTMLElement | undefined
async function startRename(binary: ProjectBinary): Promise<void> {
  renameInvoker = document.activeElement instanceof HTMLElement ? document.activeElement : undefined
  displayName.value = binaryName(binary)
  editingId.value = binary.id
  await nextTick()
  renameInput.value?.[0]?.select()
}
function cancelRename(): void {
  editingId.value = null
  renameInvoker?.focus()
  renameInvoker = undefined
}
function finishRename(binaryId: string): void {
  const name = displayName.value.trim()
  if (!name || !writable.value) return
  cancelRename()
  emit('rename', binaryId, name)
}
function handleBinaryKey(event: KeyboardEvent, id: string): void {
  if (opensWorkspaceMenu(event)) void show(event, id)
}
function navigateBookmark(bookmark: ProjectAnnotation): void {
  if (bookmark.address)
    emit('bookmarkNavigate', bookmark.binaryId, bookmark.address, bookmark.runId, bookmark)
}
watch(rows, (visibleRows) => {
  if (target.value && !visibleRows.some((row) => row.binary.id === target.value)) {
    close()
    target.value = null
  }
  if (editingId.value && !visibleRows.some((row) => row.binary.id === editingId.value))
    cancelRename()
})
watch(
  () => props.project.document.id,
  () => {
    close()
    target.value = null
    cancelRename()
    bookmarkPage.value = 0
    notePage.value = 0
  }
)
</script>

<template>
  <aside class="project-explorer" aria-label="Project Explorer">
    <header class="explorer-header">
      <FolderOpened class="icon project-icon" aria-hidden="true" />
      <h2 :title="project.document.name">{{ project.document.name }}</h2>
      <button
        v-if="!project.readOnly"
        type="button"
        class="icon-button"
        aria-label="Add Binaries"
        title="Add Binaries"
        :disabled="busy"
        @click="emit('add')"
      >
        <Plus class="icon" aria-hidden="true" />
      </button>
    </header>

    <div class="explorer-scroll">
      <details class="section" open>
        <summary>
          <ArrowRight class="icon chevron" aria-hidden="true" />
          Binaries <span class="count">{{ binaries.length }}</span>
        </summary>
        <p v-if="!binaries.length" class="empty">No binaries added.</p>
        <ul class="binary-list">
          <li
            v-for="row in rows"
            :key="row.binary.id"
            class="binary"
            :class="{ active: row.binary.id === activeBinaryId }"
            @contextmenu="show($event, row.binary.id)"
          >
            <div class="binary-line">
              <button
                type="button"
                class="binary-open"
                :data-binary-id="row.binary.id"
                :title="
                  project.binaryStates?.[row.binary.id]?.resolvedPath ?? row.binary.originalPath
                "
                :aria-current="activeBinaryId === row.binary.id ? 'true' : undefined"
                @click="emit('open', row.binary.id)"
                @keydown="handleBinaryKey($event, row.binary.id)"
              >
                <Document class="icon binary-icon" aria-hidden="true" />
                <span class="binary-copy">
                  <span class="binary-name">{{ binaryName(row.binary) }}</span>
                  <span class="binary-meta">
                    {{
                      [
                        row.binary.info.format,
                        row.binary.info.arch,
                        row.binary.info.bits > 0 && `${row.binary.info.bits}-bit`,
                        row.engine && engineName(row.engine)
                      ]
                        .filter(Boolean)
                        .join(' · ')
                    }}
                  </span>
                </span>
              </button>
              <button
                type="button"
                class="icon-button more"
                :aria-label="`Actions for ${binaryName(row.binary)}`"
                @click="show($event, row.binary.id)"
              >
                <MoreFilled class="icon" aria-hidden="true" />
              </button>
            </div>
            <div class="binary-status">
              <span :class="{ live: row.live }">{{
                row.live ? 'Live' : row.run ? 'Cached' : 'Unanalyzed'
              }}</span>
              <span
                v-if="row.status !== 'unchecked'"
                class="file-status"
                :class="{ warning: row.status === 'missing' || row.status === 'changed' }"
                >{{ row.status }}</span
              >
            </div>
            <form
              v-if="editingId === row.binary.id"
              class="rename"
              @submit.prevent="finishRename(row.binary.id)"
            >
              <input
                ref="renameInput"
                v-model="displayName"
                type="text"
                aria-label="Binary display name"
                maxlength="256"
                @keydown.esc.stop="cancelRename"
              />
              <button type="submit" :disabled="!displayName.trim() || !writable">Rename</button>
              <button type="button" @click="cancelRename">Cancel</button>
            </form>
            <details v-if="row.binaryRuns.length" class="run-group">
              <summary>
                <ArrowRight class="icon chevron" aria-hidden="true" />
                Analysis Runs <span class="count">{{ row.binaryRuns.length }}</span>
              </summary>
              <ul class="section-list">
                <li v-for="run in row.binaryRuns" :key="run.id">
                  <button
                    type="button"
                    class="text-action"
                    :disabled="busy"
                    :title="`Open Saved Snapshot · ${run.createdAt}`"
                    @click="emit('snapshot', row.binary.id, run.id)"
                  >
                    {{ engineName(run.provenance.engineId) }} {{ run.provenance.engineVersion }} ·
                    {{ run.provenance.analysisMode ?? 'Saved' }}
                  </button>
                </li>
              </ul>
            </details>
          </li>
        </ul>
      </details>

      <details v-if="dependencies?.length" class="section">
        <summary><ArrowRight class="icon chevron" aria-hidden="true" /> Dependencies</summary>
        <ul class="section-list">
          <li v-for="entry in dependencies" :key="entry.binaryId" class="record">
            <strong>{{ names.get(entry.binaryId) }}</strong>
            <ul class="section-list">
              <li
                v-for="(library, index) in entry.libraries"
                :key="index"
                :title="library"
                class="ellipsis"
              >
                {{ library }}
              </li>
            </ul>
          </li>
        </ul>
      </details>

      <details class="section">
        <summary>
          <ArrowRight class="icon chevron" aria-hidden="true" />
          Comparisons <span class="count">{{ comparisons.length }}</span>
        </summary>
        <ul v-if="comparisons.length" class="section-list">
          <li
            v-for="item in comparisons"
            :key="item.index"
            :title="item.path"
            class="record ellipsis"
          >
            {{ item.name
            }}<span v-if="item.engines" class="record-context">{{ item.engines }}</span>
          </li>
        </ul>
        <p v-else class="empty">No saved comparisons.</p>
      </details>

      <details class="section">
        <summary>
          <ArrowRight class="icon chevron" aria-hidden="true" />
          Bookmarks <span class="count">{{ bookmarks.length }}</span>
        </summary>
        <input
          v-model="bookmarkFilter"
          aria-label="Filter project bookmarks"
          placeholder="Filter names, notes or tags"
          class="bookmark-filter"
        />
        <ul v-if="bookmarks.length" class="section-list">
          <li
            v-for="bookmark in bookmarks.slice(
              bookmarkPage * pageSize,
              (bookmarkPage + 1) * pageSize
            )"
            :key="bookmark.id"
            class="record"
          >
            <button
              v-if="bookmark.address"
              type="button"
              class="text-action"
              :disabled="busy"
              @click="navigateBookmark(bookmark)"
            >
              {{ bookmark.content.trim().slice(0, 256) || bookmark.address }}
            </button>
            <span v-else class="ellipsis">{{
              bookmark.content.trim().slice(0, 256) || 'Bookmark'
            }}</span>
            <span class="record-context">{{
              [names.get(bookmark.binaryId), bookmark.address].filter(Boolean).join(' · ')
            }}</span>
          </li>
        </ul>
        <p v-else class="empty">No bookmarks.</p>
        <div v-if="bookmarks.length > pageSize" class="pagination">
          <button type="button" :disabled="!bookmarkPage" @click="bookmarkPage--">Previous</button>
          <span>{{ bookmarkPage + 1 }} / {{ lastPage(bookmarks.length) + 1 }}</span>
          <button
            type="button"
            :disabled="bookmarkPage === lastPage(bookmarks.length)"
            @click="bookmarkPage++"
          >
            Next
          </button>
        </div>
      </details>

      <details class="section">
        <summary>
          <ArrowRight class="icon chevron" aria-hidden="true" />
          Notes <span class="count">{{ notes.length }}</span>
        </summary>
        <button type="button" class="text-action" :disabled="busy" @click="emit('notes')">
          Edit project notes
        </button>
        <ul v-if="notes.length" class="section-list">
          <li
            v-for="(note, index) in notes.slice(notePage * pageSize, (notePage + 1) * pageSize)"
            :key="`${note.id}-${index}`"
            class="record"
          >
            <details class="note">
              <summary class="ellipsis">
                {{ note.content.trim().slice(0, 80) || 'Empty note' }}
              </summary>
              <p>{{ note.content }}</p>
            </details>
            <span
              v-if="'binaryId' in note && typeof note.binaryId === 'string'"
              class="record-context"
              >{{ names.get(note.binaryId) }}</span
            >
          </li>
        </ul>
        <p v-else class="empty">No notes.</p>
        <div v-if="notes.length > pageSize" class="pagination">
          <button type="button" :disabled="!notePage" @click="notePage--">Previous</button>
          <span>{{ notePage + 1 }} / {{ lastPage(notes.length) + 1 }}</span>
          <button type="button" :disabled="notePage === lastPage(notes.length)" @click="notePage++">
            Next
          </button>
        </div>
      </details>
    </div>

    <div
      ref="menuElement"
      popover
      class="workspace-menu"
      role="group"
      aria-label="Binary actions"
      @keydown="onKeydown"
    >
      <button
        v-for="item in menuActions"
        :key="item.label"
        type="button"
        :disabled="item.disabled"
        @click="activateAction(item.run)"
      >
        {{ item.label }}
      </button>
    </div>
  </aside>
</template>

<style scoped>
.project-explorer {
  display: flex;
  flex: 0 0 230px;
  flex-direction: column;
  width: 230px;
  min-height: 0;
  overflow: hidden;
  background: var(--bs-panel);
  color: var(--bs-text);
  border-right: 1px solid var(--bs-border);
  font-size: 12px;
}
.explorer-header,
.binary-line {
  display: flex;
  align-items: center;
  min-width: 0;
}
.explorer-header {
  min-height: 36px;
  gap: 7px;
  padding: 0 8px 0 11px;
  border-bottom: 1px solid var(--bs-border);
}
.explorer-header h2 {
  flex: 1;
  font-size: 12px;
  font-weight: 600;
}
.explorer-header h2,
.binary-name,
.binary-meta,
.record-context,
.ellipsis,
.text-action {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.explorer-scroll {
  overflow: auto;
  flex: 1;
  scrollbar-width: thin;
}
.icon {
  width: 13px;
  height: 13px;
  flex-shrink: 0;
}
.project-icon,
.binary.active .binary-icon {
  color: var(--bs-accent);
}
.icon-button,
.binary-open,
.text-action,
.rename button,
.pagination button {
  background: transparent;
  color: inherit;
  border: 0;
  border-radius: 3px;
  font: inherit;
  cursor: pointer;
}
.icon-button {
  display: grid;
  width: 23px;
  height: 23px;
  flex-shrink: 0;
  place-items: center;
  padding: 0;
}
.icon-button:hover,
.text-action:hover,
.pagination button:hover:enabled,
.rename button:hover:enabled {
  background: var(--bs-border);
}
button:disabled {
  color: var(--bs-muted);
  cursor: default;
}
button:focus-visible,
summary:focus-visible {
  outline: 1px solid var(--bs-accent);
  outline-offset: -1px;
}
.section {
  border-bottom: 1px solid var(--bs-border);
}
summary {
  cursor: pointer;
}
.section > summary,
.run-group > summary {
  display: flex;
  min-height: 26px;
  align-items: center;
  gap: 5px;
  padding: 2px 9px;
  font-weight: 600;
  list-style: none;
}
.section > summary::-webkit-details-marker,
.run-group > summary::-webkit-details-marker {
  display: none;
}
.chevron {
  width: 10px;
  height: 10px;
  color: var(--bs-muted);
}
details[open] > summary > .chevron {
  transform: rotate(90deg);
}
.count,
.binary-meta,
.binary-status,
.record-context,
.empty {
  color: var(--bs-muted);
}
.count {
  margin-left: auto;
  font-size: 10px;
}
.binary-list,
.section-list {
  padding: 0;
  list-style: none;
}
.binary {
  padding: 2px 6px 3px 8px;
  border-left: 2px solid transparent;
}
.binary:hover,
.binary.active {
  background: var(--bs-panel-raised);
}
.binary.active {
  border-left-color: var(--bs-accent);
}
.binary-open {
  display: flex;
  gap: 6px;
  align-items: flex-start;
  flex: 1;
  min-width: 0;
  padding: 2px 0;
  text-align: left;
}
.binary-icon {
  margin-top: 3px;
}
.binary-copy,
.binary-name,
.binary-meta,
.record-context,
.ellipsis {
  display: block;
  min-width: 0;
}
.binary-meta,
.binary-status,
.record-context,
.run-group {
  font-size: 11px;
}
.binary-status {
  display: flex;
  gap: 7px;
  padding-left: 19px;
}
.binary-status .live {
  color: #9bbfa4;
}
.file-status {
  text-transform: capitalize;
}
.file-status.warning {
  color: var(--bs-error);
}
.run-group {
  margin-left: 15px;
}
.run-group > summary {
  min-height: 21px;
  padding-inline: 0;
  font-weight: 400;
}
.run-group .section-list {
  padding-inline: 10px 0;
}
.section > .section-list,
.empty {
  padding: 0 9px 4px 22px;
}
.text-action {
  display: block;
  width: 100%;
  padding: 1px 2px;
  text-align: left;
}
.record {
  padding: 2px 0;
}
.note p {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.rename,
.pagination {
  display: flex;
  gap: 4px;
  align-items: center;
  padding: 3px 2px;
}
.rename {
  flex-wrap: wrap;
}
.rename input {
  width: 100%;
  border: 1px solid var(--bs-border);
  background: var(--bs-canvas);
  color: var(--bs-text);
  font: inherit;
}
.pagination {
  justify-content: space-between;
  padding-inline: 9px;
}
</style>

<style scoped>
.bookmark-filter {
  width: calc(100% - 20px);
  margin: 6px 10px;
  font-size: 11px;
  background: var(--bs-canvas);
  color: var(--bs-text);
  border: 1px solid var(--bs-border);
  padding: 4px;
}
</style>
