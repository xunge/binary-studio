<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { Close, Document, Paperclip, RefreshLeft } from '@element-plus/icons-vue'
import type { ProjectBinary } from '../../../shared/project'
import type { WorkspaceTab } from '../../../shared/workspace'
import { opensWorkspaceMenu, useWorkspaceMenu } from '../lib/workspace-menu'
import '../assets/workspace-menu.css'

const props = defineProps<{
  tabs: WorkspaceTab[]
  binaries: ProjectBinary[]
  activeBinaryId: string | null
  liveBinaryIds?: string[]
  reopenAvailable?: boolean
  panelId?: string
}>()

const emit = defineEmits<{
  activate: [binaryId: string]
  close: [binaryId: string]
  pin: [binaryId: string, pinned: boolean]
  closeOthers: [binaryId: string]
  closeAll: []
  reopen: []
}>()

const items = computed(() => {
  const binaries = new Map(props.binaries.map((binary) => [binary.id, binary]))
  return props.tabs.flatMap((tab) => {
    const binary = binaries.get(tab.binaryId)
    if (!binary) return []
    return [
      {
        ...tab,
        name: binary.displayName || binary.info.name,
        path: binary.originalPath,
        live: props.liveBinaryIds?.includes(tab.binaryId) ?? false
      }
    ]
  })
})
const focusableId = computed(
  () =>
    items.value.find((item) => item.binaryId === props.activeBinaryId)?.binaryId ??
    items.value[0]?.binaryId
)
const tabsElement = ref<HTMLElement | null>(null)
const reopenElement = ref<HTMLButtonElement | null>(null)
const menuElement = ref<HTMLElement | null>(null)
const { target, show, close, onKeydown } = useWorkspaceMenu(menuElement)
const menuItem = computed(() => items.value.find((item) => item.binaryId === target.value))
interface TabAction {
  label: string
  disabled?: boolean
  run: () => void
}
const menuActions = computed<TabAction[]>(() => {
  const item = menuItem.value
  if (!item) return []
  const { binaryId, pinned } = item
  const actions: TabAction[] = [
    { label: pinned ? 'Unpin Tab' : 'Pin Tab', run: () => emit('pin', binaryId, !pinned) },
    { label: 'Close Tab', run: () => closeTab(binaryId) },
    {
      label: 'Close Other Tabs',
      disabled: !items.value.some((entry) => entry.binaryId !== binaryId && !entry.pinned),
      run: () => emit('closeOthers', binaryId)
    },
    { label: 'Close All Tabs', run: () => emit('closeAll') }
  ]
  if (props.reopenAvailable) actions.push({ label: 'Reopen Closed Tab', run: () => emit('reopen') })
  return actions
})
function activateAction(action: () => void): void {
  close()
  action()
}

function getTab(binaryId: string | null | undefined): HTMLButtonElement | undefined {
  return Array.from(
    tabsElement.value?.querySelectorAll<HTMLButtonElement>('[role="tab"]') ?? []
  ).find((element) => element.dataset.binaryId === binaryId)
}
function closeTab(binaryId: string): void {
  // Keep a focus target on the strip while the parent chooses the MRU successor.
  getTab(binaryId)?.focus()
  emit('close', binaryId)
}
function tabKey(event: KeyboardEvent, index: number): void {
  const id = items.value[index].binaryId
  if (opensWorkspaceMenu(event)) {
    void show(event, id)
    return
  }
  const last = items.value.length - 1
  let next: number
  switch (event.key) {
    case 'ArrowLeft':
      next = index === 0 ? last : index - 1
      break
    case 'ArrowRight':
      next = index === last ? 0 : index + 1
      break
    case 'Home':
      next = 0
      break
    case 'End':
      next = last
      break
    case 'Delete':
      event.preventDefault()
      closeTab(id)
      return
    default:
      return
  }
  event.preventDefault()
  const nextId = items.value[next].binaryId
  getTab(nextId)?.focus()
  emit('activate', nextId)
}
function revealActiveTab(): HTMLButtonElement | undefined {
  const active = getTab(focusableId.value)
  active?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  return active
}
onMounted(revealActiveTab)
watch([() => props.activeBinaryId, items], async ([id], [previousId, previousItems]) => {
  const currentItems = items.value
  const focused = document.activeElement?.closest<HTMLElement>('[data-tab-binary-id]')
  const focusedId = focused?.dataset.tabBinaryId
  const removedFocused = !!focusedId && !currentItems.some((item) => item.binaryId === focusedId)
  if (target.value && !currentItems.some((item) => item.binaryId === target.value)) {
    close()
    target.value = null
  }
  if (id === previousId && currentItems.length === previousItems.length && !removedFocused) return
  await nextTick()
  const active = revealActiveTab()
  if (removedFocused) (active ?? reopenElement.value)?.focus()
})
</script>

<template>
  <div v-if="items.length || reopenAvailable" class="binary-tabs">
    <div ref="tabsElement" class="tab-strip" role="tablist" aria-label="Binary Tabs">
      <div
        v-for="(item, index) in items"
        :key="item.binaryId"
        :data-tab-binary-id="item.binaryId"
        class="tab"
        :class="{ active: item.binaryId === activeBinaryId }"
      >
        <button
          :id="`binary-tab-${item.binaryId}`"
          type="button"
          role="tab"
          class="tab-name"
          :data-binary-id="item.binaryId"
          :aria-controls="panelId"
          :aria-selected="item.binaryId === activeBinaryId"
          :tabindex="item.binaryId === focusableId ? 0 : -1"
          :title="item.path"
          @click="emit('activate', item.binaryId)"
          @contextmenu="show($event, item.binaryId)"
          @auxclick.middle.prevent="closeTab(item.binaryId)"
          @keydown="tabKey($event, index)"
        >
          <Paperclip v-if="item.pinned" class="icon pinned" aria-hidden="true" />
          <Document v-else class="icon" aria-hidden="true" />
          <span class="filename">{{ item.name }}</span>
          <span v-if="item.pinned" class="sr-only">Pinned</span>
          <span v-if="item.live" class="live-indicator" aria-hidden="true" />
          <span v-if="item.live" class="sr-only">Live</span>
        </button>
        <button
          type="button"
          class="tab-close icon-button"
          tabindex="-1"
          :aria-label="`Close ${item.name}`"
          :title="`Close ${item.name}`"
          @click="closeTab(item.binaryId)"
        >
          <Close class="icon" aria-hidden="true" />
        </button>
      </div>
    </div>
    <button
      v-if="reopenAvailable"
      ref="reopenElement"
      type="button"
      aria-label="Reopen Closed Tab"
      title="Reopen Closed Tab"
      class="reopen icon-button"
      @click="emit('reopen')"
    >
      <RefreshLeft class="icon" aria-hidden="true" />
    </button>
    <div
      ref="menuElement"
      popover
      role="group"
      aria-label="Tab actions"
      class="workspace-menu"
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
  </div>
</template>

<style scoped>
.binary-tabs {
  display: flex;
  min-width: 0;
  min-height: 32px;
  align-items: stretch;
  background: var(--bs-toolbar);
  border-bottom: 1px solid var(--bs-border);
  color: var(--bs-text);
  font-size: 12px;
}
.tab-strip {
  display: flex;
  flex: 1;
  min-width: 0;
  overflow-x: auto;
  overflow-y: hidden;
  scrollbar-width: thin;
}
.tab {
  display: flex;
  flex: 0 0 auto;
  max-width: 215px;
  min-height: 31px;
  align-items: center;
  border-top: 2px solid transparent;
  border-right: 1px solid var(--bs-border);
}
.tab:hover,
.tab.active {
  background: var(--bs-panel-raised);
}
.tab.active {
  border-top-color: var(--bs-accent);
}
.tab-name,
.icon-button {
  background: none;
  border: 0;
  border-radius: 3px;
  color: inherit;
  font: inherit;
  cursor: pointer;
}
.tab-name {
  display: flex;
  flex: 1;
  align-self: stretch;
  min-width: 0;
  align-items: center;
  gap: 6px;
  padding: 0 5px 0 9px;
  text-align: left;
}
.tab-name:focus-visible,
.icon-button:focus-visible {
  outline: 1px solid var(--bs-accent);
  outline-offset: -2px;
}
.filename {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.icon {
  width: 13px;
  height: 13px;
  flex-shrink: 0;
  color: var(--bs-muted);
}
.icon.pinned,
.tab.active .tab-name .icon {
  color: var(--bs-accent);
}
.icon-button {
  display: grid;
  width: 23px;
  height: 23px;
  flex-shrink: 0;
  place-items: center;
  padding: 0;
}
.icon-button:hover {
  background: var(--bs-border);
}
.tab-close {
  margin-right: 4px;
}
.reopen {
  width: 31px;
  align-self: center;
  margin: 0 3px;
}
.live-indicator {
  width: 6px;
  height: 6px;
  flex-shrink: 0;
  border-radius: 50%;
  background: #9bbfa4;
}
.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
</style>
