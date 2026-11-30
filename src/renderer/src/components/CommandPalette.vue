<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { searchCommands } from '../lib/commands'

const props = defineProps<{ open: boolean; hasBinary: boolean }>()
const emit = defineEmits<{ close: []; select: [command: string] }>()
const query = ref('')
const activeIndex = ref(0)
const search = ref<HTMLInputElement | null>(null)
const results = computed(() => searchCommands(query.value, props.hasBinary))

watch(
  () => props.open,
  async (open) => {
    if (!open) return
    query.value = ''
    activeIndex.value = 0
    await nextTick()
    search.value?.focus()
  }
)
watch(results, () => {
  activeIndex.value = Math.min(activeIndex.value, Math.max(0, results.value.length - 1))
})

function onKeyDown(event: KeyboardEvent): void {
  if (event.key === 'Escape') {
    event.preventDefault()
    emit('close')
  } else if (event.key === 'ArrowDown') {
    event.preventDefault()
    activeIndex.value = (activeIndex.value + 1) % Math.max(results.value.length, 1)
  } else if (event.key === 'ArrowUp') {
    event.preventDefault()
    activeIndex.value =
      (activeIndex.value - 1 + Math.max(results.value.length, 1)) %
      Math.max(results.value.length, 1)
  } else if (event.key === 'Enter') {
    event.preventDefault()
    const command = results.value[activeIndex.value]
    if (command) emit('select', command.id)
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="palette-scrim" @mousedown.self="emit('close')">
      <section class="command-palette" role="dialog" aria-modal="true" aria-label="Command palette">
        <div class="palette-search">
          <span>⌕</span>
          <input
            ref="search"
            v-model="query"
            aria-label="Search commands"
            placeholder="Search commands…"
            @keydown.stop="onKeyDown"
          />
          <kbd>ESC</kbd>
        </div>
        <div class="palette-results" role="listbox">
          <button
            v-for="(command, index) in results"
            :key="command.id"
            class="palette-command"
            :class="{ active: index === activeIndex }"
            role="option"
            :aria-selected="index === activeIndex"
            @mouseenter="activeIndex = index"
            @click="emit('select', command.id)"
          >
            <span class="command-group">{{ command.group }}</span>
            <span class="command-label">{{ command.label }}</span>
            <kbd v-if="command.shortcut">{{ command.shortcut }}</kbd>
          </button>
          <div v-if="!results.length" class="palette-empty">No matching commands</div>
        </div>
        <footer><span>↑↓ Navigate</span><span>↵ Run</span><span>ESC Close</span></footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.palette-scrim {
  position: fixed;
  z-index: 10000;
  inset: 0;
  display: flex;
  justify-content: center;
  align-items: flex-start;
  padding-top: min(16vh, 150px);
  background: #08090cc9;
}
.command-palette {
  width: min(620px, calc(100vw - 40px));
  overflow: hidden;
  border: 1px solid #3a404b;
  background: #191c23;
  box-shadow: 0 18px 70px #0009;
  color: #d9dee7;
}
.palette-search {
  height: 48px;
  display: flex;
  align-items: center;
  gap: 11px;
  padding: 0 15px;
  border-bottom: 1px solid #303641;
  color: #d57b4c;
  font-size: 20px;
}
.palette-search input {
  flex: 1;
  min-width: 0;
  border: 0;
  outline: 0;
  background: transparent;
  color: #e1e5ed;
  font:
    13px Inter,
    sans-serif;
}
.palette-search kbd,
.palette-command kbd {
  padding: 2px 5px;
  border: 1px solid #414754;
  color: #858e9d;
  font:
    9px ui-monospace,
    monospace;
}
.palette-results {
  max-height: min(430px, 60vh);
  overflow: auto;
  padding: 5px;
}
.palette-command {
  width: 100%;
  height: 36px;
  display: grid;
  grid-template-columns: 102px 1fr auto;
  align-items: center;
  gap: 9px;
  padding: 0 9px;
  border: 0;
  background: transparent;
  color: #bbc2cd;
  text-align: left;
}
.palette-command.active,
.palette-command:hover {
  background: #2a2f39;
  color: #fff;
}
.command-group {
  color: #828b99;
  font-size: 9px;
  text-transform: uppercase;
  letter-spacing: 0.07em;
}
.command-label {
  font-size: 11px;
}
.palette-empty {
  padding: 25px 12px;
  color: #8a929e;
  text-align: center;
  font-size: 11px;
}
.command-palette footer {
  height: 28px;
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 0 11px;
  border-top: 1px solid #303641;
  color: #7f8794;
  font-size: 9px;
}
</style>
