<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import type { AnalysisApi, BinarySection, BinarySegment } from '../../../shared/types'
const props = defineProps<{ api: AnalysisApi; sessionId: string }>()
const emit = defineEmits<{ navigate: [address: string]; hex: [address: string] }>()
const sections = ref<BinarySection[]>([]),
  segments = ref<BinarySegment[]>([]),
  loading = ref(false),
  error = ref(''),
  query = ref('')
const rows = computed(() =>
  [
    ...segments.value,
    ...sections.value.map((section) => ({
      ...section,
      fileSize: section.source === 'ghidra-memory-block' ? '0' : section.size,
      virtualSize: section.vsize || section.size,
      mapping:
        section.source === 'ghidra-memory-block'
          ? 'memory-block (see FileBytes rows)'
          : 'file-backed'
    }))
  ].filter((row) => {
    const term = query.value.trim().toLowerCase()
    if (!term) return true
    if (term.includes('-')) {
      const [lo, hi] = term.split('-')
      try {
        const address = BigInt(row.address)
        return (
          address >= BigInt(lo!.startsWith('0x') ? lo! : `0x${lo}`) &&
          address <= BigInt(hi!.startsWith('0x') ? hi! : `0x${hi}`)
        )
      } catch {
        return false
      }
    }
    return (
      row.name.toLowerCase().includes(term) ||
      row.address.toLowerCase().includes(term) ||
      row.offset.toLowerCase().includes(term)
    )
  })
)
async function load(): Promise<void> {
  if (!props.sessionId) return
  loading.value = true
  error.value = ''
  try {
    ;[sections.value, segments.value] = await Promise.all([
      props.api.getSections(props.sessionId),
      props.api.getSegments(props.sessionId)
    ])
  } catch (cause) {
    error.value = String(cause)
  } finally {
    loading.value = false
  }
}
onMounted(() => void load())
watch(
  () => props.sessionId,
  () => void load()
)
function size(value: string): string {
  try {
    return BigInt(value).toString()
  } catch {
    return 'Unknown'
  }
}
</script>
<template>
  <div class="memory-map">
    <div
      v-if="sections.some((section) => section.source === 'ghidra-memory-block')"
      class="memory-source"
    >
      Ghidra Memory Blocks and FileBytes mappings · original format sections/segments are not
      inferred
    </div>
    <header>
      <strong>MEMORY MAP</strong
      ><input v-model="query" placeholder="Name, address, or start-end range" /><button
        @click="load"
      >
        Refresh
      </button>
    </header>
    <div v-if="loading || error" class="state">{{ loading ? 'Loading map…' : error }}</div>
    <div v-else class="table">
      <div class="head">
        <span>NAME</span><span>VIRTUAL ADDRESS</span><span>FILE OFFSET</span
        ><span>FILE / VIRTUAL SIZE</span><span>PERMISSIONS</span><span>MAPPING</span
        ><span>ACTIONS</span>
      </div>
      <div
        v-for="(row, index) in rows"
        :key="`${row.type}:${row.name}:${row.address}:${index}`"
        class="row"
      >
        <span
          ><i :class="row.type" />{{ row.name }} <small>{{ row.type }}</small></span
        ><code>{{ row.address }}</code
        ><code>{{ row.source === 'ghidra-memory-block' ? 'Unknown' : row.offset }}</code
        ><span>{{ size(row.fileSize) }} / {{ size(row.virtualSize) }}</span
        ><span>{{ row.permissions || 'Unknown' }}</span
        ><span>{{ row.mapping }}</span
        ><span
          ><button @click="emit('navigate', row.address)">Disasm</button
          ><button @click="emit('hex', row.address)">Hex</button></span
        >
      </div>
      <div v-if="!rows.length" class="state">No matching mappings</div>
    </div>
  </div>
</template>
<style scoped>
.memory-map {
  height: 100%;
  display: flex;
  flex-direction: column;
  background: var(--bs-canvas);
  color: var(--bs-text);
  font:
    10px Inter,
    system-ui,
    sans-serif;
}
.memory-map header {
  height: 34px;
  flex: none;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 0 10px;
  border-bottom: 1px solid var(--bs-border);
}
.memory-map header strong {
  font-size: 9px;
  letter-spacing: 0.1em;
  color: #9ca7b5;
}
.memory-map input {
  margin-left: auto;
  width: 280px;
  padding: 5px 7px;
  background: #1d2129;
  color: #ccd4de;
  border: 1px solid #343b47;
  font:
    10px ui-monospace,
    monospace;
}
.memory-map button {
  background: #252a33;
  color: #bec7d3;
  border: 1px solid #39414d;
  padding: 4px 7px;
  font:
    9px Inter,
    system-ui,
    sans-serif;
}
.table {
  overflow: auto;
  flex: 1;
}
.head,
.row {
  display: grid;
  grid-template-columns: minmax(100px, 1.2fr) 110px 110px minmax(120px, 1fr) 72px 90px 110px;
  gap: 8px;
  align-items: center;
  padding: 7px 10px;
  border-bottom: 1px solid #252a33;
  min-width: 850px;
}
.head {
  position: sticky;
  top: 0;
  background: #191c23;
  color: #747f8d;
  font-size: 8px;
  letter-spacing: 0.08em;
}
.row:hover {
  background: #1c2028;
}
.row code {
  font:
    10px ui-monospace,
    monospace;
  color: #9eacc0;
}
.row small {
  font-size: 8px;
  color: #727e8d;
  margin-left: 5px;
}
.row span:first-child {
  overflow: hidden;
  text-overflow: ellipsis;
}
.row i {
  display: inline-block;
  width: 5px;
  height: 5px;
  background: #cf8058;
  border-radius: 50%;
  margin-right: 7px;
}
.row i.section {
  background: #76a6c1;
}
.row button + button {
  margin-left: 4px;
}
.state {
  padding: 16px;
  color: #8792a1;
}
</style>
