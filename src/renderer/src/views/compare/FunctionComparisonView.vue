<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import type { FunctionMatch } from '../../../../shared/comparison'
import type { EngineId } from '../../../../shared/engines'
const props = withDefaults(
  defineProps<{ rows: FunctionMatch[]; engines?: EngineId[]; selectedId?: string }>(),
  { engines: () => ['rizin', 'radare2', 'ghidra'] }
)
const emit = defineEmits<{ select: [row: FunctionMatch]; export: [value: unknown] }>()
const query = ref(''),
  status = ref('all'),
  scope = ref('all'),
  sort = ref<'offset' | 'name' | 'status'>('offset')
const viewport = ref<HTMLElement | null>(null)
const statuses = computed(() => [...new Set(props.rows.map((row) => row.status))])
function name(row: FunctionMatch): string {
  return Object.values(row.candidates)
    .flat()
    .map((c) => c.function.name)
    .join(' / ')
}
const filtered = computed(() => {
  const search = query.value.toLowerCase().trim()
  return props.rows
    .filter(
      (row) =>
        (status.value === 'all' || row.status === status.value) &&
        (scope.value === 'all' ||
          (scope.value === 'common' &&
            Object.keys(row.candidates).length === props.engines.length) ||
          (scope.value === 'partial' &&
            Object.keys(row.candidates).length > 1 &&
            Object.keys(row.candidates).length < props.engines.length) ||
          (scope.value === 'unique' && row.status === 'Unmatched') ||
          (scope.value === 'boundary' &&
            row.reasons.some((reason) => reason.includes('ranges differ')))) &&
        (!search ||
          [
            name(row),
            row.fileOffset,
            row.status,
            ...Object.values(row.candidates).flatMap((cs) => cs.map((c) => c.function.address))
          ]
            .join(' ')
            .toLowerCase()
            .includes(search))
    )
    .sort((a, b) => {
      if (sort.value === 'name') return name(a).localeCompare(name(b))
      if (sort.value === 'status') return a.status.localeCompare(b.status)
      if (!a.fileOffset) return b.fileOffset ? 1 : a.id.localeCompare(b.id)
      if (!b.fileOffset) return -1
      try {
        const x = BigInt(a.fileOffset),
          y = BigInt(b.fileOffset)
        return x < y ? -1 : x > y ? 1 : 0
      } catch {
        return a.fileOffset.localeCompare(b.fileOffset)
      }
    })
})
const virtualizer = useVirtualizer(
  computed(() => ({
    count: filtered.value.length,
    getScrollElement: () => viewport.value,
    estimateSize: () => 70,
    overscan: 10
  }))
)
const items = computed(() => virtualizer.value.getVirtualItems())
const grid = computed(() => ({
  gridTemplateColumns: `130px 145px repeat(${props.engines.length}, minmax(190px,1fr))`
}))
watch([query, status, scope, sort], () => virtualizer.value.scrollToOffset(0))
function keyboard(event: KeyboardEvent): void {
  if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
  event.preventDefault()
  const current = filtered.value.findIndex((row) => row.id === props.selectedId)
  const index = Math.max(
    0,
    Math.min(filtered.value.length - 1, current + (event.key === 'ArrowDown' ? 1 : -1))
  )
  const row = filtered.value[index]
  if (row) {
    emit('select', row)
    virtualizer.value.scrollToIndex(index)
  }
}
</script>
<template>
  <div class="function-comparison">
    <div class="tools">
      <input
        v-model="query"
        placeholder="Search functions, addresses…"
        aria-label="Search functions"
      /><select v-model="status" aria-label="Match status">
        <option value="all">All matches</option>
        <option v-for="value in statuses" :key="value" :value="value">{{ value }}</option></select
      ><select v-model="scope" aria-label="Recognition scope">
        <option value="all">All recognition</option>
        <option value="common">All engines</option>
        <option value="partial">Some engines</option>
        <option value="unique">Engine unique</option>
        <option value="boundary">Different boundaries</option></select
      ><select v-model="sort" aria-label="Sort functions">
        <option value="offset">File offset</option>
        <option value="name">Function name</option>
        <option value="status">Match status</option></select
      ><span>{{ filtered.length }} / {{ rows.length }} groups</span
      ><button @click="emit('export', filtered)">Export</button>
    </div>
    <div class="note">
      Matches use file-backed address ranges. Names are displayed as evidence; ambiguous groups
      retain every candidate.
    </div>
    <div class="table-scroll">
      <div class="heading" :style="grid">
        <span>FILE OFFSET</span><span>MATCH</span
        ><span v-for="engine in engines" :key="engine">{{ engine.toUpperCase() }}</span>
      </div>
      <div
        ref="viewport"
        class="viewport"
        role="listbox"
        aria-label="Matched functions"
        tabindex="0"
        @keydown="keyboard"
      >
        <div :style="{ height: `${virtualizer.getTotalSize()}px`, position: 'relative' }">
          <div
            v-for="item in items"
            :key="String(item.key)"
            class="row"
            role="option"
            :aria-selected="filtered[item.index].id === selectedId"
            :class="{ selected: filtered[item.index].id === selectedId }"
            :style="{ ...grid, transform: `translateY(${item.start}px)` }"
            @click="emit('select', filtered[item.index])"
          >
            <span class="offset">{{ filtered[item.index].fileOffset ?? 'Unmappable' }}</span>
            <span
              class="match"
              :title="[filtered[item.index].basis, ...filtered[item.index].reasons].join('\n')"
              >{{ filtered[item.index].label }}</span
            >
            <div
              v-for="engine in engines"
              :key="engine"
              class="candidate"
              :title="
                (filtered[item.index].candidates[engine] ?? [])
                  .map((c) => `${c.function.name} ${c.function.address} (${c.addressSpace})`)
                  .join('\n')
              "
            >
              <template v-if="filtered[item.index].candidates[engine]?.length"
                ><strong>{{ filtered[item.index].candidates[engine]![0].function.name }}</strong
                ><small
                  >{{ filtered[item.index].candidates[engine]![0].function.address }} ·
                  {{ filtered[item.index].candidates[engine]![0].function.size }} B<span
                    v-if="filtered[item.index].candidates[engine]!.length > 1"
                  >
                    · +{{ filtered[item.index].candidates[engine]!.length - 1 }} candidates</span
                  ></small
                ><small
                  :title="
                    filtered[item.index].candidates[engine]![0].ranges.map(
                      (range) => `${range.start}–${range.end}`
                    ).join(', ')
                  "
                >
                  File ranges
                  {{
                    filtered[item.index].candidates[engine]![0].ranges.map(
                      (range) => `${range.start}–${range.end}`
                    ).join(', ') || 'Unknown'
                  }}
                </small></template
              ><span v-else class="missing">Function Not Matched</span>
            </div>
          </div>
        </div>
        <div v-if="!filtered.length" class="empty">No function matches to display</div>
      </div>
    </div>
  </div>
</template>
<style scoped>
.function-comparison {
  height: 100%;
  min-height: 0;
  display: flex;
  flex-direction: column;
  background: #14161c;
  color: #cfd5df;
  font:
    11px Inter,
    sans-serif;
}
.tools {
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 8px;
  border-bottom: 1px solid #2c313b;
  flex-wrap: wrap;
}
input,
select,
button {
  background: #222731;
  color: #c7cfdb;
  border: 1px solid #3a4350;
  font:
    11px Inter,
    sans-serif;
  padding: 5px 8px;
}
input {
  min-width: 180px;
  flex: 1;
}
button {
  cursor: pointer;
}
.tools > span {
  color: #8491a4;
  font-size: 10px;
}
.note {
  padding: 7px 10px;
  color: #8c99aa;
  font-size: 10px;
}
.table-scroll {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow-x: auto;
}
.heading,
.row {
  display: grid;
  align-items: center;
  gap: 12px;
  padding: 0 12px;
  min-width: max-content;
}
.heading {
  height: 30px;
  flex: none;
  background: #1b1f27;
  border-block: 1px solid #303641;
  color: #8592a5;
  font-size: 9px;
  letter-spacing: 0.07em;
}
.viewport {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  position: relative;
  min-width: 100%;
  outline: none;
}
.viewport:focus-visible {
  box-shadow: inset 0 0 0 1px #b58057;
}
.row {
  position: absolute;
  inset: 0 0 auto;
  height: 70px;
  border-bottom: 1px solid #252a33;
  cursor: pointer;
  box-sizing: border-box;
}
.row:hover {
  background: #202630;
}
.row.selected {
  background: #302a27;
  box-shadow: inset 2px 0 #d48c58;
}
.offset {
  font:
    11px ui-monospace,
    monospace;
  color: #a4b4cb;
}
.match {
  font-size: 10px;
  color: #d7ad78;
}
.candidate {
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
}
.candidate strong,
.candidate small {
  display: block;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.candidate strong {
  font-weight: 500;
}
.candidate small {
  color: #8592a5;
  font:
    10px ui-monospace,
    monospace;
  margin-top: 5px;
}
.missing {
  color: #737e8d;
  font-size: 10px;
}
.empty {
  padding: 35px;
  color: #8592a5;
  text-align: center;
}
</style>
