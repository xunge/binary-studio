<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import { formatHexRows } from '../lib/hex'
import { inspectData, type InspectorFormat } from '../lib/data-inspector'
import type { AnalysisApi, HexByte } from '../../../shared/types'
const props = defineProps<{
  sessionId: string
  api: AnalysisApi
  address?: string
  addressMode?: 'virtual' | 'offset'
  navigationRevision?: number
  endian?: string
}>()
const emit = defineEmits<{ navigate: [address: string] }>()
const mode = ref<'virtual' | 'offset'>('virtual')
const addressInput = ref('0x0')
const pageAddress = ref(0n)
const page = ref<number[]>([])
const pageData = ref<HexByte[]>([])
const selected = ref<number[]>([])
const inspectFormat = ref<InspectorFormat>('uint32')
const littleEndian = ref(true)
const loading = ref(false)
const error = ref('')
const viewport = ref<HTMLElement | null>(null)
const pageSize = 4096
watch(
  () => props.endian,
  (endian) => {
    if (endian)
      littleEndian.value = endian.toUpperCase() === 'LE' || endian.toLowerCase() === 'little'
  },
  { immediate: true }
)
const rows = computed(() => formatHexRows(page.value, pageAddress.value))
const inspectBytes = computed(() => {
  const indices = selected.value.length
    ? selected.value
    : page.value.slice(0, 8).map((_, index) => index)
  return indices
    .map((index) => page.value[index])
    .filter((value): value is number => value !== undefined)
})
const inspectedValue = computed(() =>
  inspectData(inspectBytes.value, inspectFormat.value, littleEndian.value)
)
const virtualizer = useVirtualizer(
  computed(() => ({
    count: rows.value.length,
    getScrollElement: () => viewport.value,
    estimateSize: () => 25,
    overscan: 8
  }))
)
const virtualRows = computed(() => virtualizer.value.getVirtualItems())
let request = 0
watch(
  () => [props.sessionId, props.address, props.addressMode, props.navigationRevision] as const,
  () => {
    mode.value = props.addressMode ?? 'virtual'
    addressInput.value = props.address || '0x0'
    void load(addressInput.value)
  },
  { immediate: true }
)
watch(mode, () => {
  request++
  selected.value = []
  page.value = []
  pageData.value = []
  error.value = ''
  void load(addressInput.value)
})
onBeforeUnmount(() => {
  request++
})
async function load(value = addressInput.value): Promise<void> {
  const current = ++request
  const session = props.sessionId
  const addressMode = mode.value
  if (!/^0x[\da-f]{1,16}$/i.test(value) || !props.sessionId) {
    error.value = 'Enter a hexadecimal address'
    return
  }
  loading.value = true
  error.value = ''
  addressInput.value = value
  try {
    const data = await props.api.getHexData(session, value, pageSize, addressMode)
    if (current !== request || session !== props.sessionId || addressMode !== mode.value) return
    pageAddress.value = BigInt(value)
    pageData.value = data
    page.value = data.map((byte) => byte.value ?? 0)
  } catch (cause) {
    if (current !== request) return
    page.value = []
    pageData.value = []
    error.value = String(cause)
  } finally {
    if (current === request) loading.value = false
  }
}
function nextPage(): void {
  if (page.value.length)
    void load(`0x${(pageAddress.value + BigInt(page.value.length)).toString(16)}`)
}
function previousPage(): void {
  const offset = pageAddress.value > BigInt(pageSize) ? pageAddress.value - BigInt(pageSize) : 0n
  void load(`0x${offset.toString(16)}`)
}
function selectByte(index: number, event: MouseEvent): void {
  if (event.shiftKey && selected.value.length) {
    const anchor = selected.value[0]
    selected.value = Array.from(
      { length: Math.abs(index - anchor) + 1 },
      (_, i) => Math.min(anchor, index) + i
    )
  } else selected.value = [index]
}
async function copy(kind: 'hex' | 'ascii' | 'address'): Promise<void> {
  const indices = selected.value.length ? selected.value : page.value.map((_, i) => i)
  const bytes = indices.map((i) => page.value[i]).filter((v): v is number => v !== undefined)
  const text =
    kind === 'hex'
      ? bytes.map((v) => v.toString(16).padStart(2, '0')).join(' ')
      : kind === 'ascii'
        ? bytes.map((v) => (v >= 0x20 && v <= 0x7e ? String.fromCharCode(v) : '.')).join('')
        : `0x${(pageAddress.value + BigInt(indices[0] ?? 0)).toString(16)}`
  await navigator.clipboard.writeText(text)
}
function selectCurrent(row: { address: string }): void {
  if (mode.value === 'virtual') emit('navigate', row.address)
}
</script>
<template>
  <div class="hex-view">
    <header>
      <select v-model="mode">
        <option value="virtual">Virtual Address</option>
        <option value="offset">File Offset</option></select
      ><input v-model="addressInput" aria-label="Hex address" @keydown.enter="load()" /><button
        @click="load()"
      >
        Go</button
      ><button @click="previousPage">Prev</button><button @click="nextPage">Next</button
      ><button @click="copy('hex')">Copy Hex</button
      ><button @click="copy('ascii')">Copy ASCII</button
      ><button @click="copy('address')">Copy Address</button>
    </header>
    <div v-if="loading" class="hex-message">Reading bytes…</div>
    <div v-else-if="error" class="hex-message error">{{ error }}</div>
    <div v-else ref="viewport" class="hex-grid">
      <div class="hex-head">
        <span>{{ mode === 'virtual' ? 'VIRTUAL ADDRESS' : 'FILE OFFSET' }}</span><span
          >HEXADECIMAL</span
        ><span>ASCII</span>
      </div>
      <div class="hex-space" :style="{ height: `${virtualizer.getTotalSize()}px` }">
        <div
          v-for="item in virtualRows"
          :key="String(item.key)"
          class="hex-row"
          :style="{ transform: `translateY(${item.start}px)` }"
          @click="selectCurrent(rows[item.index])"
        >
          <span class="hex-address">{{ rows[item.index]!.address }}</span><span
            class="hex-byte-list"
            ><button
              v-for="(byte, i) in rows[item.index]!.hex"
              :key="i"
              :class="{
                selected: selected.includes(rows[item.index]!.offset + i),
                unmapped: pageData[rows[item.index]!.offset + i]?.kind === 'unmapped',
                zeroFill: pageData[rows[item.index]!.offset + i]?.kind === 'zero-fill'
              }"
              @click.stop="selectByte(rows[item.index]!.offset + i, $event)"
            >
              {{ byte }}
            </button></span
          ><span class="hex-ascii"
            ><button
              v-for="(char, i) in rows[item.index]!.ascii"
              :key="i"
              :class="{
                selected: selected.includes(rows[item.index]!.offset + i),
                unmapped: pageData[rows[item.index]!.offset + i]?.kind === 'unmapped',
                zeroFill: pageData[rows[item.index]!.offset + i]?.kind === 'zero-fill'
              }"
              @click.stop="selectByte(rows[item.index]!.offset + i, $event)"
            >
              {{ char }}
            </button></span
          >
        </div>
      </div>
      <div v-if="!rows.length" class="hex-message">Enter an address to read a page</div>
    </div>
    <section class="inspector">
      <div class="inspector-heading">
        DATA INSPECTOR
        <span
          >{{ selected.length || Math.min(page.length, 8) }} byte{{
            (selected.length || Math.min(page.length, 8)) === 1 ? '' : 's'
          }}</span
        >
      </div>
      <div class="inspector-controls">
        <select v-model="inspectFormat">
          <option
            v-for="format in [
              'int8',
              'uint8',
              'int16',
              'uint16',
              'int32',
              'uint32',
              'int64',
              'uint64',
              'float32',
              'float64',
              'ascii',
              'utf8'
            ]"
            :key="format"
            :value="format"
          >
            {{ format }}
          </option></select
        ><button :aria-pressed="littleEndian" @click="littleEndian = !littleEndian">
          {{ littleEndian ? 'Little endian' : 'Big endian' }}</button
        ><code>{{ inspectedValue }}</code>
      </div>
      <small
        >64-bit values are shown as exact decimal integers. Select bytes to inspect a range.</small
      >
    </section>
  </div>
</template>
<style scoped>
.hex-view {
  height: 100%;
  display: flex;
  flex-direction: column;
  min-height: 0;
  background: var(--bs-canvas);
  color: var(--bs-text);
  font:
    11px ui-monospace,
    Menlo,
    monospace;
}
.hex-view header {
  display: flex;
  gap: 5px;
  align-items: center;
  padding: 6px;
  border-bottom: 1px solid var(--bs-border);
}
.hex-view select,
.hex-view input,
.hex-view button {
  background: #20242c;
  border: 1px solid #3b424e;
  color: #bfc7d2;
  padding: 4px 7px;
  font:
    10px ui-monospace,
    Menlo,
    monospace;
}
.hex-view input {
  width: 160px;
}
.hex-grid {
  overflow: auto;
  flex: 1;
}
.inspector {
  flex: none;
  padding: 7px 10px;
  background: #191c23;
  border-top: 1px solid #303641;
  color: #7f8998;
}
.inspector-heading {
  font:
    9px Inter,
    sans-serif;
  letter-spacing: 0.08em;
}
.inspector-heading span {
  margin-left: 8px;
  color: #667181;
}
.inspector-controls {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 5px 0;
}
.inspector-controls select,
.inspector-controls button {
  background: #222731;
  border: 1px solid #39414d;
  color: #c3ccd8;
  padding: 4px 7px;
  font:
    10px ui-monospace,
    monospace;
}
.inspector-controls code {
  margin-left: 8px;
  color: #d8c292;
  font:
    11px ui-monospace,
    monospace;
}
.inspector small {
  font-size: 9px;
}
.hex-byte-list button.unmapped {
  color: #545b66;
  text-decoration: line-through;
}
.hex-byte-list button.zeroFill {
  color: #718b78;
}
.hex-space {
  position: relative;
}
.hex-head,
.hex-row {
  position: absolute;
  inset: 0 0 auto;
  height: 25px;
  display: grid;
  grid-template-columns: 160px minmax(440px, 1fr) 180px;
  align-items: center;
  gap: 8px;
  padding: 4px 10px;
}
.hex-head {
  position: sticky;
  top: 0;
  background: #181b22;
  border-bottom: 1px solid #2d323d;
  color: #6f7987;
  font:
    9px Inter,
    sans-serif;
  letter-spacing: 0.09em;
}
.hex-address {
  color: #91a0b8;
}
.hex-byte-list,
.hex-ascii {
  display: flex;
  gap: 4px;
}
.hex-byte-list button,
.hex-ascii button {
  width: 20px;
  text-align: center;
  padding: 2px 0;
  border: 0;
  background: transparent;
  color: #c9d1de;
  font: inherit;
}
.hex-ascii button {
  width: 9px;
  color: #9dae93;
}
.hex-byte-list button:nth-child(8) {
  margin-right: 7px;
}
.hex-row:hover {
  background: #1d2129;
}
.hex-byte-list button.selected,
.hex-ascii button.selected {
  background: #8c4f34;
  color: #fff;
}
.hex-message {
  margin: auto;
  color: #7b8492;
}
.hex-message.error {
  color: #dd9587;
}
</style>
