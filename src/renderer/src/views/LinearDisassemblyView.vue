<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import { formatInstructionLine } from '../../../shared/assembly'
import type { AnalysisApi, BinaryFunction, Instruction } from '../../../shared/types'
import type { EngineId } from '../../../shared/engines'
import type { LinearApi, LinearPage, LinearRow } from '../../../shared/linear'
const props = defineProps<{
  api: AnalysisApi & LinearApi
  sessionId: string
  engineId: EngineId
  currentAddress?: string
  functions: BinaryFunction[]
}>()
const emit = defineEmits<{
  navigate: [address: string]
  select: [instruction: Instruction]
  hex: [address: string]
  xrefs: [address: string]
  decompile: [address: string]
}>()
const page = ref<LinearPage | null>(null)
const viewport = ref<HTMLElement | null>(null)
const input = ref('')
const loading = ref(false)
const error = ref('')
const showBytes = ref(true)
const selected = ref('')
const menu = ref<{ x: number; y: number; row: LinearRow } | null>(null)
let version = 0
let request: { session: string; id: string } | undefined
const virtualizer = useVirtualizer(
  computed(() => ({
    count: page.value?.rows.length ?? 0,
    getScrollElement: () => viewport.value,
    estimateSize: () => 24,
    overscan: 12
  }))
)
const virtualRows = computed(() => virtualizer.value.getVirtualItems())
function stop(): void {
  version++
  if (request) void props.api.cancelLinearPage(request.session, request.id).catch(() => {})
  request = undefined
  loading.value = false
}
async function load(address: string, direction: 'forward' | 'backward' = 'forward'): Promise<void> {
  stop()
  const current = ++version
  error.value = ''
  if (!/^0x[\da-f]{1,16}$/i.test(address)) {
    error.value = 'Enter a hexadecimal virtual address (0x…).'
    return
  }
  const id = crypto.randomUUID()
  request = { session: props.sessionId, id }
  loading.value = true
  try {
    const result = await props.api.getLinearPage(props.sessionId, address, {
      byteLength: 512,
      direction,
      requestId: id
    })
    if (current !== version) return
    page.value = result
    input.value = result.start
    viewport.value?.scrollTo({ top: 0 })
  } catch (cause) {
    if (current === version) error.value = cause instanceof Error ? cause.message : String(cause)
  } finally {
    if (current === version) {
      loading.value = false
      request = undefined
    }
  }
}
function select(row: LinearRow): void {
  selected.value = row.address
  emit(
    'select',
    row.instruction ?? {
      address: row.address,
      bytes: row.bytes,
      mnemonic: row.kind,
      operands: row.text ?? ''
    }
  )
}
function label(row: LinearRow): string {
  return row.instruction
    ? formatInstructionLine(row.instruction.mnemonic, row.instruction.operands)
    : row.text
      ? JSON.stringify(row.text)
      : row.kind
}
function tokens(operands: string): { text: string; kind: string }[] {
  return operands
    .split(
      /(0x[\da-f]+|-?\d+|\b(?:[re]?(?:ax|bx|cx|dx|si|di|bp|sp)|r\d+[bdw]?|[wx]\d+|sp|lr|fp|pc)\b)/gi
    )
    .filter(Boolean)
    .map((text) => ({
      text,
      kind: /^0x|^-?\d/.test(text)
        ? 'immediate'
        : /^(?:r\d|[re]?(?:ax|bx|cx|dx|si|di|bp|sp)|[wx]\d|lr|fp|pc)$/i.test(text)
          ? 'register'
          : 'plain'
    }))
}
watch(
  () => [props.sessionId, props.engineId, props.currentAddress] as const,
  () => {
    page.value = null
    void load(props.currentAddress || props.functions[0]?.address || '0x0')
  },
  { immediate: true }
)
onBeforeUnmount(stop)
</script>
<template>
  <div class="linear-view" @click="menu = null">
    <form class="toolbar" @submit.prevent="load(input)">
      <button
        type="button"
        :disabled="!page?.previous || loading"
        @click="page?.previous && load(page.previous, 'backward')"
      >
        Previous
      </button>
      <button
        type="button"
        :disabled="!page?.next || loading"
        @click="page?.next && load(page.next)"
      >
        Next
      </button>
      <input
        v-model="input"
        aria-label="Linear virtual address"
        placeholder="0x…"
        spellcheck="false"
      />
      <button>Go</button>
      <button v-if="loading" type="button" @click="stop">Cancel</button>
      <button type="button" @click="showBytes = !showBytes">
        {{ showBytes ? 'Hide' : 'Show' }} bytes
      </button>
      <span>{{ engineId }} · {{ page?.capability || 'Loading' }}</span>
    </form>
    <div v-if="error" class="message error" role="alert">
      {{ error }} <button @click="load(input)">Retry</button>
    </div>
    <div v-if="loading" class="message" role="status">Loading address range…</div>
    <div v-for="warning in page?.warnings || []" :key="warning" class="message warning">
      {{ warning }}
    </div>
    <div v-if="page" class="message">
      {{ page.start }}–{{ page.end }} (exclusive) · {{ page.rows.length }} rows
    </div>
    <div ref="viewport" class="viewport" @scroll="menu = null">
      <div class="virtual-space" :style="{ height: `${virtualizer.getTotalSize()}px` }">
        <div
          v-for="item in virtualRows"
          :key="String(item.key)"
          class="row"
          :class="{
            selected:
              page!.rows[item.index].address === selected ||
              page!.rows[item.index].address === currentAddress,
            compact: !showBytes
          }"
          :style="{ transform: `translateY(${item.start}px)` }"
          @click.stop="select(page!.rows[item.index])"
          @dblclick="
            page!.rows[item.index].instruction?.jump &&
            emit('navigate', page!.rows[item.index].instruction!.jump!)
          "
          @contextmenu.prevent="
            menu = { x: $event.clientX, y: $event.clientY, row: page!.rows[item.index] }
          "
        >
          <span class="address">{{ page!.rows[item.index].address }}</span>
          <span v-if="showBytes" class="bytes" :title="page!.rows[item.index].bytes">{{
            page!.rows[item.index].bytes
          }}</span>
          <span class="code" :title="label(page!.rows[item.index])"
            ><template v-if="page!.rows[item.index].instruction"
              ><b>{{ page!.rows[item.index].instruction!.mnemonic }}</b
              ><span
                v-for="(token, index) in tokens(page!.rows[item.index].instruction!.operands)"
                :key="index"
                :class="token.kind"
                >{{ token.text }}</span
              ></template
            ><template v-else>{{ label(page!.rows[item.index]) }}</template></span
          >
          <span class="annotation"
            >{{ page!.rows[item.index].kind
            }}{{ page!.rows[item.index].uncertain ? ' · uncertain' : ''
            }}<span v-if="page!.rows[item.index].functionStart">
              · function {{ page!.rows[item.index].functionStart }}</span
            ><span v-if="page!.rows[item.index].functionEnd">
              · end {{ page!.rows[item.index].functionEnd }}</span
            ></span
          >
        </div>
      </div>
      <div v-if="page && !page.rows.length && !loading" class="message">
        No bytes in this range.
      </div>
    </div>
    <div v-if="menu" class="context-menu" :style="{ left: `${menu.x}px`, top: `${menu.y}px` }">
      <button @click="emit('navigate', menu.row.address)">Go to address</button>
      <button @click="emit('hex', menu.row.address)">Show in Hex</button>
      <button @click="emit('xrefs', menu.row.address)">Show Xrefs</button>
      <button
        :disabled="!menu.row.functionAddress"
        @click="menu.row.functionAddress && emit('decompile', menu.row.functionAddress)"
      >
        Decompile owning function
      </button>
    </div>
  </div>
</template>
<style scoped>
.linear-view {
  height: 100%;
  min-height: 0;
  display: flex;
  flex-direction: column;
  background: #14161c;
  color: #d6dbe4;
  font:
    11px ui-monospace,
    SFMono-Regular,
    Menlo,
    monospace;
}
.toolbar {
  display: flex;
  gap: 6px;
  padding: 7px;
  align-items: center;
  border-bottom: 1px solid #2a2e38;
  flex-wrap: wrap;
}
.toolbar span {
  color: #98a1ae;
  margin-left: auto;
}
button,
input {
  background: #242832;
  color: #c9d0db;
  border: 1px solid #454b58;
  padding: 4px 7px;
  font: inherit;
}
button {
  cursor: pointer;
}
button:disabled {
  opacity: 0.4;
  cursor: default;
}
input {
  width: 155px;
}
.message {
  padding: 5px 10px;
  color: #98a1ae;
}
.warning {
  color: #dfa76b;
}
.error {
  color: #e88980;
}
.viewport {
  overflow: auto;
  flex: 1;
  min-height: 0;
}
.virtual-space {
  position: relative;
  min-width: 850px;
}
.row {
  position: absolute;
  inset: 0 0 auto;
  display: grid;
  grid-template-columns: 145px 155px minmax(250px, 1fr) minmax(230px, 0.8fr);
  gap: 10px;
  align-items: center;
  height: 24px;
  padding: 0 12px;
  cursor: pointer;
  white-space: pre;
}
.row.compact {
  grid-template-columns: 145px minmax(250px, 1fr) minmax(230px, 0.8fr);
}
.row:hover {
  background: #20242d;
}
.row.selected {
  background: #2a2d37;
  box-shadow: inset 2px 0 #d57b4c;
}
.address {
  color: #91a0b8;
}
.bytes {
  color: #737b89;
  overflow: hidden;
  text-overflow: ellipsis;
}
.code {
  overflow: hidden;
  text-overflow: ellipsis;
}
.code b {
  color: #a89bdf;
  font-weight: 600;
  margin-right: 9px;
}
.register {
  color: #9bc9ed;
}
.immediate {
  color: #dfa76b;
}
.plain {
  color: #e4d69b;
}
.annotation {
  color: #839276;
  overflow: hidden;
  text-overflow: ellipsis;
}
.context-menu {
  position: fixed;
  z-index: 1000;
  display: grid;
  background: #242832;
  border: 1px solid #454b58;
  padding: 4px;
  box-shadow: 0 8px 24px #0008;
}
.context-menu button {
  text-align: left;
  border: 0;
  padding: 7px 14px;
}
</style>
