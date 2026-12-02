<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, watch } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import type { AnalysisApi, BinaryFunction, Instruction } from '../../../shared/types'
import type { IRResult, PagedIRResult } from '../../../shared/ir'
import {
  filterIRRows,
  scopeIRRows,
  appendIRPage,
  mergeIRPages,
  type IRScope,
  normalizeIR,
  sameIRAddress,
  formatVarnode,
  type IRLevel,
  type IRRow
} from '../lib/ir-format'

const props = defineProps<{
  api: AnalysisApi
  sessionId: string
  fn: BinaryFunction | null
  analysisRevision?: number
  engineId?: string
  currentAddress?: string
  enabled?: boolean
}>()
const emit = defineEmits<{ navigate: [address: string]; export: [data: unknown] }>()
const result = shallowRef<IRResult | null>(null)
const assembly = shallowRef<Instruction[]>([])
const loading = ref(false)
const error = ref('')
const assemblyError = ref('')
const actionMessage = ref('')
const level = ref<IRLevel>('instruction')
const scope = ref<IRScope>('function')
const language = ref<'vex' | 'ail'>('vex')
const presentation = ref<'structured' | 'text'>('structured')
const selectedBlock = ref('')
const pages = shallowRef<PagedIRResult[]>([])
const loadingMore = ref(false)
const discardedPages = ref(0)
const isAngr = computed(() => props.engineId === 'angr')
const pagedResult = computed(() => {
  const value = result.value
  return value?.language === 'vex' || value?.language === 'ail' ? value : null
})
const blockAddresses = computed(() => [
  ...new Set(normalized.value.flatMap((row) => (row.basicBlock ? [row.basicBlock] : [])))
])
const rawBlocks = computed(() =>
  (pagedResult.value?.blocks ?? []).filter(
    (block) => scope.value !== 'block' || sameIRAddress(block.address, selectedBlock.value)
  )
)
const query = ref('')
const groupBlocks = ref(true)
const viewport = ref<HTMLElement | null>(null)
let generation = 0

const key = computed(() =>
  JSON.stringify([
    props.sessionId,
    props.fn?.address,
    props.fn?.addressSpace,
    props.engineId,
    props.analysisRevision,
    language.value
  ])
)
const normalized = computed(() =>
  result.value ? normalizeIR(result.value, assembly.value, level.value) : []
)
const filtered = computed(() => {
  if (scope.value === 'instruction' && !props.currentAddress) return []
  return filterIRRows(
    scopeIRRows(
      normalized.value,
      scope.value,
      props.currentAddress
        ? { address: props.currentAddress, addressSpace: props.fn?.addressSpace }
        : undefined,
      selectedBlock.value
    ),
    query.value,
    scope.value === 'instruction' && props.currentAddress
      ? { address: props.currentAddress, addressSpace: props.fn?.addressSpace }
      : undefined
  )
})
type DisplayRow =
  { kind: 'block'; id: string; label: string } | { kind: 'operation'; id: string; row: IRRow }
const displayed = computed<DisplayRow[]>(() => {
  const entries: DisplayRow[] = []
  let previous: string | undefined
  for (const row of filtered.value) {
    if (groupBlocks.value && row.basicBlock !== undefined) {
      const block = `${row.addressSpace ?? ''}:${row.basicBlock}`
      if (block !== previous)
        entries.push({
          kind: 'block',
          id: `block:${row.id}`,
          label: `${row.addressSpace ?? ''} · Block ${row.basicBlock}`
        })
      previous = block
    } else previous = undefined
    entries.push({ kind: 'operation', id: row.id, row })
  }
  return entries
})
const virtualizer = useVirtualizer(
  computed(() => ({
    count: displayed.value.length,
    getScrollElement: () => viewport.value,
    estimateSize: (index: number) => (displayed.value[index]?.kind === 'block' ? 26 : 66),
    getItemKey: (index: number) => displayed.value[index]?.id ?? index,
    overscan: 10
  }))
)
const virtualRows = computed(() => virtualizer.value.getVirtualItems())
const totalHeight = computed(() => virtualizer.value.getTotalSize())
const unsupported = computed(() => /unsupported|not supported|not available/i.test(error.value))
const label = computed(() =>
  result.value?.language === 'pcode'
    ? level.value === 'high'
      ? 'High P-code'
      : 'Instruction P-code'
    : result.value?.language === 'esil'
      ? 'ESIL'
      : result.value?.language === 'rizin-il'
        ? 'Rizin IL'
        : pagedResult.value
          ? `${pagedResult.value.language.toUpperCase()} · ${pagedResult.value.stage}`
          : 'Intermediate representation'
)

async function refresh(): Promise<void> {
  const id = ++generation
  const session = props.sessionId
  const requestKey = key.value
  result.value = null
  pages.value = []
  loadingMore.value = false
  discardedPages.value = 0
  selectedBlock.value = ''
  assembly.value = []
  loading.value = false
  error.value = ''
  assemblyError.value = ''
  actionMessage.value = ''
  if (props.enabled === false || !props.fn || !session) return
  loading.value = true
  // Ghidra coalesces these requests for the same function in the engine.
  const responses = await Promise.allSettled([
    isAngr.value
      ? props.api.getIRPage(session, props.fn.address, language.value, undefined, 500)
      : props.api.getIntermediateRepresentation(session, props.fn.address),
    props.api.getDisassembly(session, props.fn.address)
  ])
  if (id !== generation || session !== props.sessionId || requestKey !== key.value || !isEnabled())
    return
  const [ir, disassembly] = responses
  if (ir.status === 'fulfilled') {
    result.value = ir.value
    if (ir.value.language === 'vex' || ir.value.language === 'ail') pages.value = [ir.value]
  } else error.value = String(ir.reason)
  if (disassembly.status === 'fulfilled') assembly.value = disassembly.value
  else assemblyError.value = `Assembly unavailable: ${String(disassembly.reason)}`
  loading.value = false
}

async function loadMore(): Promise<void> {
  const cursor = pagedResult.value?.nextCursor
  if (!cursor || !props.fn || loadingMore.value || loading.value) return
  const epoch = generation
  const requestKey = key.value
  loadingMore.value = true
  error.value = ''
  try {
    const page = await props.api.getIRPage(
      props.sessionId,
      props.fn.address,
      language.value,
      cursor,
      500
    )
    if (epoch !== generation || requestKey !== key.value || !isEnabled()) return
    const retained = appendIRPage(pages.value, page)
    discardedPages.value += pages.value.length + 1 - retained.length
    pages.value = retained
    result.value = mergeIRPages(retained)
  } catch (cause) {
    if (epoch !== generation || requestKey !== key.value) return
    // A worker/session invalidation must never leave stale IR beside an error.
    result.value = null
    pages.value = []
    assembly.value = []
    error.value = String(cause)
  } finally {
    if (epoch === generation) loadingMore.value = false
  }
}
function isEnabled(): boolean {
  return props.enabled !== false
}

function esilTokens(text: string): { text: string; kind: string }[] {
  return text
    .split(/(,|\s+|0x[\da-f]+|\b\d+\b|[+*/%=!&|^<>-]+)/gi)
    .filter(Boolean)
    .map((text) => ({
      text,
      kind: /^(?:0x[\da-f]+|\d+)$/i.test(text)
        ? 'constant'
        : /^[+*/%=!&|^<>-]+$/.test(text)
          ? 'opcode'
          : 'expression'
    }))
}
function isCurrent(row: IRRow): boolean {
  return (
    !!props.currentAddress &&
    !!row.address &&
    sameIRAddress(row.address, props.currentAddress) &&
    (!row.addressSpace || !props.fn?.addressSpace || row.addressSpace === props.fn.addressSpace)
  )
}
async function copy(): Promise<void> {
  const text =
    presentation.value === 'text' &&
    pagedResult.value &&
    scope.value !== 'instruction' &&
    !query.value
      ? rawBlocks.value
          .map(
            (block) =>
              `Block ${block.address}\n${block.rawText ?? ''}${block.next ? `\nNEXT: ${block.next}` : ''}${block.jumpkind ? `\n${block.jumpkind}` : ''}`
          )
          .join('\n\n')
      : filtered.value
          .map(
            (row) =>
              `${row.addressSpace ? `${row.addressSpace}:` : ''}${row.address ?? 'Unmapped'}${row.sequence !== undefined ? ` #${row.sequence}` : ''}\t${row.text}`
          )
          .join('\n')
  try {
    await navigator.clipboard.writeText(text)
    actionMessage.value = 'Copied visible IR'
  } catch (cause) {
    actionMessage.value = `Copy failed: ${String(cause)}`
  }
}
function exportJSON(): void {
  if (!result.value || !props.fn) return
  emit('export', {
    schemaVersion: 2,
    retainedPages: pages.value.length,
    discardedPages: discardedPages.value,
    nextCursor: pagedResult.value?.nextCursor,
    exportCompleteness:
      pagedResult.value?.nextCursor || discardedPages.value ? 'partial' : 'complete',
    sessionId: props.sessionId,
    engineId: props.engineId,
    function: { ...props.fn },
    level: level.value,
    scope: scope.value,
    selectedBlock: selectedBlock.value || undefined,
    presentation: presentation.value,
    currentAddress: props.currentAddress,
    query: query.value,
    result: result.value,
    disassembly: assembly.value,
    visibleRows: filtered.value
  })
}
watch(
  [key, () => props.enabled, () => props.api],
  () => {
    level.value = 'instruction'
    void refresh()
  },
  { immediate: true }
)
watch(
  [query, scope, level, groupBlocks, selectedBlock, presentation, () => props.currentAddress],
  () => {
    viewport.value?.scrollTo({ top: 0 })
  }
)
onUnmounted(() => {
  generation++
})
defineExpose({ refresh })
</script>

<template>
  <section class="ir-view" aria-label="Intermediate representation">
    <header class="ir-toolbar">
      <strong :title="fn?.name">{{ fn?.name || 'Intermediate representation' }}</strong>
      <span class="language">{{ label }}</span>
      <button :disabled="!fn || loading || enabled === false" @click="refresh">Refresh</button>
      <button :disabled="!filtered.length || loading" @click="copy">Copy</button>
      <button :disabled="!result || loading" @click="exportJSON">Export JSON</button>
    </header>
    <div class="ir-filters">
      <select v-if="isAngr" v-model="language" aria-label="angr IR language">
        <option value="vex">VEX</option>
        <option value="ail">AIL</option>
      </select>
      <select v-if="isAngr" v-model="presentation" aria-label="IR presentation">
        <option value="structured">Structured IR</option>
        <option value="text">Raw text</option>
      </select>
      <template v-if="result?.language === 'pcode'">
        <button :aria-pressed="level === 'instruction'" @click="level = 'instruction'">
          Instruction P-code
        </button>
        <button :aria-pressed="level === 'high'" @click="level = 'high'">High P-code</button>
      </template>
      <select v-model="scope" aria-label="IR scope">
        <option value="function">Current function</option>
        <option value="block">Selected block</option>
        <option value="instruction">Current instruction (mapped only)</option>
      </select>
      <select v-if="scope === 'block'" v-model="selectedBlock" aria-label="IR block">
        <option value="">Select a block</option>
        <option v-for="address in blockAddresses" :key="address" :value="address">
          {{ address }}
        </option>
      </select>
      <label class="group"><input v-model="groupBlocks" type="checkbox" /> Group blocks</label>
      <input
        v-model="query"
        class="search"
        type="search"
        placeholder="Search IR or assembly…"
        aria-label="Search IR or assembly"
      />
      <span class="count">{{ filtered.length }} operations</span>
    </div>
    <div v-if="actionMessage" class="notice" role="status">{{ actionMessage }}</div>
    <div v-if="pagedResult" class="notice">
      {{ pages.length }} retained pages · search, copy and export cover loaded operations.
      <span v-if="discardedPages"
        >{{ discardedPages }} earlier pages released to bound memory. Refresh to restart.</span
      >
      <span v-if="scope === 'instruction'"
        >Only statements with engine-provided instruction mappings appear.</span
      >
    </div>
    <div v-for="warning in pagedResult?.warnings" :key="warning" class="notice warning">
      {{ warning }}
    </div>
    <div v-if="result?.highError" class="notice warning" role="status">
      High P-code unavailable: {{ result.highError }}. Instruction P-code remains available.
    </div>
    <div v-if="assemblyError && result" class="notice warning">{{ assemblyError }}</div>
    <div v-if="enabled === false" class="state">
      Open this view to load intermediate representation.
    </div>
    <div v-else-if="!fn" class="state">
      Select a function to inspect its intermediate representation.
    </div>
    <div v-else-if="loading" class="state" role="status">Loading intermediate representation…</div>
    <div v-else-if="error" class="state error" role="alert">
      {{ unsupported ? 'Unsupported: ' : 'Unable to load IR: ' }}{{ error }}
    </div>
    <div v-else-if="presentation === 'text' && pagedResult" class="raw-text">
      <template v-if="scope !== 'instruction' && !query">
        <article v-for="block in rawBlocks" :key="`${block.addressSpace}:${block.address}`">
          <h4>
            Block {{ block.address }} <span v-if="block.jumpkind">· {{ block.jumpkind }}</span>
          </h4>
          <pre>{{ block.rawText || 'Raw block text unavailable' }}</pre>
          <p v-if="block.next">Next: {{ block.next }}</p>
        </article>
      </template>
      <pre v-else>{{ filtered.map((row) => row.text).join('\n') }}</pre>
    </div>
    <div v-else-if="!filtered.length" class="state">
      {{
        scope === 'instruction' && !currentAddress
          ? 'Select an instruction.'
          : query
            ? 'No operations match your search.'
            : level === 'high' && result?.highError
              ? 'High P-code is unavailable. Select Instruction P-code to inspect the low-level operations.'
              : 'No intermediate representation operations are available for this selection.'
      }}
    </div>
    <div v-else ref="viewport" class="ir-viewport" tabindex="0" aria-label="IR operations">
      <div class="virtual-space" :style="{ height: `${totalHeight}px` }">
        <div
          v-for="item in virtualRows"
          :key="String(item.key)"
          :ref="(el) => virtualizer.measureElement(el as Element)"
          :data-index="item.index"
          class="virtual-row"
          :style="{ transform: `translateY(${item.start}px)` }"
        >
          <div v-if="displayed[item.index].kind === 'block'" class="block-heading">
            {{ (displayed[item.index] as { label: string }).label }}
          </div>
          <template v-else>
            <article
              v-for="row in [(displayed[item.index] as { row: IRRow }).row]"
              :key="row.id"
              class="ir-operation"
              :class="{ current: isCurrent(row) }"
            >
              <div class="source-line">
                <button
                  v-if="row.address"
                  class="address"
                  :title="`Navigate to ${row.addressSpace ?? ''}:${row.address}`"
                  @click="row.address && emit('navigate', row.address)"
                >
                  {{ row.address }}
                </button>
                <span v-else class="muted">Unmapped statement</span>
                <span v-if="row.kind" class="opcode">{{ row.kind }}</span>
                <span v-if="row.type" class="space">{{ row.type }}</span>
                <span v-if="row.addressSpace" class="space">{{ row.addressSpace }}</span>
                <span v-if="row.sequence !== undefined" class="sequence">#{{ row.sequence }}</span>
                <span v-if="row.basicBlock !== undefined" class="space"
                  >block {{ row.basicBlock }}</span
                >
                <code v-if="row.assembly" class="assembly"
                  ><b>{{ row.assembly.mnemonic }}</b> {{ row.assembly.operands }}</code
                >
                <span v-else-if="row.address" class="muted">No assembly at this address</span>
              </div>
              <code v-if="row.language === 'pcode'" class="ir-code">
                <template v-if="row.output"
                  ><span class="output" :title="formatVarnode(row.output)"
                    ><span class="space">{{ row.output.addressSpace }}</span
                    >[<span class="offset">{{ row.output.offset }}</span
                    >]:<span class="size">{{ row.output.size }}</span
                    ><span class="kind"> ({{ row.output.kind }})</span></span
                  >
                  = </template
                ><b class="opcode">{{ row.opcode }}</b
                ><template v-for="(node, index) in row.inputs" :key="index"
                  >{{ index ? ', ' : ' '
                  }}<span
                    :class="node.addressSpace === 'const' ? 'constant' : 'input'"
                    :title="formatVarnode(node)"
                    ><span class="space">{{ node.addressSpace }}</span
                    >[<span class="offset">{{ node.offset }}</span
                    >]:<span class="size">{{ node.size }}</span
                    ><span class="kind"> ({{ node.kind }})</span></span
                  ></template
                >
              </code>
              <code v-else-if="row.language === 'vex' || row.language === 'ail'" class="ir-code">{{
                row.text
              }}</code>
              <details
                v-if="row.details && Object.keys(row.details).length"
                class="statement-details"
              >
                <summary>Structured fields</summary>
                <pre>{{ JSON.stringify(row.details, null, 2) }}</pre>
              </details>
              <code v-if="row.language === 'esil' || row.language === 'rizin-il'" class="ir-code"
                ><span
                  v-for="(token, index) in esilTokens(row.text)"
                  :key="index"
                  :class="token.kind"
                  >{{ token.text }}</span
                ><span v-if="!row.text" class="muted"
                  >No expression for this instruction</span
                ></code
              >
            </article>
          </template>
        </div>
      </div>
    </div>
    <footer v-if="pagedResult" class="ir-toolbar">
      <button v-if="pagedResult.nextCursor" :disabled="loadingMore || loading" @click="loadMore">
        {{ loadingMore ? 'Loading…' : 'Load more IR' }}
      </button>
      <span v-else>End of representation</span>
    </footer>
  </section>
</template>

<style scoped>
.ir-view {
  height: 100%;
  min-height: 0;
  display: flex;
  flex-direction: column;
  background: #14161c;
  color: #c7ced9;
  font:
    11px Inter,
    sans-serif;
}
.ir-toolbar,
.ir-filters {
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 6px 8px;
  border-bottom: 1px solid #292d36;
  flex-shrink: 0;
  flex-wrap: wrap;
}
.ir-toolbar strong {
  font-size: 11px;
  font-weight: 500;
  max-width: 220px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.language {
  margin-right: auto;
  color: #92a1ba;
}
button,
select,
input.search {
  background: #252a33;
  border: 1px solid #414754;
  border-radius: 3px;
  color: #bbc3cf;
  padding: 4px 7px;
  font: inherit;
}
button {
  cursor: pointer;
}
button:disabled {
  opacity: 0.45;
  cursor: default;
}
button[aria-pressed='true'] {
  border-color: #6898d6;
  color: #b5d3ff;
  background: #26374e;
}
.group {
  display: flex;
  align-items: center;
  gap: 3px;
  white-space: nowrap;
}
.search {
  flex: 1;
  min-width: 130px;
}
.count {
  color: #8b97aa;
  white-space: nowrap;
}
.notice {
  padding: 5px 9px;
  border-bottom: 1px solid #333844;
  color: #9ab8d5;
  overflow-wrap: anywhere;
}
.warning {
  color: #d1b381;
}
.state {
  flex: 1;
  display: grid;
  place-content: center;
  padding: 20px;
  color: #8f9bac;
  text-align: center;
  overflow-wrap: anywhere;
}
.error {
  color: #dc9588;
}
.raw-text {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 10px;
}
.raw-text pre,
.statement-details pre {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  font:
    11px/1.6 ui-monospace,
    monospace;
}
.statement-details {
  color: #8f9bac;
  padding: 5px 12px;
}
.ir-viewport {
  flex: 1;
  min-height: 0;
  overflow: auto;
}
.virtual-space {
  position: relative;
  width: 100%;
}
.virtual-row {
  position: absolute;
  left: 0;
  top: 0;
  width: 100%;
}
.block-heading {
  height: 26px;
  box-sizing: border-box;
  padding: 6px 10px;
  background: #202633;
  color: #97a9c4;
  font:
    11px ui-monospace,
    monospace;
}
.ir-operation {
  padding: 6px 10px;
  border-bottom: 1px solid #242932;
  min-height: 66px;
  box-sizing: border-box;
}
.current {
  background: #233047;
  box-shadow: inset 2px 0 #78a5e3;
}
.source-line {
  display: flex;
  align-items: baseline;
  gap: 10px;
  min-height: 23px;
  flex-wrap: wrap;
  font:
    11px ui-monospace,
    monospace;
}
.address {
  border: 0;
  padding: 0;
  background: transparent;
  color: #8da7cd;
  font: inherit;
}
.address:hover {
  text-decoration: underline;
}
.sequence,
.muted,
.kind {
  color: #748196;
}
.space {
  color: #9babc1;
}
.assembly {
  color: #9daab9;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
}
.assembly b {
  color: #c0cbd9;
  font-weight: 500;
}
.ir-code {
  display: block;
  font:
    12px/1.65 ui-monospace,
    monospace;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  padding-left: 12px;
}
.opcode {
  color: #c699dc;
  font-weight: 500;
}
.offset,
.constant {
  color: #d8b879;
}
.size {
  color: #c899ae;
}
.output {
  color: #87c7b7;
}
.input,
.expression {
  color: #b5cadf;
}
</style>
