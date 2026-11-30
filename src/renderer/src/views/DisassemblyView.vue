<script setup lang="ts">
import { computed, ref } from 'vue'
import { useVirtualizer } from '@tanstack/vue-virtual'
import { formatInstructionLine } from '../../../shared/assembly'
import type { Instruction } from '../../../shared/types'
const props = defineProps<{
  instructions: Instruction[]
  currentAddress?: string
  functionName?: string
}>()
const emit = defineEmits<{
  navigate: [address: string]
  select: [instruction: Instruction]
  editComment: [address: string]
}>()
const viewport = ref<HTMLElement | null>(null)
const showBytes = ref(true)
const menu = ref<{ x: number; y: number; instruction: Instruction } | null>(null)
const virtualizer = useVirtualizer(
  computed(() => ({
    count: props.instructions.length,
    getScrollElement: () => viewport.value,
    estimateSize: () => 22,
    overscan: 12
  }))
)
const rows = computed(() => virtualizer.value.getVirtualItems())
const height = computed(() => virtualizer.value.getTotalSize())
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
function display(instruction: Instruction): string {
  return formatInstructionLine(instruction.mnemonic, instruction.operands)
}
async function copy(text: string): Promise<void> {
  await navigator.clipboard.writeText(text)
}
function openMenu(event: MouseEvent, instruction: Instruction): void {
  event.preventDefault()
  menu.value = { x: event.clientX, y: event.clientY, instruction }
}
function closeMenu(): void {
  menu.value = null
}
</script>
<template>
  <div class="disassembly-view" @click="closeMenu">
    <div class="column-head" :class="{ compact: !showBytes }">
      <span>ADDRESS</span><span v-if="showBytes">MACHINE CODE</span><span>INSTRUCTION</span
      ><span>COMMENT</span>
    </div>
    <div ref="viewport" class="instruction-viewport" @scroll="closeMenu">
      <div class="virtual-space" :style="{ height: `${height}px` }">
        <div
          v-for="row in rows"
          :key="String(row.key)"
          :ref="(el) => virtualizer.measureElement(el as Element)"
          :data-index="row.index"
          class="instruction-row"
          :class="{ current: props.instructions[row.index].address === props.currentAddress }"
          :style="{ transform: `translateY(${row.start}px)` }"
          @click.stop="emit('select', props.instructions[row.index])"
          @dblclick.stop="
            props.instructions[row.index].jump &&
            emit('navigate', props.instructions[row.index].jump!)
          "
          @contextmenu="openMenu($event, props.instructions[row.index])"
        >
          <span class="ins-address">{{ props.instructions[row.index].address }}</span><span
            v-if="showBytes"
            class="ins-bytes"
            >{{ props.instructions[row.index].bytes }}</span
          ><span class="ins-code"
            ><b>{{ props.instructions[row.index].mnemonic }}</b
            ><span
              v-for="(token, index) in tokens(props.instructions[row.index].operands)"
              :key="index"
              :class="token.kind"
              >{{ token.text }}</span
            ><button
              v-if="props.instructions[row.index].jump"
              class="target"
              @click.stop="emit('navigate', props.instructions[row.index].jump!)"
            >
              {{ props.instructions[row.index].jump }}
            </button></span
          ><span class="ins-comment">{{ props.instructions[row.index].comment || '' }}</span>
        </div>
      </div>
      <div v-if="!instructions.length" class="empty">No instructions in this function</div>
    </div>
    <div class="disasm-actions">
      <button @click="showBytes = !showBytes">
        {{ showBytes ? 'Hide bytes' : 'Show bytes' }}</button><button
        @click="copy(instructions.map(display).join('\n'))"
      >
        Copy function assembly
      </button>
    </div>
    <div v-if="menu" class="context-menu" :style="{ left: `${menu.x}px`, top: `${menu.y}px` }">
      <button @click="copy(display(menu.instruction))">Copy instruction</button
      ><button @click="copy(menu.instruction.address)">Copy address</button
      ><button @click="emit('navigate', menu.instruction.address)">Go to address</button
      ><button @click="emit('editComment', menu.instruction.address)">
        {{ menu.instruction.comment ? 'Edit user comment' : 'Add user comment' }}</button
      ><button @click="copy(instructions.map(display).join('\n'))">Copy function assembly</button>
    </div>
  </div>
</template>
<style scoped>
.disassembly-view {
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
  position: relative;
}
.column-head,
.instruction-row {
  display: grid;
  grid-template-columns: 125px 150px minmax(320px, 1fr) minmax(80px, 0.6fr);
  align-items: center;
  column-gap: 10px;
}
.column-head {
  height: 28px;
  flex: none;
  border-bottom: 1px solid #2a2e38;
  padding: 0 12px;
  color: #697281;
  font:
    9px Inter,
    sans-serif;
  letter-spacing: 0.09em;
}
.column-head.compact,
.instruction-row.compact {
  grid-template-columns: 125px minmax(320px, 1fr) minmax(80px, 0.6fr);
}
.instruction-viewport {
  position: relative;
  overflow: auto;
  flex: 1;
  min-height: 0;
}
.virtual-space {
  position: relative;
}
.instruction-row {
  position: absolute;
  inset: 0 0 auto;
  height: 22px;
  padding: 0 12px;
  white-space: pre;
  cursor: pointer;
}
.instruction-row:hover {
  background: #20242d;
}
.instruction-row.current {
  background: #2a2d37;
  box-shadow: inset 2px 0 #d57b4c;
}
.ins-address {
  color: #91a0b8;
}
.ins-bytes {
  color: #737b89;
}
.ins-code b {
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
.ins-comment {
  color: #839276;
  overflow: hidden;
  text-overflow: ellipsis;
}
.target {
  border: 0;
  background: transparent;
  color: #83c79a;
  text-decoration: underline;
  cursor: pointer;
  font: inherit;
  margin-left: 8px;
}
.disasm-actions {
  height: 26px;
  flex: none;
  border-top: 1px solid #282c35;
  display: flex;
  justify-content: flex-end;
  gap: 5px;
  padding: 3px 8px;
}
.disasm-actions button,
.context-menu button {
  border: 0;
  background: transparent;
  color: #98a1ae;
  font:
    10px Inter,
    sans-serif;
  cursor: pointer;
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
  padding: 7px 14px;
}
.context-menu button:hover {
  background: #343a46;
  color: #fff;
}
.empty {
  margin: auto;
  color: #737c8a;
}
</style>
