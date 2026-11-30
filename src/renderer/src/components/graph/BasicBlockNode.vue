<script setup lang="ts">
import { Handle, Position, type NodeProps } from '@vue-flow/core'
import type { BasicBlock } from '../../../../shared/types'
import { parseAssemblyText } from '../../../../shared/assembly'
const props =
  defineProps<
    NodeProps<{ block: BasicBlock; selected: boolean; onNavigate: (address: string) => void }>
  >()
</script>
<template>
  <Handle type="target" :position="Position.Top" />
  <article
    class="block-card"
    :class="{ selected: props.data.selected }"
    @dblclick="props.data.onNavigate(props.data.block.address)"
  >
    <header>
      <strong>{{ props.data.block.address }}</strong><span>{{ props.data.block.size }} B</span>
    </header>
    <div
      v-for="instruction in props.data.block.instructions"
      :key="instruction.address"
      class="block-ins"
      @click.stop="props.data.onNavigate(instruction.address)"
    >
      <span class="block-addr">{{ instruction.address }}</span><b>{{
        parseAssemblyText(`${instruction.mnemonic} ${instruction.operands}`).mnemonic
      }}</b
      ><em>{{ parseAssemblyText(`${instruction.mnemonic} ${instruction.operands}`).operands }}</em>
      <small v-if="instruction.comment">{{ instruction.comment }}</small>
    </div>
  </article>
  <Handle type="source" :position="Position.Bottom" />
</template>
<style scoped>
.block-card {
  min-width: 230px;
  max-width: 360px;
  background: #1b1e25;
  border: 1px solid #48505e;
  color: #d8dde6;
  box-shadow: 0 6px 20px #0006;
  font:
    11px ui-monospace,
    Menlo,
    monospace;
}
.block-card.selected {
  border-color: #d47a4b;
  box-shadow: 0 0 0 1px #d47a4b;
}
.block-card header {
  display: flex;
  justify-content: space-between;
  padding: 7px 9px;
  border-bottom: 1px solid #3a404a;
  color: #aab5c6;
  background: #242832;
}
.block-card header span {
  color: #788292;
}
.block-ins {
  display: grid;
  grid-template-columns: 82px auto 1fr;
  gap: 6px;
  padding: 3px 8px;
}
.block-ins:hover {
  background: #262b35;
}
.block-ins b {
  color: #9db8f1;
  font-weight: 500;
}
.block-ins em {
  color: #e1be7b;
  font-style: normal;
}
.block-ins small {
  grid-column: 2/4;
  color: #8ea37c;
}
.block-addr {
  color: #6f7d92;
}
</style>
