<script setup lang="ts">
import { computed, markRaw, onUnmounted, shallowRef, watch } from 'vue'
import { VueFlow, MarkerType, useVueFlow, type Node, type Edge } from '@vue-flow/core'
import '@vue-flow/core/dist/style.css'
import '@vue-flow/core/dist/theme-default.css'
import type { BasicBlock, ControlFlowGraph } from '../../../shared/types'
import BasicBlockNode from '../components/graph/BasicBlockNode.vue'
import ControlFlowEdge from '../components/graph/ControlFlowEdge.vue'
interface BlockData {
  block: BasicBlock
  selected: boolean
  onNavigate: (address: string) => void
}
const props = defineProps<{
  graph: ControlFlowGraph | null
  currentAddress?: string
  loading?: boolean
  error?: string
}>()
const emit = defineEmits<{ navigate: [address: string] }>()
const nodes = shallowRef<Node<BlockData, Record<string, never>, 'block'>[]>([])
const edges = shallowRef<Edge[]>([])
const nodeTypes = { block: BasicBlockNode }
const edgeTypes = { control: ControlFlowEdge }
const worker = markRaw(
  new Worker(new URL('../workers/graph-layout.worker.ts', import.meta.url), { type: 'module' })
)
const { fitView, zoomIn, zoomOut } = useVueFlow()
let generation = 0
const nonempty = computed(() => Boolean(props.graph?.blocks.length))
function color(kind: string): string {
  return kind === 'true'
    ? '#70bd85'
    : kind === 'false'
      ? '#d46b69'
      : kind === 'switch'
        ? '#c69a55'
        : kind === 'indirect' || kind === 'unknown'
          ? '#b17cbf'
          : '#8294ad'
}
function schedule(blocks: BasicBlock[], relationships: ControlFlowGraph['edges']): void {
  const id = ++generation
  worker.postMessage({
    id,
    nodes: blocks.map((block) => ({
      id: block.address,
      width: 360,
      height: Math.max(58, 42 + block.instructions.length * 19)
    })),
    edges: relationships
      .filter(
        (edge) =>
          blocks.some((b) => b.address === edge.source) &&
          Boolean(edge.target) &&
          blocks.some((b) => b.address === edge.target)
      )
      .map((edge, index) => ({ id: `e${index}`, sources: [edge.source], targets: [edge.target] }))
  })
}
worker.onmessage = (
  event: MessageEvent<{
    id: number
    nodes?: { id: string; x: number; y: number }[]
    error?: string
  }>
) => {
  if (event.data.id !== generation || !props.graph) return
  const pointMap = new Map((event.data.nodes ?? []).map((node) => [node.id, node]))
  nodes.value = props.graph.blocks.map(
    (block): Node<BlockData, Record<string, never>, 'block'> => ({
      id: block.address,
      type: 'block',
      position: { x: pointMap.get(block.address)?.x ?? 0, y: pointMap.get(block.address)?.y ?? 0 },
      data: {
        block,
        selected: block.address === props.currentAddress,
        onNavigate: (address: string) => emit('navigate', address)
      },
      width: 360
    })
  )
  const byAddress = new Map(props.graph.blocks.map((block) => [block.address, block]))
  edges.value = props.graph.edges.flatMap((edge, index) => {
    if (!edge.target || !byAddress.has(edge.source) || !byAddress.has(edge.target)) return []
    const kind = byAddress.get(edge.source)?.fail
      ? edge.kind === 'jump'
        ? 'true'
        : edge.kind === 'fail'
          ? 'false'
          : 'flow'
      : edge.kind
    return [
      {
        id: `${edge.source}-${edge.target}-${index}`,
        source: edge.source,
        target: edge.target,
        label: kind === 'true' ? 'true' : kind === 'false' ? 'false' : undefined,
        type: 'control',
        data: { kind },
        markerEnd: MarkerType.ArrowClosed,
        style: { stroke: color(kind), strokeWidth: 1.5 },
        labelStyle: { fill: color(kind), fontSize: 10 }
      }
    ]
  })
}
watch(
  () => props.graph,
  (graph) => {
    nodes.value = []
    edges.value = []
    if (graph) schedule(graph.blocks, graph.edges)
  },
  { immediate: true }
)
watch(
  () => props.currentAddress,
  (address) => {
    nodes.value = nodes.value.map((node) => ({
      ...node,
      data: { ...node.data!, selected: node.id === address }
    }))
  }
)
onUnmounted(() => worker.terminate())
function reset(): void {
  if (props.graph) schedule(props.graph.blocks, props.graph.edges)
  void fitView()
}
</script>
<template>
  <div class="graph-view">
    <div v-if="loading" class="view-message">Building control flow graph…</div>
    <div v-else-if="error" class="view-message error">{{ error }}</div>
    <div v-else-if="!nonempty" class="view-message">
      Select a function with analyzed basic blocks
    </div>
    <template v-else
      ><div class="graph-tools">
        <button @click="zoomIn()">+</button><button @click="zoomOut()">−</button
        ><button @click="fitView()">Fit</button><button @click="reset">Reset</button>
      </div>
      <VueFlow
        v-model:nodes="nodes"
        v-model:edges="edges"
        :node-types="nodeTypes"
        :edge-types="edgeTypes"
        fit-view-on-init
        :min-zoom="0.1"
        :max-zoom="2"
        ><div class="mini-map">
          <button
            v-for="node in nodes"
            :key="node.id"
            :title="node.id"
            @click="emit('navigate', node.id)"
          /></div></VueFlow
    ></template>
  </div>
</template>
<style scoped>
.graph-view {
  height: 100%;
  width: 100%;
  position: relative;
  background: #12141a;
}
.graph-view :deep(.vue-flow) {
  height: 100%;
}
.graph-tools {
  position: absolute;
  z-index: 5;
  top: 8px;
  right: 10px;
  display: flex;
  gap: 4px;
}
.graph-tools button {
  background: #252a33;
  border: 1px solid #414754;
  color: #cbd1db;
  padding: 5px 9px;
  font-size: 10px;
}
.view-message {
  position: absolute;
  z-index: 4;
  inset: 0;
  display: grid;
  place-items: center;
  color: #737c8a;
  background: #12141a;
}
.view-message.error {
  color: #db9a8b;
}
.mini-map {
  position: absolute;
  right: 14px;
  bottom: 16px;
  z-index: 3;
  width: 112px;
  max-height: 110px;
  padding: 6px;
  background: #171a20dd;
  border: 1px solid #3a404b;
  display: flex;
  flex-wrap: wrap;
  gap: 3px;
  overflow: hidden;
}
.mini-map button {
  width: 15px;
  height: 9px;
  padding: 0;
  background: #71819a;
  border: 1px solid #9aa8bc;
}
.mini-map button:hover {
  background: #d47a4b;
}
</style>
