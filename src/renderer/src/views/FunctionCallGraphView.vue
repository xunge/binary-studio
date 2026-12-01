<script setup lang="ts">
import { markRaw, onUnmounted, shallowRef, watch } from 'vue'
import { VueFlow, MarkerType, useVueFlow, type Edge, type Node } from '@vue-flow/core'
import '@vue-flow/core/dist/style.css'
import '@vue-flow/core/dist/theme-default.css'
import type { FunctionCallGraph } from '../../../shared/types'

interface CallNodeData {
  label: string
  address?: string
  addressSpace?: string
}

const props = defineProps<{
  graph: FunctionCallGraph | null
  loading?: boolean
  error?: string
  currentAddress?: string
  addressSpace?: string
}>()
function nodeKey(address: string, space?: string): string {
  return space ? `${space}:${address}` : address
}
const emit = defineEmits<{ navigate: [address: string] }>()
const nodes = shallowRef<Node<CallNodeData>[]>([])
const edges = shallowRef<Edge[]>([])
const worker = markRaw(
  new Worker(new URL('../workers/graph-layout.worker.ts', import.meta.url), { type: 'module' })
)
const { fitView, zoomIn, zoomOut } = useVueFlow()
let generation = 0

watch(
  () => [props.graph, props.currentAddress] as const,
  ([graph]) => {
    nodes.value = []
    edges.value = []
    if (!graph?.nodes.length) return
    const id = ++generation
    worker.postMessage({
      id,
      nodes: graph.nodes.map((node) => ({
        id: nodeKey(node.address, node.addressSpace),
        width: 230,
        height: 58
      })),
      edges: graph.edges.map((edge, index) => ({
        id: `call-${index}`,
        sources: [nodeKey(edge.source, edge.sourceSpace)],
        targets: [nodeKey(edge.target, edge.targetSpace)]
      }))
    })
    const pointMap = new Map<string, { x: number; y: number }>()
    const applyLayout = (): void => {
      if (id !== generation || !props.graph) return
      nodes.value = graph.nodes.map((node): Node<CallNodeData> => ({
        id: nodeKey(node.address, node.addressSpace),
        position: pointMap.get(nodeKey(node.address, node.addressSpace)) ?? { x: 0, y: 0 },
        data: {
          label: `${node.name}${node.addressSpace ? ` [${node.addressSpace}]` : ''}`,
          address: node.address,
          addressSpace: node.addressSpace
        },
        class: node.address === props.currentAddress ? 'call-node focused' : 'call-node'
      }))
      edges.value = graph.edges.map((edge, index) => ({
        id: `call-${index}`,
        source: nodeKey(edge.source, edge.sourceSpace),
        target: nodeKey(edge.target, edge.targetSpace),
        label: '',
        markerEnd: MarkerType.ArrowClosed,
        style: { stroke: '#d28a60', strokeWidth: 1.7 }
      }))
      requestAnimationFrame(() => void fitView({ padding: 0.2 }))
    }
    worker.onmessage = (
      event: MessageEvent<{ id: number; nodes?: { id: string; x: number; y: number }[] }>
    ): void => {
      if (event.data.id !== id) return
      for (const point of event.data.nodes ?? []) pointMap.set(point.id, point)
      applyLayout()
    }
  },
  { immediate: true }
)
onUnmounted(() => worker.terminate())

function navigateNode(event: { node: { id: string } }): void {
  const node = props.graph?.nodes.find(
    (candidate) => nodeKey(candidate.address, candidate.addressSpace) === event.node.id
  )
  if (node && (!node.addressSpace || node.addressSpace === props.addressSpace))
    emit('navigate', node.address)
}
</script>

<template>
  <div class="call-graph-view">
    <div v-if="loading" class="view-message">Loading function call relationships…</div>
    <div v-else-if="error" class="view-message error">{{ error }}</div>
    <div v-else-if="!graph?.nodes.length" class="view-message">
      Select a function with callers or callees
    </div>
    <template v-else>
      <div class="call-graph-tools">
        <span>CALL RELATIONSHIPS · click a function to follow it</span>
        <span v-if="graph?.unresolved?.length" :title="JSON.stringify(graph.unresolved)"
          >{{ graph.unresolved.length }} unresolved calls</span
        >
        <button @click="zoomIn()">+</button><button @click="zoomOut()">−</button>
        <button @click="fitView()">Fit</button>
      </div>
      <VueFlow
        v-model:nodes="nodes"
        v-model:edges="edges"
        fit-view-on-init
        :min-zoom="0.1"
        :max-zoom="2"
        @node-click="navigateNode"
      />
    </template>
  </div>
</template>

<style scoped>
.call-graph-view {
  position: relative;
  width: 100%;
  height: 100%;
  background-color: #12141a;
  background-image: radial-gradient(#30343d 1px, transparent 1px);
  background-size: 20px 20px;
}
.call-graph-view :deep(.vue-flow) {
  height: 100%;
}
.call-graph-tools {
  position: absolute;
  z-index: 4;
  top: 8px;
  left: 12px;
  display: flex;
  align-items: center;
  gap: 5px;
  color: #87909e;
  font-size: 9px;
}
.call-graph-tools span {
  margin-right: 10px;
}
.call-graph-tools button {
  padding: 4px 8px;
  border: 1px solid #414754;
  background: #252a33;
  color: #cbd1db;
  font-size: 10px;
}
.view-message {
  position: absolute;
  z-index: 3;
  inset: 0;
  display: grid;
  place-items: center;
  background: #12141a;
  color: #838c99;
  font-size: 11px;
}
.view-message.error {
  color: #dc9588;
}
:deep(.vue-flow__node) {
  min-width: 190px;
  padding: 14px 18px;
  border: 1px solid #454d5b;
  border-left: 3px solid #7d8fa8;
  background: #20242c;
  color: #d8dee8;
  font:
    11px ui-monospace,
    monospace;
  cursor: pointer;
}
:deep(.vue-flow__node:hover) {
  border-color: #d28a60;
  background: #292e38;
}
:deep(.vue-flow__node.focused) {
  border-left-color: #d28a60;
}
:deep(.vue-flow__edge-path) {
  stroke: #d28a60;
}
</style>
