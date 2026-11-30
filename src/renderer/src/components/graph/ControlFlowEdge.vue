<script setup lang="ts">
import { computed } from 'vue'
import { BaseEdge, getSmoothStepPath, type EdgeProps } from '@vue-flow/core'
const props = defineProps<EdgeProps<{ kind: 'true' | 'false' | 'jump' | 'flow' }>>()
const path = computed(
  () =>
    getSmoothStepPath({
      sourceX: props.sourceX,
      sourceY: props.sourceY,
      sourcePosition: props.sourcePosition,
      targetX: props.targetX,
      targetY: props.targetY,
      targetPosition: props.targetPosition,
      borderRadius: 5
    })[0]
)
const color = computed(() =>
  props.data?.kind === 'true' ? '#70bd85' : props.data?.kind === 'false' ? '#d46b69' : '#8294ad'
)
</script>
<template>
  <BaseEdge
    :id="id"
    :path="path"
    :marker-end="markerEnd"
    :style="{ stroke: color, strokeWidth: 1.5 }"
  />
</template>
