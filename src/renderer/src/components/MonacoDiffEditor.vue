<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import * as monaco from 'monaco-editor'
import EditorWorker from '../../../../node_modules/monaco-editor/esm/vs/editor/editor.worker.js?worker'
const props = withDefaults(
  defineProps<{
    original: string
    modified: string
    theme?: 'vs-dark' | 'vs'
  }>(),
  { theme: 'vs-dark' }
)
const emit = defineEmits<{
  sourceClick: [
    side: 'original' | 'modified',
    position: { offset: number; lineNumber: number; column: number }
  ]
}>()
const host = ref<HTMLElement | null>(null)
let editor: monaco.editor.IStandaloneDiffEditor | undefined
let originalModel: monaco.editor.ITextModel | undefined
let modifiedModel: monaco.editor.ITextModel | undefined
let observer: ResizeObserver | undefined
const listeners: monaco.IDisposable[] = []
onMounted(() => {
  if (!host.value) return
  ;(self as typeof self & { MonacoEnvironment: { getWorker: () => Worker } }).MonacoEnvironment = {
    getWorker: () => new EditorWorker()
  }
  originalModel = monaco.editor.createModel(props.original, 'c')
  modifiedModel = monaco.editor.createModel(props.modified, 'c')
  editor = monaco.editor.createDiffEditor(host.value, {
    theme: props.theme,
    readOnly: true,
    originalEditable: false,
    renderSideBySide: true,
    automaticLayout: false,
    minimap: { enabled: false },
    fontSize: 12,
    scrollBeyondLastLine: false,
    diffWordWrap: 'off'
  })
  editor.setModel({ original: originalModel, modified: modifiedModel })
  for (const [side, child] of [
    ['original', editor.getOriginalEditor()],
    ['modified', editor.getModifiedEditor()]
  ] as const) {
    listeners.push(
      child.onMouseDown((event) => {
        const position = event.target.position
        if (position && event.target.type === monaco.editor.MouseTargetType.CONTENT_TEXT) {
          emit('sourceClick', side, {
            ...position,
            offset: child.getModel()?.getOffsetAt(position) ?? 0
          })
        }
      })
    )
  }
  observer = new ResizeObserver(() => editor?.layout())
  observer.observe(host.value)
})
watch(
  () => props.original,
  (text) => {
    if (originalModel?.getValue() !== text) originalModel?.setValue(text)
  }
)
watch(
  () => props.modified,
  (text) => {
    if (modifiedModel?.getValue() !== text) modifiedModel?.setValue(text)
  }
)
watch(
  () => props.theme,
  (theme) => monaco.editor.setTheme(theme)
)
onUnmounted(() => {
  observer?.disconnect()
  listeners.forEach((listener) => listener.dispose())
  editor?.dispose()
  originalModel?.dispose()
  modifiedModel?.dispose()
})
</script>
<template><div ref="host" class="diff-host" /></template>
<style scoped>
.diff-host {
  width: 100%;
  height: 100%;
  min-height: 0;
}
</style>
