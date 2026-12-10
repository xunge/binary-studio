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
let viewModel: monaco.editor.IDiffEditorViewModel | undefined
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
  viewModel = editor.createViewModel({ original: originalModel, modified: modifiedModel })
  editor.setModel(viewModel)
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
  () => [props.original, props.modified] as const,
  ([original, modified]) => {
    if (
      !editor ||
      (originalModel?.getValue() === original && modifiedModel?.getValue() === modified)
    )
      return
    // The sources are snapshots, not edits. Replacing both models invalidates the old
    // asynchronous diff before shorter sources can be reconciled with its line ranges.
    const previousViewModel = viewModel
    const previousOriginal = originalModel
    const previousModified = modifiedModel
    originalModel = monaco.editor.createModel(original, 'c')
    modifiedModel = monaco.editor.createModel(modified, 'c')
    viewModel = editor.createViewModel({ original: originalModel, modified: modifiedModel })
    editor.setModel(viewModel)
    // setModel detaches an explicitly supplied viewmodel without destroying it.
    // Cancel its pending worker diff before disposing the text models it references.
    previousViewModel?.dispose()
    previousOriginal?.dispose()
    previousModified?.dispose()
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
  viewModel?.dispose()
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
