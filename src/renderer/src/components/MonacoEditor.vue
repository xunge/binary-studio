<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import * as monaco from 'monaco-editor'
import EditorWorker from '../../../../node_modules/monaco-editor/esm/vs/editor/editor.worker.js?worker'
const props = withDefaults(
  defineProps<{ modelValue: string; theme?: 'vs-dark' | 'vs'; readOnly?: boolean }>(),
  { theme: 'vs-dark', readOnly: true }
)
const emit = defineEmits<{ 'update:modelValue': [value: string]; lineClick: [line: number] }>()
const host = ref<HTMLElement | null>(null)
let editor: monaco.editor.IStandaloneCodeEditor | undefined
let model: monaco.editor.ITextModel | undefined
let observer: ResizeObserver | undefined
let changeListener: monaco.IDisposable | undefined
function command(id: string): void {
  editor?.trigger('toolbar', id, undefined)
}
defineExpose({
  command,
  revealLine: (line: number) => {
    editor?.revealLineInCenter(line)
    editor?.setPosition({ lineNumber: line, column: 1 })
  }
})
onMounted(() => {
  if (!host.value) return
  ;(self as typeof self & { MonacoEnvironment: { getWorker: () => Worker } }).MonacoEnvironment = {
    getWorker: () => new EditorWorker()
  }
  model = monaco.editor.createModel(props.modelValue, 'c')
  editor = monaco.editor.create(host.value, {
    model,
    theme: props.theme,
    readOnly: props.readOnly,
    minimap: { enabled: false },
    fontSize: 12,
    automaticLayout: false,
    scrollBeyondLastLine: false,
    folding: true,
    matchBrackets: 'always',
    glyphMargin: false,
    wordWrap: 'off',
    lineNumbers: 'on',
    tabSize: 2
  })
  changeListener = model.onDidChangeContent(() =>
    emit('update:modelValue', model?.getValue() ?? '')
  )
  editor.onMouseDown((event) => {
    if (event.target.type === monaco.editor.MouseTargetType.CONTENT_TEXT && event.target.position)
      emit('lineClick', event.target.position.lineNumber)
  })
  observer = new ResizeObserver(() => editor?.layout())
  observer.observe(host.value)
})
watch(
  () => props.modelValue,
  (value) => {
    if (model && model.getValue() !== value) model.setValue(value)
  }
)
watch(
  () => props.theme,
  (theme) => monaco.editor.setTheme(theme)
)
onUnmounted(() => {
  observer?.disconnect()
  changeListener?.dispose()
  editor?.dispose()
  model?.dispose()
})
</script>
<template><div ref="host" class="monaco-host" /></template>
<style scoped>
.monaco-host {
  width: 100%;
  height: 100%;
  min-height: 0;
}
</style>
