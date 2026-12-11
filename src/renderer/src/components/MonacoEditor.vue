<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { editorPositionSchema, type EditorPosition } from '../lib/workbench-state'
import * as monaco from 'monaco-editor'
import EditorWorker from '../../../../node_modules/monaco-editor/esm/vs/editor/editor.worker.js?worker'
const props = withDefaults(
  defineProps<{
    initialPosition?: EditorPosition
    modelValue: string
    theme?: 'vs-dark' | 'vs'
    readOnly?: boolean
    decorations?: {
      startLine: number
      startColumn: number
      endLine: number
      endColumn: number
      className: string
    }[]
  }>(),
  { theme: 'vs-dark', readOnly: true, decorations: () => [] }
)
const emit = defineEmits<{
  'update:modelValue': [value: string]
  viewportScroll: [ratio: number]
  lineClick: [line: number]
  sourceClick: [position: { lineNumber: number; column: number; offset: number }]
}>()
const host = ref<HTMLElement | null>(null)
let editor: monaco.editor.IStandaloneCodeEditor | undefined
let model: monaco.editor.ITextModel | undefined
let observer: ResizeObserver | undefined
let changeListener: monaco.IDisposable | undefined
let decorationIds: string[] = []
function updateDecorations(): void {
  if (!editor || !model) return
  decorationIds = editor.deltaDecorations(
    decorationIds,
    props.decorations.map((range) => ({
      range: new monaco.Range(range.startLine, range.startColumn, range.endLine, range.endColumn),
      options: {
        inlineClassName: range.className,
        stickiness: monaco.editor.TrackedRangeStickiness.NeverGrowsWhenTypingAtEdges
      }
    }))
  )
}
function command(id: string): void {
  editor?.trigger('toolbar', id, undefined)
}
defineExpose({
  exportPosition: (): EditorPosition | undefined => {
    const position = editor?.getPosition()
    return position && editor
      ? {
          lineNumber: position.lineNumber,
          column: position.column,
          scrollTop: editor.getScrollTop(),
          scrollLeft: editor.getScrollLeft()
        }
      : undefined
  },
  command,
  setScrollRatio: (ratio: number): void => {
    if (editor)
      editor.setScrollTop(
        ratio * Math.max(0, editor.getScrollHeight() - editor.getLayoutInfo().height)
      )
  },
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
    if (event.target.type === monaco.editor.MouseTargetType.CONTENT_TEXT && event.target.position) {
      emit('lineClick', event.target.position.lineNumber)
      emit('sourceClick', {
        lineNumber: event.target.position.lineNumber,
        column: event.target.position.column,
        offset: model?.getOffsetAt(event.target.position) ?? 0
      })
    }
  })
  editor.onDidScrollChange(() => {
    if (editor)
      emit(
        'viewportScroll',
        editor.getScrollTop() /
          Math.max(1, editor.getScrollHeight() - editor.getLayoutInfo().height)
      )
  })
  const saved = editorPositionSchema.safeParse(props.initialPosition)
  if (saved.success) {
    editor.setPosition(model.validatePosition(saved.data))
    editor.setScrollTop(saved.data.scrollTop)
    editor.setScrollLeft(saved.data.scrollLeft)
  }
  updateDecorations()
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
watch(() => props.decorations, updateDecorations, { deep: true })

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
:deep(.rz-address-highlight) {
  background: rgba(226, 174, 72, 0.22);
  border-bottom: 1px solid #d9a441;
  cursor: pointer;
}
:deep(.rz-syntax-function) {
  color: #dcdcaa;
}
:deep(.rz-syntax-type) {
  color: #4ec9b0;
}
:deep(.rz-syntax-keyword) {
  color: #c586c0;
}
:deep(.rz-syntax-constant_variable) {
  color: #9cdcfe;
}
</style>
