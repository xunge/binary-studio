<script setup lang="ts">
import { ref } from 'vue'
import type { AnalysisApi } from '../../../shared/types'
import type { ProjectHandle } from '../../../shared/project'
import type { ProjectNote } from '../../../shared/workspace'
const props = defineProps<{ project: ProjectHandle; api: AnalysisApi }>()
const emit = defineEmits<{ close: []; changed: [project: ProjectHandle] }>()
const notes = ref<ProjectNote[]>(structuredClone(props.project.document.notes ?? []))
const selected = ref(notes.value[0]?.id ?? '')
const error = ref(''),
  busy = ref(false)
function add(): void {
  const note = { id: crypto.randomUUID(), content: '', updatedAt: new Date().toISOString() }
  notes.value.push(note)
  selected.value = note.id
}
function remove(): void {
  notes.value = notes.value.filter((note) => note.id !== selected.value)
  selected.value = notes.value[0]?.id ?? ''
}
async function save(): Promise<void> {
  if (props.project.readOnly || busy.value) return
  busy.value = true
  error.value = ''
  try {
    const saved = await props.api.projectSetNotes(
      props.project.document.id,
      JSON.parse(JSON.stringify(notes.value))
    )
    emit('changed', saved)
    emit('close')
  } catch (cause) {
    error.value = String(cause)
  } finally {
    busy.value = false
  }
}
</script>
<template>
  <div class="project-notes-shade">
    <section role="dialog" aria-label="Project notes" class="project-notes">
      <header>
        <strong>Project notes</strong><button :disabled="busy" @click="emit('close')">Close</button>
      </header>
      <p>Independent project records. These notes are not assigned to a binary address.</p>
      <p v-if="error" role="alert">{{ error }}</p>
      <div class="notes-editor">
        <aside>
          <button
            v-for="note in notes"
            :key="note.id"
            :class="{ selected: selected === note.id }"
            @click="selected = note.id"
          >
            {{ note.content.slice(0, 64) || 'New note' }}
          </button>
        </aside>
        <template v-for="note in notes" :key="note.id">
          <textarea
            v-if="note.id === selected"
            v-model="note.content"
            aria-label="Project note content"
            maxlength="65536"
            :readonly="project.readOnly || busy"
            @input="note.updatedAt = new Date().toISOString()"
          />
        </template>
      </div>
      <footer>
        <button :disabled="project.readOnly || busy || notes.length >= 1000" @click="add">
          Add note</button
        ><button :disabled="project.readOnly || busy || !selected" @click="remove">
          Remove note</button
        ><button :disabled="project.readOnly || busy" @click="save">Save notes</button>
      </footer>
    </section>
  </div>
</template>
<style scoped>
.project-notes-shade {
  position: fixed;
  inset: 0;
  background: #0009;
  z-index: 1250;
  display: grid;
  place-items: center;
}
.project-notes {
  background: var(--bs-canvas);
  color: var(--bs-text);
  border: 1px solid var(--bs-accent);
  width: min(860px, 90vw);
  padding: 16px;
  font-size: 12px;
}
header,
footer {
  display: flex;
  gap: 8px;
  align-items: center;
  justify-content: space-between;
}
.notes-editor {
  display: flex;
  height: 330px;
  margin: 12px 0;
  gap: 12px;
}
aside {
  width: 220px;
  overflow: auto;
}
aside button {
  display: block;
  width: 100%;
  text-align: left;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
aside .selected {
  color: var(--bs-accent);
}
textarea {
  flex: 1;
  resize: none;
  background: var(--bs-canvas);
  color: var(--bs-text);
  border: 1px solid var(--bs-border);
  padding: 10px;
  font: inherit;
}
</style>
