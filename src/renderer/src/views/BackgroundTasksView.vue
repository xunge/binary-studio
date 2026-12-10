<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import type { TasksApi } from '../../../shared/tasks'
import type { ProjectApi } from '../../../shared/project'
import type { BackgroundTask } from '../../../shared/tasks'
const props = defineProps<{
  api: ProjectApi & Partial<TasksApi>
  sessionId: string
  projectOnly?: boolean
}>()
const jobs = ref<BackgroundTask[]>([]),
  error = ref('')
let timer: ReturnType<typeof setInterval> | undefined,
  revision = 0
async function refresh(): Promise<void> {
  const current = ++revision
  try {
    const project = await props.api.projectTasks()
    const native =
      props.projectOnly || !props.sessionId || props.sessionId.startsWith('snapshot:')
        ? []
        : ((await props.api.getBackgroundTasks?.(props.sessionId)) ?? [])
    const value = [...native, ...project]
    error.value = ''
    if (current === revision) jobs.value = value
  } catch (cause) {
    if (current === revision) error.value = String(cause)
  }
}
async function action(job: BackgroundTask, retry = false): Promise<void> {
  try {
    const project = await props.api.projectTasks()
    if (project.some((task) => task.id === job.id)) {
      if (retry) await props.api.projectTaskRetry(job.id)
      else await props.api.projectTaskCancel(job.id)
    } else if (retry) await props.api.retryBackgroundTask?.(props.sessionId, job.id)
    else await props.api.cancelBackgroundTask?.(props.sessionId, job.id)
    await refresh()
  } catch (cause) {
    error.value = String(cause)
  }
}
onMounted(() => {
  void refresh()
  timer = setInterval(() => void refresh(), 750)
})
onUnmounted(() => {
  revision++
  clearInterval(timer)
})
</script>
<template>
  <div class="background-tasks">
    <header>Background Tasks</header>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="!jobs.length">No tasks in this session.</p>
    <article v-for="job in jobs" :key="job.id">
      <strong>{{ job.kind }}</strong><span>{{ job.label }}</span
      ><span>{{ job.state }} · {{ (job.elapsedMs / 1000).toFixed(1) }} s</span
      ><progress
        v-if="job.state === 'running'"
        :value="job.total ? job.completed : undefined"
        :max="job.total"
      /><small v-if="job.error">{{ job.error }}</small
      ><button v-if="job.cancellable && job.state === 'running'" @click="action(job)">Cancel</button
      ><button
        v-if="job.retryable && ['failed', 'cancelled'].includes(job.state)"
        @click="action(job, true)"
      >
        Retry
      </button>
    </article>
  </div>
</template>
<style scoped>
.background-tasks {
  height: 100%;
  overflow: auto;
  background: var(--surface, #14161c);
  color: var(--text, #b8c0cc);
  font-size: 12px;
}
.background-tasks header {
  padding: 8px;
  border-bottom: 1px solid #30343e;
}
.background-tasks article {
  padding: 7px;
  display: flex;
  gap: 12px;
  align-items: center;
  border-bottom: 1px solid #292d36;
  flex-wrap: wrap;
}
.background-tasks small {
  width: 100%;
  color: #ee8d72;
}
.background-tasks button {
  background: #252a34;
  color: inherit;
  border: 1px solid #454c59;
}
</style>
