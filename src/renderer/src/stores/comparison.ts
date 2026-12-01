import { defineStore } from 'pinia'
import { ref, shallowRef, computed } from 'vue'
import type { ComparisonJob, ComparisonFunctionData } from '../../../shared/comparison-api'
import type { FunctionMatch } from '../../../shared/comparison.ts'
import { matchFunctions, comparisonStatistics } from '../../../shared/comparison.ts'
export const useComparisonStore = defineStore('comparison', () => {
  const job = shallowRef<ComparisonJob | null>(null),
    selected = shallowRef<FunctionMatch | null>(null),
    queried = shallowRef<Record<string, ComparisonFunctionData>>({}),
    view = ref('overview')
  const inputs = computed<NonNullable<ComparisonJob['tasks'][number]['result']>[]>((previous) => {
    const next =
      job.value?.tasks.flatMap((task) =>
        task.result && task.status === 'ready' ? [task.result] : []
      ) ?? []
    return previous &&
      previous.length === next.length &&
      previous.every((result, index) => result === next[index])
      ? previous
      : next
  })
  const matches = computed(() => matchFunctions(inputs.value))
  const statistics = computed(() =>
    comparisonStatistics(
      matches.value,
      inputs.value.map((input) => input.engineId)
    )
  )
  function ingest(next: ComparisonJob): void {
    const previous = job.value
    job.value = {
      ...next,
      tasks: next.tasks.map((task) => {
        const old = previous?.tasks.find((old) => old.engineId === task.engineId)?.result
        const incoming = task.result
        const result =
          incoming &&
          old &&
          incoming.sessionId === old.sessionId &&
          incoming.provenance.analysisRevision === old.provenance.analysisRevision &&
          incoming.provenance.binarySha256 === old.provenance.binarySha256
            ? old
            : (incoming ?? (next.version === previous?.version ? old : undefined))
        return { ...task, result }
      })
    }
    const choice = selected.value
    if (choice) {
      selected.value = choice.fileOffset
        ? (matches.value.find((row) => row.fileOffset === choice.fileOffset) ?? null)
        : (matches.value.find((row) =>
            Object.entries(choice.candidates).some(([engine, candidates]) =>
              candidates.some((candidate) =>
                row.candidates[engine as keyof typeof row.candidates]?.some(
                  (next) =>
                    next.function.address === candidate.function.address &&
                    next.addressSpace === candidate.addressSpace
                )
              )
            )
          ) ?? null)
    }
  }
  function remember(value: ComparisonFunctionData): void {
    const key = `${value.engineId}:${value.address}`,
      old = queried.value[key]
    const merged = { ...old, ...value, errors: { ...old?.errors, ...value.errors } }
    for (const field of ['instructions', 'graph', 'decompile', 'ir'] as const) {
      if (!value.provenance.queryType?.split(',').includes(field)) continue
      if (!value.errors[field]) delete merged.errors[field]
      if (value[field] === undefined) delete merged[field]
    }
    const entries = Object.entries(queried.value)
      .filter(([entry]) => entry !== key)
      .slice(-63)
    queried.value = { ...Object.fromEntries(entries), [key]: merged }
  }
  function reset(): void {
    job.value = null
    selected.value = null
    queried.value = {}
    view.value = 'overview'
  }
  return { job, selected, queried, view, inputs, matches, statistics, ingest, remember, reset }
})
