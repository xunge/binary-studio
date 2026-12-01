import { open, rename, rm } from 'node:fs/promises'
import { randomUUID } from 'node:crypto'
import type { MultiEngineAnalysis } from './MultiEngineAnalysis.ts'
import type { EngineManager } from '../engines/core/EngineManager.ts'
import type {
  ComparisonExportProgress,
  ComparisonExportRequest
} from '../../shared/comparison-api.ts'
import {
  matchFunctions,
  compareInstructions,
  compareControlFlowGraphs,
  type FunctionMatch
} from '../../shared/comparison.ts'
import {
  comparisonCsvFields,
  comparisonCsvRow,
  csvCell,
  jsonLine
} from '../../shared/comparison-export.ts'
interface ExportTask {
  owner: string
  job: string
  cancelled: boolean
  progress: ComparisonExportProgress
}
export class ComparisonExport {
  private readonly tasks = new Map<string, ExportTask>()
  private readonly multi: MultiEngineAnalysis
  private readonly manager: EngineManager
  constructor(multi: MultiEngineAnalysis, manager: EngineManager) {
    this.multi = multi
    this.manager = manager
  }

  start(
    owner: string,
    job: string,
    path: string,
    request: ComparisonExportRequest
  ): ComparisonExportProgress {
    const snapshot = this.multi.get(owner, job),
      id = randomUUID(),
      total = snapshot.tasks.reduce((sum, task) => sum + (task.result?.functions.length ?? 1), 0)
    const task: ExportTask = {
      owner,
      job,
      cancelled: false,
      progress: { id, status: 'running', completed: 0, total }
    }
    this.tasks.set(id, task)
    void this.run(task, path, request).catch((cause: unknown) => {
      task.progress.status = task.cancelled ? 'cancelled' : 'failed'
      task.progress.error = String(cause)
    })
    return { ...task.progress }
  }
  get(owner: string, job: string, id: string): ComparisonExportProgress {
    this.multi.get(owner, job)
    const task = this.tasks.get(id)
    if (!task || task.owner !== owner || task.job !== job)
      throw new Error('Export does not belong to this window')
    return { ...task.progress }
  }
  cancel(owner: string, job: string, id: string): void {
    const task = this.tasks.get(id)
    if (!task || task.owner !== owner || task.job !== job)
      throw new Error('Invalid export ownership')
    task.cancelled = true
  }
  cancelWindow(owner: string): void {
    for (const task of this.tasks.values()) if (task.owner === owner) task.cancelled = true
  }
  private async run(
    task: ExportTask,
    path: string,
    request: ComparisonExportRequest
  ): Promise<void> {
    const snapshot = this.multi.get(task.owner, task.job)
    const results = snapshot.tasks.flatMap((t) => (t.result ? [t.result] : []))
    for (const result of results) await this.manager.verifySession(result.sessionId)
    const matches = matchFunctions(
      results.map((r) => ({
        engineId: r.engineId,
        info: r.info,
        functions: r.functions,
        segments: r.segments,
        provenance: r.provenance
      }))
    )
    const agreements = new Map<string, boolean>()
    const demonstratedAgreement = (match: FunctionMatch): boolean => {
      if (agreements.has(match.id)) return agreements.get(match.id)!
      const candidates = Object.values(match.candidates).flat()
      const records = candidates.map((candidate) =>
        this.multi.queried(task.job, candidate.engineId, candidate.function.address)
      )
      let agreed =
        match.status === 'Exact Match' &&
        match.reasons.length === 0 &&
        candidates.length === snapshot.tasks.length &&
        records.every(
          (data) =>
            data?.status === 'success' &&
            data.instructions &&
            data.graph &&
            data.decompile &&
            data.ir
        )
      if (agreed) {
        const sources = candidates.map((candidate, index) => {
          const result = results.find((result) => result.engineId === candidate.engineId)!
          return {
            engineId: candidate.engineId,
            info: result.info,
            segments: result.segments,
            instructions: records[index]!.instructions!,
            graph: records[index]!.graph!
          }
        })
        const assembly = compareInstructions(sources),
          cfg = compareControlFlowGraphs(sources)
        agreed =
          assembly.differences.length === 0 &&
          assembly.unmappable.length === 0 &&
          cfg.unresolved.length === 0 &&
          cfg.blocks.every((block) => block.relation === 'one-to-one') &&
          cfg.edges.every((edge) => edge.status !== 'different') &&
          new Set(records.map((data) => data!.decompile!.rawCode ?? data!.decompile!.code)).size ===
            1 &&
          new Set(records.map((data) => JSON.stringify(data!.ir))).size === 1
      }
      agreements.set(match.id, agreed)
      return agreed
    }
    const temporary = `${path}.binary-studio-${task.progress.id}.tmp`
    const file = await open(temporary, 'wx', 0o600)
    const write = async (text: string): Promise<void> => {
      if (Buffer.byteLength(text) > 32 * 1024 * 1024)
        throw new Error('Export record exceeds 32 MiB')
      await file.writeFile(text)
    }
    let first = true
    try {
      if (request.format === 'json')
        await write(`{"schemaVersion":1,"comparisonId":${JSON.stringify(task.job)},"records":[`)
      if (request.format === 'csv') await write(comparisonCsvFields.map(csvCell).join(',') + '\n')
      for (const engine of snapshot.tasks) {
        for (const fn of engine.result?.functions ?? [null]) {
          if (task.cancelled) throw new Error('Export cancelled')
          if (engine.result) await this.manager.verifySession(engine.result.sessionId)
          const match = fn
            ? matches.find((row) =>
                row.candidates[engine.engineId]?.some(
                  (c) =>
                    c.function.address === fn.address && c.function.addressSpace === fn.addressSpace
                )
              )
            : undefined
          if (request.differencesOnly && match && demonstratedAgreement(match)) {
            task.progress.completed++
            continue
          }
          let data = fn ? this.multi.queried(task.job, engine.engineId, fn.address) : undefined
          if (request.scope === 'all' && fn && engine.result) {
            try {
              data = await this.multi.query(task.owner, task.job, engine.engineId, fn.address)
            } catch (cause) {
              data = undefined
              engine.error = String(cause)
            }
          }
          const fieldStatus = (field: 'instructions' | 'graph' | 'decompile' | 'ir'): string =>
            data?.errors[field]
              ? data.errors[field]!.includes('unsupported capability')
                ? 'unsupported'
                : 'failed'
              : data?.[field] !== undefined
                ? 'fetched'
                : 'not-fetched'
          const record: Record<string, unknown> = {
            schema_version: 1,
            binary_sha256: engine.result?.provenance.binarySha256 ?? null,
            binary_format: engine.result?.info.format ?? null,
            architecture: engine.result?.info.arch ?? null,
            engine: engine.engineId,
            engine_version: engine.result?.provenance.engineVersion ?? null,
            analysis_configuration: engine.result
              ? this.manager.getConfiguration(engine.result.sessionId)
              : this.manager.getSettings().engines[engine.engineId],
            provenance: data?.provenance ?? engine.result?.provenance ?? null,
            function_name: fn?.name ?? null,
            function_address: fn?.address ?? null,
            address_space: fn?.addressSpace ?? null,
            normalized_address: match?.fileOffset ?? null,
            function_ranges: fn?.ranges ?? null,
            normalized_function_ranges: fn
              ? (match?.candidates[engine.engineId]?.find(
                  (candidate) => candidate.function.address === fn.address
                )?.ranges ?? null)
              : null,
            match_status: match?.status ?? 'Unmatched',
            match_basis: match?.basis ?? 'none',
            assembly: data?.instructions ?? null,
            cfg: data?.graph ?? null,
            pseudocode: data?.decompile?.rawCode ?? data?.decompile?.code ?? null,
            decompile: data?.decompile ?? null,
            intermediate_representation: data?.ir ?? null,
            field_status: {
              assembly: fieldStatus('instructions'),
              cfg: fieldStatus('graph'),
              pseudocode: fieldStatus('decompile'),
              ir: fieldStatus('ir')
            },
            analysis_time_ms: engine.result?.provenance.timings.analysis ?? null,
            query_time_ms: data?.elapsedMs ?? null,
            completeness:
              data?.provenance.completeness ?? engine.result?.provenance.completeness ?? 'partial',
            warnings: data?.provenance.warnings ?? engine.result?.provenance.warnings ?? [],
            status: data?.status ?? (engine.status === 'ready' ? 'not-queried' : engine.status),
            error: data?.errors ?? engine.error ?? null
          }
          if (request.format === 'json') {
            await write((first ? '' : ',') + JSON.stringify(record))
            first = false
          } else if (request.format === 'jsonl') await write(jsonLine(record))
          else await write(comparisonCsvRow(record))
          task.progress.completed++
        }
      }
      if (request.format === 'json') await write(']}\n')
      await file.close()
      if (task.cancelled) throw new Error('Export cancelled')
      for (const result of results) await this.manager.verifySession(result.sessionId)
      await rename(temporary, path)
      task.progress.status = 'complete'
      task.progress.path = path
    } finally {
      await file.close().catch(() => {})
      await rm(temporary, { force: true })
    }
  }
}
