import { randomUUID } from 'node:crypto'
import type { EngineManager } from '../engines/core/EngineManager.ts'
import { builtinEngines, type EngineId, type AnalysisFieldState } from '../../shared/engines.ts'
import type {
  ComparisonJob,
  ComparisonTask,
  ComparisonFunctionData,
  ComparisonEngineResult
} from '../../shared/comparison-api.ts'
import { LruCache } from '../../shared/lru-cache.ts'
interface Job {
  sourceSha256: string
  id: string
  owner: string
  path: string
  version: number
  tasks: ComparisonTask[]
  closed: boolean
  running: Map<EngineId, Promise<void>>
  cancelled: Set<EngineId>
  concurrency: number
}
export class MultiEngineAnalysis {
  private readonly jobs = new Map<string, Job>()
  private readonly observations = new Map<string, LruCache<string, ComparisonFunctionData>>()
  private readonly queries = new LruCache<string, Promise<ComparisonFunctionData>>(64)
  private readonly observed?: (
    owner: string,
    sid: string,
    method: string,
    args: unknown[],
    value: unknown
  ) => Promise<void>
  private readonly manager: EngineManager
  private readonly own: (owner: string, session: string) => void
  constructor(
    manager: EngineManager,
    own: (owner: string, session: string) => void = () => {},
    observed?: (
      owner: string,
      sid: string,
      method: string,
      args: unknown[],
      value: unknown
    ) => Promise<void>
  ) {
    this.observed = observed
    this.manager = manager
    this.own = own
  }

  appendLog(session: string, message: string): void {
    for (const job of this.jobs.values())
      for (const task of job.tasks)
        if (task.sessionId === session) {
          task.logs.push(message.slice(0, 2000))
          if (task.logs.length > 100) task.logs.shift()
        }
  }
  async create(
    owner: string,
    sourceSession: string,
    engines: EngineId[],
    concurrency = 2
  ): Promise<ComparisonJob> {
    await this.manager.verifySession(sourceSession)
    const path = this.manager.getSession(sourceSession).path
    const job: Job = {
      sourceSha256: this.manager.getIdentity(sourceSession).binarySha256,
      id: randomUUID(),
      owner,
      path,
      version: 1,
      tasks: [...new Set(engines)].map((engineId) => ({
        engineId,
        status: 'queued',
        mode: builtinEngines.find((engine) => engine.id === engineId)!.defaultAnalysisMode,
        logs: []
      })),
      closed: false,
      running: new Map(),
      cancelled: new Set(),
      concurrency
    }
    this.jobs.set(job.id, job)
    this.pump(job)
    return this.snapshot(job)
  }
  private job(owner: string, id: string): Job {
    const job = this.jobs.get(id)
    if (!job || job.owner !== owner || job.closed)
      throw new Error('Comparison does not belong to this window')
    return job
  }
  private snapshot(job: Job, since = -1): ComparisonJob {
    return {
      id: job.id,
      path: job.path,
      version: job.version,
      closed: job.closed,
      tasks: job.tasks.map((task) => ({
        ...task,
        logs: [...task.logs],
        result: job.version === since ? undefined : task.result
      }))
    }
  }
  get(owner: string, id: string, since = -1): ComparisonJob {
    return this.snapshot(this.job(owner, id), since)
  }
  private lease(job: Job, engine: EngineId): string {
    return `compare:${job.id}:${engine}`
  }
  private pump(job: Job): void {
    if (job.closed) return
    for (const task of job.tasks) {
      if (
        job.running.size >= job.concurrency ||
        [...this.jobs.values()].reduce((sum, current) => sum + current.running.size, 0) >= 2
      )
        break
      if (task.status !== 'queued') continue
      task.status = 'loading'
      job.version++
      const running = this.run(job, task).finally(() => {
        job.running.delete(task.engineId)
        job.version++
        for (const pending of this.jobs.values()) this.pump(pending)
      })
      job.running.set(task.engineId, running)
    }
  }
  private async run(job: Job, task: ComparisonTask): Promise<void> {
    try {
      const opened = await this.manager.openBinary(
        job.path,
        task.engineId,
        job.owner,
        this.lease(job, task.engineId),
        task.mode,
        () => job.closed || job.cancelled.has(task.engineId)
      )
      task.sessionId = opened.sessionId
      if (this.manager.getIdentity(opened.sessionId).binarySha256 !== job.sourceSha256)
        throw Error('Comparison source changed on disk')
      this.own(job.owner, opened.sessionId)
      if (job.closed || job.cancelled.has(task.engineId))
        throw new Error('Comparison task cancelled')
      task.status = 'analyzing'
      job.version++
      const reused = await this.manager.ensureAnalyzed(opened.sessionId, task.mode)
      const engine = this.manager.backend(opened.sessionId)
      const functions = await engine.getFunctions(opened.sessionId)
      const optional = await Promise.allSettled([
        engine.getSegments(opened.sessionId),
        engine.getStrings(opened.sessionId),
        engine.getSymbols(opened.sessionId)
      ] as const)
      const segments = optional[0]!.status === 'fulfilled' ? optional[0]!.value : []
      const provenance = await this.manager.getProvenance(opened.sessionId)
      if (job.closed || provenance.binarySha256 !== job.sourceSha256)
        throw Error('Comparison source changed or closed')
      const fieldStatus: Record<
        'functions' | 'segments' | 'strings' | 'symbols',
        AnalysisFieldState
      > = {
        functions: { status: 'fetched' },
        segments: { status: 'fetched' },
        strings: { status: 'not-fetched' },
        symbols: { status: 'not-fetched' }
      }
      const counts: { functions: number; strings: number | null; symbols: number | null } = {
        functions: functions.length,
        strings: null,
        symbols: null
      }
      for (const [index, field] of (['segments', 'strings', 'symbols'] as const).entries()) {
        const response = optional[index]!
        if (response.status === 'fulfilled') {
          if (field !== 'segments') counts[field] = response.value.length
          fieldStatus[field] = provenance.fieldStatus?.[field] ?? { status: 'fetched' }
        } else {
          const error = String(response.reason)
          fieldStatus[field] = {
            status: /unsupported/i.test(error) ? 'unsupported' : 'failed',
            error
          }
          provenance.warnings.push(`${field}: ${error}`)
          provenance.completeness = 'partial'
        }
      }
      await this.manager.verifySession(opened.sessionId)
      if (job.closed || job.cancelled.has(task.engineId))
        throw new Error('Comparison task cancelled')
      await this.observed?.(job.owner, opened.sessionId, 'getBinaryInfo', [], opened.info)
      await this.observed?.(job.owner, opened.sessionId, 'getFunctions', [], functions)
      for (const [index, method] of ['getSegments', 'getStrings', 'getSymbols'].entries()) {
        const observation = optional[index]
        if (observation.status === 'fulfilled')
          await this.observed?.(job.owner, opened.sessionId, method, [], observation.value)
      }
      if (job.closed) throw Error('Comparison closed during observation')
      task.result = {
        engineId: task.engineId,
        sessionId: opened.sessionId,
        info: opened.info,
        functions,
        segments,
        provenance,
        counts,
        fieldStatus,
        cacheHit: reused
      }
      task.status = 'ready'
    } catch (cause) {
      task.status = job.closed || job.cancelled.has(task.engineId) ? 'cancelled' : 'failed'
      task.error = String(cause)
      if (task.sessionId)
        await this.manager
          .releaseBinary(task.sessionId, this.lease(job, task.engineId))
          .catch(() => {})
    }
  }
  async cancel(owner: string, id: string, engineId: EngineId): Promise<void> {
    const job = this.job(owner, id),
      task = job.tasks.find((task) => task.engineId === engineId)
    if (!task) throw new Error('Unknown comparison engine')
    job.cancelled.add(engineId)
    task.status = 'cancelled'
    job.version++
    await this.manager.cancelPending(job.owner, this.lease(job, engineId))
    if (task.sessionId)
      await this.manager.releaseBinary(task.sessionId, this.lease(job, engineId)).catch(() => {})
  }
  async retry(owner: string, id: string, engineId: EngineId): Promise<void> {
    const job = this.job(owner, id)
    await job.running.get(engineId)
    const task = job.tasks.find((task) => task.engineId === engineId)
    if (!task) throw new Error('Unknown engine')
    if (task.status === 'ready') return
    job.cancelled.delete(engineId)
    task.status = 'queued'
    task.error = undefined
    task.result = undefined
    this.pump(job)
  }
  private result(owner: string, id: string, engineId: EngineId): ComparisonEngineResult {
    const task = this.job(owner, id).tasks.find((t) => t.engineId === engineId)
    if (task?.status !== 'ready' || !task.result) throw new Error('Engine analysis is not ready')
    return task.result
  }
  async query(
    owner: string,
    id: string,
    engineId: EngineId,
    address: string,
    fields: ('instructions' | 'graph' | 'decompile' | 'ir')[] = [
      'instructions',
      'graph',
      'decompile',
      'ir'
    ],
    refresh = false
  ): Promise<ComparisonFunctionData> {
    const result = this.result(owner, id, engineId)
    await this.manager.verifySession(result.sessionId)
    if (
      !result.functions.some(
        (fn) =>
          fn.address === address &&
          (!fn.addressSpace || fn.addressSpace === result.info.addressSpace)
      )
    )
      throw new Error('Function Not Matched in this engine context')
    const provenance = await this.manager.getProvenance(result.sessionId)
    if (provenance.analysisRevision !== result.provenance.analysisRevision)
      throw new Error('Analysis revision changed; run Analyze All to refresh this comparison')
    const key = [
      provenance.binarySha256,
      engineId,
      provenance.engineVersion,
      result.sessionId,
      provenance.analysisRevision,
      provenance.analysisConfigHash,
      address,
      provenance.decompilerId,
      provenance.decompilerVersion,
      [...fields].sort()
    ].join(':')
    if (refresh)
      this.manager.backend(result.sessionId).invalidateFunction?.(result.sessionId, address)
    const cached = !refresh ? this.queries.get(key) : undefined
    if (cached) {
      const started = performance.now()
      const value = await cached
      await this.manager.verifySession(result.sessionId)
      const elapsed = performance.now() - started
      const hit = {
        ...value,
        cacheHit: true,
        elapsedMs: elapsed,
        provenance: {
          ...value.provenance,
          cacheHit: true,
          operationElapsedMs: elapsed,
          queryType: fields.join(',')
        }
      }
      this.job(owner, id)
      this.remember(id, engineId, address, hit, fields)
      return hit
    }
    const work = (async (): Promise<ComparisonFunctionData> => {
      const started = performance.now(),
        engine = this.manager.backend(result.sessionId)
      const value: ComparisonFunctionData = {
        engineId,
        sessionId: result.sessionId,
        address,
        status: 'success',
        errors: {},
        elapsedMs: 0,
        cacheHit: false,
        provenance: { ...provenance, queryType: fields.join(',') }
      }
      await Promise.all(
        fields.map(async (field) => {
          try {
            if (field === 'instructions')
              value.instructions = await engine.getDisassembly(result.sessionId, address)
            else if (field === 'graph')
              value.graph = await engine.getControlFlowGraph(result.sessionId, address)
            else if (field === 'decompile')
              value.decompile = await engine.decompileFunction(result.sessionId, address)
            else value.ir = await engine.getIntermediateRepresentation(result.sessionId, address)
          } catch (cause) {
            value.errors[field] = String(cause)
          }
        })
      )
      await this.manager.verifySession(result.sessionId)
      if (
        this.manager.getSession(result.sessionId).analysisRevision !==
          provenance.analysisRevision ||
        this.manager.getSession(result.sessionId).state !== 'ready'
      )
        throw new Error('Analysis changed during query; refresh comparison')
      value.elapsedMs = performance.now() - started
      value.provenance = {
        ...(await this.manager.getProvenance(result.sessionId)),
        queryType: fields.join(','),
        operationElapsedMs: value.elapsedMs,
        cacheHit: false
      }
      value.fieldStatus = Object.fromEntries(
        fields.map((field) => [
          field,
          value.errors[field]
            ? {
                status: /unsupported/i.test(value.errors[field]!) ? 'unsupported' : 'failed',
                error: value.errors[field]
              }
            : (value.provenance.fieldStatus?.[field] ?? { status: 'fetched' })
        ])
      )
      if (Object.keys(value.errors).length)
        value.status = Object.values(value.errors).every((message) =>
          message?.includes('unsupported capability')
        )
          ? 'unsupported'
          : 'failed'
      this.job(owner, id)
      for (const [field, method] of [
        ['instructions', 'getDisassembly'],
        ['graph', 'getControlFlowGraph'],
        ['decompile', 'decompileFunction'],
        ['ir', 'getIntermediateRepresentation']
      ] as const)
        if (value[field] !== undefined)
          await this.observed?.(owner, result.sessionId, method, [address], value[field])
      this.job(owner, id)
      this.remember(id, engineId, address, value, fields)
      return value
    })()
    this.queries.set(key, work)
    void work.catch(() => this.queries.delete(key))
    return work
  }
  private remember(
    id: string,
    engineId: EngineId,
    address: string,
    value: ComparisonFunctionData,
    fields: ('instructions' | 'graph' | 'decompile' | 'ir')[]
  ): void {
    if (!this.jobs.has(id)) return
    const records = this.observations.get(id) ?? new LruCache<string, ComparisonFunctionData>(128),
      previous = records.get(`${engineId}:${address}`)
    const combined: ComparisonFunctionData = {
      ...previous,
      ...value,
      errors: { ...previous?.errors }
    }
    for (const field of fields) {
      delete combined.errors[field]
      if (value.errors[field]) combined.errors[field] = value.errors[field]
      if (value[field] === undefined) delete combined[field]
    }
    if (Object.keys(combined.errors).length)
      combined.status = Object.values(combined.errors).every((message) =>
        message?.includes('unsupported capability')
      )
        ? 'unsupported'
        : 'failed'
    records.set(`${engineId}:${address}`, combined)
    this.observations.set(id, records)
  }
  queried(id: string, engine: EngineId, address: string): ComparisonFunctionData | undefined {
    return this.observations.get(id)?.get(`${engine}:${address}`)
  }
  async close(owner: string, id: string): Promise<void> {
    const job = this.job(owner, id)
    job.closed = true
    this.jobs.delete(id)
    this.observations.delete(id)
    for (const task of job.tasks) {
      await this.manager.cancelPending(job.owner, this.lease(job, task.engineId))
      if (task.sessionId)
        await this.manager
          .releaseBinary(task.sessionId, this.lease(job, task.engineId))
          .catch(() => {})
    }
    await Promise.allSettled(job.running.values())
    this.queries.clear()
  }
  async closeBinaryIdentity(owner: string, sha256: string): Promise<void> {
    await Promise.all(
      [...this.jobs.values()]
        .filter((job) => job.owner === owner && job.sourceSha256 === sha256)
        .map((job) => this.close(owner, job.id))
    )
  }
  async closeWindow(owner: string): Promise<void> {
    await Promise.all(
      [...this.jobs.values()]
        .filter((job) => job.owner === owner)
        .map((job) => this.close(owner, job.id))
    )
  }
}
