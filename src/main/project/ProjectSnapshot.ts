import { randomUUID } from 'node:crypto'
import type { EngineManager } from '../engines/core/EngineManager.ts'
import type { ProjectManager } from './ProjectManager.ts'
import type { IRLanguage } from '../../shared/ir.ts'
import type { BinaryFunction } from '../../shared/types/index.ts'

export interface SnapshotOptions {
  maxFunctions?: number
  decompile?: boolean
  ir?: boolean
}
export interface SnapshotTask {
  id: string
  owner: number
  sessionId: string
  state: 'running' | 'completed' | 'partial' | 'cancelled' | 'failed'
  startedAt: string
  finishedAt?: string
  functionsTotal: number
  functionsSelected: number
  functionsCompleted: number
  queriesCompleted: number
  queriesRetained: number
  queriesFailed: number
  bytesSaved: number
  warnings: string[]
  current?: string
  cancelRequested: boolean
}
class SnapshotStop extends Error {}
const RESULT_BUDGET = 32 * 1024 * 1024
const QUERY_LIMIT = 480 // ProjectManager retains at most 512 entries per analysis run.
export class ProjectSnapshot {
  private static active?: string
  private readonly manager: EngineManager
  private readonly projects: ProjectManager
  private readonly tasks = new Map<string, SnapshotTask>()
  onUpdate?: (task: SnapshotTask) => void
  constructor(manager: EngineManager, projects: ProjectManager) {
    this.manager = manager
    this.projects = projects
  }
  start(owner: number, sid: string, options: SnapshotOptions = {}): SnapshotTask {
    if (ProjectSnapshot.active) throw Error('Only one snapshot task may be active')
    if (!Number.isSafeInteger(owner) || typeof sid !== 'string' || !sid || sid.length > 256)
      throw Error('Invalid snapshot session')
    const maximum = options.maxFunctions ?? 1000
    if (
      !Number.isInteger(maximum) ||
      maximum < 1 ||
      maximum > 1000 ||
      (options.decompile !== undefined && typeof options.decompile !== 'boolean') ||
      (options.ir !== undefined && typeof options.ir !== 'boolean')
    )
      throw Error('Invalid snapshot options: function limit is 1–1000')
    const project = this.projects.get(owner)
    if (!project) throw Error('Open a project before starting a snapshot')
    if (project.readOnly) throw Error('Project is read-only')
    this.manager.getSession(sid)
    const task: SnapshotTask = {
      id: randomUUID(),
      owner,
      sessionId: sid,
      state: 'running',
      startedAt: new Date().toISOString(),
      functionsTotal: 0,
      functionsSelected: 0,
      functionsCompleted: 0,
      queriesCompleted: 0,
      queriesRetained: 0,
      queriesFailed: 0,
      bytesSaved: 0,
      warnings: [],
      cancelRequested: false
    }
    while (this.tasks.size >= 64) this.tasks.delete(this.tasks.keys().next().value!)
    this.tasks.set(task.id, task)
    ProjectSnapshot.active = task.id
    const initial = structuredClone(task)
    queueMicrotask(
      () => void this.run(task, { ...options, maxFunctions: maximum }, project.document.id)
    )
    this.emit(task)
    return initial
  }
  get(owner: number, id: string): SnapshotTask {
    const task = this.tasks.get(id)
    if (!task || task.owner !== owner) throw Error('Unknown snapshot task for this owner')
    return structuredClone(task)
  }
  cancel(owner: number, id: string): SnapshotTask {
    this.get(owner, id)
    const task = this.tasks.get(id)!
    if (task.state === 'running') {
      task.cancelRequested = true
      this.emit(task)
    }
    return structuredClone(task)
  }
  close(owner: number): void {
    for (const task of this.tasks.values())
      if (task.owner === owner && task.state === 'running') this.cancel(owner, task.id)
  }
  private emit(task: SnapshotTask): void {
    try {
      this.onUpdate?.(structuredClone(task))
    } catch {
      /* UI observers cannot interrupt analysis. */
    }
  }
  private warn(task: SnapshotTask, text: string): void {
    if (task.warnings.length < 128) task.warnings.push(text.slice(0, 1024))
  }
  private async run(task: SnapshotTask, options: SnapshotOptions, origin: string): Promise<void> {
    const deadline = Date.now() + 120000
    const priorRuns = this.projects.get(task.owner)?.document.runs ?? []
    const priorIds = new Set(priorRuns.flatMap((run) => run.cache.map((entry) => entry.id)))
    const prior = priorRuns.flatMap((run) =>
      run.cache.map((entry) => JSON.stringify([run.id, entry.method, entry.args]))
    )
    const expected: { method: string; args: string; bytes: number }[] = []
    const check = (): void => {
      if (task.cancelRequested)
        throw new SnapshotStop('Cancelled at query boundary; prior results retained')
      if (Date.now() >= deadline)
        throw new SnapshotStop('120 second snapshot deadline reached; prior results retained')
      if (task.queriesCompleted + task.queriesFailed >= QUERY_LIMIT)
        throw new SnapshotStop('480 query result limit reached; snapshot is partial')
      if (this.projects.get(task.owner)?.document.id !== origin)
        throw new SnapshotStop('Project closed or replaced; snapshot stopped')
    }
    const query = async (
      method: string,
      args: unknown[],
      operation: () => Promise<unknown>
    ): Promise<unknown> => {
      check()
      task.current = method
      this.emit(task)
      // Identity is checked on both sides of every native query, including IR pages.
      await this.manager.verifySession(task.sessionId)
      check()
      let value: unknown
      try {
        value = await operation()
      } catch (error) {
        task.queriesFailed++
        this.warn(task, `${method}: ${String(error)}`)
        this.emit(task)
        return undefined
      }
      await this.manager.verifySession(task.sessionId)
      check()
      const encoded = JSON.stringify(value)
      if (encoded === undefined) {
        task.queriesFailed++
        this.warn(task, `${method}: no result returned`)
        return undefined
      }
      const bytes = Buffer.byteLength(encoded)
      if (bytes > 8 * 1024 * 1024)
        throw new SnapshotStop(`${method}: per-result 8 MiB cache limit exceeded`)
      if (task.bytesSaved + bytes > RESULT_BUDGET)
        throw new SnapshotStop('32 MiB snapshot result budget exceeded')
      await this.projects.observe(task.owner, task.sessionId, method, args, value)
      expected.push({ method, args: JSON.stringify(args), bytes })
      task.bytesSaved += bytes
      task.queriesCompleted++
      this.emit(task)
      return value
    }
    try {
      const engine = this.manager.backend(task.sessionId)
      const functions = (await query('getFunctions', [], () =>
        engine.getFunctions(task.sessionId)
      )) as BinaryFunction[] | undefined
      if (!Array.isArray(functions)) throw Error('A function list could not be obtained')
      task.functionsTotal = functions.length
      const selected = functions.slice(0, options.maxFunctions)
      task.functionsSelected = selected.length
      if (selected.length < functions.length)
        this.warn(
          task,
          `Selected ${selected.length} of ${functions.length} functions; function limit leaves partial coverage`
        )
      await query('getBinaryInfo', [], () => engine.getBinaryInfo(task.sessionId))
      for (const method of [
        'getStrings',
        'getSymbols',
        'getSections',
        'getSegments',
        'getImports',
        'getExports'
      ] as const)
        await query(method, [], () => engine[method](task.sessionId))
      for (const fn of selected) {
        check()
        if (typeof fn.address !== 'string' || !/^0x[\da-f]{1,16}$/i.test(fn.address))
          throw Error('Invalid function address in snapshot source')
        const address = fn.address
        for (const method of [
          'getDisassembly',
          'getBasicBlocks',
          'getControlFlowGraph',
          'getFunctionCallGraph',
          'getXrefsTo',
          'getXrefsFrom'
        ] as const)
          await query(method, [address], () => engine[method](task.sessionId, address))
        if (options.decompile)
          await query('decompileFunction', [address], () =>
            engine.decompileFunction(task.sessionId, address)
          )
        if (options.ir) {
          const languages: Record<string, IRLanguage[]> = {
            rizin: ['rizin-il'],
            radare2: ['esil'],
            ghidra: ['pcode', 'high-pcode'],
            angr: ['vex', 'ail']
          }
          if (!engine.getIRPage)
            this.warn(task, 'Paged IR is unavailable for this engine; IR coverage is partial')
          else
            for (const language of languages[this.manager.getSession(task.sessionId).engineId] ??
              []) {
              let cursor: string | undefined
              const seen = new Set<string>()
              for (let pageNumber = 0; pageNumber < 25; pageNumber++) {
                const args = [address, language, cursor ?? null, 200]
                const page = (await query('getIRPage', args, () =>
                  engine.getIRPage!(task.sessionId, address, language, cursor, 200)
                )) as { nextCursor?: string; status?: string; warnings?: string[] } | undefined
                if (!page) break
                if (page.status === 'partial' || page.status === 'unsupported')
                  this.warn(task, `${language}: ${page.status} IR result`)
                for (const warning of page.warnings ?? [])
                  this.warn(task, `${language}: ${warning}`)
                if (!page.nextCursor) break
                if (
                  typeof page.nextCursor !== 'string' ||
                  page.nextCursor.length > 4096 ||
                  seen.has(page.nextCursor)
                ) {
                  this.warn(
                    task,
                    `${language}: invalid or repeated IR cursor; stopped partial paging`
                  )
                  break
                }
                seen.add(page.nextCursor)
                cursor = page.nextCursor
                if (pageNumber === 24)
                  this.warn(task, `${language}: 25-page limit reached; IR coverage is partial`)
              }
            }
        }
        task.functionsCompleted++
        this.emit(task)
      }
      task.state = task.warnings.length || task.queriesFailed ? 'partial' : 'completed'
    } catch (error) {
      this.warn(task, error instanceof Error ? error.message : String(error))
      task.state = task.cancelRequested
        ? 'cancelled'
        : error instanceof SnapshotStop
          ? 'partial'
          : 'failed'
    } finally {
      const handle = this.projects.get(task.owner)
      if (handle && handle.document.id === origin) {
        const entries = handle.document.runs.flatMap((run) => run.cache)
        const retained = new Set(
          handle.document.runs.flatMap((run) =>
            run.cache.map((entry) => JSON.stringify([run.id, entry.method, entry.args]))
          )
        )
        if (prior.some((id) => !retained.has(id)))
          this.warn(
            task,
            'Existing cache rows were evicted by the project retention limit; coverage is partial'
          )
        const newEntries = entries.filter((entry) => !priorIds.has(entry.id))
        const retainedQueries = expected.filter((query) =>
          newEntries.some(
            (entry) => entry.method === query.method && JSON.stringify(entry.args) === query.args
          )
        )
        task.queriesRetained = retainedQueries.length
        task.bytesSaved = retainedQueries.reduce((total, query) => total + query.bytes, 0)
        if (retainedQueries.length !== expected.length)
          this.warn(
            task,
            'Some query results were not retained by the project cache; coverage is partial'
          )
        if (task.state === 'completed' && task.warnings.length) task.state = 'partial'
      }
      task.finishedAt = new Date().toISOString()
      delete task.current
      if (ProjectSnapshot.active === task.id) ProjectSnapshot.active = undefined
      this.emit(task)
    }
  }
}
