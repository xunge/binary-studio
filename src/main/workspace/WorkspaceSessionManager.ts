import { binaryIdentities } from '../analysis/BinaryIdentity.ts'
import type { EngineManager } from '../engines/core/EngineManager.ts'
import { builtinEngines, type EngineId } from '../../shared/engines.ts'
import type {
  AnalysisMode,
  WorkspaceBinding,
  WorkspaceContext,
  WorkspaceOpenResult
} from '../../shared/workspace-session.ts'

interface SessionHooks {
  validate(owner: number, binding: WorkspaceBinding): void
  stage(owner: number, context: WorkspaceContext): Promise<void>
  acquired?(owner: number, context: WorkspaceContext): void
  released?(owner: number, context: WorkspaceContext): void
}

interface WorkspaceSession {
  key: string
  owner: number
  binding: WorkspaceBinding
  path: string
  engineId: EngineId
  mode: AnalysisMode
  configuration: string
  lease: string
  opening: Promise<WorkspaceOpenResult>
  sessionId?: string
  result?: WorkspaceOpenResult
  reserved: boolean
  lastUsed: number
  queries: number
  evicting: boolean
  reanalyzing?: Promise<WorkspaceOpenResult>
  closing?: Promise<void>
  release?: Promise<void>
}

const PARALLEL_STARTS = 2
const MAX_QUEUED_STARTS = 32
const MAX_LIVE_SESSIONS = 8
const MAX_SESSION_QUERIES = 16
const resourceLimit = /(?:Global (?:worker|memory)|Resident Ghidra memory\/session) budget reached/

export class WorkspaceSessionManager {
  private readonly sessions = new Map<string, WorkspaceSession>()
  private readonly active = new Map<number, { projectId: string; binaryId: string }>()
  private readonly waiting = new Map<WorkspaceSession, (acquired: boolean) => void>()
  private readonly engines: EngineManager
  private readonly hooks: SessionHooks
  private starting = 0
  private order = 0

  constructor(engines: EngineManager, hooks: SessionHooks) {
    this.engines = engines
    this.hooks = hooks
  }

  async open(
    owner: number,
    binding: WorkspaceBinding,
    path: string,
    engineId: EngineId,
    mode?: AnalysisMode
  ): Promise<WorkspaceOpenResult> {
    this.hooks.validate(owner, binding)
    const engine = builtinEngines.find((item) => item.id === engineId)
    const analysisMode = mode ?? engine?.defaultAnalysisMode
    if (!engine || !analysisMode || !engine.analysisModes.some((item) => item === analysisMode))
      throw Error('Unsupported workspace analysis mode')

    const key = this.key(owner, binding.projectId, binding.binaryId, engineId)
    const configuration = JSON.stringify(this.engines.getSettings().engines[engineId])
    const existing = this.sessions.get(key)
    if (existing?.closing || existing?.evicting)
      throw Error('Workspace session is being released. Wait and try again.')
    if (
      existing &&
      this.sameBinding(existing.binding, binding) &&
      existing.path === path &&
      existing.mode === analysisMode &&
      existing.configuration === configuration &&
      (!existing.result || this.runtimeIsUsable(existing.result.context.sessionId))
    ) {
      await (existing.reanalyzing ?? existing.opening)
      this.assertCurrent(existing)
      const verified = await this.engines.verifySession(existing.result!.context.sessionId).then(
        () => true,
        () => false
      )
      this.assertCurrent(existing)
      if (verified) {
        this.refresh(existing)
        existing.lastUsed = ++this.order
        return structuredClone(existing.result!)
      }
    }

    const previous = existing && this.closeEntry(existing)
    const generation = ++this.order
    const entry: WorkspaceSession = {
      key,
      owner,
      binding: { ...binding },
      path,
      engineId,
      mode: analysisMode,
      configuration,
      lease: `workspace:${binding.projectId}:${binding.binaryId}:${engineId}:${generation}`,
      opening: Promise.resolve().then(async () => {
        try {
          await previous
          const result = await this.start(entry)
          this.assertCurrent(entry)
          entry.result = result
          this.hooks.acquired?.(entry.owner, { ...result.context })
          return result
        } catch (error) {
          try {
            await this.release(entry)
          } finally {
            if (!entry.closing && this.sessions.get(key) === entry) this.sessions.delete(key)
          }
          throw entry.closing ? Error('Workspace session was closed', { cause: error }) : error
        }
      }),
      reserved: false,
      lastUsed: generation,
      queries: 0,
      evicting: false
    }
    this.sessions.set(key, entry)
    const result = await entry.opening
    this.assertCurrent(entry)
    return structuredClone(result)
  }

  activate(owner: number, projectId: string, binaryId: string | null): void {
    if (binaryId === null) {
      if (this.active.get(owner)?.projectId === projectId) this.active.delete(owner)
      return
    }
    this.active.set(owner, { projectId, binaryId })
    for (const entry of this.sessions.values()) {
      if (this.matches(entry, owner, projectId, binaryId)) entry.lastUsed = ++this.order
    }
  }

  context(
    owner: number,
    projectId: string,
    binaryId: string,
    engineId: EngineId
  ): WorkspaceContext | undefined {
    const entry = this.sessions.get(this.key(owner, projectId, binaryId, engineId))
    return entry && this.currentContext(entry)
  }

  list(owner: number, projectId: string): WorkspaceContext[] {
    return [...this.sessions.values()]
      .filter((entry) => this.matches(entry, owner, projectId))
      .flatMap((entry) => this.currentContext(entry) ?? [])
  }

  async withQuery<T>(
    owner: number,
    context: WorkspaceContext,
    work: (sessionId: string) => Promise<T>
  ): Promise<T> {
    const entry = this.queryEntry(owner, context)
    if (entry.queries >= MAX_SESSION_QUERIES) throw Error('Workspace query queue is full')
    entry.queries++
    entry.lastUsed = ++this.order
    try {
      await this.engines.verifySession(context.sessionId)
      this.queryEntry(owner, context)
      const result = await work(context.sessionId)
      this.queryEntry(owner, context)
      await this.engines.verifySession(context.sessionId)
      this.queryEntry(owner, context)
      return result
    } finally {
      entry.queries--
    }
  }

  async reanalyze(
    owner: number,
    context: WorkspaceContext,
    mode: AnalysisMode
  ): Promise<WorkspaceOpenResult> {
    const entry = this.queryEntry(owner, context)
    const engine = builtinEngines.find((item) => item.id === entry.engineId)!
    if (!engine.analysisModes.some((item) => item === mode))
      throw Error('Unsupported workspace analysis mode')
    this.assertConfigured(entry)
    if (entry.queries || this.engines.leaseCount(context.sessionId) > 1)
      throw Error('Workspace session is in use. Finish queries or close Compare first.')
    entry.reanalyzing = Promise.resolve().then(async () => {
      if (!(await this.acquireStart(entry))) throw Error('Workspace session was closed')
      try {
        this.assertCurrent(entry)
        this.assertConfigured(entry)
        if (this.engines.leaseCount(context.sessionId) > 1)
          throw Error('Workspace session is retained by Compare')
        await this.engines.analyzeBinary(context.sessionId, mode)
        this.assertCurrent(entry)
        entry.mode = mode
        this.refresh(entry)
        entry.lastUsed = ++this.order
        return structuredClone(entry.result!)
      } catch (error) {
        throw entry.closing ? Error('Workspace session was closed', { cause: error }) : error
      } finally {
        this.finishStart()
      }
    })
    try {
      return await entry.reanalyzing
    } finally {
      entry.reanalyzing = undefined
    }
  }

  async closeBinary(owner: number, projectId: string, binaryId: string): Promise<void> {
    const active = this.active.get(owner)
    if (active?.projectId === projectId && active.binaryId === binaryId) this.active.delete(owner)
    await this.closeMatching((entry) => this.matches(entry, owner, projectId, binaryId))
  }

  async closeSession(owner: number, context: WorkspaceContext): Promise<void> {
    const entry = this.sessions.get(
      this.key(owner, context.projectId, context.binaryId, context.engineId)
    )
    if (!entry || !entry.result || !this.sameContext(owner, entry.result.context, context))
      throw Error('Invalid or stale workspace context')
    this.hooks.validate(owner, entry.binding)
    await this.closeEntry(entry)
  }

  async closeProject(owner: number, projectId: string): Promise<void> {
    if (this.active.get(owner)?.projectId === projectId) this.active.delete(owner)
    await this.closeMatching((entry) => this.matches(entry, owner, projectId))
  }

  async closeOwner(owner: number): Promise<void> {
    this.active.delete(owner)
    await this.closeMatching((entry) => entry.owner === owner, true)
  }

  private key(owner: number, projectId: string, binaryId: string, engineId: EngineId): string {
    return JSON.stringify([owner, projectId, binaryId, engineId])
  }

  private sameBinding(left: WorkspaceBinding, right: WorkspaceBinding): boolean {
    return (
      left.projectId === right.projectId &&
      left.projectEpoch === right.projectEpoch &&
      left.binaryId === right.binaryId &&
      left.binarySha256 === right.binarySha256
    )
  }

  private matches(
    entry: WorkspaceSession,
    owner: number,
    projectId: string,
    binaryId?: string
  ): boolean {
    return (
      entry.owner === owner &&
      entry.binding.projectId === projectId &&
      (binaryId === undefined || entry.binding.binaryId === binaryId)
    )
  }

  private assertCurrent(entry: WorkspaceSession): void {
    if (entry.closing || this.sessions.get(entry.key) !== entry)
      throw Error('Workspace session was closed or superseded')
    this.hooks.validate(entry.owner, entry.binding)
  }

  private assertConfigured(entry: WorkspaceSession): void {
    if (JSON.stringify(this.engines.getSettings().engines[entry.engineId]) !== entry.configuration)
      throw Error('Engine configuration changed. Resume Live to apply the new settings.')
  }

  private runtimeIsUsable(sessionId: string): boolean {
    try {
      return this.engines.getSession(sessionId).state !== 'failed'
    } catch {
      return false
    }
  }

  private refresh(entry: WorkspaceSession): void {
    const result = entry.result!
    const runtime = this.engines.getSession(result.context.sessionId)
    if (runtime.state !== 'ready') throw Error('Workspace analysis is not ready')
    if (runtime.analysisRevision !== result.context.analysisRevision) {
      entry.result = {
        ...result,
        context: {
          ...result.context,
          analysisRevision: runtime.analysisRevision,
          requestGeneration: ++this.order
        }
      }
    }
  }

  private currentContext(entry: WorkspaceSession): WorkspaceContext | undefined {
    if (!entry.result || entry.closing) return undefined
    try {
      this.assertCurrent(entry)
      if (!entry.reanalyzing) this.refresh(entry)
      return { ...entry.result.context }
    } catch {
      return undefined
    }
  }

  private queryEntry(owner: number, context: WorkspaceContext): WorkspaceSession {
    const entry = this.sessions.get(
      this.key(owner, context.projectId, context.binaryId, context.engineId)
    )
    const current = entry && this.currentContext(entry)
    if (
      !entry ||
      !current ||
      entry.evicting ||
      entry.reanalyzing ||
      !this.sameContext(owner, current, context)
    )
      throw Error('Invalid or stale workspace context')
    return entry
  }

  private sameContext(
    owner: number,
    current: WorkspaceContext,
    context: WorkspaceContext
  ): boolean {
    return (
      owner === context.owner &&
      this.sameBinding(context, current) &&
      context.sessionId === current.sessionId &&
      context.analysisRevision === current.analysisRevision &&
      context.analysisConfigHash === current.analysisConfigHash &&
      context.backend === current.backend &&
      context.requestGeneration === current.requestGeneration
    )
  }

  private async acquireStart(entry: WorkspaceSession): Promise<boolean> {
    this.assertCurrent(entry)
    if (this.starting < PARALLEL_STARTS) {
      this.starting++
      return true
    }
    if (this.waiting.size >= MAX_QUEUED_STARTS) throw Error('Workspace analysis queue is full')
    return new Promise((resume) => this.waiting.set(entry, resume))
  }

  private finishStart(): void {
    const next = this.waiting.entries().next().value
    if (!next) {
      this.starting--
      return
    }
    const [entry, resume] = next
    this.waiting.delete(entry)
    resume(true)
  }

  private async start(entry: WorkspaceSession): Promise<WorkspaceOpenResult> {
    if (!(await this.acquireStart(entry))) throw Error('Workspace session was closed')
    try {
      this.assertCurrent(entry)
      const identity = await binaryIdentities.capture(entry.path)
      if (identity.binarySha256 !== entry.binding.binarySha256)
        throw Error('Workspace binary no longer matches its recorded SHA256')
      while (
        [...this.sessions.values()].filter((item) => item.reserved).length >= MAX_LIVE_SESSIONS
      ) {
        if (!(await this.evictInactive(entry))) throw this.resourceError()
      }
      this.assertCurrent(entry)
      entry.reserved = true
      for (;;) {
        try {
          return await this.openEngine(entry)
        } catch (error) {
          if (!(error instanceof Error && resourceLimit.test(error.message))) throw error
          await this.release(entry)
          this.assertCurrent(entry)
          entry.sessionId = undefined
          entry.release = undefined
          if (!(await this.evictInactive(entry))) throw this.resourceError(error)
        }
      }
    } finally {
      this.finishStart()
    }
  }

  private async openEngine(entry: WorkspaceSession): Promise<WorkspaceOpenResult> {
    this.assertCurrent(entry)
    const { sessionId, info } = await this.engines.openBinary(
      entry.path,
      entry.engineId,
      String(entry.owner),
      entry.lease,
      entry.mode,
      () => !!entry.closing
    )
    entry.sessionId = sessionId
    this.assertCurrent(entry)
    if ([...this.sessions.values()].some((item) => item !== entry && item.sessionId === sessionId))
      throw Error('Native session already belongs to another workspace binary')
    if (this.engines.getIdentity(sessionId).binarySha256 !== entry.binding.binarySha256)
      throw Error('Workspace binary changed during engine startup')
    if (JSON.stringify(this.engines.getConfiguration(sessionId)) !== entry.configuration)
      throw Error('Engine configuration changed during workspace startup. Try again.')
    await this.engines.ensureAnalyzed(sessionId, entry.mode)
    this.assertCurrent(entry)
    const data = await this.engines.getProvenance(sessionId)
    this.assertCurrent(entry)
    const backend = data.backendType ?? (entry.engineId === 'ghidra' ? undefined : entry.engineId)
    if (!backend) throw Error('Workspace engine did not report its actual backend')
    const context: WorkspaceContext = {
      ...entry.binding,
      owner: entry.owner,
      sessionId,
      engineId: entry.engineId,
      analysisConfigHash: data.analysisConfigHash,
      analysisRevision: data.analysisRevision,
      backend,
      requestGeneration: ++this.order
    }
    entry.lastUsed = context.requestGeneration
    return { context, info }
  }

  private resourceError(cause?: Error): Error {
    return Error(
      'Workspace resource limit reached. Close a session, wait, or browse a saved snapshot.',
      { cause }
    )
  }

  private canEvict(entry: WorkspaceSession): boolean {
    const active = this.active.get(entry.owner)
    return (
      !!entry.result &&
      !entry.closing &&
      !entry.reanalyzing &&
      !entry.queries &&
      !(
        active?.projectId === entry.binding.projectId && active.binaryId === entry.binding.binaryId
      ) &&
      this.engines.leaseCount(entry.result.context.sessionId) === 1
    )
  }

  private async evictInactive(requester: WorkspaceSession): Promise<boolean> {
    this.assertCurrent(requester)
    const candidates = [...this.sessions.values()]
      .filter((entry) => entry.owner === requester.owner && !entry.evicting && this.canEvict(entry))
      .sort((left, right) => left.lastUsed - right.lastUsed)
    let stageError: Error | undefined
    for (const entry of candidates) {
      if (entry.evicting || !this.canEvict(entry)) continue
      entry.evicting = true
      try {
        try {
          await this.hooks.stage(entry.owner, { ...entry.result!.context })
        } catch (error) {
          stageError = error instanceof Error ? error : Error(String(error))
          continue
        }
        this.assertCurrent(requester)
        if (!this.canEvict(entry)) continue
        // releaseBinary removes the lease synchronously, before another query can acquire it.
        entry.closing = this.release(entry).finally(() => this.forget(entry))
        await entry.closing
        return true
      } finally {
        entry.evicting = false
      }
    }
    if (stageError) throw this.resourceError(stageError)
    return false
  }

  private release(entry: WorkspaceSession): Promise<void> {
    if (!entry.sessionId) return Promise.resolve()
    if (!entry.release) {
      const released = this.engines.releaseBinary(entry.sessionId, entry.lease)
      entry.release = released.finally(() => {
        if (entry.result) this.hooks.released?.(entry.owner, { ...entry.result.context })
      })
    }
    return entry.release
  }

  private forget(entry: WorkspaceSession): void {
    if (this.sessions.get(entry.key) === entry) this.sessions.delete(entry.key)
  }

  private closeEntry(entry: WorkspaceSession): Promise<void> {
    if (entry.closing) return entry.closing
    entry.closing = Promise.resolve().then(async () => {
      const resume = this.waiting.get(entry)
      if (resume) {
        this.waiting.delete(entry)
        resume(false)
      }
      let stageFailure: { error: unknown } | undefined
      try {
        if (entry.result) await this.hooks.stage(entry.owner, { ...entry.result.context })
      } catch (error) {
        stageFailure = { error }
      }
      const outcomes = await Promise.allSettled([
        this.engines.cancelPending(String(entry.owner), entry.lease),
        this.release(entry)
      ])
      await Promise.allSettled([entry.opening, entry.reanalyzing])
      this.forget(entry)
      const failed = outcomes.find((item) => item.status === 'rejected')
      if (failed) throw failed.reason
      if (stageFailure) throw stageFailure.error
    })
    return entry.closing
  }

  private async closeMatching(
    match: (entry: WorkspaceSession) => boolean,
    force = false
  ): Promise<void> {
    const results = await Promise.allSettled(
      [...this.sessions.values()].filter(match).map((entry) => this.closeEntry(entry))
    )
    const failure = results.find((item) => item.status === 'rejected')
    if (failure && !force) throw failure.reason
  }
}
