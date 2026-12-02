import { binaryIdentities, type BinaryIdentity } from '../../analysis/BinaryIdentity.ts'
import { createHash } from 'node:crypto'
import type { AnalysisProvenance } from '../../../shared/engines.ts'
import {
  defaultEngineSettings,
  builtinEngines,
  validateEngineSettings,
  type EngineSettings,
  type EngineInfo,
  type AnalysisSession
} from '../../../shared/engines.ts'
import type { BinaryAnalysisEngine } from './BinaryAnalysisEngine.ts'
import { EngineRegistry } from './EngineRegistry.ts'
import type { BinaryInfo } from '../../../shared/types/index.ts'
interface PendingOpen {
  scope: string
  leases: Set<string>
  engine: BinaryAnalysisEngine
  sessionId?: string
  promise: Promise<{ sessionId: string; info: BinaryInfo }>
}
export class EngineManager {
  readonly registry = new EngineRegistry()
  private epoch = 0
  private settings = defaultEngineSettings()
  private readonly sessions = new Map<string, AnalysisSession>()
  private readonly timings = new Map<string, Record<string, number>>()
  private readonly configHashes = new Map<string, string>()
  private readonly configurations = new Map<string, EngineSettings['engines']['rizin']>()
  private readonly identities = new Map<string, BinaryIdentity>()
  private readonly leases = new Map<string, Set<string>>()
  private readonly keys = new Map<string, string>()
  private readonly pending = new Map<string, PendingOpen>()
  private readonly modes = new Map<string, 'fast' | 'full'>()
  private readonly infos = new Map<string, BinaryInfo>()
  private readonly analysisRequests = new Map<string, Promise<void>>()
  private readonly ensured = new Map<string, Promise<boolean>>()
  private logger?: (sessionId: string, message: string) => void
  register(engine: BinaryAnalysisEngine): void {
    this.registry.register(engine)
    if (this.logger) engine.setLogger(this.logger)
  }
  configure(value: unknown): EngineSettings {
    const settings = validateEngineSettings(value)
    this.settings = settings
    for (const engine of this.registry.list()) {
      const config = settings.engines[engine.engineId]
      engine.configure(config)
    }
    return this.getSettings()
  }
  getSettings(): EngineSettings {
    return structuredClone(this.settings)
  }
  async detect(): Promise<EngineInfo[]> {
    return Promise.all(
      this.registry.list().map(async (engine) => {
        const enabled = this.settings.engines[engine.engineId].enabled
        try {
          const info = await engine.detect()
          return {
            ...info,
            enabled,
            status: !enabled
              ? ('Disabled' as const)
              : (info.status ??
                (info.available ? ('Available' as const) : ('Not Installed' as const)))
          }
        } catch (cause) {
          return {
            id: engine.engineId,
            name: engine.engineId,
            version: 'unknown',
            executablePath: '',
            available: false,
            enabled,
            architectures: [],
            formats: [],
            capabilities: {
              disassembly: false,
              linearDisassembly: false,
              cfg: false,
              decompiler: false,
              ir: false
            },
            decompiler: null,
            diagnostic: String(cause),
            projectUrl: builtinEngines.find((item) => item.id === engine.engineId)!.projectUrl,
            status: 'Failed' as const
          }
        }
      })
    )
  }

  setLogger(callback: (sessionId: string, message: string) => void): void {
    this.logger = callback
    for (const engine of this.registry.list()) engine.setLogger(callback)
  }
  backend(sessionId?: string): BinaryAnalysisEngine {
    if (!sessionId) return this.registry.get(this.settings.defaultEngine)
    const session = this.sessions.get(sessionId)
    if (!session) throw new Error('Invalid analysis session')
    return this.registry.get(session.engineId)
  }
  async openBinary(
    path: string,
    engineId = this.settings.defaultEngine,
    scope = 'default',
    lease = 'workbench',
    mode: 'fast' | 'full' = builtinEngines.find((engine) => engine.id === engineId)!
      .defaultAnalysisMode,
    isCancelled: () => boolean = () => false
  ): Promise<{ sessionId: string; info: BinaryInfo }> {
    if (!this.settings.engines[engineId].enabled) throw new Error('Selected engine is disabled')
    const openingEpoch = this.epoch
    const identity = await binaryIdentities.capture(path)
    if (openingEpoch !== this.epoch || isCancelled())
      throw new Error('Engine manager closed or cancelled during file import')
    const configuration = structuredClone(this.settings.engines[engineId])
    const configHash = createHash('sha256').update(JSON.stringify(configuration)).digest('hex')
    const key = `${scope}:${identity.path}:${identity.binarySha256}:${identity.fingerprint}:${engineId}:${configHash}:${mode}`
    let existing = this.keys.get(key)
    if (existing && this.modes.get(existing) && this.modes.get(existing) !== mode)
      existing = undefined
    if (existing && this.getSession(existing).state === 'failed') {
      await this.closeBinary(existing)
      this.keys.delete(key)
      existing = undefined
    }
    if (existing && this.sessions.has(existing)) {
      await this.verifySession(existing)
      if (openingEpoch !== this.epoch || isCancelled()) throw new Error('File import cancelled')
      this.leases.get(existing)!.add(lease)
      return { sessionId: existing, info: this.infos.get(existing)! }
    }
    let pending = this.pending.get(key)
    if (!pending) {
      const engine = this.registry.get(engineId)
      const entry: PendingOpen = {
        scope,
        leases: new Set(),
        engine,
        promise: Promise.resolve().then(async () => {
          const started = performance.now()
          const result = await engine.openBinary(identity.path, (id) => {
            entry.sessionId = id
            if (!entry.leases.size || openingEpoch !== this.epoch)
              void engine.closeBinary(id).catch(() => {})
          })
          try {
            await binaryIdentities.verify(identity)
            if (openingEpoch !== this.epoch || !entry.leases.size)
              throw new Error('File import cancelled')
          } catch (cause) {
            await engine.closeBinary(result.sessionId)
            throw cause
          }
          this.configHashes.set(result.sessionId, configHash)
          this.configurations.set(result.sessionId, configuration)
          this.timings.set(result.sessionId, { import: performance.now() - started })
          this.identities.set(result.sessionId, identity)
          this.infos.set(result.sessionId, result.info)
          this.leases.set(result.sessionId, new Set(entry.leases))
          this.sessions.set(result.sessionId, {
            sessionId: result.sessionId,
            engineId,
            engineVersion: result.info.engineVersion,
            analysisRevision: 0,
            path: identity.path,
            state: 'ready'
          })
          this.keys.set(key, result.sessionId)
          return result
        })
      }
      pending = entry
      this.pending.set(key, entry)
      void entry.promise
        .finally(() => {
          if (this.pending.get(key) === entry) this.pending.delete(key)
        })
        .catch(() => {})
    }
    pending.leases.add(lease)
    const result = await pending.promise
    if (!pending.leases.has(lease) || isCancelled()) {
      await this.releaseBinary(result.sessionId, lease)
      throw new Error('File import cancelled')
    }
    this.leases.get(result.sessionId)!.add(lease)
    return result
  }
  async cancelPending(scope: string, lease: string): Promise<void> {
    await Promise.all(
      [...this.pending.values()]
        .filter((entry) => entry.scope === scope && entry.leases.has(lease))
        .map(async (entry) => {
          entry.leases.delete(lease)
          if (!entry.leases.size && entry.sessionId) await entry.engine.closeBinary(entry.sessionId)
        })
    )
  }
  async verifySession(id: string): Promise<void> {
    if (this.getSession(id).state === 'failed')
      throw new Error('Analysis session invalidated; reopen and analyze the file')
    const identity = this.identities.get(id)
    if (!identity) throw new Error('Invalid analysis session')
    await binaryIdentities.verify(identity)
  }
  getIdentity(id: string): BinaryIdentity {
    const identity = this.identities.get(id)
    if (!identity) throw new Error('Invalid analysis session')
    return { ...identity }
  }
  getConfiguration(id: string): EngineSettings['engines']['rizin'] {
    const configuration = this.configurations.get(id)
    if (!configuration) throw new Error('Invalid analysis session')
    return structuredClone(configuration)
  }
  leaseCount(id: string): number {
    return this.leases.get(id)?.size ?? 0
  }
  async releaseBinary(id: string, lease = 'workbench'): Promise<void> {
    const refs = this.leases.get(id)
    if (!refs) return
    refs.delete(lease)
    if (!refs.size) await this.closeBinary(id)
  }
  async ensureAnalyzed(
    id: string,
    mode: 'fast' | 'full' = builtinEngines.find(
      (engine) => engine.id === this.getSession(id).engineId
    )!.defaultAnalysisMode
  ): Promise<boolean> {
    const key = `${id}:${mode}`,
      pending = this.ensured.get(key)
    if (pending) {
      await pending
      return true
    }
    const request = (async () => {
      await this.verifySession(id)
      const current = this.analysisRequests.get(id)
      if (current) await current
      if (this.sessions.get(id)?.analysisRevision && this.modes.get(id) === mode) return true
      await this.analyzeBinary(id, mode)
      return false
    })()
    this.ensured.set(key, request)
    try {
      return await request
    } finally {
      if (this.ensured.get(key) === request) this.ensured.delete(key)
    }
  }
  async analyzeBinary(
    id: string,
    mode: 'fast' | 'full' = builtinEngines.find(
      (engine) => engine.id === this.getSession(id).engineId
    )!.defaultAnalysisMode
  ): Promise<void> {
    await this.verifySession(id)
    const session = this.sessions.get(id)
    if (!session) throw new Error('Invalid analysis session')
    session.state = 'analyzing'
    const started = performance.now()
    try {
      const work = this.backend(id).analyzeBinary(id, mode)
      this.analysisRequests.set(id, work)
      await work
      await this.verifySession(id)
      this.modes.set(id, mode ?? 'full')
      this.timings.set(id, { ...this.timings.get(id), analysis: performance.now() - started })
      session.analysisRevision++
      session.state = 'ready'
    } catch (cause) {
      session.state = 'failed'
      throw cause
    } finally {
      this.analysisRequests.delete(id)
    }
  }
  getSession(id: string): AnalysisSession {
    const session = this.sessions.get(id)
    if (!session) throw new Error('Invalid analysis session')
    if (this.registry.get(session.engineId).isSessionValid?.(id) === false) session.state = 'failed'
    return { ...session }
  }
  async getProvenance(id: string): Promise<AnalysisProvenance> {
    await this.verifySession(id)
    const session = this.getSession(id),
      identity = this.getIdentity(id),
      info = this.infos.get(id)!
    const backend = this.backend(id)
    const native = backend.getProvenance ? await backend.getProvenance(id) : undefined
    const timings = native?.timings ?? this.timings.get(id) ?? {}
    return {
      ...native,
      binarySha256: identity.binarySha256,
      fileSize: identity.size,
      binaryFormat: info.format,
      architecture: info.arch,
      architectureSlice: `${info.arch.toLowerCase().replace(/aarch64/, 'arm')}:${info.bits}:${info.endian ?? 'unknown'}`,
      addressSpace: info.addressSpace,
      binaryType: identity.formatKind,
      analysisMode: this.modes.get(id),
      engineId: session.engineId,
      engineVersion: session.engineVersion,
      decompilerId:
        native?.decompilerId ??
        (info.decompilerAvailable
          ? session.engineId === 'rizin'
            ? 'rz-ghidra'
            : session.engineId === 'radare2'
              ? 'r2ghidra'
              : 'ghidra'
          : undefined),
      decompilerVersionKnown: !!native?.decompilerVersion,
      sessionId: id,
      analysisRevision: session.analysisRevision,
      analysisConfigHash: this.configHashes.get(id) ?? '',
      elapsedMs: native?.elapsedMs ?? Object.values(timings).reduce((a, b) => a + b, 0),
      cacheHit: native?.cacheHit ?? false,
      completeness: native?.completeness ?? 'partial',
      warnings: native?.warnings ?? [
        'Only import and analysis timings available; unmeasured metrics are Unknown'
      ],
      timings,
      queryType: 'session',
      operationElapsedMs: null
    }
  }
  async closeBinary(id: string): Promise<void> {
    if (!this.sessions.has(id)) return
    const engine = this.backend(id)
    this.sessions.delete(id)
    this.timings.delete(id)
    this.configHashes.delete(id)
    this.configurations.delete(id)
    this.identities.delete(id)
    this.infos.delete(id)
    this.leases.delete(id)
    this.modes.delete(id)
    for (const [key, value] of this.keys) if (value === id) this.keys.delete(key)
    await engine.closeBinary(id)
  }
  async closeAll(): Promise<void> {
    this.epoch++
    const pending = [...this.pending.values()].map((entry) => entry.promise)
    this.pending.clear()
    this.sessions.clear()
    this.timings.clear()
    this.configHashes.clear()
    this.configurations.clear()
    this.identities.clear()
    this.infos.clear()
    this.leases.clear()
    this.keys.clear()
    this.modes.clear()
    await Promise.all(this.registry.list().map((engine) => engine.closeAll()))
    await Promise.allSettled(pending)
  }
}
