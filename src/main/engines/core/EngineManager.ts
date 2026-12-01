import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import type { AnalysisProvenance } from '../../../shared/engines.ts'
import {
  defaultEngineSettings,
  validateEngineSettings,
  type EngineSettings,
  type EngineInfo,
  type AnalysisSession
} from '../../../shared/engines.ts'
import type { BinaryAnalysisEngine } from './BinaryAnalysisEngine.ts'
import { EngineRegistry } from './EngineRegistry.ts'
import type { BinaryInfo } from '../../../shared/types/index.ts'
export class EngineManager {
  readonly registry = new EngineRegistry()
  private settings = defaultEngineSettings()
  private readonly sessions = new Map<string, AnalysisSession>()
  private readonly timings = new Map<string, Record<string, number>>()
  private readonly configHashes = new Map<string, string>()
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
            projectUrl: 'https://github.com/NationalSecurityAgency/ghidra',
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
    engineId = this.settings.defaultEngine
  ): Promise<{ sessionId: string; info: BinaryInfo }> {
    if (!this.settings.engines[engineId].enabled) throw new Error('Selected engine is disabled')
    const engine = this.registry.get(engineId)
    const started = performance.now()
    const configHash = createHash('sha256')
      .update(JSON.stringify(this.settings.engines[engineId]))
      .digest('hex')
    const result = await engine.openBinary(path)
    this.configHashes.set(result.sessionId, configHash)
    this.timings.set(result.sessionId, { import: performance.now() - started })
    this.sessions.set(result.sessionId, {
      sessionId: result.sessionId,
      engineId,
      engineVersion: result.info.engineVersion,
      analysisRevision: 0,
      path: result.info.path,
      state: 'ready'
    })
    return result
  }
  async analyzeBinary(id: string, mode?: 'fast' | 'full'): Promise<void> {
    const session = this.sessions.get(id)
    if (!session) throw new Error('Invalid analysis session')
    session.state = 'analyzing'
    const started = performance.now()
    try {
      await this.backend(id).analyzeBinary(id, mode)
      this.timings.set(id, { ...this.timings.get(id), analysis: performance.now() - started })
      session.analysisRevision++
      session.state = 'ready'
    } catch (cause) {
      session.state = 'failed'
      throw cause
    }
  }
  getSession(id: string): AnalysisSession {
    const session = this.sessions.get(id)
    if (!session) throw new Error('Invalid analysis session')
    return { ...session }
  }
  async getProvenance(id: string): Promise<AnalysisProvenance> {
    const engine = this.backend(id)
    if (engine.getProvenance) return engine.getProvenance(id)
    const session = this.getSession(id)
    const hash = createHash('sha256')
    for await (const chunk of createReadStream(session.path)) hash.update(chunk)
    const timings = this.timings.get(id) ?? {}
    return {
      binarySha256: hash.digest('hex'),
      engineId: session.engineId,
      engineVersion: session.engineVersion,
      sessionId: id,
      analysisRevision: session.analysisRevision,
      analysisConfigHash: this.configHashes.get(id) ?? '',
      elapsedMs: Object.values(timings).reduce((a, b) => a + b, 0),
      cacheHit: false,
      completeness: 'partial',
      warnings: [
        'Only import and automatic-analysis timings are currently recorded for this backend'
      ],
      timings
    }
  }
  async closeBinary(id: string): Promise<void> {
    if (!this.sessions.has(id)) return
    const engine = this.backend(id)
    this.sessions.delete(id)
    this.timings.delete(id)
    this.configHashes.delete(id)
    await engine.closeBinary(id)
  }
  async closeAll(): Promise<void> {
    this.sessions.clear()
    this.timings.clear()
    this.configHashes.clear()
    await Promise.all(this.registry.list().map((engine) => engine.closeAll()))
  }
}
