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
      if ('configure' in engine && typeof engine.configure === 'function')
        engine.configure(config.executablePath, config.timeoutMs)
    }
    return this.getSettings()
  }
  getSettings(): EngineSettings {
    return structuredClone(this.settings)
  }
  async detect(): Promise<EngineInfo[]> {
    return Promise.all(
      this.registry.list().map(async (engine) => ({
        ...(await engine.detect()),
        enabled: this.settings.engines[engine.engineId].enabled
      }))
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
    const result = await engine.openBinary(path)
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
    try {
      await this.backend(id).analyzeBinary(id, mode)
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
  async closeBinary(id: string): Promise<void> {
    if (!this.sessions.has(id)) return
    const engine = this.backend(id)
    this.sessions.delete(id)
    await engine.closeBinary(id)
  }
  async closeAll(): Promise<void> {
    this.sessions.clear()
    await Promise.all(this.registry.list().map((engine) => engine.closeAll()))
  }
}
