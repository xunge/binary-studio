import { isEngineId, type EngineId } from '../../../shared/engines.ts'
import type { BinaryAnalysisEngine } from './BinaryAnalysisEngine.ts'
export class EngineRegistry {
  private readonly engines = new Map<EngineId, BinaryAnalysisEngine>()
  register(engine: BinaryAnalysisEngine): void {
    if (!isEngineId(engine.engineId)) throw new Error('Unknown built-in engine')
    if (this.engines.has(engine.engineId)) throw new Error(`Duplicate engine: ${engine.engineId}`)
    this.engines.set(engine.engineId, engine)
  }
  get(id: EngineId): BinaryAnalysisEngine {
    const engine = this.engines.get(id)
    if (!engine) throw new Error(`Unregistered engine: ${id}`)
    return engine
  }
  list(): BinaryAnalysisEngine[] {
    return [...this.engines.values()]
  }
}
