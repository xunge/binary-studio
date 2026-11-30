export type EngineId = 'rizin' | 'radare2'
export type EngineCapability = 'disassembly' | 'linearDisassembly' | 'cfg' | 'decompiler' | 'ir'
export interface EngineConfiguration {
  enabled: boolean
  executablePath: string
  timeoutMs: number
}
export interface EngineSettings {
  defaultEngine: EngineId
  engines: Record<EngineId, EngineConfiguration>
}
export interface EngineInfo {
  id: EngineId
  name: string
  version: string
  executablePath: string
  available: boolean
  enabled: boolean
  architectures: string[]
  formats: string[]
  capabilities: Record<EngineCapability, boolean>
  decompiler: string | null
  diagnostic: string
  projectUrl: string
}
export interface AnalysisSession {
  sessionId: string
  engineId: EngineId
  engineVersion: string
  analysisRevision: number
  path: string
  state: 'ready' | 'analyzing' | 'failed'
}
export interface IRResult {
  language: 'esil' | 'rizin-il'
  instructions: { address: string; text: string }[]
}
export function isEngineId(value: unknown): value is EngineId {
  return value === 'rizin' || value === 'radare2'
}
export function defaultEngineSettings(): EngineSettings {
  return {
    defaultEngine: 'rizin',
    engines: {
      rizin: { enabled: true, executablePath: '', timeoutMs: 300000 },
      radare2: { enabled: true, executablePath: '', timeoutMs: 300000 }
    }
  }
}
export function validateEngineSettings(value: unknown): EngineSettings {
  if (!value || typeof value !== 'object') throw new Error('Invalid engine settings')
  const root = value as Record<string, unknown>
  if (!isEngineId(root.defaultEngine) || !root.engines || typeof root.engines !== 'object')
    throw new Error('Invalid engines')
  const settings = defaultEngineSettings()
  settings.defaultEngine = root.defaultEngine
  for (const id of ['rizin', 'radare2'] as const) {
    const raw = (root.engines as Record<string, unknown>)[id]
    if (!raw || typeof raw !== 'object') throw new Error('Missing engine configuration')
    const config = raw as Record<string, unknown>
    if (
      typeof config.enabled !== 'boolean' ||
      typeof config.executablePath !== 'string' ||
      config.executablePath.length > 4096 ||
      /[\0\r\n]/.test(config.executablePath) ||
      typeof config.timeoutMs !== 'number' ||
      !Number.isSafeInteger(config.timeoutMs) ||
      config.timeoutMs < 1000 ||
      config.timeoutMs > 1800000
    )
      throw new Error('Invalid engine configuration')
    settings.engines[id] = {
      enabled: config.enabled,
      executablePath: config.executablePath,
      timeoutMs: config.timeoutMs
    }
  }
  if (!settings.engines[settings.defaultEngine].enabled)
    throw new Error('Default engine must be enabled')
  return settings
}
