export type EngineId = 'rizin' | 'radare2' | 'ghidra'
export type EngineCapability = 'disassembly' | 'linearDisassembly' | 'cfg' | 'decompiler' | 'ir'
export interface EngineConfiguration {
  enabled: boolean
  executablePath: string
  timeoutMs: number
  installDirectory?: string
  javaHome?: string
  pythonPath?: string
  startupTimeoutMs?: number
  analysisTimeoutMs?: number
  queryTimeoutMs?: number
  decompileTimeoutMs?: number
  maxConcurrentTasks?: number
  analysisOptions?: Record<string, string | number | boolean>
}
export interface EngineSettings {
  configVersion?: number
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
  status?:
    | 'Available'
    | 'Not Installed'
    | 'Disabled'
    | 'Misconfigured'
    | 'Timeout'
    | 'Unsupported'
    | 'Failed'
  javaVersion?: string
  javaPath?: string
  languageIds?: string[]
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
  language: 'esil' | 'rizin-il' | 'pcode'
  high?: PcodeOperation[]
  highError?: string
  pcode?: PcodeOperation[]
  instructions: { address: string; text: string }[]
}
export function isEngineId(value: unknown): value is EngineId {
  return value === 'rizin' || value === 'radare2' || value === 'ghidra'
}
export function defaultEngineSettings(): EngineSettings {
  return {
    configVersion: 2,
    defaultEngine: 'rizin',
    engines: {
      rizin: { enabled: true, executablePath: '', timeoutMs: 300000 },
      radare2: { enabled: true, executablePath: '', timeoutMs: 300000 },
      ghidra: {
        enabled: true,
        executablePath: '',
        timeoutMs: 300000,
        startupTimeoutMs: 60000,
        analysisTimeoutMs: 300000,
        queryTimeoutMs: 60000,
        decompileTimeoutMs: 60000,
        maxConcurrentTasks: 1,
        installDirectory: '',
        javaHome: '',
        pythonPath: ''
      }
    }
  }
}
export function validateEngineSettings(value: unknown): EngineSettings {
  if (!value || typeof value !== 'object') throw new Error('Invalid engine settings')
  const root = value as Record<string, unknown>
  if (!isEngineId(root.defaultEngine) || !root.engines || typeof root.engines !== 'object')
    throw new Error('Invalid engines')
  if (root.configVersion !== undefined && root.configVersion !== 1 && root.configVersion !== 2)
    throw new Error('Unsupported engine configuration version')
  const settings = defaultEngineSettings()
  settings.defaultEngine = root.defaultEngine
  for (const id of ['rizin', 'radare2', 'ghidra'] as const) {
    const raw = (root.engines as Record<string, unknown>)[id]
    if (
      id === 'ghidra' &&
      raw === undefined &&
      (root.configVersion === undefined || root.configVersion === 1)
    )
      continue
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
    const extra: Partial<EngineConfiguration> = {}
    for (const key of ['installDirectory', 'javaHome', 'pythonPath'] as const) {
      if (
        config[key] !== undefined &&
        (typeof config[key] !== 'string' ||
          config[key].length > 4096 ||
          /[\0\r\n]/.test(config[key]))
      )
        throw new Error('Invalid engine path')
      if (typeof config[key] === 'string') extra[key] = config[key]
    }
    for (const key of [
      'startupTimeoutMs',
      'analysisTimeoutMs',
      'queryTimeoutMs',
      'decompileTimeoutMs',
      'maxConcurrentTasks'
    ] as const) {
      const number = config[key]
      if (
        number !== undefined &&
        (typeof number !== 'number' ||
          !Number.isSafeInteger(number) ||
          number < (key === 'maxConcurrentTasks' ? 1 : 1000) ||
          number > (key === 'maxConcurrentTasks' ? 4 : 1800000))
      )
        throw new Error('Invalid engine timeout/concurrency')
      if (typeof number === 'number') extra[key] = number
    }
    if (config.analysisOptions !== undefined) {
      if (
        !config.analysisOptions ||
        typeof config.analysisOptions !== 'object' ||
        Array.isArray(config.analysisOptions) ||
        Object.entries(config.analysisOptions).some(
          ([key, item]) =>
            key.length > 128 || !['string', 'number', 'boolean'].includes(typeof item)
        )
      )
        throw new Error('Invalid analysis options')
      extra.analysisOptions = config.analysisOptions as Record<string, string | number | boolean>
    }
    settings.engines[id] = {
      ...settings.engines[id],
      ...extra,
      enabled: config.enabled,
      executablePath: config.executablePath,
      timeoutMs: config.timeoutMs
    }
  }
  if (!settings.engines[settings.defaultEngine].enabled)
    throw new Error('Default engine must be enabled')
  return settings
}

export interface PcodeVarnode {
  addressSpace: string
  offset: string
  size: number
  kind: string
}
export interface PcodeOperation {
  opcode: string
  sequence: number
  address: string
  addressSpace: string
  basicBlock?: string
  inputs: PcodeVarnode[]
  output?: PcodeVarnode
}
export interface AnalysisProvenance {
  fileSize?: string
  binaryFormat?: string
  architecture?: string
  architectureSlice?: string
  addressSpace?: string
  binaryType?: 'elf-executable' | 'elf-shared' | 'elf-relocatable' | 'pe' | 'mach-o' | 'unknown'
  analysisMode?: 'fast' | 'full'
  queryType?: string
  operationElapsedMs?: number | null
  decompilerVersionKnown?: boolean

  binarySha256: string
  engineId: EngineId
  engineVersion: string
  decompilerId?: string
  decompilerVersion?: string
  sessionId: string
  analysisRevision: number
  analysisConfigHash: string
  elapsedMs: number
  cacheHit: boolean
  completeness: 'complete' | 'partial'
  warnings: string[]
  timings: Record<string, number>
}
