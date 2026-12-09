export const builtinEngines = [
  {
    id: 'rizin',
    name: 'Rizin',
    projectUrl: 'https://github.com/rizinorg/rizin',
    analysisModes: ['fast', 'full'],
    defaultAnalysisMode: 'full'
  },
  {
    id: 'radare2',
    name: 'radare2',
    projectUrl: 'https://github.com/radareorg/radare2',
    analysisModes: ['fast', 'full'],
    defaultAnalysisMode: 'full'
  },
  {
    id: 'ghidra',
    name: 'Ghidra',
    projectUrl: 'https://github.com/NationalSecurityAgency/ghidra',
    analysisModes: ['full'],
    defaultAnalysisMode: 'full'
  },
  {
    id: 'angr',
    name: 'angr',
    projectUrl: 'https://github.com/angr/angr',
    analysisModes: ['fast'],
    defaultAnalysisMode: 'fast'
  }
] as const
export type EngineId = (typeof builtinEngines)[number]['id']
export const engineIds: readonly EngineId[] = builtinEngines.map((engine) => engine.id)
export const angrCFGOptions = [
  'normalize',
  'data_references',
  'resolve_indirect_jumps',
  'force_complete_scan',
  'function_prologues',
  'start_at_entry'
] as const
export type AngrCFGOption = (typeof angrCFGOptions)[number]
export interface AngrDecompilerOptions {
  optimizationPreset?: 'default' | 'fast'
  maxFunctionBytes?: number
}
export type EngineCapability = 'disassembly' | 'linearDisassembly' | 'cfg' | 'decompiler' | 'ir'
export interface EngineConfiguration {
  enabled: boolean
  ghidraBackend?: 'headless' | 'resident' | 'auto'
  jvmMemoryLimit?: number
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
  maxWorkerMemory?: number
  maxResponseBytes?: number
  cfgFastOptions?: Partial<Record<AngrCFGOption, boolean>>
  decompilerOptions?: AngrDecompilerOptions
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
  analysisModes?: ('fast' | 'full')[]
  pythonVersion?: string
  pythonArchitecture?: string
  dependencies?: Record<string, string | null>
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
export type {
  IRResult,
  EsilIRResult,
  RizinILResult,
  PcodeIRResult,
  VexIRResult,
  AilIRResult,
  PagedIRResult
} from './ir.ts'
export function isEngineId(value: unknown): value is EngineId {
  return typeof value === 'string' && builtinEngines.some((engine) => engine.id === value)
}
export function defaultEngineSettings(): EngineSettings {
  return {
    configVersion: 3,
    defaultEngine: 'rizin',
    engines: {
      rizin: { enabled: true, executablePath: '', timeoutMs: 300000 },
      radare2: { enabled: true, executablePath: '', timeoutMs: 300000 },
      angr: {
        enabled: true,
        executablePath: '',
        pythonPath: '',
        timeoutMs: 300000,
        startupTimeoutMs: 30000,
        analysisTimeoutMs: 300000,
        queryTimeoutMs: 30000,
        decompileTimeoutMs: 60000,
        maxConcurrentTasks: 1,
        maxWorkerMemory: 2048,
        maxResponseBytes: 8 * 1024 * 1024,
        cfgFastOptions: { normalize: true, data_references: true, resolve_indirect_jumps: true },
        decompilerOptions: { optimizationPreset: 'default', maxFunctionBytes: 1048576 }
      },
      ghidra: {
        enabled: true,
        ghidraBackend: 'headless',
        jvmMemoryLimit: 1024,
        maxWorkerMemory: 4096,
        maxResponseBytes: 8 * 1024 * 1024,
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
  if (
    root.configVersion !== undefined &&
    root.configVersion !== 1 &&
    root.configVersion !== 2 &&
    root.configVersion !== 3
  )
    throw new Error('Unsupported engine configuration version')
  const settings = defaultEngineSettings()
  settings.defaultEngine = root.defaultEngine
  for (const id of engineIds) {
    const raw = (root.engines as Record<string, unknown>)[id]
    if (
      raw === undefined &&
      ((id === 'ghidra' && (root.configVersion === undefined || root.configVersion === 1)) ||
        (id === 'angr' && root.configVersion !== 3))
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
    if (config.ghidraBackend !== undefined) {
      if (
        id !== 'ghidra' ||
        !['headless', 'resident', 'auto'].includes(String(config.ghidraBackend))
      )
        throw new Error('Invalid Ghidra backend')
      extra.ghidraBackend = config.ghidraBackend as 'headless' | 'resident' | 'auto'
    }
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
    for (const [key, min, max] of [
      ['maxWorkerMemory', 256, 16384],
      ['jvmMemoryLimit', 256, 8192],
      ['maxResponseBytes', 65536, 33554432]
    ] as const) {
      const number = config[key]
      if (number !== undefined) {
        if (
          key === 'maxWorkerMemory' &&
          id === 'ghidra' &&
          typeof number === 'number' &&
          number > 8192
        )
          throw new Error('Invalid Ghidra worker budget: maximum 8192 MiB')
        if (
          typeof number !== 'number' ||
          !Number.isSafeInteger(number) ||
          number < min ||
          number > max
        )
          throw new Error('Invalid worker budget')
        extra[key] = number
      }
    }
    if (config.cfgFastOptions !== undefined) {
      const options = config.cfgFastOptions
      if (
        !options ||
        typeof options !== 'object' ||
        Array.isArray(options) ||
        Object.entries(options).some(
          ([key, item]) =>
            !angrCFGOptions.some((option) => option === key) || typeof item !== 'boolean'
        )
      )
        throw new Error('Invalid CFGFast options')
      extra.cfgFastOptions = Object.fromEntries(Object.entries(options))
    }
    if (config.decompilerOptions !== undefined) {
      const options = config.decompilerOptions
      if (
        !options ||
        typeof options !== 'object' ||
        Array.isArray(options) ||
        Object.keys(options).some(
          (key) => key !== 'optimizationPreset' && key !== 'maxFunctionBytes'
        )
      )
        throw new Error('Invalid decompiler options')
      const entries: AngrDecompilerOptions = {}
      if ('optimizationPreset' in options) {
        if (options.optimizationPreset !== 'default' && options.optimizationPreset !== 'fast')
          throw new Error('Invalid decompiler preset')
        entries.optimizationPreset = options.optimizationPreset
      }
      if ('maxFunctionBytes' in options) {
        const number = options.maxFunctionBytes
        if (
          typeof number !== 'number' ||
          !Number.isSafeInteger(number) ||
          number < 64 ||
          number > 16777216
        )
          throw new Error('Invalid decompiler function budget')
        entries.maxFunctionBytes = number
      }
      extra.decompilerOptions = entries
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
export type FieldStatus = 'fetched' | 'partial' | 'failed' | 'unsupported' | 'not-fetched'
export interface AnalysisFieldState {
  status: FieldStatus
  error?: string
  warnings?: string[]
}
export interface AnalysisProvenance {
  backendType?: 'headless' | 'resident'
  backendSelectionReason?: string
  fieldStatus?: Record<string, AnalysisFieldState>
  pythonVersion?: string
  dependencies?: Record<string, string | null>
  cfgFastConfiguration?: Partial<Record<AngrCFGOption, boolean>>
  decompilerConfiguration?: AngrDecompilerOptions
  irStage?: string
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
