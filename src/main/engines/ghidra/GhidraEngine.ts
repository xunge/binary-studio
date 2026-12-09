import { detailContext, irDetailResult } from '../core/IRPaging.ts'
import { validateIRRequest, readIRCursor, makeIRPage, matchesIR } from '../core/IRPaging.ts'
import type { IRLanguage, IRFilter, PagedIRResult, AngrIRStatement } from '../../../shared/ir.ts'
import { getFileStatistics } from '../../analysis/FileStatistics.ts'
import { z } from 'zod'
import { findPyGhidraPython } from './PyGhidraDetector.ts'
import { createGhidraWorker } from './GhidraWorkerProcess.ts'
import type { JsonLineWorkerProcess } from '../core/JsonLineWorkerProcess.ts'
import { binaryIdentities, type BinaryIdentity } from '../../analysis/BinaryIdentity.ts'
import { randomUUID, createHash } from 'node:crypto'
import { mkdtemp, readFile, rm, stat, open } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, basename, resolve } from 'node:path'
import type { ChildProcess } from 'node:child_process'
import type { BinaryAnalysisEngine } from '../core/BinaryAnalysisEngine.ts'
import { UnsupportedCapability } from '../core/BinaryAnalysisEngine.ts'
import {
  defaultEngineSettings,
  type EngineConfiguration,
  type EngineInfo,
  type AnalysisProvenance
} from '../../../shared/engines.ts'
import type { BinaryInfo, BinaryOverview, HexByte } from '../../../shared/types/index.ts'
import { LruCache } from '../../../shared/lru-cache.ts'
import { createVirtualAddressMapper } from '../../../shared/analysis-data.ts'
import { findGhidra, type GhidraInstallation } from './GhidraDetector.ts'
import { ghidraScriptsDirectory, runGhidra, killGhidra } from './GhidraProcess.ts'
import {
  metadataSchema,
  cfgSchema,
  callGraphSchema,
  decompileSchema,
  irSchema,
  bundleSchema,
  refsSchema,
  instructionsSchema,
  probeSchema,
  parseGhidraEnvelope,
  type GhidraMetadata,
  type FunctionBundle
} from './GhidraJsonParser.ts'
interface Session {
  backendSelectionReason?: string
  selectingBackend?: boolean
  pending?: number
  closing?: Promise<void>
  worker?: JsonLineWorkerProcess
  queries: LruCache<string, Promise<unknown>>
  identity?: BinaryIdentity
  id: string
  path: string
  directory: string
  installation: GhidraInstallation
  config: EngineConfiguration
  metadata?: GhidraMetadata
  closed: boolean
  revision: number
  chain: Promise<unknown>
  child?: ChildProcess
  abort: AbortController
  references: LruCache<string, Promise<ReturnType<typeof refsSchema.parse>>>
  bundles: LruCache<string, Promise<FunctionBundle>>
  timings: Record<string, number>
  warnings: string[]
}
export function headlessArguments(
  directory: string,
  path: string,
  operation: string,
  scriptArgs: string[],
  scripts: string,
  analyze: boolean,
  timeoutSeconds: number
): string[] {
  const args = [
    directory,
    'binary-studio',
    ...(operation === 'import'
      ? ['-import', path]
      : operation === 'probe'
        ? []
        : ['-process', basename(path)]),
    '-scriptPath',
    scripts
  ]
  if (!analyze) args.push('-noanalysis')
  else args.push('-analysisTimeoutPerFile', String(timeoutSeconds))
  args.push(
    '-max-cpu',
    '2',
    operation === 'probe' ? '-preScript' : '-postScript',
    'BinaryStudio.java',
    ...scriptArgs
  )
  return args
}
export class GhidraEngine implements BinaryAnalysisEngine {
  readonly engineId = 'ghidra' as const
  private config = defaultEngineSettings().engines.ghidra
  private readonly sessions = new Map<string, Session>()
  private readonly projects = new Set<string>()
  private readonly removingProjects = new Map<string, Promise<void>>()
  private readonly activeProbes = new Set<Session>()
  private probe?: Promise<EngineInfo>
  private activeTasks = 0
  private readonly waitingTasks: (() => void)[] = []
  private logger?: (id: string, message: string) => void
  configure(config: EngineConfiguration): void {
    this.config = structuredClone(config)
    this.probe = undefined
  }
  setLogger(callback: (id: string, message: string) => void): void {
    this.logger = callback
  }
  async detect(): Promise<EngineInfo> {
    if (!this.probe)
      this.probe = this.detectActual().catch((cause: unknown) => {
        this.probe = undefined
        const diagnostic = String(cause)
        return {
          id: 'ghidra',
          name: 'Ghidra',
          version: 'unknown',
          executablePath: this.config.executablePath,
          enabled: this.config.enabled,
          available: false,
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
          diagnostic,
          projectUrl: 'https://github.com/NationalSecurityAgency/ghidra',
          status: diagnostic.includes('Not Installed')
            ? 'Not Installed'
            : diagnostic.includes('timed out')
              ? 'Timeout'
              : diagnostic.includes('Unsupported:')
                ? 'Unsupported'
                : diagnostic.includes('Misconfigured')
                  ? 'Misconfigured'
                  : 'Failed'
        }
      })
    return this.probe
  }
  private async detectActual(): Promise<EngineInfo> {
    const config = structuredClone(this.config)
    const installation = await findGhidra(config)
    const directory = await mkdtemp(join(tmpdir(), 'binary-studio-ghidra-probe-'))
    this.projects.add(directory)
    const s = this.session('probe', directory, installation, config)
    this.activeProbes.add(s)
    const work = (async () => {
      const verifiedProbe = await this.selectBackend(s)
      if (s.config.ghidraBackend !== 'resident') return this.execute(s, 'probe', 'probe', [], false)
      if (verifiedProbe) return verifiedProbe
      await this.startResident(s)
      return this.residentRequest(
        s,
        'probe',
        this.residentParams(s),
        config.startupTimeoutMs ?? 60000
      )
    })()
    s.chain = work.catch(() => {})
    try {
      const packet = probeSchema.parse(await work)
      if (s.worker)
        this.logger?.(
          s.id,
          `Test probe JVMstarts ${s.timings.jvmStarts ?? 0}; probe metrics ${JSON.stringify(s.timings)}`
        )
      return {
        id: 'ghidra',
        name: 'Ghidra',
        version: installation.version,
        available: true,
        enabled: config.enabled,
        executablePath: s.worker ? await findPyGhidraPython(config) : installation.executable,
        architectures: [...new Set(packet.languages.map((l) => l.processor))],
        formats: [],
        languageIds: packet.languages.map((l) => `${l.id} (${l.compilers.join(', ')})`),
        javaPath: installation.javaPath,
        javaVersion: packet.javaVersion,
        pythonVersion: packet.pythonVersion,
        dependencies: packet.dependencies,
        capabilities: {
          disassembly: true,
          linearDisassembly: true,
          cfg: true,
          decompiler: true,
          ir: true
        },
        decompiler: 'Ghidra',
        diagnostic:
          (s.worker ? 'Resident PyGhidra: ' : 'Headless: ') +
          (s.backendSelectionReason ? `${s.backendSelectionReason}. ` : '') +
          'Java Script and native decompiler self-test passed; actual target code verified per function. Memory Map rows identify Ghidra Memory Blocks/FileBytes sources. Only Full analysis mode is supported.',
        projectUrl: 'https://github.com/NationalSecurityAgency/ghidra',
        status: 'Available'
      }
    } finally {
      await this.closeProbe(s)
    }
  }
  async checkEngine(): Promise<import('../../../shared/types/index.ts').EngineStatus> {
    const info = await this.detect()
    return {
      available: info.available,
      rizinAvailable: false,
      rizinPath: info.executablePath,
      version: info.version,
      pluginLoaded: info.available,
      decompileAvailable: info.available,
      diagnostic: info.diagnostic,
      error: info.available ? undefined : info.diagnostic
    }
  }
  async getVersion(): Promise<string> {
    return (await this.detect()).version
  }
  async getCapabilities(): Promise<EngineInfo['capabilities']> {
    return (await this.detect()).capabilities
  }
  private session(
    path: string,
    directory: string,
    installation: GhidraInstallation,
    config = this.config
  ): Session {
    return {
      id: randomUUID(),
      path,
      directory,
      installation,
      config: structuredClone(config),
      closed: false,
      revision: 0,
      chain: Promise.resolve(),
      abort: new AbortController(),
      references: new LruCache(128),
      queries: new LruCache(32),
      bundles: new LruCache(16),
      timings: {},
      warnings: []
    }
  }
  private residentParams(s: Session): Record<string, unknown> {
    return {
      installDirectory: s.installation.directory,
      javaHome: s.installation.javaHome,
      jvmMemoryLimit: s.config.jvmMemoryLimit ?? 1024,
      maxResponseBytes: s.config.maxResponseBytes ?? 8 * 1024 * 1024
    }
  }
  /** Resolve Auto once, before importing the target. Never fall back during analysis. */
  private async selectBackend(s: Session): Promise<z.infer<typeof probeSchema> | undefined> {
    if (s.config.ghidraBackend !== 'auto') return undefined
    s.selectingBackend = true
    // Count concurrent selections against local budgets before asynchronous interpreter discovery.
    s.config.ghidraBackend = 'resident'
    try {
      await this.startResident(s)
      const packet = probeSchema.parse(
        await this.residentRequest(
          s,
          'probe',
          this.residentParams(s),
          s.config.startupTimeoutMs ?? 60000
        )
      )
      if (s.closed) throw new Error('Ghidra session closed')
      s.backendSelectionReason =
        'Auto selected Resident: JVM and native decompiler probe passed within shared process/memory and resident session budgets'
      this.logger?.(s.id, s.backendSelectionReason)
      return packet
    } catch (cause) {
      // Join process exit (and global reservation release) before Headless can start.
      await s.worker?.close()
      s.worker = undefined
      s.child = undefined
      if (s.closed) throw new Error('Ghidra session closed', { cause })
      s.config.ghidraBackend = 'headless'
      s.backendSelectionReason = `Auto selected Headless before import: ${String(cause).slice(0, 1500)}`
      s.warnings.push(s.backendSelectionReason)
      this.logger?.(s.id, s.backendSelectionReason)
      return undefined
    } finally {
      s.selectingBackend = false
    }
  }
  private async startResident(s: Session): Promise<void> {
    if ((s.config.maxWorkerMemory ?? 4096) > 8192)
      throw new Error('Misconfigured: Ghidra worker budget maximum 8192 MiB')
    // Registered sessions/probes reserve their budget before any asynchronous spawn work.
    const resident = [...this.sessions.values(), ...this.activeProbes].filter(
      (item) => !item.closed && item.config.ghidraBackend === 'resident'
    )
    if (
      resident.length > 2 ||
      resident.reduce((sum, item) => sum + (item.config.maxWorkerMemory ?? 4096), 0) > 8192
    )
      throw new Error('Resident Ghidra memory/session budget reached; close an existing session')
    const python = await findPyGhidraPython(s.config)
    if (s.closed) throw new Error('Ghidra session closed')
    s.worker = createGhidraWorker(
      python,
      s.id,
      s.config,
      s.installation,
      (child) => {
        s.child = child
      },
      (text) => this.logger?.(s.id, text)
    )
    void s.worker.closed.then(() => {
      if (!s.closed && !s.selectingBackend && this.sessions.has(s.id))
        void this.closeBinary(s.id).catch((cause: unknown) =>
          this.logger?.(s.id, `Ghidra worker cleanup failed: ${String(cause)}`)
        )
    })
  }
  private async residentRequest(
    s: Session,
    operation: string,
    params: Record<string, unknown>,
    timeout = s.config.queryTimeoutMs ?? 60000
  ): Promise<unknown> {
    if (s.closed || !s.worker?.alive) throw new Error('Ghidra resident session closed')
    const start = performance.now()
    const packet = await s.worker.request(operation, params, timeout)
    if (packet.status === 'failed' || packet.status === 'unsupported')
      throw new Error(
        `${packet.status === 'unsupported' ? 'Unsupported: ' : ''}${packet.error?.message ?? 'Ghidra worker failed'}`
      )
    const data = z
      .object({
        result: z.unknown(),
        metrics: z.record(z.string(), z.number().finite().nonnegative())
      })
      .parse(packet.data)
    Object.assign(s.timings, data.metrics)
    s.timings[operation] = (s.timings[operation] ?? 0) + performance.now() - start
    for (const warning of packet.warnings)
      if (s.warnings.length < 24 && !s.warnings.includes(warning)) s.warnings.push(warning)
    return data.result
  }
  private residentQuery<T>(
    s: Session,
    operation: string,
    address: string,
    schema: z.ZodType<T>,
    extra: Record<string, unknown> = {}
  ): Promise<T> {
    if (!/^0x[\da-f]{1,16}$/i.test(address)) throw new Error('Invalid Ghidra address')
    const key = JSON.stringify([s.revision, operation, address, extra])
    const cached = s.queries.get(key)
    if (cached) {
      s.timings.adapterCacheHits = (s.timings.adapterCacheHits ?? 0) + 1
      return cached as Promise<T>
    }
    const timeout =
      operation === 'decompile' || (operation === 'ir' && extra.stage === 'high')
        ? (s.config.decompileTimeoutMs ?? 60000)
        : (s.config.queryTimeoutMs ?? 60000)
    const work = this.enqueue(s, async () =>
      schema.parse(
        await this.residentRequest(
          s,
          operation,
          {
            address,
            ...(operation === 'decompile' || operation === 'ir'
              ? { timeoutSeconds: Math.max(1, Math.floor(timeout / 1000)) }
              : {}),
            ...extra
          },
          timeout
        )
      )
    )
    s.queries.set(key, work)
    void work.catch(() => s.queries.delete(key))
    return work
  }
  isSessionValid(id: string): boolean {
    const s = this.sessions.get(id)
    return !!s && !s.closed && (s.config.ghidraBackend !== 'resident' || s.worker?.alive === true)
  }
  private get(id: string): Session {
    const s = this.sessions.get(id)
    if (!s || !this.isSessionValid(id)) {
      if (s && !s.closed)
        void this.closeBinary(id).catch((cause: unknown) =>
          this.logger?.(id, `Ghidra worker cleanup failed: ${String(cause)}`)
        )
      throw new Error('Invalid Ghidra session; reopen and analyze the file')
    }
    return s
  }
  private enqueue<T>(s: Session, task: () => Promise<T>): Promise<T> {
    if ((s.pending ?? 0) >= 32)
      return Promise.reject(new Error('Ghidra query queue limit exceeded'))
    s.pending = (s.pending ?? 0) + 1
    const work = async (): Promise<T> => {
      if (s.closed) throw new Error('Ghidra session closed')
      return task()
    }
    const result = s.chain.then(work, work).finally(() => {
      s.pending = Math.max(0, (s.pending ?? 1) - 1)
    })
    s.chain = result.catch(() => {})
    return result
  }
  private async execute(
    s: Session,
    mode: string,
    operation: string,
    parameters: string[],
    analyze: boolean
  ): Promise<unknown> {
    const run = async (): Promise<unknown> => {
      if (s.closed) throw new Error('Ghidra session closed')
      const request = randomUUID()
      const output = join(s.directory, `${request}.json`)
      const timeout =
        mode === 'import' || mode === 'probe'
          ? (s.config.startupTimeoutMs ?? 60000)
          : analyze
            ? (s.config.analysisTimeoutMs ?? s.config.timeoutMs)
            : (s.config.queryTimeoutMs ?? 60000)
      const args = headlessArguments(
        s.directory,
        s.path,
        mode,
        [output, request, s.id, operation, s.path, ...parameters],
        ghidraScriptsDirectory(),
        analyze,
        Math.max(1, Math.floor(timeout / 1000) - 2)
      )
      if (analyze && Object.keys(s.config.analysisOptions ?? {}).length) {
        const index = args.indexOf('-postScript')
        args.splice(
          index,
          0,
          '-preScript',
          'BinaryStudio.java',
          output,
          request,
          s.id,
          'configure',
          s.path,
          JSON.stringify(s.config.analysisOptions)
        )
      }
      try {
        const elapsed = await runGhidra(s.installation.executable, args, {
          timeout,
          javaHome: s.installation.javaHome,
          onProcess: (child) => {
            s.child = child
          },
          log: (msg) => {
            if (/WARN|ERROR/.test(msg) && s.warnings.length < 24)
              s.warnings.push(msg.trim().slice(0, 500))
            const startup = msg.match(/Headless startup complete \((\d+) ms\)/)
            if (startup) s.timings.jvmStartup = (s.timings.jvmStartup ?? 0) + Number(startup[1])
            this.logger?.(s.id, msg)
          }
        })
        s.timings[mode] = (s.timings[mode] ?? 0) + elapsed
        if (s.closed) throw new Error('Ghidra session closed')
        const size = (await stat(output)).size
        if (size > 32 * 1024 * 1024) throw new Error('Ghidra response exceeds 32 MiB')
        return parseGhidraEnvelope(await readFile(output, 'utf8'), {
          requestId: request,
          sessionId: s.id,
          operation
        })
      } finally {
        s.child = undefined
        await rm(output, { force: true })
      }
    }
    // One JVM globally by default: no overlapping project locks or uncontrolled JVM fan-out.
    while (this.activeTasks >= (s.config.maxConcurrentTasks ?? 1)) {
      if (s.closed) throw new Error('Ghidra session closed')
      await new Promise<void>((accept, reject) => {
        const wake = (): void => {
          s.abort.signal.removeEventListener('abort', cancel)
          accept()
        }
        const cancel = (): void => {
          const index = this.waitingTasks.indexOf(wake)
          if (index >= 0) this.waitingTasks.splice(index, 1)
          reject(new Error('Ghidra session closed'))
        }
        s.abort.signal.addEventListener('abort', cancel, { once: true })
        this.waitingTasks.push(wake)
      })
    }
    this.activeTasks++
    try {
      return await run()
    } finally {
      this.activeTasks--
      this.waitingTasks.shift()?.()
    }
  }
  async openBinary(
    path?: string,
    onCreated?: (sessionId: string) => void
  ): Promise<{ sessionId: string; info: BinaryInfo }> {
    if (!path) throw new Error('Binary path is required')
    const config = structuredClone(this.config)
    path = resolve(path)
    if (!(await stat(path)).isFile()) throw new Error('Binary path must be a regular file')
    const identity = await binaryIdentities.capture(path)
    const installation = await findGhidra(config)
    const directory = await mkdtemp(join(tmpdir(), 'binary-studio-ghidra-'))
    this.projects.add(directory)
    const s = this.session(path, directory, installation, config)
    s.identity = identity
    this.sessions.set(s.id, s)
    try {
      onCreated?.(s.id)
      s.metadata = metadataSchema.parse(
        await this.enqueue(s, async () => {
          await this.selectBackend(s)
          if (s.config.ghidraBackend !== 'resident')
            return this.execute(s, 'import', 'metadata', [], false)
          if (!s.worker) await this.startResident(s)
          await this.residentRequest(
            s,
            'open',
            {
              ...this.residentParams(s),
              path: s.path,
              projectDirectory: s.directory,
              analysisOptions: s.config.analysisOptions ?? {}
            },
            s.config.startupTimeoutMs ?? 60000
          )
          return this.residentRequest(s, 'metadata', {})
        })
      )
      return { sessionId: s.id, info: s.metadata.info }
    } catch (cause) {
      await this.closeBinary(s.id)
      throw cause
    }
  }
  async analyzeBinary(id: string, mode: 'fast' | 'full' = 'full'): Promise<void> {
    if (mode === 'fast')
      throw new UnsupportedCapability('ghidra', 'Fast mode; use Full Ghidra auto-analysis')
    const s = this.get(id)
    await this.enqueue(s, async () => {
      s.queries.clear()
      s.bundles.clear()
      s.references.clear()
      this.logger?.(id, 'Starting Ghidra Full automatic analysis on existing Program…')
      if (s.worker) {
        await this.residentRequest(
          s,
          'analyze',
          {},
          s.config.analysisTimeoutMs ?? s.config.timeoutMs
        )
        s.metadata = metadataSchema.parse(await this.residentRequest(s, 'metadata', {}))
      } else
        s.metadata = metadataSchema.parse(await this.execute(s, 'analysis', 'metadata', [], true))
      s.revision++
      this.logger?.(id, 'Ghidra analysis complete; metadata cached.')
    })
  }
  async cancelAnalysis(id: string): Promise<void> {
    await this.closeBinary(id)
  }
  private async removeProject(directory: string): Promise<void> {
    const existing = this.removingProjects.get(directory)
    if (existing) return existing
    if (!this.projects.delete(directory)) return
    const cleanup = rm(directory, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 })
    this.removingProjects.set(directory, cleanup)
    try {
      await cleanup
    } finally {
      this.removingProjects.delete(directory)
    }
  }
  async closeBinary(id: string): Promise<void> {
    const s = this.sessions.get(id)
    if (!s) return
    s.closed = true
    s.abort.abort()
    this.sessions.delete(id)
    s.queries.clear()
    s.bundles.clear()
    s.references.clear()
    if (s.worker && !s.pending && s.worker.alive)
      await s.worker.request('close', {}, 1500).catch(() => {})
    await s.worker?.close()
    if (s.child) killGhidra(s.child)
    await s.chain.catch(() => {})
    await this.removeProject(s.directory)
  }
  private closeProbe(s: Session, interrupt = false): Promise<void> {
    if (s.closing) return s.closing
    s.closed = true
    s.abort.abort()
    s.closing = (async () => {
      try {
        if (!interrupt && s.worker?.alive) await s.worker.request('close', {}, 1500).catch(() => {})
        await s.worker?.close()
        if (s.child) killGhidra(s.child)
        await s.chain.catch(() => {})
        await this.removeProject(s.directory)
      } finally {
        this.activeProbes.delete(s)
      }
    })()
    return s.closing
  }
  async closeAll(): Promise<void> {
    await Promise.all([...this.activeProbes].map((s) => this.closeProbe(s, true)))
    await Promise.all([...this.sessions.keys()].map((id) => this.closeBinary(id)))
  }
  private metadata(id: string): GhidraMetadata {
    const data = this.get(id).metadata
    if (!data) throw new Error('Ghidra import is not complete')
    return data
  }
  async getBinaryInfo(id: string): Promise<BinaryInfo> {
    return this.metadata(id).info
  }
  async getFunctions(
    id: string
  ): Promise<import('../../../shared/types/index.ts').BinaryFunction[]> {
    return this.metadata(id).functions
  }
  async getStrings(id: string): Promise<import('../../../shared/types/index.ts').BinaryString[]> {
    return this.metadata(id).strings
  }
  async getSymbols(id: string): Promise<import('../../../shared/types/index.ts').BinarySymbol[]> {
    return this.metadata(id).symbols
  }
  async getImports(id: string): Promise<import('../../../shared/types/index.ts').BinaryImport[]> {
    return this.metadata(id).imports
  }
  async getExports(id: string): Promise<import('../../../shared/types/index.ts').BinaryExport[]> {
    return this.metadata(id).exports
  }
  async getSections(id: string): Promise<import('../../../shared/types/index.ts').BinarySection[]> {
    return this.metadata(id).sections
  }
  async getSegments(id: string): Promise<import('../../../shared/types/index.ts').BinarySegment[]> {
    return this.metadata(id).segments
  }
  invalidateFunction(id: string, address: string): void {
    const s = this.get(id)
    s.queries.clear()
    s.bundles.delete(`${id}:${s.revision}:${address}`)
    s.references.delete(`${s.revision}:${address}`)
    if (s.worker) {
      if (!/^0x[\da-f]{1,16}$/i.test(address)) throw new Error('Invalid Ghidra address')
      void this.enqueue(s, () => this.residentRequest(s, 'invalidate', { address })).catch(
        (cause: unknown) =>
          this.logger?.(s.id, `Ghidra cache invalidation failed: ${String(cause)}`)
      )
    }
  }
  private async bundle(id: string, address: string): Promise<FunctionBundle> {
    const s = this.get(id)
    await s.chain
    if (s.closed) throw new Error('Ghidra session closed')
    const key = `${id}:${s.revision}:${address}`
    const hit = s.bundles.get(key)
    if (hit) {
      s.timings.cacheHits = (s.timings.cacheHits ?? 0) + 1
      const start = performance.now()
      void hit.then(
        () => {
          s.timings.cacheQueryMs = (s.timings.cacheQueryMs ?? 0) + performance.now() - start
        },
        () => {}
      )
      return hit
    }
    const work = this.enqueue(s, async () =>
      bundleSchema.parse(
        await this.execute(
          s,
          'function',
          'function',
          [address, String(Math.floor((s.config.decompileTimeoutMs ?? 60000) / 1000))],
          false
        )
      )
    )
    void work.then(
      (data) => {
        s.references.set(
          `${s.revision}:${address}`,
          Promise.resolve({
            to: data.xrefsTo,
            from: data.xrefsFrom.filter((ref) => ref.from === address)
          })
        )
        if (data.timings) {
          s.timings.nativeDecompileMs =
            (s.timings.nativeDecompileMs ?? 0) + data.timings.nativeDecompileMs
          s.timings.queryExportMs = (s.timings.queryExportMs ?? 0) + data.timings.queryExportMs
        }
      },
      () => {}
    )
    s.bundles.set(key, work)
    void work.catch(() => {
      s.bundles.delete(key)
    })
    return work
  }
  async getDisassembly(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').Instruction[]> {
    const s = this.get(id)
    if (s.worker) return this.residentQuery(s, 'disassembly', address, instructionsSchema)
    return (await this.bundle(id, address)).instructions
  }
  async getBasicBlocks(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').BasicBlock[]> {
    return (await this.getControlFlowGraph(id, address)).blocks
  }
  async getControlFlowGraph(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').ControlFlowGraph> {
    const s = this.get(id)
    if (s.worker) return this.residentQuery(s, 'cfg', address, cfgSchema)
    return (await this.bundle(id, address)).graph
  }
  async getFunctionCallGraph(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').FunctionCallGraph> {
    const s = this.get(id)
    if (s.worker) return this.residentQuery(s, 'callgraph', address, callGraphSchema)
    return (await this.bundle(id, address)).callGraph
  }
  async decompileFunction(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').DecompileResult> {
    const s = this.get(id)
    if (s.worker) return this.residentQuery(s, 'decompile', address, decompileSchema)
    const data = (await this.bundle(id, address)).decompile
    if ('error' in data) throw new Error(data.error)
    return data
  }
  async getIRStatementDetail(
    id: string,
    address: string,
    language: IRLanguage,
    statementId: string,
    cursor?: string,
    limit = 32768
  ): Promise<import('../../../shared/ir.ts').IRStatementDetail> {
    validateIRRequest(address, 1)
    if (!Number.isInteger(limit) || limit < 1 || limit > 32768)
      throw new Error('Invalid IR detail limit')
    if (language !== 'pcode' && language !== 'high-pcode')
      throw new UnsupportedCapability('ghidra', language)
    const match = statementId.match(/^(pcode|high-pcode):(\d+)$/)
    if (!match || match[1] !== language) throw new Error('Invalid IR statement identity')
    const s = this.get(id)
    const context = detailContext(
      {
        sessionId: id,
        analysisRevision: s.revision,
        functionAddress: address,
        language,
        configuration: s.config
      },
      statementId
    )
    const detailOffset = readIRCursor(context, cursor)
    const offset = Number(match[2])
    const stage = language === 'high-pcode' ? 'high' : 'instruction'
    const timeoutSeconds = Math.max(1, Math.floor((s.config.decompileTimeoutMs ?? 60000) / 1000))
    const data = z
      .object({ text: z.string().max(32769), nextOffset: z.number().int().nonnegative().nullish() })
      .parse(
        await this.enqueue(s, () =>
          s.worker
            ? this.residentRequest(s, 'irPage', {
                address,
                stage,
                offset,
                limit: 1,
                timeoutSeconds,
                detailOffset,
                detailLimit: limit
              })
            : this.execute(
                s,
                'irPage',
                'irPage',
                [
                  address,
                  stage,
                  String(offset),
                  '1',
                  String(timeoutSeconds),
                  String(detailOffset),
                  String(limit)
                ],
                false
              )
        )
      )
    return irDetailResult(context, statementId, 'json', data.text, data.nextOffset ?? undefined)
  }
  async getIRPage(
    id: string,
    address: string,
    language: IRLanguage,
    cursor?: string,
    limit = 250,
    filter: IRFilter = {}
  ): Promise<PagedIRResult> {
    validateIRRequest(address, limit, filter)
    if (language !== 'pcode' && language !== 'high-pcode')
      throw new UnsupportedCapability('ghidra', language)
    const s = this.get(id)
    const context = {
      sessionId: id,
      analysisRevision: s.revision,
      functionAddress: address,
      language,
      filter,
      configuration: s.config
    }
    const offset = readIRCursor(context, cursor)
    const stage = language === 'high-pcode' ? 'high' : 'instruction'
    const timeoutSeconds = Math.max(1, Math.floor((s.config.decompileTimeoutMs ?? 60000) / 1000))
    const schema = z.object({
      operations: z.array(z.record(z.string(), z.unknown())).max(500),
      nextOffset: z.number().int().nonnegative().optional()
    })
    const data = schema.parse(
      await this.enqueue(s, () =>
        s.worker
          ? this.residentRequest(s, 'irPage', { address, stage, offset, limit, timeoutSeconds })
          : this.execute(
              s,
              'irPage',
              'irPage',
              [address, stage, String(offset), String(limit), String(timeoutSeconds)],
              false
            )
      )
    )
    const statements: AngrIRStatement[] = data.operations
      .map((row, index) => ({
        id: `${language}:${offset + index}`,
        index: offset + index,
        kind: 'operation',
        text: JSON.stringify(row),
        address: typeof row.address === 'string' ? row.address : undefined,
        addressSpace: typeof row.addressSpace === 'string' ? row.addressSpace : undefined,
        blockAddress: typeof row.basicBlock === 'string' ? row.basicBlock : '',
        mapped: typeof row.address === 'string',
        opcode: typeof row.opcode === 'string' ? row.opcode : undefined,
        details: row
      }))
      .filter((row) => matchesIR(row, filter))
    return makeIRPage(
      context,
      statements,
      data.nextOffset,
      statements.some((row) => row.details?.truncated)
        ? ['IRTruncated: load full operation detail']
        : []
    )
  }
  async getIntermediateRepresentation(
    id: string,
    address: string
  ): Promise<import('../../../shared/engines.ts').IRResult> {
    const s = this.get(id)
    if (s.worker) return this.residentQuery(s, 'ir', address, irSchema, { stage: 'high' })
    const data = await this.bundle(id, address)
    return { ...data.ir, ...('error' in data.decompile ? { highError: data.decompile.error } : {}) }
  }
  async getLinearDisassembly(
    id: string,
    address: string,
    count = 128
  ): Promise<import('../../../shared/types/index.ts').Instruction[]> {
    if (!Number.isInteger(count) || count < 1 || count > 1024)
      throw new Error('Invalid instruction count')
    const s = this.get(id)
    if (s.worker) return this.residentQuery(s, 'linear', address, instructionsSchema, { count })
    return this.enqueue(s, async () =>
      instructionsSchema.parse(
        await this.execute(s, 'linear', 'linear', [address, String(count)], false)
      )
    )
  }
  private async refs(id: string, address: string): Promise<ReturnType<typeof refsSchema.parse>> {
    const s = this.get(id)
    if (s.worker) return this.residentQuery(s, 'refs', address, refsSchema)
    const key = `${s.revision}:${address}`
    const cached = s.references.get(key)
    if (cached) return cached
    const request = this.enqueue(s, async () =>
      refsSchema.parse(await this.execute(s, 'refs', 'refs', [address], false))
    )
    s.references.set(key, request)
    void request.catch(() => {
      s.references.delete(key)
    })
    return request
  }
  async getXrefsTo(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').CrossReference[]> {
    return (await this.refs(id, address)).to
  }
  async getXrefsFrom(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').CrossReference[]> {
    return (await this.refs(id, address)).from
  }
  async getHexData(
    id: string,
    address: string,
    length: number,
    mode: 'virtual' | 'offset' = 'virtual'
  ): Promise<HexByte[]> {
    const s = this.get(id)
    if (
      !/^0x[\da-f]{1,16}$/i.test(address) ||
      !Number.isInteger(length) ||
      length < 1 ||
      length > 4096
    )
      throw new Error('Invalid Hex range')
    const start = BigInt(address)
    const handle = await open(s.path, 'r')
    try {
      const mapper = createVirtualAddressMapper(
        (s.metadata?.segments ?? [])
          .filter(
            (item) =>
              item.addressSpace === s.metadata?.info.addressSpace && item.mapping !== 'unmapped'
          )
          .map((item) => ({
            vaddr: item.address,
            vsize: item.virtualSize,
            paddr: item.offset,
            size: item.fileSize
          }))
      )
      const output: HexByte[] = []
      for (let i = 0; i < length;) {
        const point = start + BigInt(i)
        const mapping = mode === 'offset' ? { kind: 'file' as const, offset: point } : mapper(point)
        if (mapping.kind !== 'file') {
          output.push({
            address: `0x${point.toString(16)}`,
            kind: mapping.kind,
            ...(mapping.kind === 'zero-fill' ? { value: 0 } : {})
          })
          i++
          continue
        }
        if (mapping.offset > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Unsafe file offset')
        let count = 1
        while (i + count < length) {
          const next =
            mode === 'offset'
              ? { kind: 'file' as const, offset: point + BigInt(count) }
              : mapper(point + BigInt(count))
          if (next.kind !== 'file' || next.offset !== mapping.offset + BigInt(count)) break
          count++
        }
        const buffer = Buffer.alloc(count)
        const { bytesRead } = await handle.read(buffer, 0, count, Number(mapping.offset))
        for (let j = 0; j < bytesRead; j++)
          output.push({
            address: `0x${(point + BigInt(j)).toString(16)}`,
            kind: 'file',
            value: buffer[j],
            fileOffset: `0x${(mapping.offset + BigInt(j)).toString(16)}`
          })
        if (bytesRead < count && mode === 'offset') break
        for (let j = bytesRead; j < count; j++)
          output.push({ address: `0x${(point + BigInt(j)).toString(16)}`, kind: 'unmapped' })
        i += count
      }
      return output
    } finally {
      await handle.close()
    }
  }
  async getHexBytes(
    id: string,
    address: string,
    length: number,
    mode: 'virtual' | 'offset' = 'virtual'
  ): Promise<number[]> {
    const rows = await this.getHexData(id, address, length, mode)
    if (rows.some((r) => r.kind === 'unmapped')) throw new Error('Unmapped bytes')
    return rows.map((r) => r.value ?? 0)
  }
  async getBinaryOverview(id: string): Promise<BinaryOverview> {
    const s = this.get(id),
      data = this.metadata(id)
    const statistics = await getFileStatistics(s.path, [], id)
    this.get(id)
    return {
      info: data.info,
      hashes: statistics.hashes,
      counts: {
        functions: data.functions.length,
        strings: data.strings.length,
        symbols: data.symbols.length,
        imports: data.imports.length,
        exports: data.exports.length
      },
      sections: data.sections,
      segments: data.segments,
      entropy: {
        file: statistics.entropy.file,
        sections: data.sections.map((item) => ({ name: item.name, value: null }))
      },
      protections: { nx: 'unknown', pie: 'unknown', canary: 'unknown', relro: 'unknown' }
    }
  }
  async getProvenance(id: string): Promise<AnalysisProvenance> {
    const s = this.get(id)
    const identity = s.identity ?? (await binaryIdentities.capture(s.path))
    await binaryIdentities.verify(identity)
    this.get(id)
    return {
      binarySha256: identity.binarySha256,
      backendType: s.config.ghidraBackend === 'resident' ? 'resident' : 'headless',
      backendSelectionReason: s.backendSelectionReason,
      engineId: 'ghidra',
      engineVersion: s.installation.version,
      decompilerId: 'ghidra',
      decompilerVersion: s.installation.version,
      sessionId: id,
      analysisRevision: s.revision,
      analysisConfigHash: createHash('sha256').update(JSON.stringify(s.config)).digest('hex'),
      elapsedMs: Object.entries(s.timings)
        .filter(([k]) =>
          (s.config.ghidraBackend === 'resident'
            ? [
                'open',
                'analyze',
                'metadata',
                'disassembly',
                'cfg',
                'callgraph',
                'decompile',
                'ir',
                'linear',
                'refs',
                'invalidate'
              ]
            : ['import', 'analysis', 'function', 'linear', 'refs']
          ).includes(k)
        )
        .reduce((sum, [, v]) => sum + v, 0),
      cacheHit: !!(s.timings.cacheHits || s.timings.adapterCacheHits),
      completeness: 'partial',
      warnings: [
        'Only Full analysis supported',
        'Memory Blocks and FileBytes mappings are not original sections/segments',
        ...s.warnings
      ],
      timings: {
        ...s.timings,
        ...(s.config.ghidraBackend === 'resident' && s.timings.analyze !== undefined
          ? { analysis: s.timings.analyze }
          : {}),
        ...(s.worker
          ? { workerRssBytes: s.worker.lastRssBytes, workerPeakRssBytes: s.worker.peakRssBytes }
          : {})
      }
    }
  }
}
