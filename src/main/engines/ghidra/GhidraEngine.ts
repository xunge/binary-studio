import { binaryIdentities, type BinaryIdentity } from '../../analysis/BinaryIdentity.ts'
import { randomUUID, createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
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
  bundleSchema,
  refsSchema,
  instructionsSchema,
  probeSchema,
  parseGhidraEnvelope,
  type GhidraMetadata,
  type FunctionBundle
} from './GhidraJsonParser.ts'
interface Session {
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
              : diagnostic.includes('Misconfigured')
                ? 'Misconfigured'
                : 'Failed'
        }
      })
    return this.probe
  }
  private async detectActual(): Promise<EngineInfo> {
    const installation = await findGhidra(this.config)
    const directory = await mkdtemp(join(tmpdir(), 'binary-studio-ghidra-probe-'))
    this.projects.add(directory)
    const s = this.session('probe', directory, installation)
    this.activeProbes.add(s)
    const work = this.execute(s, 'probe', 'probe', [], false)
    s.chain = work.catch(() => {})
    try {
      const packet = probeSchema.parse(await work)
      return {
        id: 'ghidra',
        name: 'Ghidra',
        version: installation.version,
        available: true,
        enabled: this.config.enabled,
        executablePath: installation.executable,
        architectures: [...new Set(packet.languages.map((l) => l.processor))],
        formats: [],
        languageIds: packet.languages.map((l) => `${l.id} (${l.compilers.join(', ')})`),
        javaPath: installation.javaPath,
        javaVersion: packet.javaVersion,
        capabilities: {
          disassembly: true,
          linearDisassembly: true,
          cfg: true,
          decompiler: true,
          ir: true
        },
        decompiler: 'Ghidra',
        diagnostic:
          'Java Script and native decompiler self-test passed; actual target code verified per function. Memory Map rows identify Ghidra Memory Blocks/FileBytes sources. Only Full analysis mode is supported.',
        projectUrl: 'https://github.com/NationalSecurityAgency/ghidra',
        status: 'Available'
      }
    } finally {
      this.activeProbes.delete(s)
      await this.removeProject(directory)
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
  private session(path: string, directory: string, installation: GhidraInstallation): Session {
    return {
      id: randomUUID(),
      path,
      directory,
      installation,
      config: structuredClone(this.config),
      closed: false,
      revision: 0,
      chain: Promise.resolve(),
      abort: new AbortController(),
      references: new LruCache(128),
      bundles: new LruCache(16),
      timings: {},
      warnings: []
    }
  }
  private get(id: string): Session {
    const s = this.sessions.get(id)
    if (!s || s.closed) throw new Error('Invalid Ghidra session')
    return s
  }
  private enqueue<T>(s: Session, task: () => Promise<T>): Promise<T> {
    const work = async (): Promise<T> => {
      if (s.closed) throw new Error('Ghidra session closed')
      return task()
    }
    const result = s.chain.then(work, work)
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
    path = resolve(path)
    if (!(await stat(path)).isFile()) throw new Error('Binary path must be a regular file')
    const identity = await binaryIdentities.capture(path)
    const installation = await findGhidra(this.config)
    const directory = await mkdtemp(join(tmpdir(), 'binary-studio-ghidra-'))
    this.projects.add(directory)
    const s = this.session(path, directory, installation)
    s.identity = identity
    this.sessions.set(s.id, s)
    try {
      onCreated?.(s.id)
      s.metadata = metadataSchema.parse(
        await this.enqueue(s, () => this.execute(s, 'import', 'metadata', [], false))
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
      s.bundles.clear()
      s.references.clear()
      this.logger?.(id, 'Starting Ghidra Full automatic analysis on existing Program…')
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
    s.bundles.clear()
    s.references.clear()
    if (s.child) killGhidra(s.child)
    await s.chain.catch(() => {})
    await this.removeProject(s.directory)
  }
  async closeAll(): Promise<void> {
    const probes = [...this.activeProbes]
    for (const s of probes) {
      s.closed = true
      s.abort.abort()
      if (s.child) killGhidra(s.child)
    }
    await Promise.all(probes.map((s) => s.chain.catch(() => {})))
    await Promise.all(probes.map((s) => this.removeProject(s.directory)))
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
    s.bundles.delete(`${id}:${s.revision}:${address}`)
    s.references.delete(`${s.revision}:${address}`)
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
    return (await this.bundle(id, address)).instructions
  }
  async getBasicBlocks(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').BasicBlock[]> {
    return (await this.bundle(id, address)).graph.blocks
  }
  async getControlFlowGraph(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').ControlFlowGraph> {
    return (await this.bundle(id, address)).graph
  }
  async getFunctionCallGraph(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').FunctionCallGraph> {
    return (await this.bundle(id, address)).callGraph
  }
  async decompileFunction(
    id: string,
    address: string
  ): Promise<import('../../../shared/types/index.ts').DecompileResult> {
    const data = (await this.bundle(id, address)).decompile
    if ('error' in data) throw new Error(data.error)
    return data
  }
  async getIntermediateRepresentation(
    id: string,
    address: string
  ): Promise<import('../../../shared/engines.ts').IRResult> {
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
    return this.enqueue(s, async () =>
      instructionsSchema.parse(
        await this.execute(s, 'linear', 'linear', [address, String(count)], false)
      )
    )
  }
  private async refs(id: string, address: string): Promise<ReturnType<typeof refsSchema.parse>> {
    const s = this.get(id)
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
    const hashes = {
      md5: createHash('md5'),
      sha1: createHash('sha1'),
      sha256: createHash('sha256')
    }
    const counts = new Float64Array(256)
    let total = 0
    for await (const raw of createReadStream(s.path)) {
      if (s.closed) throw new Error('Ghidra session closed')
      const bytes = Buffer.isBuffer(raw) ? raw : Buffer.from(raw)
      for (const hash of Object.values(hashes)) hash.update(bytes)
      for (const byte of bytes) counts[byte]++
      total += bytes.length
    }
    let entropy = 0
    for (const count of counts)
      if (count) {
        const p = count / total
        entropy -= p * Math.log2(p)
      }
    return {
      info: data.info,
      hashes: {
        md5: hashes.md5.digest('hex'),
        sha1: hashes.sha1.digest('hex'),
        sha256: hashes.sha256.digest('hex')
      },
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
        file: total ? entropy : null,
        sections: data.sections.map((item) => ({ name: item.name, value: null }))
      },
      protections: { nx: 'unknown', pie: 'unknown', canary: 'unknown', relro: 'unknown' }
    }
  }
  async getProvenance(id: string): Promise<AnalysisProvenance> {
    const s = this.get(id)
    const identity = s.identity ?? (await binaryIdentities.capture(s.path))
    await binaryIdentities.verify(identity)
    return {
      binarySha256: identity.binarySha256,
      engineId: 'ghidra',
      engineVersion: s.installation.version,
      decompilerId: 'ghidra',
      decompilerVersion: s.installation.version,
      sessionId: id,
      analysisRevision: s.revision,
      analysisConfigHash: createHash('sha256').update(JSON.stringify(s.config)).digest('hex'),
      elapsedMs: Object.entries(s.timings)
        .filter(([k]) => ['import', 'analysis', 'function', 'linear', 'refs'].includes(k))
        .reduce((sum, [, v]) => sum + v, 0),
      cacheHit: !!s.timings.cacheHits,
      completeness: 'partial',
      warnings: [
        'Only Full analysis supported',
        'Memory Blocks and FileBytes mappings are not original sections/segments',
        ...s.warnings
      ],
      timings: { ...s.timings }
    }
  }
}
