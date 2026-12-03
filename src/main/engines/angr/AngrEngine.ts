import { detailContext, irDetailResult, readIRCursor } from '../core/IRPaging.ts'
import { validateIRRequest, matchesIR, bindIRCursor, unbindIRCursor } from '../core/IRPaging.ts'
import type { IRLanguage, IRFilter } from '../../../shared/ir.ts'
import { getFileStatistics } from '../../analysis/FileStatistics.ts'
import { z } from 'zod'
import { randomUUID } from 'node:crypto'
import { stat, open } from 'node:fs/promises'
import { resolve } from 'node:path'
import type { BinaryAnalysisEngine } from '../core/BinaryAnalysisEngine.ts'
import { UnsupportedCapability } from '../core/BinaryAnalysisEngine.ts'
import {
  defaultEngineSettings,
  type EngineConfiguration,
  type EngineInfo,
  type AnalysisProvenance,
  type IRResult
} from '../../../shared/engines.ts'
import type { BinaryInfo, BinaryOverview, HexByte } from '../../../shared/types/index.ts'
import { createVirtualAddressMapper } from '../../../shared/analysis-data.ts'
import { binaryIdentities } from '../../analysis/BinaryIdentity.ts'
import { AngrProcess } from './AngrProcess.ts'
import { findAngr, type AngrInstallation } from './AngrDetector.ts'
import type { AngrSession } from './AngrSession.ts'
import * as schemas from './AngrAdapter.ts'
import { addressSchema } from './AngrProtocol.ts'
const operationFields: Readonly<Record<string, string>> = {
  open: 'info',
  getBinaryInfo: 'info',
  getFunctions: 'functions',
  getSegments: 'segments',
  getSections: 'sections',
  getStrings: 'strings',
  getSymbols: 'symbols',
  getImports: 'imports',
  getExports: 'exports',
  getDisassembly: 'instructions',
  getLinearDisassembly: 'instructions',
  getControlFlowGraph: 'graph',
  getBasicBlocks: 'graph',
  getFunctionCallGraph: 'callGraph',
  decompileFunction: 'decompile',
  getIRPage: 'ir',
  getXrefsTo: 'xrefsTo',
  getXrefsFrom: 'xrefsFrom'
}
export class AngrEngine implements BinaryAnalysisEngine {
  readonly engineId = 'angr' as const
  private config = defaultEngineSettings().engines.angr
  private readonly sessions = new Map<string, AngrSession>()
  private readonly probes = new Set<AngrProcess>()
  private readonly closingSessions = new Map<string, Promise<void>>()
  private detectionAbort = new AbortController()
  private installation?: Promise<AngrInstallation>
  private logger?: (id: string, message: string) => void
  private activeTasks = 0
  private readonly waiters: (() => void)[] = []
  configure(config: EngineConfiguration): void {
    this.detectionAbort.abort()
    this.detectionAbort = new AbortController()
    this.config = structuredClone(config)
    this.installation = undefined
  }
  setLogger(callback: (id: string, message: string) => void): void {
    this.logger = callback
  }
  private find(): Promise<AngrInstallation> {
    if (!this.installation)
      this.installation = findAngr(
        this.config,
        (p) => {
          this.probes.add(p)
          void p.closed.then(() => this.probes.delete(p))
        },
        this.detectionAbort.signal
      ).catch((error) => {
        this.installation = undefined
        throw error
      })
    return this.installation
  }
  async detect(): Promise<EngineInfo> {
    const base = {
      id: this.engineId,
      name: 'angr',
      enabled: this.config.enabled,
      projectUrl: 'https://angr.io/',
      executablePath: this.config.pythonPath ?? '',
      version: 'unknown',
      architectures: [],
      formats: [],
      decompiler: null,
      capabilities: {
        disassembly: false,
        linearDisassembly: false,
        cfg: false,
        decompiler: false,
        ir: false
      }
    }
    if (!this.config.enabled)
      return { ...base, available: false, status: 'Disabled', diagnostic: 'angr is disabled' }
    try {
      const { pythonPath, detection: d } = await this.find()
      return {
        ...base,
        version: d.versions.angr ?? 'unknown',
        pythonVersion: d.pythonVersion,
        pythonArchitecture: d.pythonArchitecture,
        dependencies: { ...d.versions },
        analysisModes: ['fast'],
        executablePath: pythonPath,
        available: true,
        status: 'Available',
        architectures: d.architectures,
        formats: d.formats,
        decompiler: 'angr',
        capabilities: {
          disassembly: true,
          linearDisassembly: true,
          cfg: d.verified.cfg,
          decompiler: d.verified.decompiler,
          ir: true
        },
        diagnostic: `Python ${d.pythonVersion} (${d.pythonArchitecture}); ${Object.entries(
          d.versions
        )
          .map(([k, v]) => `${k} ${v}`)
          .join(', ')}. CFG and decompiler self-test passed. ${d.diagnostic ?? ''}`
      }
    } catch (error) {
      const diagnostic = error instanceof Error ? error.message : String(error)
      const status = diagnostic.includes('Not Installed')
        ? 'Not Installed'
        : diagnostic.includes('Timeout') || diagnostic.includes('timed out')
          ? 'Timeout'
          : diagnostic.includes('Unsupported:')
            ? 'Unsupported'
            : diagnostic.includes('Misconfigured')
              ? 'Misconfigured'
              : 'Failed'
      return { ...base, available: false, status, diagnostic }
    }
  }
  async getVersion(): Promise<string> {
    return (await this.detect()).version
  }
  async getCapabilities(): Promise<EngineInfo['capabilities']> {
    return (await this.detect()).capabilities
  }
  async checkEngine(): Promise<import('../../../shared/types/index.ts').EngineStatus> {
    const info = await this.detect()
    return {
      available: info.available,
      rizinAvailable: false,
      rizinPath: info.executablePath,
      version: info.version,
      pluginLoaded: info.capabilities.decompiler,
      decompileAvailable: info.capabilities.decompiler,
      diagnostic: info.diagnostic,
      ...(!info.available ? { error: info.diagnostic } : {})
    }
  }
  isSessionValid(id: string): boolean {
    const session = this.sessions.get(id)
    return !!session && !session.closed && session.process.isAlive
  }
  private get(id: string): AngrSession {
    const s = this.sessions.get(id)
    if (!s || s.closed || !s.process.isAlive)
      throw new Error('Invalid angr session; reopen and analyze the file')
    return s
  }
  private async slot<T>(s: AngrSession, task: () => Promise<T>): Promise<T> {
    while (this.activeTasks >= (s.config.maxConcurrentTasks ?? 1)) {
      if (s.closed) throw new Error('angr session closed')
      await new Promise<void>((accept, reject) => {
        const wake = (): void => {
          s.abort.signal.removeEventListener('abort', cancel)
          accept()
        }
        const cancel = (): void => {
          const i = this.waiters.indexOf(wake)
          if (i >= 0) this.waiters.splice(i, 1)
          reject(new Error('angr session closed'))
        }
        s.abort.signal.addEventListener('abort', cancel, { once: true })
        this.waiters.push(wake)
      })
    }
    if (s.closed) throw new Error('angr session closed')
    this.activeTasks++
    try {
      return await task()
    } finally {
      this.activeTasks--
      this.waiters.shift()?.()
    }
  }
  private async query<T>(
    s: AngrSession,
    operation: string,
    params: Record<string, unknown>,
    schema: z.ZodType<T>,
    timeout?: number
  ): Promise<T> {
    const field = operationFields[operation]
    return this.slot(s, async () => {
      const start = performance.now()
      const packet = await s.process.request(
        operation,
        params,
        timeout ?? s.config.queryTimeoutMs ?? 60000
      )
      s.timings[operation] = (s.timings[operation] ?? 0) + performance.now() - start
      for (const warning of packet.warnings)
        if (!s.warnings.includes(warning) && s.warnings.length < 64) s.warnings.push(warning)
      if (field)
        s.fieldStatus[field] = {
          status:
            packet.status === 'success'
              ? 'fetched'
              : packet.status === 'partial'
                ? 'partial'
                : packet.status === 'unsupported'
                  ? 'unsupported'
                  : 'failed',
          ...(packet.warnings.length ? { warnings: [...packet.warnings] } : {}),
          ...(packet.error ? { error: packet.error.message } : {})
        }
      if (packet.status === 'unsupported' || packet.error?.code === 'UnsupportedCapability')
        throw new UnsupportedCapability('angr', packet.error?.message ?? operation)
      if (packet.status === 'failed')
        throw new Error(packet.error?.message ?? `angr ${operation} failed`)
      const parsed = schema.safeParse(packet.data)
      if (!parsed.success) {
        await s.process.close(
          'angr worker returned an invalid business response; session invalidated'
        )
        throw parsed.error
      }
      return parsed.data
    }).catch((error: unknown) => {
      if (field)
        s.fieldStatus[field] = {
          ...s.fieldStatus[field],
          status: error instanceof UnsupportedCapability ? 'unsupported' : 'failed',
          error: error instanceof Error ? error.message : String(error)
        }
      throw error
    })
  }
  async openBinary(
    path?: string,
    onCreated?: (id: string) => void
  ): Promise<{ sessionId: string; info: BinaryInfo }> {
    if (!path) throw new Error('Binary path is required')
    path = resolve(path)
    if (!(await stat(path)).isFile()) throw new Error('Binary path must be a regular file')
    const identity = await binaryIdentities.capture(path)
    const installation = await this.find()
    const id = randomUUID(),
      config = structuredClone(this.config),
      start = performance.now()
    const worker = new AngrProcess({
      pythonPath: installation.pythonPath,
      sessionId: id,
      maxResponseBytes: config.maxResponseBytes,
      maxWorkerMemory: config.maxWorkerMemory,
      log: (text) => this.logger?.(id, text)
    })
    const s: AngrSession = {
      id,
      path,
      config,
      process: worker,
      installation,
      identity,
      revision: 0,
      closed: false,
      abort: new AbortController(),
      warnings: [],
      timings: {},
      fieldStatus: {}
    }
    this.sessions.set(id, s)
    try {
      onCreated?.(id)
      s.info = await this.query(
        s,
        'open',
        {
          path,
          cfgFastOptions: config.cfgFastOptions ?? {},
          decompilerOptions: config.decompilerOptions ?? {},
          config: {
            maxResponseBytes: config.maxResponseBytes ?? 8 * 1024 * 1024,
            maxWorkerMemory: config.maxWorkerMemory ?? 2048
          }
        },
        schemas.binaryInfoSchema,
        config.startupTimeoutMs ?? 60000
      )
      await binaryIdentities.verify(identity)
      s.timings.workerStartupAndLoad = performance.now() - start
      return { sessionId: id, info: s.info }
    } catch (error) {
      await this.closeBinary(id)
      throw error
    }
  }
  async analyzeBinary(id: string, mode: 'fast' | 'full' = 'fast'): Promise<void> {
    const s = this.get(id)
    const result = await this.query(
      s,
      'analyze',
      { mode, cfgFastOptions: s.config.cfgFastOptions ?? {} },
      z.object({ analysisRevision: z.number().int().nonnegative() }),
      s.config.analysisTimeoutMs ?? s.config.timeoutMs
    )
    s.revision = result.analysisRevision
    s.fieldStatus = Object.fromEntries(
      [...new Set(Object.values(operationFields))].map((field) => [
        field,
        { status: 'not-fetched' }
      ])
    )
    s.irStage = undefined
  }
  async cancelAnalysis(id: string): Promise<void> {
    await this.closeBinary(id)
  }
  async closeBinary(id: string): Promise<void> {
    const existing = this.closingSessions.get(id)
    if (existing) return existing
    const s = this.sessions.get(id)
    if (!s) return
    s.closed = true
    s.abort.abort()
    this.sessions.delete(id)
    const closing = s.process.close()
    this.closingSessions.set(id, closing)
    try {
      await closing
    } finally {
      this.closingSessions.delete(id)
    }
  }
  async closeAll(): Promise<void> {
    this.detectionAbort.abort()
    this.detectionAbort = new AbortController()
    this.installation = undefined
    await Promise.all([...this.probes].map((p) => p.close()))
    await Promise.all([...this.sessions.keys()].map((id) => this.closeBinary(id)))
    await Promise.all([...this.closingSessions.values()])
  }
  async getBinaryInfo(id: string): Promise<z.output<typeof schemas.binaryInfoSchema>> {
    return this.query(this.get(id), 'getBinaryInfo', {}, schemas.binaryInfoSchema)
  }
  async getFunctions(id: string): Promise<z.output<typeof schemas.functionSchema>[]> {
    return this.query(this.get(id), 'getFunctions', {}, z.array(schemas.functionSchema))
  }
  async getStrings(id: string): Promise<z.output<typeof schemas.stringSchema>[]> {
    return this.query(this.get(id), 'getStrings', {}, z.array(schemas.stringSchema))
  }
  async getSymbols(id: string): Promise<z.output<typeof schemas.symbolSchema>[]> {
    return this.query(this.get(id), 'getSymbols', {}, z.array(schemas.symbolSchema))
  }
  async getImports(id: string): Promise<z.output<typeof schemas.importSchema>[]> {
    return this.query(this.get(id), 'getImports', {}, z.array(schemas.importSchema))
  }
  async getExports(id: string): Promise<z.output<typeof schemas.exportSchema>[]> {
    return this.query(this.get(id), 'getExports', {}, z.array(schemas.exportSchema))
  }
  async getSections(id: string): Promise<z.output<typeof schemas.sectionSchema>[]> {
    return this.query(this.get(id), 'getSections', {}, z.array(schemas.sectionSchema))
  }
  async getSegments(id: string): Promise<z.output<typeof schemas.segmentSchema>[]> {
    return this.query(this.get(id), 'getSegments', {}, z.array(schemas.segmentSchema))
  }
  async getDisassembly(
    id: string,
    address: string
  ): Promise<z.output<typeof schemas.instructionSchema>[]> {
    return this.query(
      this.get(id),
      'getDisassembly',
      { address: addressSchema.parse(address) },
      z.array(schemas.instructionSchema)
    )
  }
  async getLinearDisassembly(
    id: string,
    address: string,
    count = 128
  ): Promise<z.output<typeof schemas.instructionSchema>[]> {
    return this.query(
      this.get(id),
      'getLinearDisassembly',
      {
        address: addressSchema.parse(address),
        count: z.number().int().min(1).max(500).parse(count)
      },
      z.array(schemas.instructionSchema)
    )
  }
  async getBasicBlocks(
    id: string,
    address: string
  ): Promise<z.output<typeof schemas.blockSchema>[]> {
    return this.query(
      this.get(id),
      'getBasicBlocks',
      { address: addressSchema.parse(address) },
      z.array(schemas.blockSchema)
    )
  }
  async getControlFlowGraph(
    id: string,
    address: string
  ): Promise<z.output<typeof schemas.cfgSchema>> {
    return this.query(
      this.get(id),
      'getControlFlowGraph',
      { address: addressSchema.parse(address) },
      schemas.cfgSchema
    )
  }
  async getFunctionCallGraph(
    id: string,
    address: string
  ): Promise<z.output<typeof schemas.callGraphSchema>> {
    return this.query(
      this.get(id),
      'getFunctionCallGraph',
      { address: addressSchema.parse(address) },
      schemas.callGraphSchema
    )
  }
  async getXrefsTo(
    id: string,
    address: string
  ): Promise<z.output<typeof schemas.referenceSchema>[]> {
    return this.query(
      this.get(id),
      'getXrefsTo',
      { address: addressSchema.parse(address) },
      z.array(schemas.referenceSchema)
    )
  }
  async getXrefsFrom(
    id: string,
    address: string
  ): Promise<z.output<typeof schemas.referenceSchema>[]> {
    return this.query(
      this.get(id),
      'getXrefsFrom',
      { address: addressSchema.parse(address) },
      z.array(schemas.referenceSchema)
    )
  }
  async decompileFunction(
    id: string,
    address: string
  ): Promise<z.output<typeof schemas.decompileSchema>> {
    const s = this.get(id)
    return this.query(
      s,
      'decompileFunction',
      {
        address: addressSchema.parse(address),
        decompilerOptions: s.config.decompilerOptions ?? {}
      },
      schemas.decompileSchema,
      s.config.decompileTimeoutMs ?? 60000
    )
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
    if (language !== 'vex' && language !== 'ail') throw new UnsupportedCapability('angr', language)
    if (!Number.isInteger(limit) || limit < 1 || limit > 32768)
      throw new Error('Invalid IR detail limit')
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
    const offset = readIRCursor(context, cursor)
    const data = await this.query(
      s,
      'getIRDetail',
      { address, language, statementId, offset, limit },
      z.object({
        text: z.string().max(32769),
        nextOffset: z.number().int().nonnegative().nullish()
      })
    )
    return irDetailResult(context, statementId, 'text', data.text, data.nextOffset ?? undefined)
  }
  async getIRPage(
    id: string,
    address: string,
    language: IRLanguage,
    cursor?: string,
    limit = 250,
    filter: IRFilter = {}
  ): Promise<import('../../../shared/ir.ts').PagedIRResult> {
    validateIRRequest(address, limit, filter)
    if (language !== 'vex' && language !== 'ail') throw new UnsupportedCapability('angr', language)
    const s = this.get(id)
    const filtered = Object.keys(filter).length > 0
    const context = {
      sessionId: id,
      analysisRevision: s.revision,
      functionAddress: address,
      language,
      filter,
      configuration: s.config
    }
    const nativeCursor = filtered ? unbindIRCursor(context, cursor) : cursor
    const page = await this.query(
      s,
      'getIRPage',
      {
        address: addressSchema.parse(address),
        language: z.enum(['vex', 'ail']).parse(language),
        ...(nativeCursor ? { cursor: z.string().max(4096).parse(nativeCursor) } : {}),
        limit: z.number().int().min(1).max(500).parse(limit)
      },
      schemas.irPageSchema,
      language === 'ail' ? (s.config.decompileTimeoutMs ?? 60000) : undefined
    )
    if (
      page.sessionId !== id ||
      page.analysisRevision !== s.revision ||
      BigInt(page.functionAddress) !== BigInt(address) ||
      page.language !== language
    )
      throw new Error('angr IR page identity/revision mismatch')
    s.irStage = page.stage
    if (page.nextCursor || cursor)
      s.fieldStatus.ir = {
        status: 'partial',
        warnings: [...page.warnings, 'IR response contains a bounded subset of the full function']
      }
    s.fieldStatus[language] = structuredClone(s.fieldStatus.ir)
    return filtered
      ? {
          ...page,
          statements: page.statements.filter((row) => matchesIR(row, filter)),
          nextCursor: page.nextCursor ? bindIRCursor(context, page.nextCursor) : undefined,
          filter
        }
      : page
  }
  async getIntermediateRepresentation(id: string, address: string): Promise<IRResult> {
    return this.getIRPage(id, address, 'vex')
  }
  async getProvenance(id: string): Promise<AnalysisProvenance> {
    const s = this.get(id)
    await binaryIdentities.verify(s.identity)
    const data = await this.query(s, 'getProvenance', {}, schemas.provenanceSchema)
    if (
      data.sessionId !== id ||
      data.analysisRevision !== s.revision ||
      data.binarySha256 !== s.identity.binarySha256
    )
      throw new Error('angr provenance identity mismatch')
    return {
      ...data,
      pythonVersion: data.pythonVersion ?? s.installation.detection.pythonVersion,
      dependencies: data.versions ?? s.installation.detection.versions,
      cfgFastConfiguration: data.cfgFastOptions,
      decompilerConfiguration: data.decompilerOptions,
      irStage: s.irStage,
      fieldStatus: structuredClone(s.fieldStatus),
      warnings: [...new Set([...data.warnings, ...s.warnings])],
      timings: { ...data.timings, ...s.timings }
    }
  }
  async getHexData(
    id: string,
    address: string,
    length: number,
    mode: 'virtual' | 'offset' = 'virtual'
  ): Promise<HexByte[]> {
    const s = this.get(id)
    addressSchema.parse(address)
    z.number().int().min(1).max(4096).parse(length)
    z.enum(['virtual', 'offset']).parse(mode)
    await binaryIdentities.verify(s.identity)
    const segments = mode === 'virtual' ? await this.getSegments(id) : []
    const map = createVirtualAddressMapper(
      segments
        .filter((item) => item.addressSpace === s.info?.addressSpace && item.mapping !== 'unmapped')
        .map((item) => ({
          vaddr: item.address,
          vsize: item.virtualSize,
          paddr: item.offset,
          size: item.fileSize
        }))
    )
    const handle = await open(s.path, 'r'),
      rows: HexByte[] = [],
      start = BigInt(address)
    try {
      for (let i = 0; i < length;) {
        const point = start + BigInt(i),
          location = mode === 'offset' ? { kind: 'file' as const, offset: point } : map(point),
          display = `0x${point.toString(16)}`
        if (location.kind !== 'file') {
          rows.push({
            address: display,
            kind: location.kind,
            ...(location.kind === 'zero-fill' ? { value: 0 } : {})
          })
          i++
          continue
        }
        if (location.offset > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Unsafe file offset')
        let count = 1
        while (i + count < length) {
          const next =
            mode === 'offset'
              ? { kind: 'file' as const, offset: point + BigInt(count) }
              : map(point + BigInt(count))
          if (next.kind !== 'file' || next.offset !== location.offset + BigInt(count)) break
          count++
        }
        const buffer = Buffer.alloc(count),
          { bytesRead } = await handle.read(buffer, 0, count, Number(location.offset))
        for (let j = 0; j < bytesRead; j++)
          rows.push({
            address: `0x${(point + BigInt(j)).toString(16)}`,
            kind: 'file',
            fileOffset: `0x${(location.offset + BigInt(j)).toString(16)}`,
            value: buffer[j]
          })
        if (bytesRead < count && mode === 'offset') break
        for (let j = bytesRead; j < count; j++)
          rows.push({ address: `0x${(point + BigInt(j)).toString(16)}`, kind: 'unmapped' })
        i += count
      }
      return rows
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
    const s = this.get(id)
    await binaryIdentities.verify(s.identity)
    const statistics = await getFileStatistics(s.path, [], id)
    this.get(id)
    const [info, sections, segments, functions, strings, symbols, imports, exports] =
      await Promise.all([
        this.getBinaryInfo(id),
        this.getSections(id),
        this.getSegments(id),
        this.getFunctions(id),
        this.getStrings(id),
        this.getSymbols(id),
        this.getImports(id),
        this.getExports(id)
      ])
    return {
      info,
      hashes: statistics.hashes,
      counts: {
        functions: functions.length,
        strings: strings.length,
        symbols: symbols.length,
        imports: imports.length,
        exports: exports.length
      },
      sections,
      segments,
      entropy: {
        file: statistics.entropy.file,
        sections: sections.map((item) => ({ name: item.name, value: null }))
      },
      protections: { nx: 'unknown', pie: 'unknown', canary: 'unknown', relro: 'unknown' }
    }
  }
}
