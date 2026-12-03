import {
  validateIRRequest,
  readIRCursor,
  makeIRPage,
  matchesIR,
  detailContext,
  irDetailResult,
  detailChunk
} from './core/IRPaging.ts'
import type { IRLanguage, IRFilter, PagedIRResult, AngrIRStatement } from '../../shared/ir.ts'
import { getFileStatistics } from '../analysis/FileStatistics.ts'
import type { EngineId, EngineInfo, IRResult, EngineConfiguration } from '../../shared/engines.ts'
import { UnsupportedCapability, type BinaryAnalysisEngine } from './core/BinaryAnalysisEngine.ts'
import { execFile, spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { open, type FileHandle } from 'node:fs/promises'
import { promisify } from 'node:util'
import { basename, resolve } from 'node:path'
import { NulFrameDecoder } from './NulFrameDecoder.ts'
import { parseRizinJson } from './rizinJson.ts'
import { formatInstructionParts, parseAssemblyText } from '../../shared/assembly.ts'
import type {
  BinaryInfo,
  BinaryString,
  BinarySymbol,
  BinaryImport,
  BinaryExport,
  BinarySection,
  EngineCapabilities,
  JsonValue,
  BinaryFunction,
  Instruction,
  BasicBlock,
  ControlFlowGraph,
  FunctionCallGraph,
  CrossReference
} from '../../shared/types'
import type { BinaryOverview, BinarySegment, HexByte } from '../../shared/types'
import {
  assignInstructionsToBlocks,
  createCallGraphIndex,
  createVirtualAddressMapper,
  extractControlFlowEdges,
  loadCallGraphIndex
} from '../../shared/analysis-data.ts'

type Session = {
  id: string
  path: string
  proc: ChildProcessWithoutNullStreams
  fileHandle: FileHandle
  decoder: NulFrameDecoder
  pending?: { resolve: (v: string) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }
  chain: Promise<unknown>
  info: BinaryInfo
  cancelled: boolean
  closed: boolean
  state: 'starting' | 'ready' | 'closing' | 'failed'
  fileClosed: boolean
  callGraphIndex?: Promise<ReturnType<typeof createCallGraphIndex>>
  functionsCache?: Promise<BinaryFunction[]>
  sectionsCache?: Promise<BinarySection[]>
  segmentsCache?: Promise<BinarySegment[]>
  irConfiguration?: { executable: string; timeout: number }
  revision?: number
  rawInfo?: JsonObject
}
const hex = (v: unknown): string => {
  if (typeof v === 'string')
    return /^0x/i.test(v) ? `0x${v.slice(2).toLowerCase()}` : `0x${BigInt(v || 0).toString(16)}`
  if (typeof v === 'number' || typeof v === 'bigint') return `0x${BigInt(v).toString(16)}`
  return '0x0'
}
type JsonObject = { [key: string]: JsonValue }
const fieldString = (o: JsonObject, key: string, fallback = ''): string => {
  const value = o[key]
  return typeof value === 'string' || typeof value === 'number' ? String(value) : fallback
}
const fieldNumber = (o: JsonObject, key: string): number => {
  const value = o[key]
  return typeof value === 'number' ? value : 0
}
const arr = (x: JsonValue | undefined): JsonObject[] =>
  Array.isArray(x)
    ? x.filter((v): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v))
    : []
export class RizinEngine implements BinaryAnalysisEngine {
  readonly engineId: EngineId
  private executableOverride = ''
  private analysisTimeout = 300000
  constructor(engineId: EngineId = 'rizin') {
    this.engineId = engineId
  }
  configure(config: EngineConfiguration | string, timeoutMs = 300000): void {
    this.executableOverride = typeof config === 'string' ? config : config.executablePath
    this.analysisTimeout =
      typeof config === 'string' ? timeoutMs : (config.analysisTimeoutMs ?? config.timeoutMs)
    this.rizinPath = ''
    this.ghidra = false
  }
  async detect(): Promise<EngineInfo> {
    const status = await this.checkEngine()
    if (status.available) {
      try {
        await this.testPipeConnection()
      } catch (cause) {
        status.available = false
        status.error = `Pipe connection failed: ${String(cause)}`
      }
    }
    return {
      id: this.engineId,
      name: this.engineId === 'rizin' ? 'Rizin' : 'radare2',
      version: status.version,
      executablePath: status.rizinPath ?? '',
      available: status.available,
      enabled: true,
      architectures: [],
      formats: [],
      capabilities: {
        disassembly: status.available,
        linearDisassembly: status.available,
        cfg: status.available,
        decompiler: status.pluginLoaded,
        ir: status.available
      },
      decompiler: status.pluginLoaded
        ? this.engineId === 'rizin'
          ? 'rz-ghidra'
          : 'r2ghidra'
        : null,
      diagnostic: status.error ?? status.diagnostic ?? '',
      projectUrl:
        this.engineId === 'rizin'
          ? 'https://github.com/rizinorg/rizin'
          : 'https://github.com/radareorg/radare2'
    }
  }
  private async testPipeConnection(): Promise<void> {
    const args =
      this.engineId === 'rizin'
        ? ['-0', '-N', '-x', 'malloc://1']
        : ['-q0', '-N', '-e', 'scr.color=0', 'malloc://1']
    const child = spawn(this.rizinPath, args, { stdio: ['pipe', 'pipe', 'pipe'] })
    const decoder = new NulFrameDecoder(1024 * 1024)
    await new Promise<void>((resolve, reject) => {
      let settled = false
      const finish = (cause?: Error): void => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        child.once('close', () => {
          if (cause) reject(cause)
          else resolve()
        })
        child.kill('SIGKILL')
      }
      const timer = setTimeout(() => finish(new Error('NUL pipe handshake timed out')), 5000)
      child.on('error', finish)
      child.on('exit', () => finish(new Error('Engine exited before a JSON response')))
      child.stderr.resume()
      child.stdout.on('data', (chunk: Buffer) => {
        try {
          for (const frame of decoder.push(chunk)) {
            const value = parseRizinJson(frame)
            if (!value || typeof value !== 'object' || Array.isArray(value))
              throw new Error('Invalid ij response')
            finish()
          }
        } catch (cause) {
          finish(cause instanceof Error ? cause : new Error(String(cause)))
        }
      })
      child.stdin.on('error', finish)
      child.stdin.write('ij\n')
    })
  }
  async getVersion(): Promise<string> {
    return (await this.checkEngine()).version
  }
  async getCapabilities(): Promise<EngineInfo['capabilities']> {
    return (await this.detect()).capabilities
  }
  async getLinearDisassembly(id: string, address: string, count = 128): Promise<Instruction[]> {
    if (!Number.isInteger(count) || count < 1 || count > 1024)
      throw new Error('Invalid instruction count')
    const rows = arr(await this.json(this.get(id), `pdj ${count} @ ${hex(address)}`))
    return rows.map((row) => {
      const parts = parseAssemblyText(fieldString(row, 'disasm') || fieldString(row, 'opcode'))
      return {
        address: hex(row.offset),
        bytes: fieldString(row, 'bytes'),
        mnemonic: parts.mnemonic,
        operands: parts.operands,
        jump: row.jump !== undefined ? hex(row.jump) : undefined
      }
    })
  }
  async getIRStatementDetail(
    id: string,
    address: string,
    language: IRLanguage,
    statementId: string,
    cursor?: string,
    limit = 32768
  ): Promise<import('../../shared/ir.ts').IRStatementDetail> {
    validateIRRequest(address, 1)
    if (language !== (this.engineId === 'rizin' ? 'rizin-il' : 'esil'))
      throw new UnsupportedCapability(this.engineId, language)
    const s = this.get(id)
    const context = detailContext(
      {
        sessionId: id,
        analysisRevision: s.revision ?? 0,
        functionAddress: hex(address),
        language,
        configuration: s.irConfiguration
      },
      statementId
    )
    const offset = readIRCursor(context, cursor)
    const parts = statementId.split(':')
    if (parts.length !== 2 || parts.some((part) => !/^0x[\da-f]{1,16}$/i.test(part)))
      throw new Error('Invalid IR statement identity')
    const blocks = arr(await this.json(s, `afbj @ ${hex(address)}`))
    const block = blocks.find((row) => hex(row.addr) === parts[0])
    if (
      !block ||
      BigInt(parts[1]) < BigInt(parts[0]) ||
      BigInt(parts[1]) >= BigInt(parts[0]) + BigInt(String(block.size))
    )
      throw new Error('IR statement outside function')
    const row = arr(await this.json(s, `aoj 1 @ ${parts[1]}`))[0]
    const raw = language === 'rizin-il' ? row?.rzil : row?.esil
    if (raw === undefined) throw new UnsupportedCapability(this.engineId, 'IR detail unavailable')
    const chunk = detailChunk(typeof raw === 'string' ? raw : JSON.stringify(raw), offset, limit)
    return irDetailResult(
      context,
      statementId,
      typeof raw === 'string' ? 'text' : 'json',
      chunk.text,
      chunk.nextOffset
    )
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
    if (language !== (this.engineId === 'rizin' ? 'rizin-il' : 'esil'))
      throw new UnsupportedCapability(this.engineId, language)
    const s = this.get(id)
    const context = {
      sessionId: id,
      analysisRevision: s.revision ?? 0,
      functionAddress: hex(address),
      language,
      filter,
      configuration: s.irConfiguration
    }
    let offset = readIRCursor(context, cursor)
    const blocks = arr(await this.json(s, `afbj @ ${hex(address)}`))
    if (!blocks.length)
      throw new UnsupportedCapability(this.engineId, 'IR: no analyzed function blocks')
    const statements: AngrIRStatement[] = []
    const warnings: string[] = []
    let index = 0
    let next: number | undefined
    outer: for (const block of blocks) {
      const start = BigInt(hex(block.addr))
      const end = start + BigInt(String(block.size ?? 0))
      if (offset >= index + Number(end - start)) {
        index += Number(end - start)
        continue
      }
      let position = start + BigInt(Math.max(0, offset - index))
      while (position < end) {
        const rows = arr(await this.json(s, `aoj ${Math.min(limit, 64)} @ ${hex(position)}`))
        if (!rows.length) {
          warnings.push(`No instruction analysis at ${hex(position)}`)
          break
        }
        const previousPosition = position
        for (const row of rows) {
          const at = BigInt(hex(row.addr ?? row.offset))
          if (at >= end) break
          const size = fieldNumber(row, 'size')
          if (size <= 0 || at < position)
            throw new Error('Invalid instruction analysis; IR cannot advance')
          const raw = language === 'rizin-il' ? row.rzil : row.esil
          const supported =
            language === 'rizin-il'
              ? !!raw && typeof raw === 'object'
              : typeof raw === 'string' && raw.length > 0
          const statement: AngrIRStatement = {
            id: `${hex(block.addr)}:${hex(at)}`,
            index: index + Number(at - start),
            kind: supported ? 'instruction' : 'unsupported',
            blockAddress: hex(block.addr),
            address: hex(at),
            mapped: true,
            text: supported
              ? typeof raw === 'string'
                ? raw
                : JSON.stringify(raw)
              : 'Unsupported instruction lifting',
            details: { raw: raw ?? null, assembly: row.opcode ?? null, bytes: row.bytes ?? null },
            opcode:
              typeof raw === 'object' && raw && !Array.isArray(raw)
                ? fieldString(raw, 'opcode')
                : undefined
          }
          const nextOffset = index + Number(at - start) + size
          if (matchesIR(statement, filter)) {
            if (Buffer.byteLength(JSON.stringify(statement)) > 32768) {
              statement.text = statement.text.slice(0, 8192)
              statement.details = {
                truncated: true,
                detailAvailable: true,
                assembly: row.opcode ?? null,
                bytes: row.bytes ?? null
              }
              warnings.push(`IRTruncated: load full operation detail at ${statement.address}`)
            }
            statements.push(statement)
            if (!supported) warnings.push(`Unsupported lifting at ${statement.address}`)
          }
          position = at + BigInt(size)
          if (
            statements.length >= limit ||
            Buffer.byteLength(JSON.stringify(statements)) > 2 * 1024 * 1024
          ) {
            next = nextOffset
            break outer
          }
        }
        if (position === previousPosition)
          throw new Error('IR instruction analysis did not advance')
        if (BigInt(hex(rows.at(-1)?.addr ?? rows.at(-1)?.offset)) < position && position >= end)
          break
      }
      index += Number(end - start)
      offset = index
    }
    return makeIRPage(context, statements, next, [...new Set(warnings)])
  }
  async getIntermediateRepresentation(id: string, address: string): Promise<IRResult> {
    return this.getIRPage(id, address, this.engineId === 'rizin' ? 'rizin-il' : 'esil')
  }
  private sessions = new Map<string, Session>()
  async closeAll(): Promise<void> {
    await Promise.all([...this.sessions.keys()].map((id) => this.closeBinary(id).catch(() => {})))
  }
  private rizinPath = ''
  private version = 'unknown'
  private ghidra = false
  async checkEngine(): Promise<EngineCapabilities> {
    const run = promisify(execFile)
    const configured =
      this.executableOverride ||
      (this.engineId === 'rizin'
        ? process.env.BINARY_STUDIO_RIZIN
        : process.env.BINARY_STUDIO_RADARE2)
    const executableName = this.engineId === 'rizin' ? 'rizin' : 'radare2'
    const candidates = configured
      ? [configured]
      : [
          executableName,
          `/opt/homebrew/bin/${executableName}`,
          `/usr/local/bin/${executableName}`,
          `/opt/homebrew/opt/${executableName}/bin/${executableName}`,
          `/usr/local/opt/${executableName}/bin/${executableName}`
        ]
    let failure: unknown
    for (const executable of candidates) {
      try {
        const { stdout } = await run(executable, ['-v'], { timeout: 5000 })
        this.rizinPath = executable
        if (!executable.includes('/')) {
          try {
            this.rizinPath =
              (await run('/usr/bin/which', [executable], { timeout: 1000 })).stdout.trim() ||
              executable
          } catch {
            /* Keep PATH-resolvable command on platforms without which. */
          }
        }
        this.version = stdout.trim().split('\n')[0]
        if (!new RegExp(this.engineId === 'rizin' ? 'rizin' : 'radare2', 'i').test(this.version))
          throw new Error('Executable is not the selected engine')
      } catch (cause) {
        failure = cause
        continue
      }
      try {
        const { stdout, stderr } = await run(
          executable,
          ['-q', '-N', '-e', 'scr.color=0', '-c', 'pdg?', 'malloc://1'],
          { timeout: 5000 }
        )
        this.ghidra = this.hasDecompilerCommand(stdout + stderr)
      } catch {
        this.ghidra = false
      }
      return {
        available: true,
        rizinAvailable: true,
        version: this.version,
        decompileAvailable: false,
        pluginLoaded: this.ghidra,
        diagnostic: this.ghidra
          ? 'Ghidra plugin loaded; decompilation is verified per function'
          : 'Ghidra plugin commands are unavailable',
        rizinPath: this.rizinPath
      }
    }
    this.rizinPath = ''
    return {
      available: false,
      rizinAvailable: false,
      pluginLoaded: false,
      decompileAvailable: false,
      version: 'unknown',
      error: String(failure)
    }
  }
  async openBinary(
    file?: string,
    onCreated?: (sessionId: string) => void
  ): Promise<{ sessionId: string; info: BinaryInfo }> {
    if (!file) throw new Error('A binary path is required')
    const path = resolve(file)
    if (!existsSync(path)) throw new Error('Binary file does not exist')
    if (!this.rizinPath) await this.checkEngine()
    if (!this.rizinPath) throw new Error('Rizin is unavailable')
    const fileHandle = await open(path, 'r')
    const stat = await fileHandle.stat().catch(async (cause: unknown) => {
      await fileHandle.close()
      throw cause
    })
    if (!stat.isFile()) {
      await fileHandle.close()
      throw new Error('Binary path must be a regular file')
    }
    const proc = spawn(
      this.rizinPath,
      this.engineId === 'rizin'
        ? ['-0', '-N', '-x', path]
        : ['-q0', '-N', '-e', 'scr.color=0', path],
      { stdio: ['pipe', 'pipe', 'pipe'] }
    )
    const s: Session = {
      id: randomUUID(),
      path,
      proc,
      fileHandle,
      decoder: new NulFrameDecoder(),
      chain: Promise.resolve(),
      irConfiguration: { executable: this.rizinPath, timeout: this.analysisTimeout },
      cancelled: false,
      closed: false,
      state: 'starting',
      fileClosed: false,
      info: {
        path,
        name: basename(path),
        format: 'Unknown',
        arch: 'Unknown',
        bits: 0,
        entry: '0x0',
        size: '0',
        engineVersion: this.version,
        engineId: this.engineId,
        decompilerAvailable: this.ghidra
      }
    }
    this.sessions.set(s.id, s)
    proc.stdout.on('data', (d) => this.consume(s, d))
    proc.stderr.on('data', (d) => this.log?.(s.id, d.toString()))
    proc.on('exit', () => {
      s.state = s.state === 'closing' ? 'closing' : 'failed'
      s.closed = true
      this.sessions.delete(s.id)
      if (s.pending) {
        clearTimeout(s.pending.timer)
        s.pending.reject(new Error('Rizin process exited'))
        s.pending = undefined
      }
      void this.releaseFile(s)
    })
    proc.on('error', (cause) => this.failSession(s, cause))
    try {
      onCreated?.(s.id)
      const info = parseRizinJson(await this.command(s, 'ij'))
      const infoObject = (info && typeof info === 'object' ? info : {}) as JsonObject
      const bin = (
        infoObject.bin && typeof infoObject.bin === 'object' ? infoObject.bin : {}
      ) as JsonObject
      s.info = {
        ...s.info,
        format: String(
          bin.class ||
            bin.bintype ||
            (infoObject.core as JsonObject | undefined)?.format ||
            'Unknown'
        ),
        arch: String(bin.arch || bin.machine || 'Unknown'),
        bits: Number(bin.bits) || 0,
        entry: hex(bin.entry ?? bin.baddr),
        base: bin.baddr !== undefined ? hex(bin.baddr) : undefined,
        endian: fieldString(bin, 'endian') || undefined,
        size: String((infoObject.core as JsonObject | undefined)?.size ?? bin.binsz ?? 0)
      }
      s.rawInfo = bin
      s.state = 'ready'
      return { sessionId: s.id, info: s.info }
    } catch (cause) {
      await this.closeBinary(s.id).catch(() => {})
      throw cause
    }
  }
  private log?: (id: string, msg: string) => void
  setLogger(fn: (id: string, msg: string) => void): void {
    this.log = fn
  }
  private consume(s: Session, d: Buffer): void {
    let frames: string[]
    try {
      frames = s.decoder.push(d)
    } catch (cause) {
      this.failSession(s, cause instanceof Error ? cause : new Error(String(cause)))
      return
    }
    for (const payload of frames) {
      if (s.pending) {
        const pending = s.pending
        s.pending = undefined
        clearTimeout(pending.timer)
        pending.resolve(payload)
      } else if (payload.trim())
        this.log?.(s.id, `Unexpected Rizin frame: ${payload.slice(0, 200)}`)
    }
  }
  private async releaseFile(s: Session): Promise<void> {
    if (s.fileClosed) return
    s.fileClosed = true
    await s.fileHandle.close().catch(() => {})
  }
  private failSession(s: Session, cause: Error): void {
    if (s.state === 'failed' || s.state === 'closing') return
    s.state = 'failed'
    s.closed = true
    this.sessions.delete(s.id)
    if (s.pending) {
      clearTimeout(s.pending.timer)
      s.pending.reject(cause)
      s.pending = undefined
    }
    void this.releaseFile(s)
    if (s.proc.exitCode === null && s.proc.signalCode === null) s.proc.kill('SIGKILL')
    this.log?.(s.id, `Rizin session failed: ${cause.message}`)
  }
  private command(s: Session, cmd: string, timeout = 30000): Promise<string> {
    const run = async (): Promise<string> =>
      new Promise<string>((resolve, reject) => {
        if (s.state === 'closing' || s.state === 'failed' || s.closed || s.proc.killed)
          return reject(new Error('Rizin process closed'))
        s.pending = {
          resolve,
          reject,
          timer: setTimeout(
            () => {
              const pending = s.pending
              s.pending = undefined
              s.state = 'failed'
              s.closed = true
              this.sessions.delete(s.id)
              void this.releaseFile(s)
              s.proc.kill('SIGKILL')
              pending?.reject(
                new Error(
                  `Rizin command timed out; session terminated to preserve protocol: ${cmd}`
                )
              )
            },
            Math.min(timeout, this.analysisTimeout)
          )
        }
        s.proc.stdin.write(`${cmd}\n`)
      })
    const next = s.chain.then(run, run)
    s.chain = next.catch(() => {})
    return next as Promise<string>
  }
  private async json(s: Session, cmd: string): Promise<JsonValue> {
    const output = await this.command(s, cmd)
    let value: JsonValue
    try {
      value = parseRizinJson(output)
    } catch (cause) {
      if (this.engineId === 'radare2')
        throw new Error(
          `radare2 returned invalid JSON for ${cmd.split(' ')[0]}: ${String(cause)}`,
          { cause }
        )
      throw cause
    }
    if (this.engineId === 'radare2') {
      const command = cmd.split(' ')[0]!
      const arrayCommands = new Set([
        'aflj',
        'afbj',
        'pdj',
        'isj',
        'iij',
        'iEj',
        'iSj',
        'iSSj',
        'axtj',
        'axfj'
      ])
      if (arrayCommands.has(command) && !Array.isArray(value))
        throw new UnsupportedCapability(this.engineId, `${command}: incompatible JSON schema`)
      if (
        command === 'pdfj' &&
        (!value || typeof value !== 'object' || Array.isArray(value) || !Array.isArray(value.ops))
      )
        throw new UnsupportedCapability(this.engineId, 'pdfj: incompatible JSON schema')
    }
    return this.normalizeEngineJson(value, cmd)
  }
  protected hasDecompilerCommand(output: string): boolean {
    return /\bpdgj\b/.test(output)
  }
  protected normalizeEngineJson(value: JsonValue, cmd: string): JsonValue {
    void cmd
    return value
  }
  protected async query(id: string, cmd: string): Promise<JsonValue> {
    return this.json(this.get(id), cmd)
  }
  private get(id: string): Session {
    const s = this.sessions.get(id)
    if (!s) throw new Error('Invalid analysis session')
    return s
  }
  async analyzeBinary(id: string, mode: 'fast' | 'full' = 'full'): Promise<void> {
    const s = this.get(id)
    s.cancelled = false
    s.revision = (s.revision ?? 0) + 1
    s.callGraphIndex = undefined
    s.functionsCache = undefined
    s.sectionsCache = undefined
    s.segmentsCache = undefined
    const command = mode === 'fast' ? 'aa' : 'aaa'
    this.log?.(id, `Starting ${mode} static analysis (${command})…`)
    await this.command(
      s,
      command,
      Math.min(mode === 'fast' ? 120000 : 300000, this.analysisTimeout)
    )
    this.log?.(id, `${mode} analysis complete.`)
  }
  async cancelAnalysis(id: string): Promise<void> {
    const s = this.get(id)
    s.cancelled = true
    this.log?.(id, 'Analysis cancellation requested; stopping the Rizin session.')
    await this.closeBinary(id)
  }
  async closeBinary(id: string): Promise<void> {
    const s = this.sessions.get(id)
    if (!s || s.state === 'closing') return
    s.state = 'closing'
    this.sessions.delete(id)
    s.closed = true
    await this.releaseFile(s)
    if (s.pending) {
      clearTimeout(s.pending.timer)
      s.pending.reject(new Error('Rizin session closed'))
      s.pending = undefined
    }
    if (s.proc.exitCode !== null || s.proc.signalCode !== null) return
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        s.proc.kill('SIGKILL')
        resolve()
      }, 1500)
      s.proc.once('exit', () => {
        clearTimeout(timer)
        resolve()
      })
      s.proc.kill('SIGTERM')
    })
  }
  async getBinaryInfo(id: string): Promise<BinaryInfo> {
    return this.get(id).info
  }
  async getFunctions(id: string): Promise<BinaryFunction[]> {
    const session = this.get(id)
    if (!session.functionsCache)
      session.functionsCache = this.json(session, 'aflj')
        .then((value) =>
          arr(value).map((f) => ({
            name: String(f.name || f.demname || hex(f.offset)),
            address: hex(f.offset),
            size: String(f.size ?? 0),
            bits: Number(f.bits) || 0,
            type: String(f.type || 'fcn')
          }))
        )
        .catch((cause: unknown) => {
          session.functionsCache = undefined
          throw cause
        })
    return session.functionsCache
  }
  async getDisassembly(id: string, address: string): Promise<Instruction[]> {
    const response = await this.json(this.get(id), `pdfj @ ${hex(address)}`)
    const payload =
      response && typeof response === 'object' && !Array.isArray(response)
        ? (response as JsonObject)
        : {}
    const rows = arr(Array.isArray(response) ? response : payload.ops)
    return rows.map((i) => {
      const formatted =
        typeof i.op_str === 'string'
          ? formatInstructionParts(String(i.mnemonic || ''), i.op_str)
          : parseAssemblyText(String(i.disasm || i.opcode || i.mnemonic || ''))
      return {
        address: hex(i.offset),
        bytes: Array.isArray(i.bytes)
          ? i.bytes.map((b) => Number(b).toString(16).padStart(2, '0')).join(' ')
          : typeof i.bytes === 'string' && /^[\da-f]+$/i.test(i.bytes)
            ? i.bytes.match(/.{1,2}/g)?.join(' ') || i.bytes
            : String(i.bytes || ''),
        mnemonic: formatted.mnemonic,
        operands: formatted.operands,
        comment: typeof i.comment === 'string' ? i.comment : undefined,
        functionName: typeof i.fcn_name === 'string' ? i.fcn_name : undefined,
        jump: i.jump != null ? hex(i.jump) : undefined,
        fail: i.fail != null ? hex(i.fail) : undefined
      }
    })
  }
  async getBasicBlocks(id: string, address: string): Promise<BasicBlock[]> {
    const f = await this.json(this.get(id), `afbj @ ${hex(address)}`)
    const blocks = arr(f).map((b) => ({
      address: hex(b.addr),
      size: String(b.size || 0),
      instructions: [] as Instruction[],
      jump: b.jump != null ? hex(b.jump) : undefined,
      fail: b.fail != null ? hex(b.fail) : undefined,
      edges: this.blockEdges(b)
    }))
    const instructions = await this.getDisassembly(id, address)
    return assignInstructionsToBlocks(blocks, instructions)
  }
  private blockEdges(block: JsonObject): { target?: string; kind: string }[] {
    return extractControlFlowEdges(block)
  }
  async getControlFlowGraph(id: string, address: string): Promise<ControlFlowGraph> {
    const blocks = await this.getBasicBlocks(id, address),
      edges: ControlFlowGraph['edges'] = []
    for (const b of blocks) {
      for (const edge of b.edges || [])
        edges.push({
          source: b.address,
          ...(edge.target ? { target: edge.target } : {}),
          kind: edge.kind
        })
      if (!b.edges?.length && b.jump)
        edges.push({ source: b.address, target: b.jump, kind: 'jump' })
      if (!b.edges?.length && b.fail)
        edges.push({ source: b.address, target: b.fail, kind: 'fail' })
    }
    return { blocks, edges }
  }
  async getFunctionCallGraph(id: string, address: string): Promise<FunctionCallGraph> {
    const selectedAddress = hex(address)
    const session = this.get(id)
    const cache = {
      get value() {
        return session.callGraphIndex
      },
      set value(value: Session['callGraphIndex']) {
        session.callGraphIndex = value
      }
    }
    const index = await loadCallGraphIndex(cache, () =>
      this.json(session, 'agc json').then((response) => {
        if (!response || Array.isArray(response) || typeof response !== 'object')
          throw new Error('Rizin returned an invalid function call graph')
        const rows = arr((response as JsonObject).nodes).flatMap((row) => {
          const nodeId = fieldNumber(row, 'id')
          if (!Number.isInteger(nodeId) || row.offset === undefined) return []
          return [
            {
              id: nodeId,
              offset:
                typeof row.offset === 'number' || typeof row.offset === 'string' ? row.offset : '0',
              title: fieldString(row, 'title') || undefined,
              out_nodes: Array.isArray(row.out_nodes) ? row.out_nodes : []
            }
          ]
        })
        return createCallGraphIndex(rows)
      })
    )
    const selected = [...index.nodes].find(([, node]) => node.address === selectedAddress)
    if (!selected) return { nodes: [], edges: [] }
    const [selectedId] = selected
    const relatedIds = new Set([
      selectedId,
      ...(index.outgoing.get(selectedId) || []),
      ...(index.incoming.get(selectedId) || [])
    ])
    const relatedAddresses = new Set(
      [...relatedIds].map((nodeId) => index.nodes.get(nodeId)!.address)
    )
    const allEdges = [...relatedIds].flatMap((sourceId) =>
      [...(index.outgoing.get(sourceId) || [])]
        .filter((targetId) => relatedIds.has(targetId))
        .map((targetId) => ({
          source: index.nodes.get(sourceId)!.address,
          target: index.nodes.get(targetId)!.address
        }))
    )
    return {
      nodes: [...index.nodes.values()]
        .filter((node) => relatedAddresses.has(node.address))
        .map(({ address: nodeAddress, name }) => ({ address: nodeAddress, name })),
      edges: allEdges.filter(
        (edge) => relatedAddresses.has(edge.source) && relatedAddresses.has(edge.target)
      )
    }
  }
  async getStrings(id: string): Promise<BinaryString[]> {
    const result = await this.json(this.get(id), 'izj')
    const stringRows = Array.isArray(result) ? result : (result as JsonObject)?.strings
    return arr(stringRows as JsonValue | undefined).flatMap((row) => {
      const value = fieldString(row, 'string')
      if (!value) return []
      return [
        {
          address: hex(row.vaddr ?? row.offset),
          size: fieldNumber(row, 'size'),
          length: fieldNumber(row, 'length'),
          string: value,
          type: fieldString(row, 'type') || undefined
        }
      ]
    })
  }
  async getSymbols(id: string): Promise<BinarySymbol[]> {
    return arr(await this.json(this.get(id), 'isj')).map((x) => ({
      name: fieldString(x, 'name'),
      address: hex(x.vaddr ?? x.offset),
      size: fieldString(x, 'size') || undefined,
      type: fieldString(x, 'type') || undefined,
      bind: fieldString(x, 'bind') || undefined,
      ordinal: fieldNumber(x, 'ordinal') || undefined
    }))
  }
  async getImports(id: string): Promise<BinaryImport[]> {
    return arr(await this.json(this.get(id), 'iij')).map((x) => ({
      name: fieldString(x, 'name'),
      ordinal: fieldNumber(x, 'ordinal') || undefined,
      plt: x.plt != null ? hex(x.plt) : undefined,
      bind: fieldString(x, 'bind') || undefined,
      type: fieldString(x, 'type') || undefined,
      library: fieldString(x, 'libname') || undefined
    }))
  }
  async getExports(id: string): Promise<BinaryExport[]> {
    return arr(await this.json(this.get(id), 'iEj')).map((x) => ({
      name: fieldString(x, 'name'),
      address: hex(x.vaddr ?? x.offset),
      size: fieldString(x, 'size') || undefined,
      type: fieldString(x, 'type') || undefined,
      ordinal: fieldNumber(x, 'ordinal') || undefined
    }))
  }
  async getSections(id: string): Promise<BinarySection[]> {
    const session = this.get(id)
    if (!session.sectionsCache)
      session.sectionsCache = this.json(session, 'iSj')
        .then((value) =>
          arr(value).map((x) => ({
            name: fieldString(x, 'name'),
            address: hex(x.vaddr ?? x.paddr),
            offset: hex(x.paddr ?? x.offset),
            size: fieldString(x, 'size'),
            vsize: fieldString(x, 'vsize') || undefined,
            permissions: fieldString(x, 'perm') || undefined,
            type: fieldString(x, 'type') || undefined
          }))
        )
        .catch((cause: unknown) => {
          session.sectionsCache = undefined
          throw cause
        })
    return session.sectionsCache
  }
  async getSegments(id: string): Promise<BinarySegment[]> {
    const session = this.get(id)
    if (!session.segmentsCache)
      session.segmentsCache = this.json(session, 'iSSj')
        .then(async (value): Promise<BinarySegment[]> => {
          if (!arr(value).length) {
            // PE maps real sections; iSSj has no program headers for this format.
            return (await this.getSections(id)).map((section) => ({
              ...section,
              type: 'section-mapping',
              fileSize: section.size,
              virtualSize: section.vsize ?? section.size,
              mapping:
                BigInt(section.vsize ?? section.size) > BigInt(section.size)
                  ? 'zero-fill'
                  : 'file-backed'
            }))
          }
          return arr(value).map((row) => {
            const size = fieldString(row, 'size', '0')
            const virtualSize = fieldString(row, 'vsize', size)
            return {
              name: fieldString(row, 'name', 'Unknown'),
              address: hex(row.vaddr),
              offset: hex(row.paddr),
              size,
              fileSize: size,
              virtualSize,
              vsize: virtualSize,
              permissions: fieldString(row, 'perm') || undefined,
              type: 'segment',
              mapping:
                BigInt(virtualSize) > BigInt(size)
                  ? ('zero-fill' as const)
                  : ('file-backed' as const)
            }
          })
        })
        .catch((cause: unknown) => {
          session.segmentsCache = undefined
          throw cause
        })
    return session.segmentsCache!
  }
  private async readExact(offset: bigint, length: number, fileHandle: FileHandle): Promise<Buffer> {
    if (!Number.isSafeInteger(Number(offset)) || offset < 0n)
      throw new Error('File offset is outside the safe read range')
    const buffer = Buffer.alloc(length)
    const { bytesRead } = await fileHandle.read(buffer, 0, length, Number(offset))
    return buffer.subarray(0, bytesRead)
  }
  async getBinaryOverview(id: string): Promise<BinaryOverview> {
    const session = this.get(id)
    const [sections, segments, functions, strings, symbols, imports, exports] = await Promise.all([
      this.getSections(id),
      this.getSegments(id),
      this.getFunctions(id),
      this.getStrings(id),
      this.getSymbols(id),
      this.getImports(id),
      this.getExports(id)
    ])
    const statistics = await getFileStatistics(session.info.path, sections, id)
    this.get(id)
    const protection = (key: string): 'enabled' | 'disabled' | 'unknown' =>
      typeof session.rawInfo?.[key] === 'boolean'
        ? session.rawInfo[key]
          ? 'enabled'
          : 'disabled'
        : 'unknown'
    return {
      info: session.info,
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
      entropy: statistics.entropy,
      protections: {
        nx: protection('nx'),
        pie: protection('pie'),
        canary: protection('canary'),
        relro: protection('relrocs')
      }
    }
  }
  async refs(id: string, address: string, cmd: string): Promise<CrossReference[]> {
    return arr(await this.json(this.get(id), `${cmd} @ ${hex(address)}`)).map((x) => ({
      from: hex(x.from),
      to: hex(x.to),
      type: String(x.type || 'code'),
      flag: typeof x.flag === 'string' ? x.flag : undefined
    }))
  }
  async getXrefsTo(id: string, a: string): Promise<CrossReference[]> {
    return this.refs(id, a, 'axtj')
  }
  async getXrefsFrom(id: string, a: string): Promise<CrossReference[]> {
    return this.refs(id, a, 'axfj')
  }
  async getHexBytes(
    id: string,
    address: string,
    length: number,
    mode: 'virtual' | 'offset' = 'virtual'
  ): Promise<number[]> {
    const session = this.get(id)
    if (!Number.isInteger(length) || length < 1 || length > 4096)
      throw new Error('Hex read length must be 1–4096')
    if (!/^0x[0-9a-f]+$/i.test(address)) throw new Error('Invalid hex address')
    if (mode === 'offset') {
      const offset = BigInt(address)
      const fileSize = BigInt(session.info.size)
      if (offset > BigInt(Number.MAX_SAFE_INTEGER))
        throw new Error('File offset exceeds the safe filesystem read range')
      if (offset < 0n || offset > fileSize) throw new Error('File offset is outside the binary')
      const available = Number(fileSize - offset)
      return [...(await this.readExact(offset, Math.min(length, available), session.fileHandle))]
    }
    const rows = await this.getHexData(id, address, length, mode)
    if (rows.some((row) => row.kind === 'unmapped'))
      throw new Error('Virtual range includes unmapped bytes')
    return rows.map((row) => row.value ?? 0)
  }
  async getHexData(
    id: string,
    address: string,
    length: number,
    mode: 'virtual' | 'offset' = 'virtual'
  ): Promise<HexByte[]> {
    const session = this.get(id)
    if (!Number.isInteger(length) || length < 1 || length > 4096)
      throw new Error('Hex read length must be 1–4096')
    if (!/^0x[0-9a-f]+$/i.test(address)) throw new Error('Invalid hex address')
    const start = BigInt(address)
    if (mode === 'offset') {
      const bytes = await this.readExact(start, length, session.fileHandle)
      return Array.from({ length: bytes.length }, (_, index) => ({
        address: hex(start + BigInt(index)),
        value: bytes[index],
        kind: 'file' as const,
        fileOffset: hex(start + BigInt(index))
      }))
    }
    const segments = (await this.getSegments(id)).map((row) => ({
      vaddr: row.address,
      vsize: row.virtualSize,
      paddr: row.offset,
      size: row.fileSize
    }))
    const mapAddress = createVirtualAddressMapper(segments)
    const mappings = Array.from({ length }, (_, index) => mapAddress(start + BigInt(index)))
    const output: HexByte[] = mappings.map((mapping, index) => ({
      address: hex(start + BigInt(index)),
      ...(mapping.kind === 'zero-fill' ? { value: 0 } : {}),
      kind: mapping.kind,
      ...(mapping.kind === 'file' ? { fileOffset: hex(mapping.offset) } : {})
    }))
    for (let index = 0; index < mappings.length;) {
      const mapping = mappings[index]!
      if (mapping.kind !== 'file') {
        index++
        continue
      }
      let end = index + 1
      while (
        end < mappings.length &&
        mappings[end]!.kind === 'file' &&
        (mappings[end] as { kind: 'file'; offset: bigint }).offset ===
          mapping.offset + BigInt(end - index)
      )
        end++
      const bytes = await this.readExact(mapping.offset, end - index, session.fileHandle)
      for (let cursor = index; cursor < end; cursor++) {
        const byte = bytes[cursor - index]
        output[cursor] =
          byte === undefined
            ? { address: hex(start + BigInt(cursor)), kind: 'unmapped' }
            : {
                address: hex(start + BigInt(cursor)),
                value: byte,
                kind: 'file',
                fileOffset: hex(mapping.offset + BigInt(cursor - index))
              }
      }
      index = end
    }
    return output
  }

  async decompileFunction(
    id: string,
    address: string
  ): Promise<import('../../shared/types').DecompileResult> {
    if (!this.get(id).info.decompilerAvailable)
      throw new UnsupportedCapability(this.engineId, 'decompiler (Ghidra plugin unavailable)')
    const value = await this.json(this.get(id), `pdgj @ ${hex(address)}`)
    if (!value || Array.isArray(value) || typeof value !== 'object')
      throw new Error('pdgj returned invalid JSON')
    const raw = value as JsonObject
    const annotations = Array.isArray(raw.annotations) ? raw.annotations : []
    const addressMap: Record<string, string> = {}
    if (raw.addressMap && typeof raw.addressMap === 'object' && !Array.isArray(raw.addressMap)) {
      for (const [line, offset] of Object.entries(raw.addressMap))
        if (typeof offset === 'number' || typeof offset === 'string') addressMap[line] = hex(offset)
    }
    const code =
      typeof raw.code === 'string'
        ? raw.code
        : typeof raw.pseudocode === 'string'
          ? raw.pseudocode
          : ''
    if (!code.trim()) throw new Error('pdgj did not return decompiled code for this function')
    return {
      code,
      annotations: annotations.flatMap((item) => {
        if (!item || typeof item !== 'object' || Array.isArray(item)) return []
        const annotation = item as JsonObject
        const start = fieldNumber(annotation, 'start'),
          end = fieldNumber(annotation, 'end')
        if (end < start || !fieldString(annotation, 'type')) return []
        return [
          {
            start,
            end,
            type: fieldString(annotation, 'type'),
            offset:
              annotation.offset !== undefined &&
              (typeof annotation.offset === 'number' || typeof annotation.offset === 'string')
                ? hex(annotation.offset)
                : undefined,
            name: fieldString(annotation, 'name') || undefined,
            syntaxHighlight: fieldString(annotation, 'syntax_highlight') || undefined
          }
        ]
      }),
      addressMap
    }
  }
}
export const rizinEngine = new RizinEngine()
