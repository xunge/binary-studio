import { execFile, spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { open, type FileHandle } from 'node:fs/promises'
import { promisify } from 'node:util'
import { basename } from 'node:path'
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
export class RizinEngine {
  private sessions = new Map<string, Session>()
  async closeAll(): Promise<void> {
    await Promise.all([...this.sessions.keys()].map((id) => this.closeBinary(id).catch(() => {})))
  }
  private rizinPath = ''
  private version = 'unknown'
  private ghidra = false
  async checkEngine(): Promise<EngineCapabilities> {
    const run = promisify(execFile)
    const candidates = process.env.BINARY_STUDIO_RIZIN
      ? [process.env.BINARY_STUDIO_RIZIN]
      : ['rizin', '/opt/homebrew/bin/rizin', '/usr/local/bin/rizin']
    let failure: unknown
    for (const executable of candidates) {
      try {
        const { stdout } = await run(executable, ['-v'], { timeout: 5000 })
        this.rizinPath = executable
        this.version = stdout.trim().split('\n')[0]
      } catch (cause) {
        failure = cause
        continue
      }
      try {
        const { stdout, stderr } = await run(
          executable,
          ['-q', '-e', 'scr.color=0', '-c', 'pdg?', 'malloc://1'],
          { timeout: 5000 }
        )
        this.ghidra = /\bpdgj\b/.test(stdout + stderr)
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
          ? 'rz-ghidra loaded; capability is verified against an opened binary'
          : 'rz-ghidra plugin commands are unavailable',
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
  async openBinary(file?: string): Promise<{ sessionId: string; info: BinaryInfo }> {
    if (!file) throw new Error('A binary path is required')
    const path = file
    if (!existsSync(path)) throw new Error('Binary file does not exist')
    if (!this.rizinPath) await this.checkEngine()
    if (!this.rizinPath) throw new Error('Rizin is unavailable')
    const proc = spawn(this.rizinPath, ['-0', '-N', '-x', path], {
      stdio: ['pipe', 'pipe', 'pipe']
    })
    let fileHandle: FileHandle
    try {
      fileHandle = await open(path, 'r')
    } catch (cause) {
      proc.kill('SIGTERM')
      throw cause
    }
    const s: Session = {
      id: randomUUID(),
      path,
      proc,
      fileHandle,
      decoder: new NulFrameDecoder(),
      chain: Promise.resolve(),
      cancelled: false,
      closed: false,
      info: {
        path,
        name: basename(path),
        format: 'Unknown',
        arch: 'Unknown',
        bits: 0,
        entry: '0x0',
        size: '0',
        engineVersion: this.version,
        decompilerAvailable: this.ghidra
      }
    }
    this.sessions.set(s.id, s)
    proc.stdout.on('data', (d) => this.consume(s, d))
    proc.stderr.on('data', (d) => this.log?.(s.id, d.toString()))
    proc.on('exit', () => {
      if (s.pending) {
        clearTimeout(s.pending.timer)
        s.pending.reject(new Error('Rizin process exited'))
      }
    })
    try {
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
        size: String((infoObject.core as JsonObject | undefined)?.size ?? bin.binsz ?? 0)
      }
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
    for (const payload of s.decoder.push(d)) {
      if (s.pending) {
        const pending = s.pending
        s.pending = undefined
        clearTimeout(pending.timer)
        pending.resolve(payload)
      } else if (payload.trim())
        this.log?.(s.id, `Unexpected Rizin frame: ${payload.slice(0, 200)}`)
    }
  }
  private command(s: Session, cmd: string, timeout = 30000): Promise<string> {
    const run = async (): Promise<string> =>
      new Promise<string>((resolve, reject) => {
        if (s.closed || s.proc.killed) return reject(new Error('Rizin process closed'))
        s.pending = {
          resolve,
          reject,
          timer: setTimeout(() => {
            const pending = s.pending
            s.pending = undefined
            s.closed = true
            this.sessions.delete(s.id)
            void s.fileHandle.close()
            s.proc.kill('SIGKILL')
            pending?.reject(
              new Error(`Rizin command timed out; session terminated to preserve protocol: ${cmd}`)
            )
          }, timeout)
        }
        s.proc.stdin.write(`${cmd}\n`)
      })
    const next = s.chain.then(run, run)
    s.chain = next.catch(() => {})
    return next as Promise<string>
  }
  private async json(s: Session, cmd: string): Promise<JsonValue> {
    return parseRizinJson(await this.command(s, cmd))
  }
  private get(id: string): Session {
    const s = this.sessions.get(id)
    if (!s) throw new Error('Invalid analysis session')
    return s
  }
  async analyzeBinary(id: string, mode: 'fast' | 'full' = 'full'): Promise<void> {
    const s = this.get(id)
    s.cancelled = false
    const command = mode === 'fast' ? 'aa' : 'aaa'
    this.log?.(id, `Starting ${mode} static analysis (${command})…`)
    await this.command(s, command, mode === 'fast' ? 120000 : 300000)
    this.log?.(id, `${mode} analysis complete.`)
  }
  async cancelAnalysis(id: string): Promise<void> {
    const s = this.get(id)
    s.cancelled = true
    this.log?.(id, 'Analysis cancellation requested; stopping the Rizin session.')
    await this.closeBinary(id)
  }
  async closeBinary(id: string): Promise<void> {
    const s = this.get(id)
    this.sessions.delete(id)
    s.closed = true
    await s.fileHandle.close()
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
    return arr(await this.json(this.get(id), 'aflj')).map((f) => ({
      name: String(f.name || f.demname || hex(f.offset)),
      address: hex(f.offset),
      size: String(f.size ?? 0),
      bits: Number(f.bits) || 0,
      type: String(f.type || 'fcn')
    }))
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
      fail: b.fail != null ? hex(b.fail) : undefined
    }))
    const instructions = await this.getDisassembly(id, address)
    for (const block of blocks) {
      const start = BigInt(block.address),
        end = start + BigInt(block.size)
      block.instructions = instructions.filter(
        (instruction) => BigInt(instruction.address) >= start && BigInt(instruction.address) < end
      )
    }
    return blocks
  }
  async getControlFlowGraph(id: string, address: string): Promise<ControlFlowGraph> {
    const blocks = await this.getBasicBlocks(id, address),
      edges: ControlFlowGraph['edges'] = []
    for (const b of blocks) {
      if (b.jump) edges.push({ source: b.address, target: b.jump, kind: 'jump' })
      if (b.fail) edges.push({ source: b.address, target: b.fail, kind: 'fail' })
    }
    return { blocks, edges }
  }
  async getFunctionCallGraph(id: string, address: string): Promise<FunctionCallGraph> {
    const selectedAddress = hex(address)
    const response = await this.json(this.get(id), 'agc json')
    if (!response || Array.isArray(response) || typeof response !== 'object')
      throw new Error('Rizin returned an invalid function call graph')
    const rows = arr((response as JsonObject).nodes)
    const nodes = rows.flatMap((row) => {
      const nodeId = fieldNumber(row, 'id')
      const nodeAddress = hex(row.offset)
      if (!Number.isInteger(nodeId) || typeof row.offset === 'undefined') return []
      return [{ id: nodeId, address: nodeAddress, name: fieldString(row, 'title', nodeAddress) }]
    })
    const selected = nodes.find((node) => node.address === selectedAddress)
    if (!selected) return { nodes: [], edges: [] }
    const allEdges = rows.flatMap((row) => {
      const source = nodes.find((node) => node.id === fieldNumber(row, 'id'))
      if (!source || !Array.isArray(row.out_nodes)) return []
      return row.out_nodes.flatMap((targetId) => {
        if (typeof targetId !== 'number') return []
        const target = nodes.find((node) => node.id === targetId)
        return target ? [{ source: source.address, target: target.address }] : []
      })
    })
    const relatedAddresses = new Set([selected.address])
    for (const edge of allEdges) {
      if (edge.source === selected.address) relatedAddresses.add(edge.target)
      if (edge.target === selected.address) relatedAddresses.add(edge.source)
    }
    return {
      nodes: nodes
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
    return arr(await this.json(this.get(id), 'iSj')).map((x) => ({
      name: fieldString(x, 'name'),
      address: hex(x.vaddr ?? x.paddr),
      offset: hex(x.paddr ?? x.offset),
      size: fieldString(x, 'size'),
      vsize: fieldString(x, 'vsize') || undefined,
      permissions: fieldString(x, 'perm') || undefined,
      type: fieldString(x, 'type') || undefined
    }))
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
      const buffer = Buffer.alloc(Math.min(length, available))
      if (buffer.length) await session.fileHandle.read(buffer, 0, buffer.length, Number(offset))
      return [...buffer]
    }
    const raw = await this.json(session, `pxj ${length} @ ${address}`)
    if (
      !Array.isArray(raw) ||
      !raw.every(
        (value) =>
          typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 255
      )
    )
      throw new Error('Rizin returned no mapped bytes for this virtual address')
    return raw.map(Number)
  }

  async decompileFunction(
    id: string,
    address: string
  ): Promise<import('../../shared/types').DecompileResult> {
    if (!this.ghidra) throw new Error('rz-ghidra plugin is unavailable')
    const value = await this.json(this.get(id), `pdgj @ ${hex(address)}`)
    if (!value || Array.isArray(value) || typeof value !== 'object')
      throw new Error('pdgj returned invalid JSON')
    const raw = value as JsonObject
    const addressMap =
      raw.addressMap && typeof raw.addressMap === 'object' && !Array.isArray(raw.addressMap)
        ? (raw.addressMap as Record<string, number>)
        : {}
    const code =
      typeof raw.code === 'string'
        ? raw.code
        : typeof raw.pseudocode === 'string'
          ? raw.pseudocode
          : ''
    if (!code.trim()) throw new Error('pdgj did not return decompiled code for this function')
    return {
      code,
      annotations: Array.isArray(raw.annotations) ? raw.annotations : [],
      addressMap
    }
  }
}
export const rizinEngine = new RizinEngine()
