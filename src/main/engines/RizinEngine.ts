import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { basename } from 'node:path'
import { dialog } from 'electron'
import type {
  BinaryInfo,
  BinaryFunction,
  Instruction,
  BasicBlock,
  ControlFlowGraph,
  CrossReference
} from '../../shared/types'

type Session = {
  id: string
  path: string
  proc: ChildProcessWithoutNullStreams
  buffer: Buffer
  pending?: { resolve: (v: string) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }
  chain: Promise<unknown>
  info: BinaryInfo
  cancelled: boolean
  discardInitialFrame: boolean
  closed: boolean
}
const hex = (v: unknown): string => {
  if (typeof v === 'string')
    return /^0x/i.test(v) ? `0x${v.slice(2).toLowerCase()}` : `0x${BigInt(v || 0).toString(16)}`
  if (typeof v === 'number' || typeof v === 'bigint') return `0x${BigInt(v).toString(16)}`
  return '0x0'
}
type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue }
type JsonObject = { [key: string]: JsonValue }
const parse = (s: string): JsonValue =>
  JSON.parse(s, (_k, v) =>
    typeof v === 'number' && Number.isInteger(v) && Math.abs(v) > Number.MAX_SAFE_INTEGER
      ? String(v)
      : v
  )
const arr = (x: JsonValue | undefined): JsonObject[] =>
  Array.isArray(x)
    ? x.filter((v): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v))
    : []
export class RizinEngine {
  private sessions = new Map<string, Session>()
  closeAll() {
    for (const s of this.sessions.values()) {
      s.closed = true
      s.proc.kill('SIGTERM')
    }
    this.sessions.clear()
  }
  private rizinPath = ''
  private version = 'unknown'
  private ghidra = false
  async checkEngine() {
    this.rizinPath =
      process.env.BINARY_STUDIO_RIZIN ||
      ['rizin', '/opt/homebrew/bin/rizin', '/usr/local/bin/rizin'].find(
        (p) => p === 'rizin' || existsSync(p)
      ) ||
      ''
    if (!this.rizinPath)
      return {
        available: false,
        version: 'unknown',
        decompilerAvailable: false,
        error: 'Rizin executable not found'
      }
    try {
      const p = spawn(this.rizinPath, ['-v'])
      let out = ''
      p.stdout.on('data', (d) => (out += d))
      await new Promise<void>((r) => p.on('close', () => r()))
      this.version = out.trim().split('\n')[0] || 'unknown'
      const plugin = spawn(this.rizinPath, ['-q', '-c', 'pdgj', 'malloc://1'])
      let err = ''
      plugin.stderr.on('data', (d) => (err += d))
      await new Promise<void>((r) => plugin.on('close', () => r()))
      const functions = spawn(this.rizinPath, [
        '-q',
        '-A',
        '-c',
        'pdgj @ main',
        '/Users/xunge/project/binary-studio/rz-ghidra/tests/samples/demo_arm64_O0'
      ])
      let decompile = ''
      functions.stdout.on('data', (d) => (decompile += d))
      functions.stderr.on('data', (d) => (err += d))
      await new Promise<void>((r) => functions.on('close', () => r()))
      this.ghidra = /\"code\"\s*:/.test(decompile) && !/Unknown command|Cannot find/i.test(err)
      return {
        available: true,
        version: this.version,
        decompilerAvailable: this.ghidra,
        path: this.rizinPath
      }
    } catch (e) {
      return {
        available: false,
        version: this.version,
        decompilerAvailable: false,
        error: String(e)
      }
    }
  }
  async openBinary(file?: string) {
    let path = file
    if (!path) {
      const res = await dialog.showOpenDialog({ properties: ['openFile'] })
      if (res.canceled || !res.filePaths[0]) throw new Error('File selection cancelled')
      path = res.filePaths[0]
    }
    if (!existsSync(path)) throw new Error('Binary file does not exist')
    if (!this.rizinPath) await this.checkEngine()
    if (!this.rizinPath) throw new Error('Rizin is unavailable')
    const proc = spawn(this.rizinPath, ['-0', '-N', '-x', path], {
      stdio: ['pipe', 'pipe', 'pipe']
    })
    const s: Session = {
      id: randomUUID(),
      path,
      proc,
      buffer: Buffer.alloc(0),
      chain: Promise.resolve(),
      cancelled: false,
      discardInitialFrame: true,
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
    const info = parse(await this.command(s, 'ij'))
    const infoObject = (info && typeof info === 'object' ? info : {}) as JsonObject
    const bin = (
      infoObject.bin && typeof infoObject.bin === 'object' ? infoObject.bin : {}
    ) as JsonObject
    s.info = {
      ...s.info,
      format: String(
        bin.class || bin.bintype || (infoObject.core as JsonObject | undefined)?.format || 'Unknown'
      ),
      arch: String(bin.machine || bin.arch || 'Unknown'),
      bits: Number(bin.bits) || 0,
      entry: hex(bin.entry ?? bin.baddr),
      size: String((infoObject.core as JsonObject | undefined)?.size ?? bin.binsz ?? 0)
    }
    return { sessionId: s.id, info: s.info }
  }
  private log?: (id: string, msg: string) => void
  setLogger(fn: (id: string, msg: string) => void) {
    this.log = fn
  }
  private consume(s: Session, d: Buffer): void {
    s.buffer = Buffer.concat([s.buffer, d])
    let boundary = s.buffer.indexOf(0)
    while (boundary >= 0) {
      const payload = s.buffer.subarray(0, boundary).toString()
      s.buffer = s.buffer.subarray(boundary + 1)
      if (s.discardInitialFrame) {
        s.discardInitialFrame = false
      } else if (s.pending) {
        const p = s.pending
        s.pending = undefined
        clearTimeout(p.timer)
        p.resolve(payload)
      } else if (payload.trim()) {
        this.log?.(s.id, `Unexpected Rizin frame: ${payload.slice(0, 200)}`)
      }
      boundary = s.buffer.indexOf(0)
    }
  }
  private command(s: Session, cmd: string, timeout = 30000): Promise<string> {
    const run = async () =>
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
  private async json(s: Session, cmd: string) {
    return parse(await this.command(s, cmd))
  }
  private get(id: string) {
    const s = this.sessions.get(id)
    if (!s) throw new Error('Invalid analysis session')
    return s
  }
  async analyzeBinary(id: string) {
    const s = this.get(id)
    s.cancelled = false
    this.log?.(id, 'Starting static analysis (aaa)…')
    await this.command(s, 'aaa', 300000)
    this.log?.(id, 'Analysis complete.')
  }
  async cancelAnalysis(id: string) {
    const s = this.get(id)
    s.cancelled = true
    this.log?.(id, 'Analysis cancellation requested; stopping the Rizin session.')
    await this.closeBinary(id)
  }
  async closeBinary(id: string): Promise<void> {
    const s = this.get(id)
    this.sessions.delete(id)
    s.closed = true
    if (s.pending) {
      clearTimeout(s.pending.timer)
      s.pending.reject(new Error('Rizin session closed'))
      s.pending = undefined
    }
    s.proc.kill('SIGTERM')
  }
  async getBinaryInfo(id: string) {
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
    const rows = arr(await this.json(this.get(id), `pdfj @ ${hex(address)}`))
    return rows.map((i) => ({
      address: hex(i.offset),
      bytes: Array.isArray(i.bytes)
        ? i.bytes.map((b) => Number(b).toString(16).padStart(2, '0')).join(' ')
        : String(i.bytes || ''),
      mnemonic: String(i.mnemonic || ''),
      operands: String(i.op_str || i.operands || ''),
      comment: typeof i.comment === 'string' ? i.comment : undefined,
      functionName: typeof i.fcn_name === 'string' ? i.fcn_name : undefined,
      jump: i.jump != null ? hex(i.jump) : undefined,
      fail: i.fail != null ? hex(i.fail) : undefined
    }))
  }
  async getBasicBlocks(id: string, address: string): Promise<BasicBlock[]> {
    const f = await this.json(this.get(id), `afbj @ ${hex(address)}`)
    return arr(f).map((b) => ({
      address: hex(b.addr),
      size: String(b.size || 0),
      instructions: [],
      jump: b.jump != null ? hex(b.jump) : undefined,
      fail: b.fail != null ? hex(b.fail) : undefined
    }))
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
  async getStrings(id: string) {
    const result = await this.json(this.get(id), 'izj')
    return arr((result as JsonObject)?.strings as JsonValue | undefined)
  }
  async getSymbols(id: string) {
    return arr(await this.json(this.get(id), 'isj'))
  }
  async getImports(id: string) {
    return arr(await this.json(this.get(id), 'iij'))
  }
  async getExports(id: string) {
    return arr(await this.json(this.get(id), 'iEj'))
  }
  async getSections(id: string) {
    return arr(await this.json(this.get(id), 'iSj'))
  }
  async refs(id: string, address: string, cmd: string): Promise<CrossReference[]> {
    return arr(await this.json(this.get(id), `${cmd} @ ${hex(address)}`)).map((x) => ({
      from: hex(x.from),
      to: hex(x.to),
      type: String(x.type || 'code'),
      flag: typeof x.flag === 'string' ? x.flag : undefined
    }))
  }
  async getXrefsTo(id: string, a: string) {
    return this.refs(id, a, 'axtj')
  }
  async getXrefsFrom(id: string, a: string) {
    return this.refs(id, a, 'axfj')
  }
  async getHexBytes(id: string, address: string, length: number) {
    if (!Number.isInteger(length) || length < 1 || length > 4096)
      throw new Error('Hex read length must be 1–4096')
    return this.command(this.get(id), `pxj ${length} @ ${hex(address)}`).then((x) =>
      JSON.stringify(parse(x))
    )
  }
  async decompileFunction(id: string, address: string) {
    if (!this.ghidra) throw new Error('rz-ghidra plugin is unavailable')
    const raw = (await this.json(this.get(id), `pdgj @ ${hex(address)}`)) as JsonObject
    const addressMap =
      raw.addressMap && typeof raw.addressMap === 'object' && !Array.isArray(raw.addressMap)
        ? (raw.addressMap as Record<string, number>)
        : {}
    return {
      code: String(raw.code || raw.pseudocode || ''),
      annotations: Array.isArray(raw.annotations) ? raw.annotations : [],
      addressMap
    }
  }
}
export const rizinEngine = new RizinEngine()
