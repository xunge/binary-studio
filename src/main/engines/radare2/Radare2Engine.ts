import { RizinEngine } from '../RizinEngine.ts'
import type { FunctionCallGraph, JsonValue } from '../../../shared/types/index.ts'
type Row = { [key: string]: JsonValue }
function rows(value: JsonValue): Row[] {
  if (!Array.isArray(value)) throw new Error('radare2 returned invalid reference data')
  return value.filter(
    (item): item is Row => !!item && typeof item === 'object' && !Array.isArray(item)
  )
}
function address(value: JsonValue | undefined): string | undefined {
  if (typeof value !== 'number' && typeof value !== 'string') return undefined
  return `0x${BigInt(value).toString(16)}`
}
/** radare2-specific schema and plugin normalization over the tested framed transport. */
export class Radare2Engine extends RizinEngine {
  private readonly graphs = new Map<string, Promise<FunctionCallGraph>>()
  constructor() {
    super('radare2')
  }
  protected override hasDecompilerCommand(output: string): boolean {
    return /\bpd:?gj\b/.test(output)
  }
  protected override normalizeEngineJson(value: JsonValue, cmd: string): JsonValue {
    const operation = cmd.split(' ')[0]
    const normalizeRow = (row: Row): Row => ({ ...row, offset: row.offset ?? row.addr ?? null })
    if (operation === 'aflj' || operation === 'pdj') return rows(value).map(normalizeRow)
    if (operation === 'pdfj' && value && typeof value === 'object' && !Array.isArray(value))
      return {
        ...value,
        ops: rows(value.ops ?? []).map((row) => ({
          ...normalizeRow(row),
          comment:
            typeof row.comment === 'string'
              ? Buffer.from(row.comment, 'base64').toString('utf8')
              : null
        }))
      }
    if (operation === 'axtj') {
      const target = cmd.match(/@ (0x[\da-f]+)$/i)?.[1]
      return rows(value).map((row) => ({ ...row, to: row.to ?? target ?? null }))
    }
    return value
  }
  private clearGraphs(id: string): void {
    for (const key of this.graphs.keys()) if (key.startsWith(`${id}:`)) this.graphs.delete(key)
  }
  override async analyzeBinary(id: string, mode: 'fast' | 'full' = 'full'): Promise<void> {
    this.clearGraphs(id)
    await super.analyzeBinary(id, mode)
  }
  override async closeBinary(id: string): Promise<void> {
    this.clearGraphs(id)
    await super.closeBinary(id)
  }
  override async closeAll(): Promise<void> {
    this.graphs.clear()
    await super.closeAll()
  }
  override async getFunctionCallGraph(id: string, target: string): Promise<FunctionCallGraph> {
    const key = `${id}:${target}`
    let graph = this.graphs.get(key)
    if (!graph) {
      graph = this.readCallGraph(id, target).catch((cause: unknown) => {
        if (this.graphs.get(key) === graph) this.graphs.delete(key)
        throw cause
      })
      this.graphs.set(key, graph)
      if (this.graphs.size > 64) this.graphs.delete(this.graphs.keys().next().value!)
    }
    return graph
  }
  private async readCallGraph(id: string, target: string): Promise<FunctionCallGraph> {
    const functions = await this.getFunctions(id)
    const index = new Map(
      functions.map((fn) => [fn.address, { address: fn.address, name: fn.name }])
    )
    if (!index.has(target)) throw new Error('Function not found')
    const nodes = new Map([[target, index.get(target)!]])
    const edges = new Map<string, { source: string; target: string }>()
    const unresolved: NonNullable<FunctionCallGraph['unresolved']> = []
    const add = (source: string | undefined, destination: string | undefined): void => {
      if (!source || !destination || !index.has(source) || !index.has(destination)) return
      nodes.set(source, index.get(source)!)
      nodes.set(destination, index.get(destination)!)
      edges.set(`${source}:${destination}`, { source, target: destination })
    }
    for (const ref of rows(await this.query(id, `afxj @ ${target}`))) {
      if (ref.type !== 'CALL') continue
      const destination = address(ref.to)
      if (destination && index.has(destination)) add(target, destination)
      else unresolved.push({ source: target, callSite: address(ref.from), target: destination })
    }
    for (const ref of rows(await this.query(id, `axtj @ ${target}`))) {
      if (ref.type !== 'CALL') continue
      let caller = address(ref.fcn_addr)
      if (!caller && address(ref.from))
        caller = address(rows(await this.query(id, `afij @ ${address(ref.from)}`))[0]?.addr)
      add(caller, target)
    }
    const raw = await this.query(id, `pdfj @ ${target}`)
    if (raw && typeof raw === 'object' && !Array.isArray(raw))
      for (const op of rows(raw.ops ?? []))
        if (typeof op.type === 'string' && /call/.test(op.type) && op.jump === undefined)
          unresolved.push({ source: target, callSite: address(op.addr ?? op.offset) })
    return { nodes: [...nodes.values()], edges: [...edges.values()], unresolved }
  }
}
