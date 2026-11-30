import { RizinEngine } from '../RizinEngine.ts'
import type { FunctionCallGraph } from '../../../shared/types/index.ts'
/** Shared framed transport and validated JSON adapters; no cross-engine sessions or results. */
export class Radare2Engine extends RizinEngine {
  private readonly graphs = new Map<string, Promise<FunctionCallGraph>>()
  constructor() {
    super('radare2')
  }
  override async analyzeBinary(id: string, mode: 'fast' | 'full' = 'full'): Promise<void> {
    this.graphs.delete(id)
    await super.analyzeBinary(id, mode)
  }
  override async closeBinary(id: string): Promise<void> {
    this.graphs.delete(id)
    await super.closeBinary(id)
  }
  override async closeAll(): Promise<void> {
    this.graphs.clear()
    await super.closeAll()
  }
  override async getFunctionCallGraph(id: string, address: string): Promise<FunctionCallGraph> {
    let graph = this.graphs.get(id)
    if (!graph) {
      graph = this.readCallGraph(id).catch((cause: unknown) => {
        this.graphs.delete(id)
        throw cause
      })
      this.graphs.set(id, graph)
    }
    const value = await graph
    const related = new Set([address])
    for (const edge of value.edges)
      if (edge.source === address || edge.target === address) {
        related.add(edge.source)
        related.add(edge.target)
      }
    return {
      nodes: value.nodes.filter((node) => related.has(node.address)),
      edges: value.edges.filter((edge) => related.has(edge.source) && related.has(edge.target))
    }
  }
  private async readCallGraph(id: string): Promise<FunctionCallGraph> {
    const functions = await this.getFunctions(id)
    const known = new Set(functions.map((fn) => fn.address))
    const edges: FunctionCallGraph['edges'] = []
    for (const fn of functions) {
      const instructions = await this.getDisassembly(id, fn.address)
      for (const instruction of instructions) {
        if (
          instruction.jump &&
          known.has(instruction.jump) &&
          /^(callq?|bl|blx|jal)$/i.test(instruction.mnemonic)
        )
          edges.push({ source: fn.address, target: instruction.jump })
      }
    }
    return { nodes: functions.map((fn) => ({ address: fn.address, name: fn.name })), edges }
  }
}
