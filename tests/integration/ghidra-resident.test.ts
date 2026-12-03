import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import type { Instruction, ControlFlowGraph } from '../../src/shared/types/index.ts'
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { defaultEngineSettings } from '../../src/shared/engines.ts'
import { buildDecompileSourceIndex } from '../../src/shared/analysis-data.ts'

interface SessionEvidence {
  id: string
  directory: string
  pid?: number
}
function field(value: unknown, key: string): unknown {
  assert.ok(typeof value === 'object' && value !== null, `Expected session object for ${key}`)
  return Reflect.get(value, key)
}
function sessionEvidence(engine: GhidraEngine, id?: string): SessionEvidence | undefined {
  const sessions: unknown = field(engine, 'sessions')
  assert.ok(sessions instanceof Map, 'Engine owns a session map')
  const session: unknown = id ? sessions.get(id) : sessions.values().next().value
  if (session === undefined) return undefined
  const sessionId = field(session, 'id'),
    directory = field(session, 'directory')
  assert.equal(typeof sessionId, 'string')
  assert.equal(typeof directory, 'string')
  if (typeof sessionId !== 'string' || typeof directory !== 'string')
    throw Error('Invalid session evidence')
  const child = field(session, 'child')
  const pid = child ? field(child, 'pid') : undefined
  if (pid !== undefined && typeof pid !== 'number') throw Error('Invalid child PID evidence')
  return { id: sessionId, directory, ...(typeof pid === 'number' ? { pid } : {}) }
}
const root = new URL('../samples/generated/', import.meta.url).pathname
function backend(type: 'headless' | 'resident'): GhidraEngine {
  const engine = new GhidraEngine()
  engine.configure({
    ...defaultEngineSettings().engines.ghidra,
    ghidraBackend: type,
    startupTimeoutMs: 120000,
    analysisTimeoutMs: 120000,
    queryTimeoutMs: 60000,
    decompileTimeoutMs: 60000
  })
  return engine
}
// Deliberately compare semantic fields. Provider-generated CFG/token IDs are not identities.
type ComparedInstruction = Pick<Instruction, 'address' | 'bytes' | 'mnemonic' | 'operands' | 'size'>
const instructions = (rows: Instruction[]): ComparedInstruction[] =>
  rows.map(({ address, bytes, mnemonic, operands, size }) => ({
    address,
    bytes,
    mnemonic,
    operands,
    size
  }))
const cfg = (
  graph: ControlFlowGraph
): {
  blocks: { address: string; instructions: ComparedInstruction[] }[]
  edges: ControlFlowGraph['edges']
} => ({
  blocks: graph.blocks
    .map((block) => ({ address: block.address, instructions: instructions(block.instructions) }))
    .sort((a, b) => a.address.localeCompare(b.address)),
  edges: graph.edges
    .map(({ source, target, kind }) => ({ source, target, kind }))
    .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))
})
for (const name of ['demo_arm64_O0', 'demo_x86_64.elf.o', 'demo_x86_64.exe']) {
  test(
    `real Headless/Resident parity and reuse: ${name}`,
    {
      timeout: 240000,
      skip: !existsSync(root + name) ? 'Generate the real sample first' : false
    },
    async () => {
      const headless = backend('headless'),
        resident = backend('resident')
      let residentDirectory: string | undefined
      let residentPid: number | undefined
      try {
        // Missing resident dependencies fail this test explicitly; no fallback or availability skip.
        const detected = await resident.detect()
        assert.equal(detected.available, true, detected.diagnostic)
        const h = await headless.openBinary(root + name)
        const r = await resident.openBinary(root + name)
        await headless.analyzeBinary(h.sessionId)
        await resident.analyzeBinary(r.sessionId)
        const hf = await headless.getFunctions(h.sessionId)
        const rf = await resident.getFunctions(r.sessionId)
        assert.deepEqual(
          rf.map(({ address, ranges }) => ({ address, ranges })),
          hf.map(({ address, ranges }) => ({ address, ranges })),
          'complete recovered function ranges'
        )
        const selected = hf.filter((fn) => !fn.external && !fn.thunk).slice(0, 5)
        assert.ok(selected.length > 1)
        if (name === 'demo_arm64_O0')
          assert.ok(
            selected.some((fn) => fn.name === 'main'),
            'main with readonly-global constants remains a mandatory parity regression'
          )
        const before = await resident.getProvenance(r.sessionId)
        for (const fn of selected) {
          assert.deepEqual(
            instructions(await resident.getDisassembly(r.sessionId, fn.address)),
            instructions(await headless.getDisassembly(h.sessionId, fn.address)),
            'assembly bytes/operands'
          )
          assert.deepEqual(
            cfg(await resident.getControlFlowGraph(r.sessionId, fn.address)),
            cfg(await headless.getControlFlowGraph(h.sessionId, fn.address)),
            'real CFG'
          )
        }
        const assemblyOnly = await resident.getProvenance(r.sessionId)
        assert.equal(
          assemblyOnly.timings.decompilations ?? 0,
          before.timings.decompilations ?? 0,
          'assembly and CFG do not trigger decompilation'
        )
        for (const fn of selected) {
          const hd = await headless.decompileFunction(h.sessionId, fn.address)
          const rd = await resident.decompileFunction(r.sessionId, fn.address)
          assert.equal(rd.code, hd.code, 'actual C pseudocode')
          assert.deepEqual(rd.annotations, hd.annotations, 'address/token annotations')
          assert.ok(rd.annotations.some((a) => a.coordinateEncoding === 'utf16'))
          assert.ok(buildDecompileSourceIndex(rd.code, rd.annotations).ranges.length)
          const hi = await headless.getIntermediateRepresentation(h.sessionId, fn.address)
          const ri = await resident.getIntermediateRepresentation(r.sessionId, fn.address)
          assert.deepEqual(ri.pcode, hi.pcode, 'instruction P-code')
          assert.deepEqual(ri.high, hi.high, 'High P-code')
        }
        const warmBefore = await resident.getProvenance(r.sessionId)
        await resident.decompileFunction(r.sessionId, selected[0].address)
        const after = await resident.getProvenance(r.sessionId)
        assert.equal(after.binarySha256, (await headless.getProvenance(h.sessionId)).binarySha256)
        assert.equal(after.backendType, 'resident')
        assert.equal(after.timings.jvmStarts, 1)
        assert.equal(after.timings.imports, 1)
        assert.equal(after.timings.analyses, 1)
        assert.equal(after.timings.decompilerOpens, 1)
        assert.equal(
          after.timings.decompilations,
          warmBefore.timings.decompilations,
          'cached C reuses decompiler result'
        )
        resident.invalidateFunction(r.sessionId, selected[0].address)
        const refreshed = await resident.decompileFunction(r.sessionId, selected[0].address)
        assert.equal(
          refreshed.code,
          (await headless.decompileFunction(h.sessionId, selected[0].address)).code
        )
        const invalidated = await resident.getProvenance(r.sessionId)
        assert.equal(
          invalidated.timings.decompilations,
          after.timings.decompilations + 1,
          'invalidation clears native result cache for a genuinely uncached operation'
        )
        assert.equal(invalidated.timings.jvmStarts, 1)
        assert.equal(invalidated.timings.analyses, 1)
        assert.equal(invalidated.timings.decompilerOpens, 1)
        // Session internals are read only for lifecycle evidence, never used to supply results.
        const session = sessionEvidence(resident, r.sessionId)
        residentDirectory = session?.directory
        residentPid = session?.pid
        assert.ok(residentDirectory && residentPid, 'resident project and PID observed')
      } finally {
        await headless.closeAll()
        await resident.closeAll()
      }
      if (residentDirectory)
        assert.equal(existsSync(residentDirectory), false, 'project locks removed')
      if (residentPid) assert.throws(() => process.kill(residentPid, 0), { code: 'ESRCH' })
    }
  )
}

test(
  'real resident cancellation releases pending import PID/project',
  { timeout: 30000 },
  async () => {
    const engine = backend('resident')
    const opening = engine.openBinary(root + 'demo_arm64_O0')
    const rejected = assert.rejects(opening, /closed|cancel|failed|exit|SIG|killed/i)
    let session: SessionEvidence | undefined
    try {
      for (let i = 0; i < 300; i++) {
        session = sessionEvidence(engine)
        if (session?.pid) break
        await new Promise((resolve) => setTimeout(resolve, 10))
      }
      assert.ok(session?.pid, 'real worker spawned')
      const pid = session.pid,
        directory = session.directory
      await engine.closeBinary(session.id)
      await rejected
      assert.equal(existsSync(directory), false, 'owned project removed')
      assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
    } finally {
      await engine.closeAll()
    }
  }
)

test(
  'real backend configuration change creates isolated session and retains current backend',
  { timeout: 60000 },
  async () => {
    const engine = backend('resident')
    let resident: Awaited<ReturnType<GhidraEngine['openBinary']>> | undefined
    let headless: Awaited<ReturnType<GhidraEngine['openBinary']>> | undefined
    try {
      resident = await engine.openBinary(root + 'demo_arm64_O0')
      engine.configure({ ...defaultEngineSettings().engines.ghidra, ghidraBackend: 'headless' })
      headless = await engine.openBinary(root + 'demo_arm64_O0')
      assert.notEqual(resident.sessionId, headless.sessionId)
      assert.notEqual(
        sessionEvidence(engine, resident.sessionId)?.directory,
        sessionEvidence(engine, headless.sessionId)?.directory
      )
      assert.equal((await engine.getProvenance(resident.sessionId)).backendType, 'resident')
      assert.equal((await engine.getProvenance(headless.sessionId)).backendType, 'headless')
      await engine.closeBinary(resident.sessionId)
      assert.ok(
        (await engine.getBinaryInfo(headless.sessionId)).languageId,
        'other backend remains open'
      )
    } finally {
      await engine.closeAll()
    }
  }
)
