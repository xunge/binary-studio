import test from 'node:test'
import assert from 'node:assert/strict'
import { defaultEngineSettings, validateEngineSettings } from '../../src/shared/engines.ts'

test('Ghidra legacy settings default to Headless and resident settings preserve bounded JVM budgets', () => {
  const settings = defaultEngineSettings()
  assert.equal(settings.engines.ghidra.ghidraBackend, 'headless')
  assert.equal(settings.engines.ghidra.jvmMemoryLimit, 1024)
  settings.engines.ghidra.ghidraBackend = 'resident'
  settings.engines.ghidra.jvmMemoryLimit = 2048
  assert.equal(validateEngineSettings(settings).engines.ghidra.ghidraBackend, 'resident')
  for (const invalid of [0, 8193, 1024.5, '1024']) {
    const value = structuredClone(settings)
    Object.assign(value.engines.ghidra, { jvmMemoryLimit: invalid })
    assert.throws(() => validateEngineSettings(value), /budget/)
  }
  Object.assign(settings.engines.ghidra, { ghidraBackend: 'automatic' })
  assert.throws(() => validateEngineSettings(settings), /backend/)
})

// A resident assembly request must never enter the expensive Headless bundle path.
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { LruCache } from '../../src/shared/lru-cache.ts'
test('resident assembly is independent and cached by operation and revision', async () => {
  const engine = new GhidraEngine()
  const operations: string[] = []
  const session = {
    id: 'resident-test',
    closed: false,
    revision: 1,
    chain: Promise.resolve(),
    config: { ...defaultEngineSettings().engines.ghidra, ghidraBackend: 'resident' },
    queries: new LruCache(32),
    timings: {},
    warnings: [],
    worker: {
      alive: true,
      request: async (operation: string) => {
        operations.push(operation)
        return {
          status: 'success',
          warnings: [],
          data: { result: [], metrics: { jvmStarts: 1, decompilations: 0 } }
        }
      }
    }
  }
  engine.sessions.set(session.id, session)
  assert.deepEqual(await engine.getDisassembly(session.id, '0x1000'), [])
  assert.deepEqual(await engine.getDisassembly(session.id, '0x1000'), [])
  assert.deepEqual(operations, ['disassembly'])
  assert.equal(session.timings.decompilations, 0)
})

test('resident query cache separates operations and revisions and evicts failures', async () => {
  const engine = new GhidraEngine()
  let requests = 0
  const s = {
    id: 'cache',
    closed: false,
    revision: 0,
    chain: Promise.resolve(),
    config: defaultEngineSettings().engines.ghidra,
    queries: new LruCache(2),
    timings: {},
    warnings: [],
    worker: {
      alive: true,
      request: async () => {
        requests++
        if (requests === 1) throw new Error('retryable')
        return { status: 'success', warnings: [], data: { result: [], metrics: {} } }
      }
    }
  }
  engine.sessions.set(s.id, s)
  await assert.rejects(engine.getDisassembly(s.id, '0x1000'), /retryable/)
  await engine.getDisassembly(s.id, '0x1000')
  s.revision++
  await engine.getDisassembly(s.id, '0x1000')
  await assert.rejects(engine.getDisassembly(s.id, 'arbitrary'), /address/)
  assert.equal(requests, 3)
})

import { findPyGhidraPython } from '../../src/main/engines/ghidra/PyGhidraDetector.ts'
import { ghidraWorkerPath } from '../../src/main/engines/ghidra/GhidraWorkerProcess.ts'
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
test('resident detection keeps explicit Python authoritative and resolves packaged resources', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'resident-resources-'))
  const previous = process.env.BINARY_STUDIO_PYGHIDRA_PYTHON
  try {
    process.env.BINARY_STUDIO_PYGHIDRA_PYTHON = process.execPath
    assert.equal(await findPyGhidraPython(defaultEngineSettings().engines.ghidra), process.execPath)
    await assert.rejects(
      findPyGhidraPython({
        ...defaultEngineSettings().engines.ghidra,
        pythonPath: join(directory, 'missing-python')
      }),
      /Not Installed/
    )
    const folder = join(directory, 'engines/ghidra')
    await mkdir(folder, { recursive: true })
    await writeFile(join(folder, 'worker.py'), '# packaged worker')
    assert.equal(ghidraWorkerPath(directory), join(folder, 'worker.py'))
  } finally {
    if (previous === undefined) delete process.env.BINARY_STUDIO_PYGHIDRA_PYTHON
    else process.env.BINARY_STUDIO_PYGHIDRA_PYTHON = previous
    await rm(directory, { recursive: true, force: true })
  }
})

test('assembly sends only supported parameters; refresh invalidates worker before requery', async () => {
  const operations: string[] = []
  const engine = new GhidraEngine()
  const s = {
    id: 'refresh',
    closed: false,
    revision: 0,
    chain: Promise.resolve(),
    config: defaultEngineSettings().engines.ghidra,
    queries: new LruCache(8),
    references: new LruCache(8),
    bundles: new LruCache(8),
    timings: {},
    warnings: [],
    worker: {
      alive: true,
      request: async (operation: string, params: Record<string, unknown>) => {
        operations.push(operation)
        assert.equal('timeoutSeconds' in params, false)
        return { status: 'success', warnings: [], data: { result: [], metrics: {} } }
      }
    }
  }
  engine.sessions.set(s.id, s)
  await engine.getDisassembly(s.id, '0x1000')
  engine.invalidateFunction(s.id, '0x1000')
  await engine.getDisassembly(s.id, '0x1000')
  assert.deepEqual(operations, ['disassembly', 'invalidate', 'disassembly'])
})

import { irSchema } from '../../src/main/engines/ghidra/GhidraJsonParser.ts'
test('resident IR schema retains instruction P-code when High P-code fails', () => {
  const value = {
    language: 'pcode',
    instructions: [{ address: '0x1000', text: 'COPY' }],
    pcode: [{ opcode: 'COPY', sequence: 0, address: '0x1000', addressSpace: 'ram', inputs: [] }],
    high: [],
    highError: 'Native decompiler timed out'
  }
  assert.deepEqual(irSchema.parse(value), value)
})

test('resident provenance totals wall phases once and exposes analysis wall time for export', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'resident-provenance-'))
  const path = join(folder, 'sample.bin')
  await writeFile(path, 'static sample')
  const engine = new GhidraEngine()
  try {
    engine.sessions.set('timing', {
      id: 'timing',
      path,
      closed: false,
      revision: 1,
      worker: { alive: true, lastRssBytes: 0, peakRssBytes: 0 },
      installation: { version: '12.2' },
      warnings: [],
      config: { ...defaultEngineSettings().engines.ghidra, ghidraBackend: 'resident' },
      timings: {
        open: 4200,
        analyze: 1350,
        metadata: 50,
        disassembly: 20,
        cfg: 10,
        decompile: 30,
        ir: 15,
        refs: 5,
        linear: 5,
        invalidate: 1,
        startupMs: 1000,
        importMs: 2000,
        analysisMs: 1300,
        nativeDecompileMs: 20,
        jvmStarts: 1,
        queries: 20,
        cacheHits: 3,
        analysis: 99999
      }
    })
    const provenance = await engine.getProvenance('timing')
    assert.equal(provenance.elapsedMs, 5686)
    assert.equal(provenance.timings.analysis, 1350)
  } finally {
    await rm(folder, { recursive: true, force: true })
  }
})

test('dead resident workers cannot serve cached assembly, metadata or provenance', async () => {
  const engine = new GhidraEngine()
  const s = {
    id: 'dead-worker',
    closed: false,
    revision: 0,
    chain: Promise.resolve(),
    config: { ...defaultEngineSettings().engines.ghidra, ghidraBackend: 'resident' },
    queries: new LruCache(8),
    references: new LruCache(8),
    bundles: new LruCache(8),
    timings: {},
    warnings: [],
    abort: new AbortController(),
    directory: '/not-owned',
    metadata: { info: { name: 'cached' } },
    worker: {
      alive: true,
      close: async () => {},
      request: async () => ({
        status: 'success',
        warnings: [],
        data: { result: [], metrics: {} }
      })
    }
  }
  engine.sessions.set(s.id, s)
  await engine.getDisassembly(s.id, '0x1000')
  assert.equal(engine.isSessionValid?.(s.id) ?? true, true)
  s.worker.alive = false
  assert.equal(engine.isSessionValid?.(s.id) ?? true, false)
  await assert.rejects(engine.getDisassembly(s.id, '0x1000'), /Invalid Ghidra session/)
  await assert.rejects(engine.getBinaryInfo(s.id), /Invalid Ghidra session/)
  await assert.rejects(engine.getProvenance(s.id), /Invalid Ghidra session/)
  await engine.closeAll()
})

import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
test('manager invalidates a dead resident lease and opens a fresh session', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'resident-reopen-'))
  const path = join(folder, 'sample.bin')
  await writeFile(path, 'static binary')
  class FixtureEngine extends GhidraEngine {
    override async openBinary(
      path: string,
      onCreated?: (id: string) => void
    ): ReturnType<GhidraEngine['openBinary']> {
      const s = this.session(path, '/not-owned', { version: '12.2' })
      s.worker = {
        alive: true,
        request: async () => ({}),
        close: async () => {
          s.worker.alive = false
        }
      }
      s.metadata = { info: { path, name: 'sample.bin', engineId: 'ghidra', engineVersion: '12.2' } }
      this.sessions.set(s.id, s)
      onCreated?.(s.id)
      return { sessionId: s.id, info: s.metadata.info }
    }
  }
  const engine = new FixtureEngine(),
    manager = new EngineManager()
  manager.register(engine)
  const settings = defaultEngineSettings()
  settings.engines.ghidra.ghidraBackend = 'resident'
  manager.configure(settings)
  try {
    const first = await manager.openBinary(path, 'ghidra')
    engine.sessions.get(first.sessionId).worker.alive = false
    assert.equal(manager.getSession(first.sessionId).state, 'failed')
    const second = await manager.openBinary(path, 'ghidra')
    assert.notEqual(second.sessionId, first.sessionId)
    assert.equal(manager.leaseCount(first.sessionId), 0)
    assert.equal(manager.leaseCount(second.sessionId), 1)
    assert.equal(manager.getSession(second.sessionId).state, 'ready')
  } finally {
    await manager.closeAll()
    await rm(folder, { recursive: true, force: true })
  }
})

test('Headless session remains valid between its short-lived JVM queries', () => {
  const engine = new GhidraEngine()
  engine.sessions.set('headless', {
    closed: false,
    config: { ghidraBackend: 'headless' },
    child: { exitCode: 0 }
  })
  assert.equal(engine.isSessionValid('headless'), true)
  assert.equal(engine.isSessionValid('missing'), false)
})

test('Ghidra worker budget matches the resident cap while angr retains its larger limit', async () => {
  const settings = defaultEngineSettings()
  settings.engines.ghidra.maxWorkerMemory = 8193
  assert.throws(() => validateEngineSettings(settings), /Ghidra.*8192.*MiB/)
  await assert.rejects(
    new GhidraEngine().startResident({ config: settings.engines.ghidra }),
    /Misconfigured.*8192.*MiB/
  )
  settings.engines.ghidra.maxWorkerMemory = 8192
  settings.engines.angr.maxWorkerMemory = 16384
  assert.equal(validateEngineSettings(settings).engines.angr.maxWorkerMemory, 16384)
})

test('probe cleanup stays registered and closeAll joins the same closing handshake', async () => {
  const engine = new GhidraEngine()
  const directory = await mkdtemp(join(tmpdir(), 'resident-probe-cleanup-'))
  let release: () => void
  const handshake = new Promise<void>((resolve) => {
    release = resolve
  })
  let requests = 0,
    closes = 0
  const s = {
    id: 'probe-cleanup',
    directory,
    closed: false,
    abort: new AbortController(),
    chain: Promise.resolve(),
    worker: {
      alive: true,
      request: async () => {
        requests++
        await handshake
      },
      close: async () => {
        closes++
      }
    }
  }
  engine.activeProbes.add(s)
  engine.projects.add(directory)
  assert.equal(typeof engine.closeProbe, 'function')
  const cleanup = engine.closeProbe(s)
  assert.equal(engine.activeProbes.has(s), true)
  let closed = false
  const all = engine.closeAll().then(() => {
    closed = true
  })
  await Promise.resolve()
  assert.equal(closed, false)
  release!()
  await Promise.all([cleanup, all])
  assert.equal(requests, 1)
  assert.equal(closes, 1)
  assert.equal(engine.activeProbes.has(s), false)
})
