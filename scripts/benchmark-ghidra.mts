/** Static-only Ghidra A/B. JSON stdout; engine diagnostics stderr. See ENGINE_PERFORMANCE.md. */
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { readFile, realpath, stat, writeFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { isAbsolute, resolve } from 'node:path'
import { validateGhidraResume } from './ghidra-benchmark-resume.mts'
import { cpus, arch, platform, release, totalmem } from 'node:os'
import { GhidraEngine } from '../src/main/engines/ghidra/GhidraEngine.ts'
import { defaultEngineSettings } from '../src/shared/engines.ts'
import { normalizeEngineAddress } from '../src/shared/engine-address.ts'
const run = promisify(execFile)
const number = (name: string, fallback: number, minimum: number): number => {
  const n = Number(process.env[name] ?? fallback)
  if (!Number.isSafeInteger(n) || n < minimum || n > 1800000) throw Error(`Invalid ${name}`)
  return n
}
const count = number('FUNCTION_QUERY_LIMIT', 30, 1)
const rounds = number('BENCHMARK_ROUNDS', 2, 1)
const timeout = number('ANALYSIS_TIMEOUT_MS', 180000, 1000)
const queryTimeout = number('QUERY_TIMEOUT_MS', 60000, 1000)
const isolated = process.env.GHIDRA_ISOLATED_OPERATIONS !== '0'
const requested = process.env.BINARY_STUDIO_BENCHMARK_OFFSETS?.split(',').map((value) => {
  if (!/^0x[\da-f]+$/i.test(value)) throw Error('Offsets must be hexadecimal')
  return `0x${BigInt(value).toString(16)}`
})
if (requested && (requested.length !== count || new Set(requested).size !== count))
  throw Error('Offsets must contain FUNCTION_QUERY_LIMIT distinct entries')
const hash = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex')
const stats = (
  values: number[]
): { samples: number; medianMs: number | null; p95Ms: number | null } => {
  const v = [...values].sort((a, b) => a - b)
  return {
    samples: v.length,
    medianMs: v.length
      ? (v[Math.floor((v.length - 1) / 2)] + v[Math.floor(v.length / 2)]) / 2
      : null,
    p95Ms: v.length >= 3 ? v[Math.ceil(v.length * 0.95) - 1] : null
  }
}
async function ps(): Promise<{ pid: number; parent: number; bytes: number; command: string }[]> {
  const { stdout } = await run('ps', ['-axo', 'pid=,ppid=,rss=,comm='], { timeout: 2000 })
  return stdout.split('\n').flatMap((line) => {
    const m = line.match(/^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.+)$/)
    return m ? [{ pid: +m[1], parent: +m[2], bytes: +m[3] * 1024, command: m[4] }] : []
  })
}
async function memory(): Promise<{ rssBytes: number; pids: number[] }> {
  const rows = await ps(),
    tree = new Set([process.pid])
  for (let changed = true; changed;) {
    changed = false
    for (const r of rows)
      if (tree.has(r.parent) && !tree.has(r.pid)) {
        tree.add(r.pid)
        changed = true
      }
  }
  const selected = rows.filter(
    (r) => tree.has(r.pid) && r.pid !== process.pid && !/\/ps$|^ps$/.test(r.command)
  )
  return {
    rssBytes: selected.reduce((sum, r) => sum + r.bytes, 0),
    pids: selected.map((r) => r.pid)
  }
}
type Row = {
  backend: string
  round: number
  fileOffset: string
  address: string
  operation: string
  cache: string
  elapsedMs: number
  digest?: string
  error?: string
  before: unknown
  after: unknown
}
const measurements: Row[] = []
const sessions: Record<string, unknown>[] = []
let offsets = requested
let referenceVersion: string | undefined
let referenceJava: string | undefined
const reference = new Map<string, string>()
const mismatches: unknown[] = []
let interrupted = false
let activeEngine: GhidraEngine | undefined
const cancel = (): void => {
  interrupted = true
  void activeEngine?.closeAll()
}
process.once('SIGINT', cancel)
process.once('SIGTERM', cancel)

function benchmarkConfiguration(
  type: 'headless' | 'resident'
): ReturnType<typeof defaultEngineSettings>['engines']['ghidra'] {
  return {
    ...defaultEngineSettings().engines.ghidra,
    ghidraBackend: type,
    enabled: true,
    analysisTimeoutMs: timeout,
    startupTimeoutMs: timeout,
    queryTimeoutMs: queryTimeout,
    decompileTimeoutMs: queryTimeout,
    timeoutMs: timeout,
    maxConcurrentTasks: 1,
    jvmMemoryLimit: 2048,
    maxWorkerMemory: 4096,
    maxResponseBytes: 32 * 1024 * 1024
  }
}
function machineDescription(): Record<string, unknown> {
  return {
    os: platform(),
    release: release(),
    arch: arch(),
    cpu: cpus()[0]?.model,
    cpus: cpus().length,
    memory: totalmem(),
    node: process.version
  }
}
function benchmarkMethodology(cohort: string[] | undefined): Record<string, unknown> {
  return {
    rounds,
    count,
    isolatedOperations: isolated,
    offsets: cohort,
    executesTarget: false,
    uiLatencyMeasured: false,
    osFileCache: 'uncontrolled, not flushed',
    analysisRange: 'entire imported Program, Full mode, no manual range restriction',
    cpuLimit:
      'Headless -max-cpu2 and resident -Dcpu.core.limit=2; inspect actual analysisThreadPoolSize metrics',
    invalidationTiming:
      'isolated query wall time includes any queued native cache invalidation work',
    rss: '250ms sampled sum of engine descendants, excludes Node harness; not unique physical memory or OS high-water mark',
    cache:
      'fresh project/JVM each session; invalidateFunction per function (or each op when isolated); inspect per-query provenance',
    nestedTimings:
      'Provider JVM/import/native/export times may nest inside wall times; never sum them'
  }
}

async function main(): Promise<void> {
  const input = process.env.BINARY_STUDIO_BENCHMARK_PATH
  if (!input || !isAbsolute(input)) throw Error('BINARY_STUDIO_BENCHMARK_PATH must be absolute')
  const path = await realpath(input),
    file = await stat(path)
  if (!file.isFile()) throw Error('Input must be a regular file')
  const sha256 = createHash('sha256')
    .update(await readFile(path))
    .digest('hex')
  let startedAt = new Date().toISOString()
  const machine = machineDescription()
  let resume: Record<string, unknown> | undefined
  if (process.env.GHIDRA_BENCHMARK_RESUME) {
    const source = await realpath(process.env.GHIDRA_BENCHMARK_RESUME)
    if (
      process.env.GHIDRA_BENCHMARK_REPORT &&
      resolve(process.env.GHIDRA_BENCHMARK_REPORT) === source
    )
      throw Error('Resume source must not be overwritten by checkpoint output')
    const raw = await readFile(source)
    const restored = validateGhidraResume(JSON.parse(raw.toString()), {
      input: { path, bytes: file.size, sha256 },
      machine,
      rounds,
      count,
      offsets: requested,
      methodology: benchmarkMethodology,
      configuration: (backend) => ({ ...benchmarkConfiguration(backend) })
    })
    sessions.push(...restored.checkpoint.sessions)
    measurements.push(...restored.checkpoint.measurements)
    for (const [key, value] of restored.references) reference.set(key, value)
    referenceVersion = restored.version
    referenceJava = restored.javaVersion
    offsets = restored.offsets
    startedAt = restored.checkpoint.startedAt
    resume = {
      source,
      sourceSha256: createHash('sha256').update(raw).digest('hex'),
      sourceUpdatedAt: restored.checkpoint.updatedAt,
      resumedAt: new Date().toISOString(),
      carriedSessions: sessions.map((s) => ({ backend: s.backend, round: s.round })),
      note: 'Interrupted run; passed complete sessions retained verbatim, remaining sessions measured after resumption. OS file cache remains uncontrolled.'
    }
    if (process.env.GHIDRA_RESUME_VALIDATE_ONLY === '1') {
      process.stdout.write(
        JSON.stringify({ validated: true, resume, carriedMeasurements: measurements.length }) + '\n'
      )
      return
    }
  } else if (process.env.GHIDRA_RESUME_VALIDATE_ONLY === '1')
    throw Error('Validation requires GHIDRA_BENCHMARK_RESUME')
  for (let round = 0; round < rounds; round++) {
    // Alternate scheduling to reduce systematic first-backend page-cache bias.
    for (const type of round % 2
      ? (['resident', 'headless'] as const)
      : (['headless', 'resident'] as const)) {
      if (interrupted) break
      const engine = new GhidraEngine()
      activeEngine = engine
      if (sessions.some((s) => s.backend === type && s.round === round)) continue
      const config = benchmarkConfiguration(type)
      engine.configure(config)
      let launches = 0
      let probeMetrics: unknown = null
      engine.setLogger((_id, message) => {
        if (message.includes('REPORT: Execute script:')) launches++
        const probe = message.match(/probe metrics (\{.+\})/)
        if (probe) probeMetrics = JSON.parse(probe[1])
        process.stderr.write(`[${type}/${round}] ${message}\n`)
      })
      const record: Record<string, unknown> = {
        backend: type,
        round,
        configuration: config,
        phases: {},
        errors: []
      }
      const phases: Record<string, number> = {}
      record.phases = phases
      let peak = 0,
        sampling = false,
        sampleError: string | null = null
      const pids = new Set<number>()
      const sample = async (): Promise<void> => {
        if (sampling) return
        sampling = true
        try {
          const m = await memory()
          peak = Math.max(peak, m.rssBytes)
          for (const p of m.pids) pids.add(p)
        } catch (cause) {
          sampleError = String(cause)
        } finally {
          sampling = false
        }
      }
      const timer = setInterval(() => void sample(), 250)
      const measure = async <T,>(name: string, fn: () => Promise<T>): Promise<T> => {
        const start = performance.now()
        try {
          return await fn()
        } finally {
          phases[name] = performance.now() - start
        }
      }
      try {
        const detection = await measure('detection', () => engine.detect())
        record.detection = detection
        if (!detection.available) throw Error(detection.diagnostic)
        if (referenceVersion && detection.version !== referenceVersion)
          throw Error('Ghidra versions differ')
        referenceVersion = detection.version
        if (referenceJava && referenceJava !== detection.javaVersion)
          throw Error('JDK versions differ')
        referenceJava = detection.javaVersion
        const opened = await measure('openImport', () => engine.openBinary(path))
        record.openedInfo = opened.info
        const id = opened.sessionId
        await measure('automaticAnalysis', () => engine.analyzeBinary(id))
        const functions = await engine.getFunctions(id),
          segments = await engine.getSegments(id)
        const mapped = functions
          .filter((f) => !f.thunk && !f.external)
          .flatMap((fn) => {
            const locations = normalizeEngineAddress(
              fn.address,
              segments,
              opened.info.base,
              fn.addressSpace
            )
            return locations.length === 1 && locations[0].kind === 'file-offset'
              ? [{ fn, offset: locations[0].address }]
              : []
          })
        if (!offsets) {
          const unique = mapped
            .filter((m) => BigInt(m.fn.size) >= 32n && BigInt(m.fn.size) <= 512n)
            .filter((m) => mapped.filter((other) => other.offset === m.offset).length === 1)
          if (unique.length < count)
            throw Error(`Only ${unique.length} uniquely mapped functions; need ${count}`)
          offsets = Array.from(
            { length: count },
            (_, i) => unique[Math.floor((i * unique.length) / count)].offset
          )
        }
        const selected = offsets.map((offset) => {
          const matches = mapped.filter((m) => m.offset === offset)
          if (matches.length !== 1)
            throw Error(`Offset ${offset}: ${matches.length} matching entries (no substitute)`)
          return matches[0]
        })
        record.functions = selected
        record.functionCount = functions.length
        const rangesDigest = hash(
          functions
            .map(({ address, addressSpace, ranges, size }) => ({
              address,
              addressSpace,
              ranges,
              size
            }))
            .sort((a, b) => a.address.localeCompare(b.address))
        )
        record.completeFunctionRangesDigest = rangesDigest
        if (type === 'headless' && round === 0)
          reference.set('completeFunctionRanges', rangesDigest)
        else if (reference.get('completeFunctionRanges') !== rangesDigest)
          mismatches.push({
            backend: type,
            round,
            operation: 'completeFunctionRanges',
            expected: reference.get('completeFunctionRanges'),
            actual: rangesDigest
          })
        const operations = (address: string): Record<string, () => Promise<unknown>> => ({
          assembly: () => engine.getDisassembly(id, address),
          cfg: () => engine.getControlFlowGraph(id, address),
          decompile: () => engine.decompileFunction(id, address),
          pcode: () => engine.getIntermediateRepresentation(id, address)
        })
        async function query(
          offset: string,
          address: string,
          operation: string,
          fn: () => Promise<unknown>,
          cache: string
        ): Promise<void> {
          const before = await engine.getProvenance(id),
            start = performance.now()
          let digest: string | undefined, error: string | undefined
          let elapsedMs: number
          try {
            const value = await fn()
            elapsedMs = performance.now() - start
            digest = hash(value)
            const key = `${offset}/${operation}`
            if (type === 'headless' && round === 0 && !reference.has(key))
              reference.set(key, digest)
            else if (reference.has(key) && reference.get(key) !== digest)
              mismatches.push({
                backend: type,
                round,
                offset,
                operation,
                expected: reference.get(key),
                actual: digest
              })
          } catch (cause) {
            elapsedMs = performance.now() - start
            error = String(cause)
          }
          const after = await engine.getProvenance(id)
          if (type === 'resident' && !error) {
            const expected =
              cache.startsWith('cold') && ['decompile', 'pcode'].includes(operation) ? 1 : 0
            if (
              (isolated || cache.startsWith('hot')) &&
              !cache.startsWith('repeat') &&
              after.timings.decompilations - before.timings.decompilations !== expected
            )
              error = `Unexpected native decompilation delta: expected ${expected}, got ${after.timings.decompilations - before.timings.decompilations}`
            if (
              after.timings.jvmStarts !== 1 ||
              after.timings.imports !== 1 ||
              after.timings.analyses !== 1 ||
              after.timings.decompilerOpens !== 1 ||
              after.timings.programOpens !== 1
            )
              error =
                'Resident unexpectedly restarted JVM, reimported, reanalyzed, or reopened Program/decompiler'
          }
          process.stderr.write(
            `[benchmark] ${type} round=${round + 1} offset=${offset} op=${operation} cache=${cache} ms=${elapsedMs.toFixed(3)} error=${error ?? 'none'}\n`
          )
          measurements.push({
            backend: type,
            round,
            fileOffset: offset,
            address,
            operation,
            cache,
            elapsedMs,
            digest,
            error,
            before,
            after
          })
        }
        for (const { fn, offset } of selected) {
          if (interrupted) break
          engine.invalidateFunction(id, fn.address)
          for (const [operation, execute] of Object.entries(operations(fn.address))) {
            if (isolated) engine.invalidateFunction(id, fn.address)
            await query(
              offset,
              fn.address,
              operation,
              execute,
              isolated || operation === 'assembly'
                ? 'cold function result; OS cache uncontrolled'
                : type === 'headless'
                  ? 'warm bundled result from preceding assembly'
                  : 'first operation on warm Program/function'
            )
            // Repeat this exact operation before the next invalidation or eviction.
            await query(
              offset,
              fn.address,
              operation,
              execute,
              'hot immediate repeat; inspect actual cache counters'
            )
          }
        }
        const first = selected[0]
        for (const [operation, execute] of Object.entries(operations(first.fn.address)))
          await query(
            first.offset,
            first.fn.address,
            operation,
            execute,
            'repeat first function; bounded cache may evict; inspect counters'
          )
        record.provenance = await engine.getProvenance(id)
        if ((record.provenance as { binarySha256: string }).binarySha256 !== sha256)
          throw Error('SHA256 changed')
        await sample()
        // Real idle sample after queries have settled, without additional engine work.
        await new Promise((resolve) => setTimeout(resolve, 750))
        record.idleMemory = await memory()
      } catch (cause) {
        ;(record.errors as string[]).push(String(cause))
      } finally {
        await measure('close', () => engine.closeAll())
        clearInterval(timer)
        record.memory = {
          sampledPeakRssBytes: peak || null,
          intervalMs: 250,
          observedPids: [...pids],
          error: sampleError
        }
        record.headlessScriptLaunches = launches
        record.residentDetectionProbeMetrics = probeMetrics
        const remaining = await ps()
        record.observedPidsStillAliveAfterClose = remaining
          .filter((r) => pids.has(r.pid))
          .map((r) => r.pid)
        sessions.push(record)
        // Checkpoint preserves partial failures/raw data if the next backend fails or host is interrupted.
        await emit()
      }
    }
  }
  await emit(true)
  process.off('SIGINT', cancel)
  process.off('SIGTERM', cancel)
  async function emit(final = false): Promise<void> {
    const summary = ['headless', 'resident'].flatMap((backend) =>
      ['assembly', 'cfg', 'decompile', 'pcode'].map((operation) => ({
        backend,
        operation,
        ...stats(
          measurements
            .filter(
              (r) =>
                r.backend === backend &&
                r.operation === operation &&
                !r.error &&
                !r.cache.startsWith('repeat') &&
                !r.cache.startsWith('hot')
            )
            .map((r) => r.elapsedMs)
        )
      }))
    )
    const output = {
      schemaVersion: 1,
      resume,
      interrupted,
      startedAt,
      updatedAt: new Date().toISOString(),
      input: { path, bytes: file.size, sha256 },
      machine,
      methodology: benchmarkMethodology(offsets),
      sessions,
      measurements,
      summary,
      hotSummary: ['headless', 'resident'].flatMap((backend) =>
        ['assembly', 'cfg', 'decompile', 'pcode'].map((operation) => ({
          backend,
          operation,
          ...stats(
            measurements
              .filter(
                (r) =>
                  r.backend === backend &&
                  r.operation === operation &&
                  !r.error &&
                  r.cache.startsWith('hot')
              )
              .map((r) => r.elapsedMs)
          )
        }))
      ),
      outputDigestMismatches: mismatches
    }
    const json = JSON.stringify(output, null, 2) + '\n'
    if (process.env.GHIDRA_BENCHMARK_REPORT)
      await writeFile(process.env.GHIDRA_BENCHMARK_REPORT, json)
    if (final) {
      process.stdout.write(json)
      if (
        interrupted ||
        mismatches.length ||
        measurements.some((r) => r.error) ||
        sessions.some(
          (s) =>
            (s.errors as string[]).length || (s.observedPidsStillAliveAfterClose as number[]).length
        )
      )
        process.exitCode = 1
    }
  }
}
await main().catch((cause) => {
  process.stderr.write(`${String(cause)}\n`)
  process.exitCode = 1
})
