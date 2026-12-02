import { fork, execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { stat, realpath } from 'node:fs/promises'
import { isAbsolute, basename } from 'node:path'
import { fileURLToPath } from 'node:url'
import { cpus, platform, release, totalmem, arch } from 'node:os'
import { EngineManager } from '../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../src/main/engines/RizinEngine.ts'
import { Radare2Engine } from '../src/main/engines/radare2/Radare2Engine.ts'
import { GhidraEngine } from '../src/main/engines/ghidra/GhidraEngine.ts'
import {
  defaultEngineSettings,
  builtinEngines,
  isEngineId,
  type EngineId
} from '../src/shared/engines.ts'
import { AngrEngine } from '../src/main/engines/angr/AngrEngine.ts'
import { normalizeEngineAddress } from '../src/shared/engine-address.ts'
import type { BinaryFunction } from '../src/shared/types/index.ts'
import { binaryIdentities } from '../src/main/analysis/BinaryIdentity.ts'

const requestedEngines = process.env.ENGINES?.split(',').map((value) => value.trim())
if (requestedEngines?.some((value) => !isEngineId(value)))
  throw new Error('ENGINES contains an unknown engine')
const engines: EngineId[] = requestedEngines
  ? [...new Set(requestedEngines.filter(isEngineId))]
  : builtinEngines.map((engine) => engine.id)
if (!engines.length) throw new Error('ENGINES must select at least one engine')
const run = promisify(execFile)
const inputPath = process.env.BINARY_STUDIO_BENCHMARK_PATH
function integer(name: string, fallback: number, min: number, max: number): number {
  const value = process.env[name] === undefined ? fallback : Number(process.env[name])
  if (!Number.isSafeInteger(value) || value < min || value > max)
    throw new Error(`${name} must be an integer from ${min} to ${max}`)
  return value
}
const analysisTimeoutMs = integer('ANALYSIS_TIMEOUT_MS', 60000, 1000, 1800000)
const queryTimeoutMs = integer('QUERY_TIMEOUT_MS', 20000, 1000, 1800000)
const functionLimit = integer('FUNCTION_QUERY_LIMIT', 3, 2, 3)
const sampleIntervalMs = 500
const concurrency = integer('BENCHMARK_CONCURRENCY', 2, 1, 2)
const requestedOffsets = process.env.BINARY_STUDIO_BENCHMARK_OFFSETS?.split(',').map((value) => {
  const offset = value.trim()
  if (!/^0x[\da-f]{1,16}$/i.test(offset))
    throw new Error('BINARY_STUDIO_BENCHMARK_OFFSETS requires comma-separated hexadecimal offsets')
  return `0x${BigInt(offset).toString(16)}`
})
if (
  requestedOffsets &&
  (new Set(requestedOffsets).size !== requestedOffsets.length ||
    requestedOffsets.length > functionLimit)
)
  throw new Error('Benchmark offsets must be distinct and no longer than FUNCTION_QUERY_LIMIT')
const modeFor = (id: EngineId): 'fast' | 'full' => (id === 'angr' ? 'fast' : 'full')
type Measurement = {
  status: 'success' | 'failed' | 'timed_out' | 'cancelled' | 'skipped'
  elapsedMs: number | null
  value: unknown
  error: string | null
}
const skipped = (): Measurement => ({
  status: 'skipped',
  elapsedMs: null,
  value: null,
  error: null
})
class DeadlineError extends Error {}

async function worker(engineId: EngineId): Promise<void> {
  const manager = new EngineManager()
  manager.register(new RizinEngine())
  manager.register(new Radare2Engine())
  manager.register(new GhidraEngine())
  manager.register(new AngrEngine())
  const mode = modeFor(engineId)
  const settings = defaultEngineSettings()
  for (const id of engines) {
    settings.engines[id].enabled = true
    settings.engines[id].timeoutMs = analysisTimeoutMs
    settings.engines[id].analysisTimeoutMs = analysisTimeoutMs
    settings.engines[id].startupTimeoutMs = analysisTimeoutMs
    settings.engines[id].queryTimeoutMs = queryTimeoutMs
    settings.engines[id].decompileTimeoutMs = queryTimeoutMs
    settings.engines[id].maxConcurrentTasks = 1
  }
  manager.configure(settings)
  let session: string | null = null
  let cancelled = false
  let stopRun = false
  const cancel = (): void => {
    cancelled = true
    stopRun = true
    void manager.closeAll().catch(() => {})
  }
  process.on('SIGTERM', cancel)
  process.on('SIGINT', cancel)
  process.on('message', (message) => {
    if (message === 'cancel') cancel()
  })
  manager.setLogger((_session, message) => process.stderr.write(`[${engineId}] ${message}\n`))
  const output = {
    engineId,
    mode,
    version: null as string | null,
    detected: null as unknown,
    configuration: settings.engines[engineId],
    detection: skipped(),
    coldOpen: skipped(),
    analysis: skipped(),
    functionEnumeration: skipped(),
    functionCount: null as number | null,
    functionQueries: [] as unknown[],
    requestedOffsets: requestedOffsets ?? null,
    selectionErrors: [] as { fileOffset: string; reason: string; matches: unknown[] }[],
    selectedFunctions: [] as {
      name: string
      address: string
      addressSpace?: string
      fileOffset: string | null
    }[],
    queryStatistics: null as unknown,
    repeatedFunctionQuery: null as unknown,
    provenance: null as unknown,
    provenanceError: null as string | null,
    cleanup: skipped(),
    cancelled: false,
    status: 'failed'
  }
  async function measure<T>(
    name: string,
    timeout: number,
    operation: () => Promise<T>,
    summarize: (value: T) => unknown = (value) => value
  ): Promise<{ metric: Measurement; data: T | null }> {
    if (stopRun) return { metric: skipped(), data: null }
    process.send?.({ phase: name })
    const start = performance.now()
    let timer: NodeJS.Timeout | undefined
    try {
      const data = await Promise.race([
        operation(),
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(
            () => reject(new DeadlineError(`${name} exceeded ${timeout} ms`)),
            timeout
          )
        })
      ])
      return {
        metric: {
          status: 'success',
          elapsedMs: performance.now() - start,
          value: summarize(data),
          error: null
        },
        data
      }
    } catch (cause) {
      const timedOut = cause instanceof DeadlineError || /timeout|timed out/i.test(String(cause))
      if (timedOut) {
        stopRun = true
        // A timed-out provider session must not receive additional queued queries.
        if (session)
          void manager
            .backend(session)
            .cancelAnalysis(session)
            .catch(() => {})
        else void manager.closeAll().catch(() => {})
      }
      return {
        metric: {
          status: cancelled ? 'cancelled' : timedOut ? 'timed_out' : 'failed',
          elapsedMs: performance.now() - start,
          value: null,
          error: String(cause)
        },
        data: null
      }
    } finally {
      clearTimeout(timer)
    }
  }
  async function provenance(): Promise<unknown> {
    if (!session || stopRun) return null
    try {
      return await manager.getProvenance(session)
    } catch (cause) {
      output.provenanceError = String(cause)
      return null
    }
  }
  async function functionQuery(address: string, name: string): Promise<unknown> {
    const before = await provenance()
    const backend = manager.backend(session!)
    const request = await measure(name, queryTimeoutMs, async () => {
      const operations = {
        disassembly: () => backend.getDisassembly(session!, address),
        cfg: () => backend.getControlFlowGraph(session!, address),
        decompile: () => backend.decompileFunction(session!, address),
        ir: () => backend.getIntermediateRepresentation(session!, address),
        ...(engineId === 'angr' && backend.getIRPage
          ? { ail: () => backend.getIRPage!(session!, address, 'ail') }
          : {})
      }
      return Object.fromEntries(
        await Promise.all(
          Object.entries(operations).map(async ([operation, execute]) => {
            const start = performance.now()
            try {
              const value = await execute()
              const summary = Array.isArray(value)
                ? { rows: value.length }
                : 'edges' in value
                  ? { blocks: value.blocks.length, edges: value.edges.length }
                  : 'code' in value
                    ? { characters: value.code.length }
                    : {
                        language: value.language,
                        instructions: value.instructions.length,
                        instructionPcode: value.pcode?.length ?? null,
                        highPcode: value.high?.length ?? null,
                        highError: value.highError ?? null,
                        statements: 'statements' in value ? value.statements.length : null,
                        stage: 'stage' in value ? value.stage : null,
                        hasContinuation: 'nextCursor' in value ? !!value.nextCursor : false
                      }
              return [
                operation,
                {
                  status: 'success',
                  elapsedMs: performance.now() - start,
                  value: summary,
                  error: null
                }
              ]
            } catch (cause) {
              return [
                operation,
                {
                  status: 'failed',
                  elapsedMs: performance.now() - start,
                  value: null,
                  error: String(cause)
                }
              ]
            }
          })
        )
      )
    })
    return {
      address,
      ...request.metric,
      provenanceBefore: before,
      provenanceAfter: await provenance(),
      cacheInterpretation:
        engineId === 'ghidra'
          ? 'Inspect actual cacheHits counter delta; first distinct function is not previously queried by this harness'
          : 'Provider response; no cache assumption'
    }
  }
  try {
    const detected = await measure('detection', analysisTimeoutMs, () =>
      manager.registry.get(engineId).detect()
    )
    output.detection = detected.metric
    output.detected = detected.data
    output.version = detected.data?.version ?? null
    if (!detected.data?.available) return
    const opened = await measure(
      'cold-open',
      analysisTimeoutMs,
      () => manager.openBinary(inputPath!, engineId, 'large-benchmark', 'benchmark', mode),
      (value) => value.info
    )
    output.coldOpen = opened.metric
    if (!opened.data) return
    session = opened.data.sessionId
    output.version = opened.data.info.engineVersion
    output.analysis = (
      await measure(
        'analysis',
        analysisTimeoutMs,
        () => manager.analyzeBinary(session!, mode),
        () => null
      )
    ).metric
    if (output.analysis.status !== 'success') return
    const functions = await measure(
      'function-enumeration',
      queryTimeoutMs,
      () => manager.backend(session!).getFunctions(session!),
      (value) => ({ count: value.length })
    )
    output.functionEnumeration = functions.metric
    output.functionCount = functions.data?.length ?? null
    if (!functions.data || stopRun) return
    const seen = new Set<string>()
    const candidates = functions.data.filter((fn) => {
      const key = `${fn.addressSpace ?? ''}:${fn.address}`
      if (fn.external || fn.thunk || seen.has(key)) return false
      seen.add(key)
      return true
    })
    // Evenly spaced deterministic addresses, rather than repeatedly querying entry stubs.
    const segments = await manager.backend(session!).getSegments(session!)
    const mapped = candidates.map((fn) => ({
      fn,
      locations: normalizeEngineAddress(
        fn.address,
        segments,
        opened.data!.info.base,
        fn.addressSpace ?? opened.data!.info.addressSpace
      )
    }))
    const count = Math.min(functionLimit, candidates.length)
    let selected: BinaryFunction[]
    if (requestedOffsets) {
      selected = []
      for (const offset of requestedOffsets) {
        const matches = mapped.filter((item) =>
          item.locations.some(
            (location) => location.kind === 'file-offset' && location.address === offset
          )
        )
        if (
          matches.length !== 1 ||
          matches[0].locations.length !== 1 ||
          matches[0].locations[0].kind !== 'file-offset'
        ) {
          output.selectionErrors.push({
            fileOffset: offset,
            reason: matches.length
              ? 'Ambiguous function entry or file mapping'
              : 'No eligible function entry has this file offset',
            matches: matches.map((item) => ({
              address: item.fn.address,
              locations: item.locations
            }))
          })
          continue
        }
        selected.push(matches[0].fn)
      }
    } else {
      selected = Array.from(
        { length: count },
        (_, index) => candidates[Math.floor((index * candidates.length) / count)]
      )
    }
    output.selectedFunctions = selected.map((fn) => {
      const locations = normalizeEngineAddress(
        fn.address,
        segments,
        opened.data!.info.base,
        fn.addressSpace ?? opened.data!.info.addressSpace
      )
      return {
        name: fn.name,
        address: fn.address,
        addressSpace: fn.addressSpace,
        fileOffset:
          locations.length === 1 && locations[0].kind === 'file-offset'
            ? locations[0].address
            : null
      }
    })
    for (const fn of selected) {
      if (stopRun) break
      output.functionQueries.push(
        await functionQuery(fn.address, `distinct-function-${output.functionQueries.length + 1}`)
      )
    }
    if (selected.length && !stopRun)
      output.repeatedFunctionQuery = await functionQuery(
        selected[0].address,
        'same-function-repeat'
      )
    const durations = output.functionQueries
      .flatMap((query) => {
        if (
          query &&
          typeof query === 'object' &&
          'status' in query &&
          query.status === 'success' &&
          'elapsedMs' in query &&
          typeof query.elapsedMs === 'number'
        )
          return [query.elapsedMs]
        return []
      })
      .sort((a, b) => a - b)
    output.queryStatistics = {
      samples: durations.length,
      medianMs: durations.length
        ? (durations[Math.floor((durations.length - 1) / 2)] +
            durations[Math.ceil((durations.length - 1) / 2)]) /
          2
        : null,
      p95Ms: durations.length >= 3 ? durations[Math.ceil(durations.length * 0.95) - 1] : null,
      interpretation:
        'Distinct function batch wall times only; nested provider/phase timings are not summed'
    }
    output.status = stopRun
      ? cancelled
        ? 'cancelled'
        : 'timed_out'
      : output.selectionErrors.length
        ? 'partial'
        : 'completed'
  } finally {
    output.provenance = await provenance()
    output.cancelled = cancelled
    if (cancelled) output.status = 'cancelled'
    else if (stopRun) output.status = 'timed_out'
    stopRun = false
    output.cleanup = (
      await measure(
        'cleanup',
        10000,
        () => manager.closeAll(),
        () => null
      )
    ).metric
    process.stdout.write(`${JSON.stringify(output)}\n`)
    process.disconnect?.()
  }
}

type PsRow = { pid: number; parent: number; rssKiB: number; command: string }
type Memory = {
  method: string
  intervalMs: number
  sampledPeakRssBytes: number | null
  samples: number
  observedPids: number[]
  phasePeaksBytes: Record<string, number>
  error: string | null
}
async function launch(engineId: EngineId): Promise<unknown> {
  return new Promise((resolve) => {
    const child = fork(fileURLToPath(import.meta.url), ['--engine-worker', engineId], {
      execArgv: ['--experimental-strip-types', '--disable-warning=MODULE_TYPELESS_PACKAGE_JSON'],
      stdio: ['ignore', 'pipe', 'pipe', 'ipc']
    })
    let stdout = '',
      phase = 'startup',
      busy = false,
      done = false
    const memory: Memory = {
      method:
        'ps RSS sum of recognized engine/JVM/Python child roots and descendants; excludes Node worker; sampled, not OS high-water mark',
      intervalMs: sampleIntervalMs,
      sampledPeakRssBytes: null,
      samples: 0,
      observedPids: [],
      phasePeaksBytes: {},
      error: null
    }
    const observed = new Set<number>()
    async function sample(): Promise<void> {
      if (busy || done || !child.pid || process.platform === 'win32') return
      busy = true
      try {
        const { stdout: table } = await run('ps', ['-axo', 'pid=,ppid=,rss=,comm='], {
          timeout: 2000,
          maxBuffer: 8 * 1024 * 1024
        })
        const rows: PsRow[] = table.split('\n').flatMap((line) => {
          const match = line.match(/^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.+)$/)
          return match
            ? [
                {
                  pid: Number(match[1]),
                  parent: Number(match[2]),
                  rssKiB: Number(match[3]),
                  command: match[4]
                }
              ]
            : []
        })
        const tree = new Set([child.pid!])
        for (let changed = true; changed;) {
          changed = false
          for (const row of rows)
            if (tree.has(row.parent) && !tree.has(row.pid)) {
              tree.add(row.pid)
              changed = true
            }
        }
        const attributed = new Set(
          rows
            .filter(
              (row) =>
                tree.has(row.pid) &&
                /^(?:rizin|radare2|java|java\.exe|analyzeHeadless|python(?:3(?:\.\d+)?)?(?:\.exe)?|Python)$/.test(
                  basename(row.command)
                )
            )
            .map((row) => row.pid)
        )
        for (let changed = true; changed;) {
          changed = false
          for (const row of rows)
            if (attributed.has(row.parent) && !attributed.has(row.pid)) {
              attributed.add(row.pid)
              changed = true
            }
        }
        if (attributed.size) {
          const rss = rows
            .filter((row) => attributed.has(row.pid))
            .reduce((sum, row) => sum + row.rssKiB * 1024, 0)
          memory.sampledPeakRssBytes = Math.max(memory.sampledPeakRssBytes ?? 0, rss)
          memory.phasePeaksBytes[phase] = Math.max(memory.phasePeaksBytes[phase] ?? 0, rss)
          memory.samples++
          for (const pid of attributed) observed.add(pid)
        }
      } catch (cause) {
        memory.error = String(cause)
      } finally {
        busy = false
      }
    }
    if (process.platform === 'win32') memory.error = 'Unknown: ps sampling unavailable on Windows'
    const sampling = setInterval(() => {
      void sample()
    }, sampleIntervalMs)
    child.on('message', (message) => {
      if (message && typeof message === 'object' && 'phase' in message)
        phase = String(message.phase)
    })
    child.stdout!.on('data', (data: Buffer) => {
      stdout += data.toString()
    })
    child.stderr!.on('data', (data: Buffer) => {
      process.stderr.write(data)
    })
    // Per-operation deadlines normally finish first; this catches failed provider cleanup.
    const supervisorMs = analysisTimeoutMs * 3 + queryTimeoutMs * (functionLimit + 2) + 20000
    let supervisorExpired = false
    const supervisor = setTimeout(() => {
      supervisorExpired = true
      if (child.connected) child.send('cancel')
    }, supervisorMs)
    const killer = setTimeout(() => {
      if (!done) void killCurrentTree()
    }, supervisorMs + 15000)
    async function killCurrentTree(): Promise<void> {
      // Take a fresh ancestry snapshot; historical sampled PIDs may have been reused.
      try {
        const { stdout: table } = await run('ps', ['-axo', 'pid=,ppid='], { timeout: 2000 })
        const rows = table.split('\n').flatMap((line) => {
          const match = line.match(/^\s*(\d+)\s+(\d+)\s*$/)
          return match ? [{ pid: Number(match[1]), parent: Number(match[2]) }] : []
        })
        const descendants = new Set<number>(child.pid ? [child.pid] : [])
        for (let changed = true; changed;) {
          changed = false
          for (const row of rows)
            if (descendants.has(row.parent) && !descendants.has(row.pid)) {
              descendants.add(row.pid)
              changed = true
            }
        }
        for (const pid of [...descendants].reverse()) {
          try {
            process.kill(pid, 'SIGKILL')
          } catch {
            /* Already exited. */
          }
        }
      } catch {
        child.kill('SIGKILL')
      }
    }
    const cancel = (): void => {
      if (child.connected) child.send('cancel')
    }
    process.on('SIGINT', cancel)
    process.on('SIGTERM', cancel)
    function finish(code: number | null, signal: NodeJS.Signals | null, failure?: Error): void {
      if (done) return
      done = true
      clearInterval(sampling)
      clearTimeout(supervisor)
      clearTimeout(killer)
      process.off('SIGINT', cancel)
      process.off('SIGTERM', cancel)
      memory.observedPids = [...observed].sort((a, b) => a - b)
      let result: unknown = null,
        parseError: string | null = null
      try {
        result = JSON.parse(stdout.trim())
      } catch (cause) {
        parseError = String(cause)
      }
      resolve({
        engineId,
        result,
        memory,
        process: {
          exitCode: code,
          signal,
          supervisorExpired,
          error: failure ? String(failure) : parseError
        }
      })
    }
    child.once('error', (error) => finish(null, null, error))
    child.once('close', (code, signal) => finish(code, signal))
  })
}

async function main(): Promise<void> {
  if (!inputPath || !isAbsolute(inputPath))
    throw new Error('BINARY_STUDIO_BENCHMARK_PATH must be an absolute existing binary file path')
  const resolvedPath = await realpath(inputPath)
  const file = await stat(resolvedPath, { bigint: true })
  if (!file.isFile() || file.size < 10n * 1024n * 1024n)
    throw new Error(
      'Large benchmark requires a regular file >=10 MiB; small generated fixtures are refused'
    )
  const identity = await binaryIdentities.capture(resolvedPath)
  const startedAt = new Date().toISOString()
  const results: unknown[] = new Array(engines.length)
  let next = 0,
    interrupted = false
  const stop = (): void => {
    interrupted = true
  }
  process.on('SIGINT', stop)
  process.on('SIGTERM', stop)
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (next < engines.length && !interrupted) {
        const index = next++
        results[index] = await launch(engines[index])
      }
    })
  )
  for (let index = 0; index < engines.length; index++)
    if (!results[index])
      results[index] = { engineId: engines[index], status: 'cancelled', result: null, memory: null }
  process.off('SIGINT', stop)
  process.off('SIGTERM', stop)
  process.stdout.write(
    `${JSON.stringify(
      {
        schemaVersion: 2,
        startedAt,
        finishedAt: new Date().toISOString(),
        cancelled: interrupted,
        input: {
          path: resolvedPath,
          exactFileSizeBytes: file.size.toString(),
          binarySha256: identity.binarySha256
        },
        machine: {
          os: platform(),
          release: release(),
          architecture: arch(),
          cpu: cpus()[0]?.model ?? null,
          logicalCpus: cpus().length,
          totalMemoryBytes: totalmem(),
          nodeVersion: process.version
        },
        methodology: {
          modes: Object.fromEntries(engines.map((id) => [id, modeFor(id)])),
          concurrency,
          requestedFileOffsets: requestedOffsets ?? null,
          analysisTimeoutMs,
          queryTimeoutMs,
          distinctFunctionLimit: functionLimit,
          rssSampleIntervalMs: sampleIntervalMs,
          coldDefinition: 'Fresh engine/session/project; OS page cache is not flushed',
          executesTarget: false,
          uiLatencyMeasured: false,
          notes: [
            'Full static analysis for Rizin/radare2/Ghidra; actual CFGFast fast mode for angr. Each batch requests disassembly, CFG, decompile and IR; angr adds AIL. Unsupported operations stay failed.',
            'Fixed-offset mode requires exactly one eligible function entry and exactly one real file mapping; missing/ambiguous selections have no fallback. Without requested offsets, deterministic provider-list sampling is not matched across engines.',
            'RSS is null when no engine child can be recognized and attributed. Missed short-lived processes are not zero RSS.',
            'No cache assumption for Rizin/radare2; Ghidra counters are retained in provenance; nested timings must not be added.'
          ]
        },
        engines: results
      },
      null,
      2
    )}\n`
  )
  if (interrupted) process.exitCode = 130
}

const workerIndex = process.argv.indexOf('--engine-worker')
if (workerIndex >= 0) {
  const engineId = process.argv[workerIndex + 1] as EngineId
  if (!engines.includes(engineId)) throw new Error('Invalid worker engine')
  await worker(engineId)
} else {
  await main().catch((cause) => {
    process.stderr.write(`${String(cause)}\n`)
    process.exitCode = 1
  })
}
