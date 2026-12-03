import assert from 'node:assert/strict'
import { z } from 'zod'
const digest = z.string().regex(/^[a-f\d]{64}$/)
const finite = z.number().finite().nonnegative()
const backend = z.enum(['headless', 'resident'])
const configuration = z.record(z.string(), z.unknown())
const provenance = z
  .object({
    binarySha256: digest,
    engineVersion: z.string(),
    backendType: backend,
    analysisRevision: z.literal(1),
    timings: z.record(z.string(), finite)
  })
  .passthrough()
const row = z
  .object({
    backend,
    round: z.number().int().nonnegative(),
    fileOffset: z.string(),
    address: z.string(),
    operation: z.enum(['assembly', 'cfg', 'decompile', 'pcode']),
    cache: z.string(),
    elapsedMs: finite,
    digest,
    error: z.undefined().optional(),
    before: provenance,
    after: provenance
  })
  .passthrough()
const session = z
  .object({
    backend,
    round: z.number().int().nonnegative(),
    configuration,
    errors: z.array(z.unknown()).length(0),
    observedPidsStillAliveAfterClose: z.array(z.unknown()).length(0),
    detection: z
      .object({
        available: z.literal(true),
        version: z.string().min(1),
        javaVersion: z.string().min(1)
      })
      .passthrough(),
    phases: z.object({
      detection: finite,
      openImport: finite,
      automaticAnalysis: finite,
      close: finite
    }),
    functionCount: z.number().int().positive(),
    completeFunctionRangesDigest: digest,
    functions: z.array(
      z
        .object({ offset: z.string(), fn: z.object({ address: z.string() }).passthrough() })
        .passthrough()
    ),
    provenance: z
      .object({
        binarySha256: digest,
        engineVersion: z.string(),
        backendType: backend,
        analysisRevision: z.literal(1),
        timings: z.record(z.string(), finite)
      })
      .passthrough(),
    memory: z.object({ error: z.null(), sampledPeakRssBytes: finite.positive() }).passthrough(),
    idleMemory: z.object({ rssBytes: finite }).passthrough()
  })
  .passthrough()
const checkpoint = z
  .object({
    schemaVersion: z.literal(1),
    interrupted: z.literal(false),
    startedAt: z.string().datetime(),
    updatedAt: z.string().datetime(),
    input: z.object({ path: z.string(), bytes: z.number().int().positive(), sha256: digest }),
    machine: configuration,
    methodology: configuration,
    sessions: z.array(session).min(1),
    measurements: z.array(row),
    outputDigestMismatches: z.array(z.unknown()).length(0)
  })
  .passthrough()
export interface ResumeExpectation {
  input: { path: string; bytes: number; sha256: string }
  machine: Record<string, unknown>
  rounds: number
  count: number
  offsets?: string[]
  methodology: (offsets: string[]) => Record<string, unknown>
  configuration: (backend: 'headless' | 'resident') => Record<string, unknown>
}
export function validateGhidraResume(
  value: unknown,
  expected: ResumeExpectation
): {
  checkpoint: z.infer<typeof checkpoint>
  references: Map<string, string>
  version: string
  javaVersion: string
  offsets: string[]
} {
  const parsed = checkpoint.parse(value)
  assert.deepEqual(parsed.input, expected.input, 'Resume input path, size or SHA256 changed')
  assert.deepEqual(parsed.machine, expected.machine, 'Resume host/runtime changed')
  assert.equal(parsed.methodology.rounds, expected.rounds, 'Resume methodology rounds changed')
  assert.equal(parsed.methodology.count, expected.count, 'Resume methodology count changed')
  const offsets = z
    .array(z.string().regex(/^0x[\da-f]+$/))
    .length(expected.count)
    .parse(parsed.methodology.offsets)
  assert.equal(new Set(offsets).size, expected.count, 'Resume offsets must be distinct')
  if (expected.offsets)
    assert.deepEqual(offsets, expected.offsets, 'Resume requested offsets changed')
  assert.deepEqual(
    parsed.methodology,
    expected.methodology(offsets),
    'Resume methodology/count/rounds changed'
  )
  const base = parsed.sessions.find((s) => s.backend === 'headless' && s.round === 0)
  assert.ok(base, 'Resume requires a complete Headless round-zero reference')
  const keys = new Set<string>(),
    references = new Map<string, string>()
  references.set('completeFunctionRanges', base.completeFunctionRangesDigest)
  for (const s of parsed.sessions) {
    const key = `${s.backend}/${s.round}`
    assert.ok(
      !keys.has(key) && s.round < expected.rounds,
      'Resume duplicate or out-of-range session'
    )
    keys.add(key)
    assert.deepEqual(
      s.configuration,
      expected.configuration(s.backend),
      'Resume backend configuration changed'
    )
    assert.equal(s.detection.version, base.detection.version, 'Resume Ghidra version differs')
    assert.equal(s.detection.javaVersion, base.detection.javaVersion, 'Resume JDK version differs')
    assert.equal(s.provenance.engineVersion, base.detection.version)
    assert.equal(s.provenance.binarySha256, expected.input.sha256)
    assert.equal(s.provenance.backendType, s.backend)
    assert.equal(s.functionCount, base.functionCount, 'Resume complete function count differs')
    assert.equal(
      s.completeFunctionRangesDigest,
      base.completeFunctionRangesDigest,
      'Resume whole-Program ranges differ'
    )
    assert.deepEqual(
      s.functions.map((f) => f.offset),
      offsets,
      'Resume function cohort changed'
    )
    if (s.backend === 'resident')
      for (const name of ['jvmStarts', 'imports', 'analyses', 'programOpens', 'decompilerOpens'])
        assert.equal(s.provenance.timings[name], 1, `Resume resident ${name} is not one`)
    const rows = parsed.measurements.filter((r) => r.backend === s.backend && r.round === s.round)
    assert.equal(rows.length, expected.count * 8 + 4, 'Resume incomplete operation coverage')
    const selected = new Map(s.functions.map((f) => [f.offset, f.fn.address]))
    for (const r of rows) {
      assert.equal(r.address, selected.get(r.fileOffset), 'Resume row address/cohort differs')
      for (const snapshot of [r.before, r.after]) {
        assert.equal(snapshot.binarySha256, expected.input.sha256)
        assert.equal(snapshot.engineVersion, base.detection.version)
        assert.equal(snapshot.backendType, s.backend)
      }
      if (s.backend === 'resident') {
        for (const name of ['jvmStarts', 'imports', 'analyses', 'programOpens', 'decompilerOpens'])
          assert.equal(r.after.timings[name], 1)
        if (!r.cache.startsWith('repeat')) {
          const expectedCalls =
            r.cache.startsWith('cold') && ['decompile', 'pcode'].includes(r.operation) ? 1 : 0
          assert.equal(
            r.after.timings.decompilations - r.before.timings.decompilations,
            expectedCalls,
            'Resume native cache-state mismatch'
          )
        }
      }

      assert.ok(
        r.cache.startsWith('cold') || r.cache.startsWith('hot') || r.cache.startsWith('repeat'),
        'Resume unknown cache state'
      )
    }
    for (const offset of offsets)
      for (const operation of ['assembly', 'cfg', 'decompile', 'pcode']) {
        const matching = rows.filter((r) => r.fileOffset === offset && r.operation === operation)
        for (const cache of ['cold', 'hot'])
          assert.equal(
            matching.filter((r) => r.cache.startsWith(cache)).length,
            1,
            'Resume missing/duplicate cold/hot operation'
          )
        assert.equal(
          matching.filter((r) => r.cache.startsWith('repeat')).length,
          offset === offsets[0] ? 1 : 0,
          'Resume missing/duplicate switch-back operation'
        )
      }
  }
  assert.ok(
    parsed.measurements.every((r) => keys.has(`${r.backend}/${r.round}`)),
    'Resume contains orphan/partial session rows'
  )
  for (const r of parsed.measurements.filter((r) => r.backend === 'headless' && r.round === 0)) {
    const key = `${r.fileOffset}/${r.operation}`
    if (references.has(key))
      assert.equal(r.digest, references.get(key), 'Resume baseline output mismatch')
    else references.set(key, r.digest)
  }
  for (const r of parsed.measurements)
    assert.equal(
      r.digest,
      references.get(`${r.fileOffset}/${r.operation}`),
      'Resume backend output mismatch'
    )
  return {
    checkpoint: parsed,
    references,
    version: base.detection.version,
    javaVersion: base.detection.javaVersion,
    offsets
  }
}
