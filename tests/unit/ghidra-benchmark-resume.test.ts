import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { z } from 'zod'
import {
  validateGhidraResume,
  type ResumeExpectation
} from '../../scripts/ghidra-benchmark-resume.mts'
const object = z.record(z.string(), z.unknown())
const original = z
  .object({
    input: z.object({ path: z.string(), bytes: z.number(), sha256: z.string() }),
    machine: object,
    methodology: object,
    sessions: z.array(
      z.object({ backend: z.enum(['headless', 'resident']), configuration: object }).passthrough()
    ),
    measurements: z.array(object)
  })
  .passthrough()
  .parse(
    JSON.parse(
      readFileSync(
        new URL(
          '../../docs/benchmarks/2026-12-03-ghidra-ab-xgettext-partial-interrupted.json',
          import.meta.url
        ),
        'utf8'
      )
    )
  )
const expected: ResumeExpectation = {
  input: original.input,
  machine: original.machine,
  count: 30,
  rounds: 2,
  methodology: (offsets) => ({ ...original.methodology, offsets }),
  configuration: (backend) => {
    const found = original.sessions.find((s) => s.backend === backend)
    assert.ok(found)
    return found.configuration
  }
}
test('resume retains all 732 actual rows and restores only three complete sessions and exact references', () => {
  const restored = validateGhidraResume(original, expected)
  assert.deepEqual(restored.checkpoint.measurements, original.measurements)
  assert.deepEqual(restored.checkpoint.sessions, original.sessions)
  assert.equal(restored.checkpoint.measurements.length, 732)
  assert.equal(restored.checkpoint.sessions.length, 3)
  assert.equal(restored.references.size, 121)
  assert.equal(restored.version, '12.2')
  assert.equal(restored.javaVersion, '25.0.5.1')
})
test('resume rejects changed binary, host, methodology and exact requested cohort', () => {
  assert.throws(
    () =>
      validateGhidraResume(
        { ...original, input: { ...original.input, sha256: '0'.repeat(64) } },
        expected
      ),
    /SHA256/
  )
  assert.throws(
    () =>
      validateGhidraResume(
        { ...original, machine: { ...original.machine, node: 'changed' } },
        expected
      ),
    /host/
  )
  assert.throws(
    () =>
      validateGhidraResume(
        { ...original, methodology: { ...original.methodology, isolatedOperations: false } },
        expected
      ),
    /methodology/
  )
  assert.throws(() => validateGhidraResume(original, { ...expected, count: 29 }))
  assert.throws(() => validateGhidraResume(original, { ...expected, rounds: 3 }), /methodology/)
  assert.throws(
    () =>
      validateGhidraResume(original, {
        ...expected,
        offsets: Array.from({ length: 30 }, (_, i) => `0x${i.toString(16)}`)
      }),
    /offsets/
  )
})
test('resume rejects incomplete coverage, query errors, output changes and unowned rows', () => {
  assert.throws(
    () =>
      validateGhidraResume(
        { ...original, measurements: original.measurements.slice(0, -1) },
        expected
      ),
    /coverage/
  )
  const rows = [...original.measurements]
  rows[0] = { ...rows[0], error: 'query failed' }
  assert.throws(() => validateGhidraResume({ ...original, measurements: rows }, expected))
  rows[0] = { ...original.measurements[0], digest: '0'.repeat(64) }
  assert.throws(
    () => validateGhidraResume({ ...original, measurements: rows }, expected),
    /output mismatch/
  )
  assert.throws(
    () =>
      validateGhidraResume(
        {
          ...original,
          measurements: [...original.measurements, { ...original.measurements[0], round: 1 }]
        },
        expected
      ),
    /orphan/
  )
})
test('resume rejects unsafe sessions, mismatched versions/configurations and duplicate rounds', () => {
  const sessions = [...original.sessions]
  for (const patch of [
    { errors: ['failure'] },
    { observedPidsStillAliveAfterClose: [123] },
    { detection: { available: true, version: 'changed', javaVersion: '25.0.5.1' } },
    { configuration: { ...sessions[1].configuration, jvmMemoryLimit: 1024 } },
    { completeFunctionRangesDigest: '0'.repeat(64) }
  ]) {
    sessions[1] = { ...original.sessions[1], ...patch }
    assert.throws(() => validateGhidraResume({ ...original, sessions }, expected))
  }
  assert.throws(
    () =>
      validateGhidraResume(
        { ...original, sessions: [...original.sessions, original.sessions[0]] },
        expected
      ),
    /duplicate/
  )
})
