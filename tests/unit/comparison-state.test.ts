import test from 'node:test'
import assert from 'node:assert/strict'
import { createPinia, setActivePinia } from 'pinia'
import { useComparisonStore } from '../../src/renderer/src/stores/comparison.ts'
import type { ComparisonEngineResult, ComparisonJob } from '../../src/shared/comparison-api.ts'
import type { EngineId } from '../../src/shared/engines.ts'
// Controlled UI-state fixtures, never used for runtime analysis or E2E results.
function result(engineId: EngineId): ComparisonEngineResult {
  return {
    engineId,
    sessionId: engineId + '-unit-session',
    info: {
      path: '/unit-only',
      name: 'unit-only',
      size: '16',
      format: 'Mach-O',
      arch: 'arm64',
      bits: 64,
      entry: '0x1000',
      engineVersion: 'unit',
      decompilerAvailable: true
    },
    functions: [{ address: '0x1000', name: 'unit_entry', size: '4', bits: 64, type: 'function' }],
    segments: [
      {
        address: '0x1000',
        offset: '0x0',
        name: 'unit',
        size: '16',
        fileSize: '16',
        virtualSize: '16',
        mapping: 'file-backed'
      }
    ],
    counts: { functions: 1, strings: 0, symbols: 0 },
    cacheHit: false,
    provenance: {
      binarySha256: 'a'.repeat(64),
      engineId,
      engineVersion: 'unit',
      sessionId: engineId + '-unit-session',
      analysisRevision: 1,
      analysisConfigHash: 'unit',
      elapsedMs: 1,
      cacheHit: false,
      completeness: 'partial',
      warnings: [],
      timings: {}
    }
  }
}
function job(version: number, ready: EngineId[]): ComparisonJob {
  return {
    id: 'unit-comparison',
    path: '/unit-only',
    version,
    closed: false,
    tasks: (['rizin', 'radare2', 'ghidra'] as const).map((engineId) => ({
      engineId,
      status: ready.includes(engineId) ? 'ready' : 'loading',
      mode: 'full',
      logs: [],
      result: ready.includes(engineId) ? result(engineId) : undefined
    }))
  }
}
test('late-ready engine is reconciled into the selected real-offset match', () => {
  setActivePinia(createPinia())
  const state = useComparisonStore()
  state.ingest(job(1, ['rizin', 'radare2']))
  state.selected = state.matches.find((match) => match.fileOffset === '0x0')!
  assert.equal(state.selected.candidates.ghidra, undefined)
  state.ingest(job(2, ['rizin', 'radare2', 'ghidra']))
  assert.equal(state.selected?.fileOffset, '0x0')
  assert.equal(state.selected?.candidates.ghidra?.[0].function.address, '0x1000')
  assert.equal(
    state.selected,
    state.matches.find((match) => match.fileOffset === '0x0')
  )
})
test('unchanged polling preserves large result and match references', () => {
  setActivePinia(createPinia())
  const state = useComparisonStore()
  const complete = job(2, ['rizin', 'radare2', 'ghidra'])
  state.ingest(complete)
  state.selected = state.matches[0]!
  const inputs = state.inputs,
    matches = state.matches,
    selected = state.selected
  state.ingest({
    ...complete,
    tasks: complete.tasks.map((task) => ({ ...task, result: undefined }))
  })
  assert.equal(state.inputs, inputs)
  assert.equal(state.matches, matches)
  assert.equal(state.selected, selected)
  state.ingest(job(3, ['rizin', 'radare2']))
  assert.equal(state.selected?.candidates.ghidra, undefined)
})
test('partial query updates retain field failures and bound renderer observations', () => {
  setActivePinia(createPinia())
  const state = useComparisonStore(),
    source = result('rizin')
  state.remember({
    engineId: 'rizin',
    sessionId: source.sessionId,
    address: '0x1000',
    status: 'failed',
    elapsedMs: 1,
    cacheHit: false,
    provenance: { ...source.provenance, queryType: 'decompile' },
    errors: { decompile: 'unit failure' }
  })
  const metadata = {
    engineId: 'rizin' as const,
    sessionId: source.sessionId,
    status: 'success' as const,
    elapsedMs: 1,
    cacheHit: false,
    provenance: { ...source.provenance, queryType: 'instructions' },
    errors: {}
  }
  state.remember({ ...metadata, address: '0x1000', instructions: [] })
  assert.equal(state.queried['rizin:0x1000'].errors.decompile, 'unit failure')
  for (let index = 0; index < 80; index++)
    state.remember({ ...metadata, address: `0x${(0x2000 + index).toString(16)}`, instructions: [] })
  assert.equal(Object.keys(state.queried).length, 64)
  state.reset()
  assert.equal(Object.keys(state.queried).length, 0)
  assert.equal(state.selected, null)
})
