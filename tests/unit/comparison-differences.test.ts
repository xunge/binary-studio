import test from 'node:test'
import assert from 'node:assert/strict'
import { compareIRRepresentations } from '../../src/shared/comparison-differences.ts'
import type { IRResult, AnalysisProvenance } from '../../src/shared/engines.ts'
const provenance: AnalysisProvenance = {
  binarySha256: 'a'.repeat(64),
  engineId: 'radare2',
  engineVersion: '1',
  sessionId: 'unit',
  analysisRevision: 1,
  analysisConfigHash: '',
  elapsedMs: 1,
  cacheHit: false,
  completeness: 'partial',
  warnings: [],
  timings: {}
}
test('different IR languages are Not Comparable, never a semantic difference', () => {
  const esil: IRResult = { language: 'esil', instructions: [{ address: '0x1000', text: '1,r0,=' }] }
  const pcode: IRResult = { language: 'pcode', instructions: [], pcode: [] }
  assert.equal(
    compareIRRepresentations([{ ir: esil, provenance }, { ir: pcode, provenance }, { provenance }])
      .status,
    'not-comparable'
  )
})
test('same IR type requires compatible provider version and actual data', () => {
  const ir: IRResult = { language: 'esil', instructions: [{ address: '0x1000', text: '1,r0,=' }] }
  assert.equal(
    compareIRRepresentations([
      { ir, provenance },
      { ir, provenance }
    ]).status,
    'same'
  )
  assert.equal(
    compareIRRepresentations([
      { ir, provenance },
      { ir, provenance: { ...provenance, engineVersion: '2' } }
    ]).status,
    'not-comparable'
  )
  assert.equal(compareIRRepresentations([{ ir, provenance }, { provenance }]).status, 'unknown')
})
