import test from 'node:test'
import assert from 'node:assert/strict'
import { comparisonSnapshot } from '../../src/renderer/src/lib/comparison-snapshot.ts'
import { matchFunctions } from '../../src/shared/comparison.ts'
import type { ComparisonJob } from '../../src/shared/comparison-api.ts'

// Controlled computation fixtures, not native engine acceptance results.
function fixture(): Record<string, unknown> {
  const job: ComparisonJob = {
    id: 'expired-native-job',
    path: '/controlled.elf',
    version: 1,
    closed: false,
    tasks: ['rizin', 'radare2'].map((id) => {
      const engineId = id === 'rizin' ? 'rizin' : 'radare2'
      return {
        engineId,
        status: 'ready',
        mode: 'fast',
        sessionId: `${id}-expired`,
        logs: [],
        result: {
          engineId,
          sessionId: `${id}-expired`,
          info: {
            path: '/controlled.elf',
            name: 'fixture',
            arch: 'x86',
            bits: 64,
            format: 'ELF executable',
            entry: '0x1000',
            size: '256',
            engineVersion: 'controlled',
            decompilerAvailable: true
          },
          functions: [
            { name: 'controlled_fn', address: '0x1000', size: '8', bits: 64, type: 'fcn' }
          ],
          segments: [
            {
              name: 'code',
              address: '0x1000',
              offset: '0x0',
              size: '256',
              fileSize: '256',
              virtualSize: '256',
              mapping: 'file-backed'
            }
          ],
          provenance: {
            binarySha256: 'a'.repeat(64),
            engineId,
            engineVersion: 'controlled',
            sessionId: `${id}-expired`,
            analysisRevision: 1,
            analysisConfigHash: 'configuration',
            elapsedMs: 1,
            cacheHit: false,
            completeness: 'partial',
            warnings: [],
            timings: {}
          },
          counts: { functions: 1, strings: null, symbols: null },
          cacheHit: false
        }
      }
    })
  }
  const selected = matchFunctions(
    job.tasks.flatMap((task) => (task.result ? [task.result] : []))
  )[0]
  const provenance = job.tasks[0].result!.provenance
  return {
    sourceBinaryId: 'binary-a',
    binarySha256: 'a'.repeat(64),
    job,
    selected,
    view: 'disassembly',
    queried: {
      'rizin:0x1000': {
        engineId: 'rizin',
        sessionId: 'rizin-expired',
        address: '0x1000',
        status: 'success',
        instructions: [{ address: '0x1000', bytes: '90', mnemonic: 'nop', operands: '' }],
        decompile: {
          code: '日本語🙂',
          annotations: [{ start: 0, end: 6, type: 'offset', offset: '0xfffffffffffffff0' }],
          addressMap: {}
        },
        errors: {},
        elapsedMs: 1,
        cacheHit: false,
        provenance
      }
    }
  }
}

test('workspace Compare restores the matched selection and real-shaped cached fields as an expired snapshot', () => {
  const saved = comparisonSnapshot(fixture(), 'binary-a', 'a'.repeat(64))!
  assert.ok(saved)
  assert.equal(saved.job.closed, true)
  assert.equal(saved.selected?.fileOffset, '0x0')
  assert.equal(saved.view, 'disassembly')
  assert.equal(
    comparisonSnapshot({ ...fixture(), view: 'decompiler' }, 'binary-a', 'a'.repeat(64))?.view,
    'decompiler'
  )
  assert.equal(saved.queried['rizin:0x1000'].instructions?.[0].mnemonic, 'nop')
  assert.equal(saved.queried['rizin:0x1000'].decompile?.annotations[0].offset, '0xfffffffffffffff0')
})
test('workspace Compare rejects foreign source identities and invalid cached query payloads', () => {
  assert.equal(comparisonSnapshot(fixture(), 'binary-b', 'a'.repeat(64)), undefined)
  assert.equal(comparisonSnapshot(fixture(), 'binary-a', 'b'.repeat(64)), undefined)
  const value = fixture()
  value.queried = { injected: { engineId: 'rizin', address: Number.MAX_SAFE_INTEGER + 1 } }
  assert.deepEqual(comparisonSnapshot(value, 'binary-a', 'a'.repeat(64))?.queried, {})
  value.job = { tasks: [] }
  assert.equal(comparisonSnapshot(value, 'binary-a', 'a'.repeat(64)), undefined)
})
