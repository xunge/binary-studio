import test from 'node:test'
import assert from 'node:assert/strict'
import {
  builtinEngines,
  engineIds,
  defaultEngineSettings,
  validateEngineSettings,
  isEngineId
} from '../../src/shared/engines.ts'

test('one built-in catalog declares all four engines with unique stable identities', () => {
  assert.deepEqual(engineIds, ['rizin', 'radare2', 'ghidra', 'angr'])
  assert.equal(new Set(builtinEngines.map((engine) => engine.id)).size, 4)
  assert.equal(isEngineId('angr'), true)
  assert.equal(isEngineId('python'), false)
  assert.deepEqual(builtinEngines.find((engine) => engine.id === 'angr')?.analysisModes, ['fast'])
})
test('v2 migration preserves all prior settings and adds bounded isolated angr defaults', () => {
  const legacy = defaultEngineSettings()
  const v2 = {
    configVersion: 2,
    defaultEngine: 'ghidra',
    engines: {
      rizin: { ...legacy.engines.rizin, executablePath: '/custom/rizin', enabled: false },
      radare2: { ...legacy.engines.radare2, timeoutMs: 12000 },
      ghidra: { ...legacy.engines.ghidra, javaHome: '/jdk', analysisOptions: { DWARF: false } }
    }
  }
  const migrated = validateEngineSettings(v2)
  assert.equal(migrated.configVersion, 3)
  assert.equal(migrated.defaultEngine, 'ghidra')
  assert.deepEqual(migrated.engines.rizin, v2.engines.rizin)
  assert.deepEqual(migrated.engines.ghidra, v2.engines.ghidra)
  assert.equal(migrated.engines.radare2.timeoutMs, 12000)
  assert.equal(migrated.engines.angr.maxWorkerMemory, 2048)
  assert.equal(migrated.engines.angr.maxResponseBytes, 8 * 1024 * 1024)
})
test('angr configuration rejects executable code, unknown CFG parameters and invalid budgets', () => {
  for (const patch of [
    { pythonPath: 'bad\npath' },
    { maxWorkerMemory: 0 },
    { maxResponseBytes: 2 ** 32 },
    { cfgFastOptions: { extra_python: 'exec()' } },
    { cfgFastOptions: { normalize: 'yes' } }
  ]) {
    const settings = defaultEngineSettings()
    Object.assign(settings.engines.angr, patch)
    assert.throws(() => validateEngineSettings(settings))
  }
  const settings = defaultEngineSettings()
  settings.engines.angr.pythonPath = '/controlled venv/bin/python'
  settings.engines.angr.cfgFastOptions = { normalize: true, data_references: true }
  assert.equal(
    validateEngineSettings(settings).engines.angr.pythonPath,
    '/controlled venv/bin/python'
  )
})
