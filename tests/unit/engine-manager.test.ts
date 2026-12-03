import test from 'node:test'
import assert from 'node:assert/strict'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { EngineRegistry } from '../../src/main/engines/core/EngineRegistry.ts'
import { UnsupportedCapability } from '../../src/main/engines/core/BinaryAnalysisEngine.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { Radare2Engine } from '../../src/main/engines/radare2/Radare2Engine.ts'
import { defaultEngineSettings, validateEngineSettings } from '../../src/shared/engines.ts'
import { validateAnalysisRequest } from '../../src/main/ipc/validation.ts'

test('registry isolates engines and rejects duplicate registrations', () => {
  const registry = new EngineRegistry()
  const rizin = new RizinEngine()
  const radare = new Radare2Engine()
  registry.register(rizin)
  registry.register(radare)
  assert.equal(registry.get('rizin'), rizin)
  assert.equal(registry.get('radare2'), radare)
  assert.throws(() => registry.register(rizin), /Duplicate/)
})
test('engine configuration validates paths, timeouts, and default enablement', () => {
  const settings = defaultEngineSettings()
  settings.engines.rizin.enabled = false
  assert.throws(() => validateEngineSettings(settings), /Default engine/)
  settings.engines.rizin.enabled = true
  settings.engines.radare2.timeoutMs = 0
  assert.throws(() => validateEngineSettings(settings), /configuration/)
  settings.engines.radare2.timeoutMs = 1000
  settings.engines.radare2.executablePath = 'bad\u0000path'
  assert.throws(() => validateEngineSettings(settings), /configuration/)
})
test('manager returns isolated settings copies and refuses unknown sessions', () => {
  const manager = new EngineManager()
  manager.register(new RizinEngine())
  const config = manager.getSettings()
  config.engines.rizin.enabled = false
  assert.equal(manager.getSettings().engines.rizin.enabled, true)
  assert.throws(() => manager.backend('unknown'), /Invalid analysis session/)
})
test('unsupported IR reports an explicit capability error instead of empty output', async () => {
  await assert.rejects(
    new RizinEngine().getIRPage('unopened', '0x0', 'pcode'),
    UnsupportedCapability
  )
})
test('IPC validates engine identifiers and rejects control characters in paths', () => {
  assert.throws(() => validateAnalysisRequest('openBinary', ['/tmp/a', 'fake']), /engine ID/)
  assert.throws(() => validateAnalysisRequest('openBinary', ['bad\u0000path']), /file path/)
  assert.throws(() => validateAnalysisRequest('checkEngine', ['fake']), /engine ID/)
  assert.doesNotThrow(() => validateAnalysisRequest('openBinary', ['/tmp/a', 'radare2']))
})
test('disabled engines cannot create sessions', async () => {
  const manager = new EngineManager()
  manager.register(new Radare2Engine())
  const settings = manager.getSettings()
  settings.engines.radare2.enabled = false
  manager.configure(settings)
  await assert.rejects(manager.openBinary('/tmp/not-used', 'radare2'), /disabled/)
})

test('RzIL is supported but unopened sessions report session errors', async () => {
  await assert.rejects(
    new RizinEngine().getIntermediateRepresentation('unopened', '0x0'),
    /Invalid analysis session/
  )
})
