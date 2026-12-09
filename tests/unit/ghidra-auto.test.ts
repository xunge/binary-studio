import test from 'node:test'
import assert from 'node:assert/strict'
import { defaultEngineSettings, validateEngineSettings } from '../../src/shared/engines.ts'
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { resourceBudget } from '../../src/main/analysis/ResourceBudget.ts'

function session(engine: GhidraEngine): ReturnType<GhidraEngine['session']> {
  const config = { ...defaultEngineSettings().engines.ghidra, ghidraBackend: 'auto' }
  const s = engine.session('/target', '/not-owned', { version: '12.2' }, config)
  engine.sessions.set(s.id, s)
  return s
}

test('Auto settings survive validation without changing Headless defaults', () => {
  const settings = defaultEngineSettings()
  settings.engines.ghidra.ghidraBackend = 'auto'
  assert.equal(validateEngineSettings(settings).engines.ghidra.ghidraBackend, 'auto')
  assert.equal(defaultEngineSettings().engines.ghidra.ghidraBackend, 'headless')
})

test('Auto falls back before import when explicit Python is unavailable and logs reason', async () => {
  const engine = new GhidraEngine()
  const s = session(engine)
  s.config.pythonPath = '/nonexistent/binary-studio-auto-python'
  const logs: string[] = []
  engine.setLogger((_id, message) => logs.push(message))
  await engine.selectBackend(s)
  assert.equal(s.config.ghidraBackend, 'headless')
  assert.match(s.backendSelectionReason, /Not Installed.*PyGhidra/)
  assert.ok(logs.some((line) => /Auto.*Headless.*Not Installed/.test(line)))
  assert.equal(engine.isSessionValid(s.id), true)
})

test('Auto respects actual global process reservations before starting a JVM', async () => {
  const engine = new GhidraEngine(),
    s = session(engine)
  s.config.pythonPath = process.execPath
  const releases: (() => void)[] = []
  try {
    for (let i = 0; i < 8; i++) releases.push(resourceBudget.reserve('busy fixture', 1))
    await engine.selectBackend(s)
    assert.equal(s.config.ghidraBackend, 'headless')
    assert.match(s.backendSelectionReason, /Global worker budget/)
    assert.equal(s.worker, undefined)
    assert.equal(resourceBudget.usage().workers, 8)
  } finally {
    releases.forEach((release) => release())
  }
})

test('Auto requires a successful real-probe packet before selecting Resident and stays resolved', async () => {
  const engine = new GhidraEngine(),
    s = session(engine)
  // External JVM execution is substituted at the process boundary, selection remains real.
  engine.startResident = async () => {
    s.worker = { alive: true }
  }
  engine.residentRequest = async () => ({
    languages: [],
    javaVersion: '21',
    javaHome: '/java',
    nativeDecompilerVerified: true,
    dependencies: {}
  })
  await engine.selectBackend(s)
  assert.equal(s.config.ghidraBackend, 'resident')
  assert.match(s.backendSelectionReason, /probe.*passed/i)
  engine.configure({ ...defaultEngineSettings().engines.ghidra, ghidraBackend: 'headless' })
  await engine.selectBackend(s)
  assert.equal(s.config.ghidraBackend, 'resident')
})

test('Auto failed probe closes its worker before selecting Headless', async () => {
  const engine = new GhidraEngine(),
    s = session(engine)
  let closed = false
  engine.startResident = async () => {
    s.worker = {
      alive: true,
      close: async () => {
        closed = true
      }
    }
  }
  engine.residentRequest = async () => {
    throw Error('native decompiler probe failed')
  }
  await engine.selectBackend(s)
  assert.equal(closed, true)
  assert.equal(s.worker, undefined)
  assert.equal(s.config.ghidraBackend, 'headless')
  assert.match(s.backendSelectionReason, /native decompiler probe failed/)
})
