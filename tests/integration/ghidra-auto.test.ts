import test from 'node:test'
import assert from 'node:assert/strict'
import { GhidraEngine } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import { defaultEngineSettings } from '../../src/shared/engines.ts'

const path = new URL('../samples/generated/demo_arm64_O0', import.meta.url).pathname
for (const [name, pythonPath, expected] of [
  ['available verified PyGhidra', undefined, 'resident'],
  ['unavailable explicit interpreter', '/nonexistent/binary-studio-auto-python', 'headless']
] as const) {
  test(`real Ghidra Auto uses ${expected} with ${name}`, { timeout: 180000 }, async () => {
    const engine = new GhidraEngine()
    engine.configure({
      ...defaultEngineSettings().engines.ghidra,
      ghidraBackend: 'auto',
      pythonPath,
      startupTimeoutMs: 120000,
      analysisTimeoutMs: 120000
    })
    try {
      const opened = await engine.openBinary(path)
      await engine.analyzeBinary(opened.sessionId)
      const functions = await engine.getFunctions(opened.sessionId)
      assert.ok(functions.length > 0)
      assert.ok((await engine.getDisassembly(opened.sessionId, functions[0]!.address)).length > 0)
      const provenance = await engine.getProvenance(opened.sessionId)
      assert.equal(provenance.engineId, 'ghidra')
      assert.equal(provenance.backendType, expected)
      assert.match(
        provenance.backendSelectionReason ?? '',
        expected === 'resident' ? /probe passed/ : /Not Installed/
      )
      // Reconfiguration never changes the backend of this active analysis.
      engine.configure({
        ...defaultEngineSettings().engines.ghidra,
        ghidraBackend: expected === 'resident' ? 'headless' : 'resident'
      })
      assert.equal((await engine.getProvenance(opened.sessionId)).backendType, expected)
    } finally {
      await engine.closeAll()
    }
  })
}
