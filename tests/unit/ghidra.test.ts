import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { defaultEngineSettings, validateEngineSettings } from '../../src/shared/engines.ts'
import { GhidraEngine, headlessArguments } from '../../src/main/engines/ghidra/GhidraEngine.ts'
import {
  parseGhidraEnvelope,
  addressSchema,
  metadataSchema
} from '../../src/main/engines/ghidra/GhidraJsonParser.ts'
import { javaMajor } from '../../src/main/engines/ghidra/GhidraDetector.ts'
import { ghidraScriptsDirectory, runGhidra } from '../../src/main/engines/ghidra/GhidraProcess.ts'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { buildDecompileSourceIndex } from '../../src/shared/analysis-data.ts'
import { normalizeEngineAddress } from '../../src/shared/engine-address.ts'

test('migrates versionless two-engine settings without losing paths or timeouts', () => {
  const legacy = {
    defaultEngine: 'radare2',
    engines: {
      rizin: { enabled: true, executablePath: '/custom/rizin', timeoutMs: 9000 },
      radare2: { enabled: true, executablePath: '/custom/r2', timeoutMs: 8000 }
    }
  }
  const settings = validateEngineSettings(legacy)
  assert.equal(settings.configVersion, 2)
  assert.equal(settings.engines.rizin.executablePath, '/custom/rizin')
  assert.equal(settings.engines.radare2.timeoutMs, 8000)
  assert.equal(settings.defaultEngine, 'radare2')
  assert.equal(settings.engines.ghidra.enabled, true)
})
test('rejects unknown configuration versions and malformed independent limits', () => {
  assert.throws(
    () => validateEngineSettings({ ...defaultEngineSettings(), configVersion: 99 }),
    /version/
  )
  const settings = defaultEngineSettings()
  settings.engines.ghidra.queryTimeoutMs = 0
  assert.throws(() => validateEngineSettings(settings), /timeout/)
})
test('detects Java major versions without confusing build versions', () => {
  assert.equal(javaMajor('openjdk version "25.0.5.1"'), 25)
  assert.equal(javaMajor('java version "1.8.0_30"'), 8)
  assert.equal(javaMajor('java.version = 21.0.3'), 21)
  assert.equal(javaMajor('no java'), 0)
})
test('Headless reuses Program and disables automatic analysis for queries', () => {
  const args = headlessArguments(
    '/tmp/project',
    '/tmp/a file.bin',
    'function',
    ['out', 'request', 'session', 'function', '/tmp/a file.bin', '0x1000', '20'],
    '/scripts',
    false,
    20
  )
  assert.ok(args.includes('-process') && args.includes('-noanalysis'))
  assert.equal(args.includes('-import'), false)
  assert.ok(args.includes('a file.bin'))
  assert.equal(args.filter((a) => a === 'BinaryStudio.java').length, 1)
})
test('Headless import and full analysis remain separate operations', () => {
  assert.ok(headlessArguments('/p', '/b', 'import', [], '/s', false, 20).includes('-import'))
  const analyze = headlessArguments('/p', '/b', 'analysis', [], '/s', true, 20)
  assert.ok(analyze.includes('-process') && analyze.includes('-analysisTimeoutPerFile'))
  assert.equal(analyze.includes('-noanalysis'), false)
})
test('JSON envelope rejects mismatched request/session/op and failed script output', () => {
  const expected = { requestId: 'r', sessionId: 's', operation: 'metadata' }
  const packet = {
    schemaVersion: 1,
    ...expected,
    engineId: 'ghidra',
    engineVersion: '12.2',
    status: 'success',
    data: { address: '0xfffffffffffffff0' },
    warnings: [],
    errors: []
  }
  assert.deepEqual(parseGhidraEnvelope(JSON.stringify(packet), expected), packet.data)
  assert.throws(() =>
    parseGhidraEnvelope(JSON.stringify({ ...packet, sessionId: 'other' }), expected)
  )
  assert.throws(
    () =>
      parseGhidraEnvelope(
        JSON.stringify({ ...packet, status: 'failed', errors: ['real failure'] }),
        expected
      ),
    /real failure/
  )
  assert.throws(() => metadataSchema.parse({ info: {} }))
})
test('Ghidra 64-bit addresses remain hexadecimal strings', () => {
  assert.equal(addressSchema.parse('0xfffffffffffffff0'), '0xfffffffffffffff0')
  assert.throws(() => addressSchema.parse(18446744073709551600))
})
test('Ghidra UTF-16 token positions do not receive UTF-8 conversion twice', () => {
  const code = 'é🚀 call();'
  const index = buildDecompileSourceIndex(code, [
    { start: 4, end: 8, type: 'function_name', offset: '0x100000000', coordinateEncoding: 'utf16' }
  ])
  assert.equal(code.slice(index.ranges[0]!.startOffset, index.ranges[0]!.endOffset), 'call')
  assert.equal(index.ranges[0]!.startColumn, 5)
})
test('equal numeric offsets in different address spaces do not map together', () => {
  const base = {
    name: 'x',
    offset: '0x10',
    size: '16',
    fileSize: '16',
    virtualSize: '16',
    mapping: 'file-backed' as const,
    address: '0x1000'
  }
  const mappings = normalizeEngineAddress(
    '0x1001',
    [
      { ...base, addressSpace: 'ram' },
      { ...base, addressSpace: 'overlay', offset: '0x50' }
    ],
    undefined,
    'ram'
  )
  assert.equal(mappings.length, 1)
  assert.equal(mappings[0]!.address, '0x11')
})
test('a detection failure is isolated to its own engine row', async () => {
  class Broken extends RizinEngine {
    override async detect(): Promise<never> {
      throw new Error('isolated detection failure')
    }
  }
  const manager = new EngineManager()
  manager.register(new Broken())
  const rows = await manager.detect()
  assert.equal(rows[0]!.status, 'Failed')
  assert.match(rows[0]!.diagnostic, /isolated/)
})
test('production resource resolver finds only the distributed Java script', async () => {
  const root = await mkdtemp(join(tmpdir(), 'binary-studio-resource-test-'))
  try {
    const folder = join(root, 'engines/ghidra/scripts')
    await mkdir(folder, { recursive: true })
    await writeFile(join(folder, 'BinaryStudio.java'), '// packaged script')
    assert.equal(ghidraScriptsDirectory(root), folder)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
test('project cleanup never deletes a directory it does not own', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'not-a-ghidra-project-'))
  try {
    await new GhidraEngine().removeProject(directory)
    assert.equal(existsSync(directory), true)
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})
test('process timeout rejects after process exit and leaves no PID', async () => {
  let pid: number | undefined
  await assert.rejects(
    runGhidra(process.execPath, ['-e', 'setInterval(()=>{},1000)'], {
      timeout: 30,
      onProcess: (child) => {
        pid = child.pid
      }
    }),
    /timed out/
  )
  assert.ok(pid)
  assert.throws(() => process.kill(pid!, 0), { code: 'ESRCH' })
})
test('nonzero process exits fail even without a JSON response', async () => {
  await assert.rejects(
    runGhidra(process.execPath, ['-e', 'process.exit(7)'], { timeout: 3000 }),
    /failed/
  )
})

test('source index keeps identical token addresses in separate Ghidra spaces', () => {
  const index = buildDecompileSourceIndex('ab', [
    {
      start: 0,
      end: 1,
      type: 'offset',
      offset: '0x100',
      addressSpace: 'ram',
      coordinateEncoding: 'utf16'
    },
    {
      start: 1,
      end: 2,
      type: 'offset',
      offset: '0x100',
      addressSpace: 'EXTERNAL',
      coordinateEncoding: 'utf16'
    }
  ])
  assert.equal(index.rangesForAddress('0x100', 'ram')[0]!.startOffset, 0)
  assert.equal(index.rangesForAddress('0x100', 'EXTERNAL')[0]!.startOffset, 1)
  assert.equal(index.rangesForAddress('0x100').length, 0)
})
