import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { BinaryDependencyProvider } from '../../src/main/dependencies/BinaryDependencyProvider.ts'
import {
  resolveDependencyCandidates,
  resolveSymbolCandidates
} from '../../src/main/dependencies/DependencyResolver.ts'

const provider = new BinaryDependencyProvider()
const folder = fileURLToPath(new URL('../samples/dependencies/fixtures/', import.meta.url))

test('ELF dependency metadata preserves SONAME, distinct search paths and symbol versions', async () => {
  const [consumer, legacy, library] = await Promise.all(
    ['consumer.elf', 'consumer-rpath.elf', 'library-x86_64.elf'].map((name) =>
      provider.inspect(join(folder, name))
    )
  )
  assert.equal(consumer.format, 'ELF')
  assert.deepEqual(consumer.dependencies, [
    { name: 'libstudio.so.1', kind: 'required', evidence: 'DT_NEEDED' }
  ])
  assert.deepEqual(consumer.runpath, ['$ORIGIN/lib'])
  assert.deepEqual(consumer.rpath, [])
  assert.deepEqual(legacy.rpath, ['$ORIGIN/legacy'])
  assert.deepEqual(legacy.runpath, [])
  assert.equal(library.identityName, 'libstudio.so.1')
  const imported = consumer.imports.find((row) => row.name === 'studio_increment')
  assert.equal(imported?.library, 'libstudio.so.1')
  assert.equal(imported?.version, 'STUDIO_1.0')
  assert.ok(
    library.exports.some(
      (row) =>
        row.name === 'studio_increment' &&
        row.version === 'STUDIO_1.0' &&
        row.defaultVersion &&
        row.addressSpace === 'virtual'
    )
  )
  assert.ok(!library.exports.some((row) => row.name === 'studio_ordinal'))
})

test('PE dependency metadata keeps named and ordinal imports and distinguishes forwarders', async () => {
  const [consumer, library] = await Promise.all(
    ['consumer.exe', 'studio.dll'].map((name) => provider.inspect(join(folder, name)))
  )
  assert.equal(consumer.format, 'PE')
  assert.deepEqual(
    consumer.dependencies.map((item) => item.name),
    ['studio.dll']
  )
  assert.ok(
    consumer.imports.some((row) => row.name === 'studio_increment' && row.library === 'studio.dll')
  )
  assert.ok(consumer.imports.some((row) => row.ordinal === 9 && !row.name))
  const ordinal = library.exports.find((row) => row.ordinal === 9)
  assert.equal(ordinal?.address, '0x180001010')
  assert.equal(ordinal?.addressSpace, 'virtual')
  const forwarder = library.exports.find((row) => row.name === 'studio_forward')
  assert.equal(forwarder?.forwarder, 'external.target')
  assert.equal(forwarder?.address, undefined)
})

test('Mach-O dependency metadata reads install names, rpaths and actual dyld symbols', async () => {
  const [consumer, library] = await Promise.all(
    ['consumer.dylib', 'libstudio.dylib'].map((name) => provider.inspect(join(folder, name)))
  )
  assert.equal(consumer.format, 'Mach-O')
  assert.equal(consumer.identityName, '@rpath/consumer.dylib')
  assert.deepEqual(consumer.rpath, ['@loader_path'])
  assert.deepEqual(
    consumer.dependencies.map((row) => row.name),
    ['@rpath/libstudio.dylib']
  )
  const symbol = consumer.imports.find((row) => row.name === '_studio_increment')
  assert.equal(symbol?.library, '@rpath/libstudio.dylib')
  assert.equal(symbol?.evidence, 'LC_DYLD_CHAINED_FIXUPS')
  assert.ok(
    library.exports.some(
      (row) => row.name === '_studio_increment' && row.addressSpace === 'virtual'
    )
  )
})

test('project candidates respect library names, architecture, ELF versions and ambiguity', async () => {
  const [consumer, x64, arm, pe, dll] = await Promise.all(
    ['consumer.elf', 'library-x86_64.elf', 'library-aarch64.elf', 'consumer.exe', 'studio.dll'].map(
      (name) => provider.inspect(join(folder, name))
    )
  )
  const source = { binaryId: 'a', name: 'consumer', info: consumer }
  const candidate = { binaryId: 'x64', name: 'renamed.so', info: x64 }
  const wrongArch = { binaryId: 'arm', name: 'similar.so', info: arm }
  const imported = consumer.imports.find((row) => row.name === 'studio_increment')!
  assert.equal(resolveDependencyCandidates(source, [wrongArch])[0].status, 'Unresolved')
  assert.equal(
    resolveDependencyCandidates(source, [wrongArch, candidate])[0].status,
    'UniqueCandidate'
  )
  assert.equal(
    resolveSymbolCandidates(source, imported, [wrongArch, candidate]).candidates[0].binaryId,
    'x64'
  )
  assert.equal(
    resolveSymbolCandidates(source, { ...imported, version: 'OTHER_2.0' }, [candidate]).status,
    'Unresolved'
  )
  assert.equal(
    resolveSymbolCandidates(source, imported, [candidate, { ...candidate, binaryId: 'x64-second' }])
      .status,
    'MultipleCandidates'
  )
  const peSource = { binaryId: 'pe', name: 'consumer.exe', info: pe }
  const dllCandidate = { binaryId: 'dll', name: 'moved.dll', info: dll }
  const ordinal = pe.imports.find((row) => row.ordinal === 9)!
  const result = resolveSymbolCandidates(peSource, { ...ordinal, library: 'STUDIO.DLL' }, [
    dllCandidate
  ])
  assert.equal(result.status, 'UniqueCandidate')
  assert.equal(result.candidates[0].symbol?.ordinal, 9)
  assert.ok(result.candidates[0].evidence.some((row) => row.kind === 'ordinal'))
})

test('recognized binaries reject truncated tables and unidentified bytes report unsupported', async (t) => {
  const temporary = await mkdtemp(join(tmpdir(), 'dependency-test-'))
  t.after(() => rm(temporary, { recursive: true, force: true }))
  for (const name of ['consumer.elf', 'consumer.exe', 'consumer.dylib']) {
    const bytes = await readFile(join(folder, name))
    const brokenPath = join(temporary, name)
    await writeFile(brokenPath, bytes.subarray(0, 128))
    await assert.rejects(provider.inspect(brokenPath), /truncated|bounds|invalid/i)
  }
  const unknown = join(temporary, 'unknown')
  await writeFile(unknown, 'not a managed binary format')
  assert.equal((await provider.inspect(unknown)).completeness, 'unsupported')
})
