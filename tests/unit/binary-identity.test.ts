import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { BinaryIdentityService, binaryKind } from '../../src/main/analysis/BinaryIdentity.ts'
test('fixed binary identity hashes once and rejects same-size file modification', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'binary-studio-identity-test-'))
  try {
    const path = join(directory, 'sample')
    await writeFile(path, 'first')
    const service = new BinaryIdentityService()
    const identity = await service.capture(path)
    assert.equal(await service.capture(path), identity)
    await writeFile(path, 'other')
    await assert.rejects(service.verify(identity), /stale/)
    const changed = await service.capture(path)
    assert.notEqual(changed.binarySha256, identity.binarySha256)
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})
test('ELF relocatable and executable identities cannot be confused', () => {
  const header = Buffer.alloc(64)
  Buffer.from([0x7f, 0x45, 0x4c, 0x46]).copy(header)
  header[5] = 1
  header.writeUInt16LE(1, 16)
  assert.equal(binaryKind(header), 'elf-relocatable')
  header.writeUInt16LE(2, 16)
  assert.equal(binaryKind(header), 'elf-executable')
})
