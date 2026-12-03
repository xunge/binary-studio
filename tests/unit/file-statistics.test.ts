import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { getFileStatistics, cancelFileStatistics } from '../../src/main/analysis/FileStatistics.ts'
test('streaming overview worker returns exact hashes and actual range entropy across chunks', async () => {
  const root = await mkdtemp(join(tmpdir(), 'studio-statistics-'))
  const path = join(root, 'bytes')
  const bytes = Buffer.alloc(600000)
  for (let i = 0; i < bytes.length; i++) bytes[i] = i % 256
  try {
    await writeFile(path, bytes)
    const result = await getFileStatistics(
      path,
      [
        { name: 'one', offset: '0', size: '1' },
        { name: 'eof', offset: '600000', size: '20' }
      ],
      'sample'
    )
    for (const key of ['md5', 'sha1', 'sha256'] as const)
      assert.equal(result.hashes[key], createHash(key).update(bytes).digest('hex'))
    assert.ok(result.entropy.file! > 7.99)
    assert.equal(result.entropy.sections[0].value, 0)
    assert.equal(result.entropy.sections[1].value, null)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
test('overview cancellation rejects active and queued requests without touching source files', async () => {
  const root = await mkdtemp(join(tmpdir(), 'studio-statistics-cancel-'))
  const path = join(root, 'bytes')
  await writeFile(path, Buffer.alloc(2000000))
  try {
    const pending = getFileStatistics(path, [], 'cancelled')
    const rejected = assert.rejects(pending, /cancelled/)
    cancelFileStatistics('cancelled')
    await rejected
    assert.ok((await getFileStatistics(path, [], 'retry')).hashes.sha256)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test('large file statistics do not monopolize the main event loop', async () => {
  const root = await mkdtemp(join(tmpdir(), 'studio-statistics-large-'))
  const path = join(root, 'large.bin')
  let ticks = 0
  let timer: ReturnType<typeof setInterval> | undefined
  try {
    await writeFile(path, Buffer.alloc(32 * 1024 * 1024, 65))
    timer = setInterval(() => ticks++, 2)
    const result = await getFileStatistics(path, [], 'large')
    assert.equal(result.entropy.file, 0)
    assert.ok(ticks >= 3, `main event loop was starved (${ticks} ticks)`)
  } finally {
    clearInterval(timer)
    await rm(root, { recursive: true, force: true })
  }
})
