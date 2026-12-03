import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { JsonLineWorkerProcess } from '../../src/main/engines/core/JsonLineWorkerProcess.ts'

test('shared JSONL transport bounds its request queue and rejects work after timeout', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'binary-studio-jsonl-'))
  const script = join(root, 'worker.cjs')
  await writeFile(script, 'setInterval(()=>{},1000);process.stdin.resume()')
  const worker = new JsonLineWorkerProcess({
    executablePath: process.execPath,
    args: [script],
    sessionId: 'bounded',
    label: 'test',
    maxQueuedRequests: 1,
    maxRequestBytes: 256
  })
  t.after(async () => {
    await worker.close()
    await rm(root, { recursive: true, force: true })
  })
  const active = assert.rejects(worker.request('hang', {}, 100), /timed out/)
  const queued = assert.rejects(worker.request('queued'), /timed out/)
  await assert.rejects(worker.request('overflow'), /queue.*limit/)
  await assert.rejects(worker.request('oversize', { value: 'a'.repeat(256) }), /request.*limit/)
  await Promise.all([active, queued])
  await assert.rejects(worker.request('late'), /timed out/)
  const pid = worker.pid
  await worker.close()
  assert.ok(pid)
  assert.throws(() => process.kill(pid!, 0), { code: 'ESRCH' })
})

test('shared JSONL resource reservation releases after spawn failure and normal PID exit', async () => {
  const { resourceBudget } = await import('../../src/main/analysis/ResourceBudget.ts')
  const before = resourceBudget.usage()
  const missing = new JsonLineWorkerProcess({
    executablePath: '/nonexistent/binary-studio-worker',
    args: [],
    sessionId: 'missing',
    label: 'missing',
    maxWorkerMemory: 256
  })
  await missing.close()
  assert.deepEqual(resourceBudget.usage(), before)
  const worker = new JsonLineWorkerProcess({
    executablePath: process.execPath,
    args: ['-e', 'setInterval(()=>{},1000)'],
    sessionId: 'resource',
    label: 'resource',
    maxWorkerMemory: 256
  })
  const pid = worker.pid
  assert.equal(resourceBudget.usage().memoryMiB, before.memoryMiB + 256)
  await worker.close()
  assert.deepEqual(resourceBudget.usage(), before)
  assert.ok(pid)
  assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
})
