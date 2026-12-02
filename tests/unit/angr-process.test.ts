import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { AngrProcess } from '../../src/main/engines/angr/AngrProcess.ts'
import { pythonCandidates } from '../../src/main/engines/angr/AngrDetector.ts'
const base = `const rl=require('readline').createInterface({input:process.stdin});rl.on('line',line=>{const r=JSON.parse(line);const packet={schemaVersion:1,requestId:r.requestId,sessionId:r.sessionId,status:'success',data:r.params,warnings:[],error:null};`
async function fixture(t, body, options = {}): Promise<AngrProcess> {
  const dir = await mkdtemp(join(tmpdir(), 'angr-process-test-'))
  const path = join(dir, 'worker.cjs')
  await writeFile(path, base + body + '});')
  const worker = new AngrProcess({
    pythonPath: process.execPath,
    sessionId: 's',
    workerArgs: [path],
    ...options
  })
  t.after(async () => {
    await worker.close()
    await rm(dir, { recursive: true, force: true })
  })
  return worker
}
test('angr detector preserves priority and an explicit path is authoritative', () => {
  assert.deepEqual(
    pythonCandidates(
      { pythonPath: '/custom' },
      { BINARY_STUDIO_ANGR_PYTHON: '/env' },
      '/home',
      'linux'
    ),
    ['/custom']
  )
  assert.deepEqual(
    pythonCandidates(
      { pythonPath: '' },
      { BINARY_STUDIO_ANGR_PYTHON: '/env' },
      '/home',
      'linux'
    ).slice(0, 2),
    ['/env', '/home/.binary-studio/engines/angr/bin/python']
  )
})
test('angr persistent process serializes requests and handles split/multiple writes', async (t) => {
  const worker = await fixture(
    t,
    `const b=JSON.stringify(packet)+'\\n';process.stdout.write(b.slice(0,7));setTimeout(()=>process.stdout.write(b.slice(7)),5);`
  )
  const results = await Promise.all([
    worker.request('one', { n: 1 }),
    worker.request('two', { n: 2 })
  ])
  assert.deepEqual(
    results.map((r) => r.data),
    [{ n: 1 }, { n: 2 }]
  )
  assert.ok(worker.alive)
  assert.ok(worker.isAlive)
})
for (const [name, body, pattern] of [
  ['stdout pollution', `process.stdout.write('dependency warning\\n');`, /JSON|Unexpected|token/],
  [
    'identity mismatch',
    `packet.requestId='wrong';console.log(JSON.stringify(packet));`,
    /identity/
  ],
  ['oversized response', `console.log('x'.repeat(1025));`, /limit/],
  ['abnormal exit', `process.exit(7);`, /exited/]
])
  test(`angr ${name} invalidates worker and rejects all queued requests`, async (t) => {
    const worker = await fixture(t, body, { maxResponseBytes: 1024 })
    const pid = worker.pid
    await Promise.all([
      assert.rejects(worker.request('one'), pattern),
      assert.rejects(worker.request('two'), pattern)
    ])
    assert.equal(worker.isAlive, false, 'failure invalidates the process before cleanup waits')
    await worker.close()
    assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
  })
test('angr timeout terminates actual PID and rejects queued tasks', async (t) => {
  const worker = await fixture(t, `setInterval(()=>{},1000);`)
  const pid = worker.pid
  await Promise.all([
    assert.rejects(worker.request('hang', {}, 30), /timed out/),
    assert.rejects(worker.request('queued'), /timed out/)
  ])
  await worker.close()
  assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
})

test('angr enforces the measured worker RSS budget and reaps its PID', async (t) => {
  const worker = await fixture(t, `setInterval(()=>{},1000);`, { maxWorkerMemory: 1 })
  const pid = worker.pid
  await assert.rejects(worker.request('memory', {}, 5000), /memory budget/)
  assert.equal(worker.isAlive, false, 'RSS failure is visible before process exit')
  await worker.close()
  assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' })
})
test('angr close terminates descendants of its owned process group', async (t) => {
  const worker = await fixture(
    t,
    `const child=require('child_process').spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});packet.data={pid:child.pid};console.log(JSON.stringify(packet));`
  )
  const packet = await worker.request('spawn')
  const childPid = packet.data.pid
  await worker.close()
  // Allow the operating system to finish reaping the concurrently terminated child.
  for (let i = 0; i < 100; i++) {
    try {
      process.kill(childPid, 0)
    } catch (error) {
      assert.equal(error.code, 'ESRCH')
      return
    }
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
  assert.fail('owned descendant survived worker close')
})
