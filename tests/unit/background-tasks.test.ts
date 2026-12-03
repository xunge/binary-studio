import test from 'node:test'
import assert from 'node:assert/strict'
import { BackgroundTasks } from '../../src/main/analysis/BackgroundTasks.ts'
test('task cancellation preserves cancelled status when outstanding work settles and isolates sessions', async () => {
  const tasks = new BackgroundTasks()
  let cancelled = 0
  const id = tasks.start('one', 'Overview', 'hash', () => {
    cancelled++
  })
  await assert.rejects(tasks.cancel('two', id), /Unknown/)
  await tasks.cancel('one', id)
  tasks.finish(id)
  assert.equal(cancelled, 1)
  assert.equal(tasks.list('one')[0].state, 'cancelled')
  assert.deepEqual(tasks.list('two'), [])
  tasks.close('one')
  assert.deepEqual(tasks.list('one'), [])
})
test('failed tasks retry through the retained trusted operation rather than user input', async () => {
  const tasks = new BackgroundTasks()
  let calls = 0
  const id = tasks.start('one', 'IR Query', 'IR', undefined, async () => {
    calls++
  })
  tasks.finish(id, new Error('real failure'))
  await tasks.retry('one', id)
  assert.equal(calls, 1)
  assert.equal(tasks.list('one')[0].state, 'failed')
  assert.equal(tasks.list('one')[1].state, 'completed')
})

test('detaching workspace tasks leaves engine cancellation to the shared-session lease manager', () => {
  const tasks = new BackgroundTasks()
  let killed = false
  tasks.start('shared', 'IR Query', 'native query', () => {
    killed = true
  })
  tasks.close('shared', false)
  assert.equal(killed, false, 'Another workspace may still retain the native session')
  assert.deepEqual(tasks.list('shared'), [])
})
