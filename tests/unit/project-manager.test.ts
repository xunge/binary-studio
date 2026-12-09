import test from 'node:test'
import assert from 'node:assert/strict'
import { ProjectManager } from '../../src/main/project/ProjectManager.ts'
test('projects retain dirty state until an explicit save and isolate window ownership', async () => {
  const manager = new ProjectManager()
  const handle = await manager.create(1, 'Review')
  assert.equal(handle.state, 'Dirty')
  assert.equal(handle.document.format, 'Binary Studio')
  assert.equal(manager.get(2), null)
  await manager.update(1, { address: '0xfffffffffffffff0' })
  assert.equal(manager.get(1)?.document.workspace.address, '0xfffffffffffffff0')
  await manager.close(1)
  assert.equal(manager.get(1), null)
})
