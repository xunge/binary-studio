import test from 'node:test'
import assert from 'node:assert/strict'
import { BinaryContextRegistry } from '../../src/renderer/src/lib/binary-context.ts'
import {
  openTab,
  closeTab,
  closeOtherTabs,
  closeAllTabs,
  pinTab,
  reopenTab,
  activateTab,
  emptyTabs
} from '../../src/renderer/src/lib/workspace-tabs.ts'

test('switching files blocks old UI results while retaining their owning cache context', () => {
  const registry = new BinaryContextRegistry()
  registry.open('project', 1, 'a')
  const a = registry.bind('a', 'runtime-a', 1)
  registry.open('project', 1, 'b')
  registry.bind('b', 'runtime-b', 1)
  assert.equal(registry.isValid(a), true)
  assert.equal(registry.isCurrent(a), false)
  registry.activate('a')
  assert.equal(registry.isCurrent(a), false, 'old presentation generation never revived')
  const next = registry.capture('a')
  assert.equal(registry.isCurrent(next), true)
})
test('delete and reopen the same logical binary invalidates late requests', () => {
  const registry = new BinaryContextRegistry()
  registry.open('p', 1, 'a')
  const token = registry.bind('a', 's', 1)
  registry.remove('a')
  registry.open('p', 1, 'a')
  registry.bind('a', 's2', 1)
  assert.equal(registry.isValid(token), false)
})
test('project epoch, session and analysis revision isolate runtime requests', () => {
  const registry = new BinaryContextRegistry()
  registry.open('p', 1, 'a')
  const first = registry.bind('a', 's1', 1)
  registry.bind('a', 's1', 2)
  assert.equal(registry.isValid(first), false)
  const second = registry.capture('a')
  registry.reset('p', 2)
  assert.equal(registry.isValid(second), false)
  assert.throws(() => registry.capture('a'), /context/)
})
test('tabs preserve pinning, close semantics, MRU order and reopening without deleting binaries', () => {
  let state = emptyTabs()
  state = openTab(state, 'a')
  state = openTab(state, 'b')
  state = openTab(state, 'c')
  state = pinTab(state, 'a', true)
  state = activateTab(state, 'b')
  assert.deepEqual(state.mru, ['b', 'c', 'a'])
  state = closeOtherTabs(state, 'b')
  assert.deepEqual(
    state.tabs.map((t) => t.binaryId),
    ['a', 'b']
  )
  state = closeTab(state, 'b')
  assert.equal(state.activeBinaryId, 'a')
  state = reopenTab(state)
  assert.equal(state.activeBinaryId, 'b')
  assert.equal(state.tabs.length, 2)
  state = closeAllTabs(state)
  assert.deepEqual(state.tabs, [])
  assert.equal(state.activeBinaryId, null)
})
test('opening an existing tab does not duplicate its identity and close chooses the recent tab', () => {
  let state = openTab(openTab(emptyTabs(), 'a'), 'b')
  state = openTab(state, 'a')
  assert.equal(state.tabs.length, 2)
  state = closeTab(state, 'a')
  assert.equal(state.activeBinaryId, 'b')
})
