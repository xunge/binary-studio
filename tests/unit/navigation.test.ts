import test from 'node:test'
import assert from 'node:assert/strict'
import { createPinia, setActivePinia } from 'pinia'
import { useNavigationStore } from '../../src/renderer/src/stores/navigation.ts'
test('navigation history moves backward and forward without adding history entries', () => {
  setActivePinia(createPinia())
  const store = useNavigationStore()
  store.setSession('session')
  store.navigateToFunction('0x1000')
  store.selectInstruction('0x1010')
  store.navigateToAddress('0x1020', 'graph')
  assert.equal(store.navigationHistory.length, 3)
  store.goBack()
  assert.equal(store.currentAddress, '0x1010')
  store.goBack()
  assert.equal(store.currentAddress, '0x1000')
  store.goForward()
  assert.equal(store.currentAddress, '0x1010')
  store.navigateToAddress('0x1030')
  assert.equal(store.navigationHistory.length, 3)
})
test('workspace navigation uses stable addresses and rebinds history to reopened session', () => {
  setActivePinia(createPinia())
  const store = useNavigationStore()
  store.setSession('temporary-runtime-id')
  store.navigateToFunction('0xfffffffffffff000')
  store.selectBasicBlock('0xfffffffffffffff0')
  const saved = JSON.parse(JSON.stringify(store.serializeWorkspace()))
  assert.equal(JSON.stringify(saved).includes('temporary-runtime-id'), false)
  store.restoreWorkspace(saved, 'snapshot:stable-run')
  assert.equal(store.currentAddress, '0xfffffffffffffff0')
  assert.equal(store.currentBasicBlockAddress, '0xfffffffffffffff0')
  assert.equal(store.navigationHistory[0]?.sessionId, 'snapshot:stable-run')
  store.goBack()
  assert.equal(store.currentAddress, '0xfffffffffffff000')
})
test('workspace navigation rejects malformed addresses and clamps invalid history position', () => {
  setActivePinia(createPinia())
  const store = useNavigationStore()
  store.restoreWorkspace(
    {
      history: [{ address: '0x1' }, { address: '0x10000000000000000' }, { address: 123 }],
      index: 99999
    },
    'saved'
  )
  assert.equal(store.navigationHistory.length, 1)
  assert.equal(store.currentAddress, '0x1')
  assert.equal(store.currentHistoryIndex, 0)
})
