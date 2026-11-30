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
