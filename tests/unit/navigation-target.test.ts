import test from 'node:test'
import assert from 'node:assert/strict'
import { resolveNavigationTarget } from '../../src/renderer/src/lib/navigation-target.ts'
import { searchCommands } from '../../src/renderer/src/lib/commands.ts'
import type { BinaryFunction } from '../../src/shared/types/index.ts'
const functions = [{ address: '0x100', size: '16', name: 'entry' }] as BinaryFunction[]
test('unowned virtual addresses open linear without retaining an owning function', () => {
  const target = resolveNavigationTarget(functions, '0x200')
  assert.equal(target.fn, undefined)
  assert.equal(target.view, 'linear')
})
test('owned addresses preserve function navigation and explicit hex destinations', () => {
  assert.equal(resolveNavigationTarget(functions, '0x104').fn?.address, '0x100')
  assert.equal(resolveNavigationTarget(functions, '0x104').view, undefined)
  assert.equal(resolveNavigationTarget(functions, '0x200', undefined, 'hex').view, 'hex')
})
test('file offsets bypass virtual function lookup even when numeric addresses overlap', () => {
  const target = resolveNavigationTarget(functions, '0x104', undefined, undefined, 'offset')
  assert.equal(target.fn, undefined)
  assert.equal(target.view, 'hex')
  assert.equal(target.mode, 'offset')
})
test('new views are discoverable in the command palette', () => {
  for (const id of ['view-linear', 'view-search', 'view-tasks'])
    assert.ok(searchCommands('', true).some((item) => item.id === id))
})
