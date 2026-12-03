import test from 'node:test'
import assert from 'node:assert/strict'
import { ResourceBudget } from '../../src/main/analysis/ResourceBudget.ts'

test('shared resource reservations reject combined memory and process oversubscription', () => {
  const budget = new ResourceBudget(3, 8192)
  const ghidra = budget.reserve('Ghidra', 4096)
  const angr = budget.reserve('angr', 2048)
  assert.throws(() => budget.reserve('second Ghidra', 4096), /memory budget/)
  const thread = budget.reserve('search', 128)
  assert.throws(() => budget.reserve('statistics', 128), /worker budget/)
  thread()
  const stats = budget.reserve('statistics', 128)
  assert.deepEqual(budget.usage(), { workers: 3, memoryMiB: 6272 })
  ghidra()
  ghidra()
  angr()
  stats()
  assert.deepEqual(budget.usage(), { workers: 0, memoryMiB: 0 })
  assert.throws(() => budget.reserve('bad', NaN), /Invalid/)
})
