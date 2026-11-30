import test from 'node:test'
import assert from 'node:assert/strict'
import { LruCache } from '../../src/shared/lru-cache.ts'

test('refreshes recency and evicts the least recently used item at capacity', () => {
  const cache = new LruCache<string, number>(2)
  cache.set('a', 1)
  cache.set('b', 2)
  assert.equal(cache.get('a'), 1)
  cache.set('c', 3)
  assert.equal(cache.has('a'), true)
  assert.equal(cache.has('b'), false)
  assert.equal(cache.size, 2)
})

test('clears and validates the cache capacity', () => {
  assert.throws(() => new LruCache(0), RangeError)
  const cache = new LruCache<string, number>(1)
  cache.set('a', 1)
  cache.clear()
  assert.equal(cache.size, 0)
})
