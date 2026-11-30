export class LruCache<K, V> {
  private readonly values = new Map<K, V>()
  readonly capacity: number

  constructor(capacity: number) {
    this.capacity = capacity
    if (!Number.isSafeInteger(capacity) || capacity < 1)
      throw new RangeError('LRU capacity must be a positive safe integer')
  }

  get(key: K): V | undefined {
    const value = this.values.get(key)
    if (value === undefined) return undefined
    this.values.delete(key)
    this.values.set(key, value)
    return value
  }

  has(key: K): boolean {
    return this.values.has(key)
  }

  set(key: K, value: V): void {
    this.values.delete(key)
    this.values.set(key, value)
    if (this.values.size > this.capacity) this.values.delete(this.values.keys().next().value!)
  }

  delete(key: K): boolean {
    return this.values.delete(key)
  }

  clear(): void {
    this.values.clear()
  }

  get size(): number {
    return this.values.size
  }
}
