import test from 'node:test'
import assert from 'node:assert/strict'
import { releaseSessionsWhenWindowCloses } from '../../src/main/window-session-cleanup.ts'

test('captures the webContents id before Electron destroys the window', () => {
  let destroyed = false
  let onClosed: (() => void) | undefined
  const released: number[] = []
  const window = {
    get webContents() {
      if (destroyed) throw new TypeError('Object has been destroyed')
      return { id: 17 }
    },
    once(event: 'closed', listener: () => void): void {
      assert.equal(event, 'closed')
      onClosed = listener
    }
  }

  releaseSessionsWhenWindowCloses(window, (contentsId) => released.push(contentsId))
  destroyed = true
  assert.doesNotThrow(() => onClosed?.())
  assert.deepEqual(released, [17])
})
