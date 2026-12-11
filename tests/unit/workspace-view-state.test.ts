import test from 'node:test'
import assert from 'node:assert/strict'
import {
  searchWorkspace,
  editorPositionSchema,
  hexWorkspace,
  irWorkspace
} from '../../src/renderer/src/lib/workbench-state.ts'

test('workspace editor positions reject invalid coordinates and restore exact scroll offsets', () => {
  const state = { lineNumber: 12, column: 7, scrollTop: 241.5, scrollLeft: 80 }
  assert.deepEqual(editorPositionSchema.parse(state), state)
  for (const invalid of [
    { ...state, lineNumber: 0 },
    { ...state, scrollTop: Infinity },
    { ...state, column: 1.5 }
  ])
    assert.equal(editorPositionSchema.safeParse(invalid).success, false)
})
test('workspace IR and Hex state preserve scoped addresses and validate external saved state', () => {
  const ir = {
    engineId: 'rizin',
    functionAddress: '0xfffffffffffffff0',
    language: 'rizin-il',
    level: 'instruction',
    scope: 'block',
    selectedBlock: '0xfffffffffffffff4',
    presentation: 'structured',
    query: 'load',
    groupBlocks: true
  }
  assert.deepEqual(irWorkspace(ir), ir)
  assert.equal(irWorkspace({ ...ir, scope: 'unknown' }), undefined)
  assert.equal(irWorkspace({ ...ir, functionAddress: Number.MAX_SAFE_INTEGER + 1 }), undefined)
  const hex = { address: '0xfffffffffffffff0', mode: 'virtual', revision: 12 }
  assert.deepEqual(hexWorkspace(hex), hex)
  assert.equal(hexWorkspace({ ...hex, mode: 'arbitrary' }), null)
})

test('search workspace retains the query and range but excludes native jobs and unsafe addresses', () => {
  const query = {
    kind: 'bytes',
    text: 'AB ?? CD',
    start: '0xffffffffffff0000',
    end: '0xffffffffffffffff',
    maxResults: 1000
  }
  assert.deepEqual(searchWorkspace(query), query)
  assert.equal(searchWorkspace({ ...query, sessionId: 'stale-native-session' }), undefined)
  assert.equal(searchWorkspace({ ...query, start: Number.MAX_SAFE_INTEGER + 1 }), undefined)
})
