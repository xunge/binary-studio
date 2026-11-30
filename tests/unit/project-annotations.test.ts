import test from 'node:test'
import assert from 'node:assert/strict'
import {
  loadProjectAnnotations,
  setBookmarkNote,
  setFunctionAnnotation,
  setInstructionComment
} from '../../src/renderer/src/lib/project-annotations.ts'

function memoryStorage(initial: Record<string, string> = {}): {
  getItem: (key: string) => string | null
  setItem: (key: string, value: string) => void
} {
  const values = new Map(Object.entries(initial))
  return {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value)
  }
}

test('load project annotations validates and scopes data by binary path', () => {
  const storage = memoryStorage({
    'binary-studio-annotations:/tmp/sample': JSON.stringify({
      functions: { '0x1000': { name: 'renamed', comment: 'entry point' } },
      instructions: { '0x1004': 'check length' },
      bookmarkNotes: { '0x1000': 'important' }
    })
  })

  assert.deepEqual(loadProjectAnnotations(storage, '/tmp/sample'), {
    functions: { '0x1000': { name: 'renamed', comment: 'entry point' } },
    instructions: { '0x1004': 'check length' },
    bookmarkNotes: { '0x1000': 'important' }
  })
  assert.deepEqual(loadProjectAnnotations(storage, '/tmp/other'), {
    functions: {},
    instructions: {},
    bookmarkNotes: {}
  })
})

test('annotation updates preserve other user notes and remove blank values', () => {
  const original = {
    functions: { '0x1000': { name: 'before', comment: 'keep' } },
    instructions: { '0x1004': 'instruction note' },
    bookmarkNotes: { '0x1000': 'bookmark note' }
  }
  const renamed = setFunctionAnnotation(original, '0x1000', { name: 'after' })
  assert.deepEqual(renamed.functions['0x1000'], { name: 'after', comment: 'keep' })
  assert.deepEqual(setInstructionComment(renamed, '0x1004', '  '), {
    ...renamed,
    instructions: {}
  })
  assert.deepEqual(setBookmarkNote(renamed, '0x1000', ''), {
    ...renamed,
    bookmarkNotes: {}
  })
  assert.equal(original.functions['0x1000'].name, 'before')
})
