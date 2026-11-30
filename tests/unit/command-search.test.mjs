import test from 'node:test'
import assert from 'node:assert/strict'
import { searchCommands } from '../../src/renderer/src/lib/commands.ts'

test('command palette finds commands by words and keeps useful actions discoverable', () => {
  assert.ok(searchCommands('call graph').some((command) => command.id === 'view-callgraph'))
  assert.ok(searchCommands('rename').some((command) => command.id === 'rename-function'))
  assert.ok(searchCommands('bookmark note').some((command) => command.id === 'bookmark-note'))
  assert.equal(searchCommands('no matching command').length, 0)
})
