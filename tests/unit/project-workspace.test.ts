import test from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  mergeWorkspaceAnnotations,
  selectWorkspaceRun,
  canRestoreWorkspaceNavigation
} from '../../src/renderer/src/lib/project-workspace.ts'
import { projectAnnotationSchema } from '../../src/shared/project-schema.ts'
import type { ProjectAnnotation, ProjectRun } from '../../src/shared/project.ts'
test('workspace annotations satisfy database schema and repeated migration retains record identity', () => {
  const binaryId = randomUUID()
  const workspace = {
    annotations: {
      functions: { '0xfffffffffffffff0': { name: 'renamed', comment: 'reviewed' } },
      instructions: {},
      bookmarkNotes: { '0xfffffffffffffff0': 'entry' }
    },
    bookmarks: [{ address: '0xfffffffffffffff0', label: 'start' }]
  }
  const first = mergeWorkspaceAnnotations([], binaryId, 'ram', workspace, randomUUID)
  first.forEach((row) => projectAnnotationSchema.parse(row))
  const second = mergeWorkspaceAnnotations(first, binaryId, 'ram', workspace, randomUUID)
  assert.deepEqual(second, first)
  assert.equal(first.length, 3)
})
test('removing editor records retains independent notes, groups and records from other binaries', () => {
  const binaryId = randomUUID(),
    other = randomUUID(),
    now = new Date().toISOString()
  const records: ProjectAnnotation[] = [
    {
      id: randomUUID(),
      binaryId,
      kind: 'note',
      content: 'important',
      createdAt: now,
      updatedAt: now
    },
    {
      id: randomUUID(),
      binaryId,
      kind: 'bookmark',
      group: 'group',
      content: 'group heading',
      createdAt: now,
      updatedAt: now
    },
    {
      id: randomUUID(),
      binaryId: other,
      kind: 'function-comment',
      address: '0x1',
      content: 'other',
      createdAt: now,
      updatedAt: now
    },
    {
      id: randomUUID(),
      binaryId,
      kind: 'function-comment',
      address: '0x1',
      content: 'remove',
      createdAt: now,
      updatedAt: now
    }
  ]
  const merged = mergeWorkspaceAnnotations(records, binaryId, undefined, {
    annotations: { functions: {}, instructions: {}, bookmarkNotes: {} },
    bookmarks: []
  })
  assert.deepEqual(merged, records.slice(0, 3))
})

test('workspace run selection restores Rizin when Compare most recently queried Ghidra', () => {
  const run = (
    id: string,
    engineId: 'rizin' | 'ghidra',
    revision: number,
    config: string
  ): ProjectRun =>
    ({
      id,
      binaryId: 'binary',
      provenance: {
        engineId,
        engineVersion: '1',
        binarySha256: 'hash',
        analysisRevision: revision,
        analysisConfigHash: config,
        addressSpace: 'ram'
      },
      functions: [],
      cache: []
    }) as unknown as ProjectRun
  const runs = [
    run('rizin-old', 'rizin', 1, 'old'),
    run('rizin-active', 'rizin', 2, 'config'),
    run('rizin-other-config', 'rizin', 2, 'other'),
    run('ghidra-last', 'ghidra', 2, 'config')
  ]
  const saved = {
    engineId: 'rizin' as const,
    engineVersion: '1',
    binarySha256: 'hash',
    analysisRevision: 2,
    analysisConfigHash: 'config',
    addressSpace: 'ram'
  }
  assert.equal(selectWorkspaceRun(runs, saved)?.id, 'rizin-active')
  assert.equal(selectWorkspaceRun(runs, { ...saved, runId: 'rizin-active' })?.id, 'rizin-active')
  assert.equal(selectWorkspaceRun(runs, saved, 'ghidra-last')?.id, 'ghidra-last')
  assert.equal(canRestoreWorkspaceNavigation(saved, runs[1]!), true)
  assert.equal(canRestoreWorkspaceNavigation(saved, runs[3]!), false)
  assert.equal(canRestoreWorkspaceNavigation(undefined, runs[1]!), false)
  assert.equal(selectWorkspaceRun(runs, { ...saved, binarySha256: 'different' }), undefined)
  assert.equal(selectWorkspaceRun(runs, saved, 'missing-run'), undefined)
})

test('workspace edits retain records at the same address in a different address space', () => {
  const timestamp = new Date().toISOString()
  const existing: ProjectAnnotation[] = [
    {
      id: 'one',
      binaryId: 'binary',
      kind: 'function-comment',
      address: '0x1000',
      addressSpace: 'slice-a',
      content: 'A',
      createdAt: timestamp,
      updatedAt: timestamp
    },
    {
      id: 'two',
      binaryId: 'binary',
      kind: 'function-comment',
      address: '0x1000',
      addressSpace: 'slice-b',
      content: 'B',
      createdAt: timestamp,
      updatedAt: timestamp
    }
  ]
  const result = mergeWorkspaceAnnotations(existing, 'binary', 'slice-a', {
    annotations: {
      functions: { '0x1000': { comment: 'edited' } },
      instructions: {},
      bookmarkNotes: {}
    },
    bookmarks: []
  })
  assert.equal(result.find((row) => row.id === 'two')?.content, 'B')
  assert.equal(result.find((row) => row.id === 'one')?.content, 'edited')
})
