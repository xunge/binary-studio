import test from 'node:test'
import assert from 'node:assert/strict'
import {
  appendIRPage,
  mergeIRPages,
  normalizeIR,
  filterIRRows,
  scopeIRRows
} from '../../src/renderer/src/lib/ir-format.ts'
import type { PagedIRResult } from '../../src/shared/ir.ts'

function page(index = 0): PagedIRResult {
  return {
    language: 'vex',
    instructions: [],
    sessionId: 'session',
    analysisRevision: 7,
    functionAddress: '0xFFFFFFFFFFFFFFF0',
    stage: 'lifted',
    statements: [
      {
        id: `${index}:0`,
        index: index * 2,
        kind: 'IMark',
        text: 'IMark(0xfffffffffffffff0, 4, 0)',
        blockAddress: '0xfffffffffffffff0',
        address: '0xfffffffffffffff0',
        addressSpace: 'ram',
        mapped: true
      },
      {
        id: `${index}:1`,
        index: index * 2 + 1,
        kind: 'WrTmp',
        text: 't0 = GET:I64(16)',
        blockAddress: '0xfffffffffffffff0',
        mapped: false,
        type: 'Ity_I64',
        details: { tmp: 0, expression: { tag: 'Iex_Get', offset: 16 } }
      }
    ],
    blocks: [
      {
        address: '0xfffffffffffffff0',
        next: 't0',
        jumpkind: 'Ijk_Ret',
        rawText: 'IRSB { t0 = GET:I64(16); NEXT: t0; Ijk_Ret }'
      }
    ],
    nextCursor: `cursor-${index + 1}`,
    warnings: ['Unmapped statements retained']
  }
}

test('VEX preserves structured fields, original statements and genuine 64-bit instruction mappings', () => {
  const ir = page()
  const assembly = [
    {
      address: '18446744073709551600',
      addressSpace: 'ram',
      mnemonic: 'ret',
      operands: '',
      bytes: 'c3'
    }
  ]
  const rows = normalizeIR(ir, assembly)
  assert.equal(rows[0].assembly, assembly[0])
  assert.equal(rows[0].address, '0xfffffffffffffff0')
  assert.equal(rows[0].raw, ir.statements[0])
  assert.equal(rows[1].address, undefined)
  assert.equal(rows[1].assembly, undefined)
  assert.equal(rows[1].details, ir.statements[1].details)
  assert.equal(rows[1].type, 'Ity_I64')
  assert.equal(filterIRRows(rows, 'iex_get').length, 1)
})

test('AIL unmapped metadata never creates fake instruction navigation or scope matches', () => {
  const ir: PagedIRResult = { ...page(), language: 'ail', stage: 'clinic-optimized' }
  ir.statements[1].address = '0xfffffffffffffff0' // Address metadata alone is not a mapping.
  const rows = normalizeIR(ir)
  assert.equal(rows[1].language, 'ail')
  assert.equal(rows[1].address, undefined)
  assert.equal(scopeIRRows(rows, 'function').length, 2)
  assert.equal(scopeIRRows(rows, 'block', undefined, '18446744073709551600').length, 2)
  assert.equal(
    scopeIRRows(rows, 'instruction', { address: '0xfffffffffffffff0', addressSpace: 'ram' }).length,
    1
  )
  assert.deepEqual(scopeIRRows(rows, 'instruction'), [])
  assert.deepEqual(scopeIRRows(rows, 'block'), [])
  assert.equal(
    scopeIRRows(rows, 'instruction', { address: '0xfffffffffffffff0', addressSpace: 'overlay' })
      .length,
    0
  )
})

test('paged IR rejects stale sessions, revisions, functions, languages and analysis stages', () => {
  for (const change of [
    { sessionId: 'another' },
    { analysisRevision: 8 },
    { functionAddress: '0x1' },
    { language: 'ail' as const },
    { stage: 'clinic-raw' }
  ])
    assert.throws(() => appendIRPage([page()], { ...page(1), ...change }), /cursor context changed/)
  assert.equal(
    appendIRPage([page()], { ...page(1), functionAddress: '18446744073709551600' }).length,
    2
  )
})

test('IR continuation retains bounded pages and the latest backend cursor without reindexing', () => {
  const first = page(),
    second = page(1),
    third = page(2)
  second.blocks[0].rawText = 'page two real statements'
  third.blocks[0].rawText = 'page three real statements'
  third.nextCursor = undefined
  const retained = appendIRPage(appendIRPage([first], second, 2), third, 2)
  assert.deepEqual(retained, [second, third])
  const merged = mergeIRPages(retained)!
  assert.equal(merged.statements.length, 4)
  assert.equal(merged.statements[0].index, 2)
  assert.equal(merged.statements[0].id, '1:0')
  assert.equal(merged.nextCursor, undefined)
  assert.equal(merged.blocks.length, 1)
  assert.equal(merged.blocks[0].jumpkind, 'Ijk_Ret')
  assert.equal(merged.blocks[0].next, 't0')
  assert.equal(merged.blocks[0].rawText, 'page two real statements\npage three real statements')
  assert.deepEqual(merged.warnings, ['Unmapped statements retained'])
  assert.equal(mergeIRPages([]), null)
})
