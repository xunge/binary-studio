import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'
import type { WebContents } from 'electron'

interface ComparisonCheck {
  evaluate: (source: string) => Promise<unknown>
  until: (expression: string) => Promise<void>
  contents: WebContents
  exportPath: string
  sourcePath: string
  sessions: { sessionId: string; engine: string }[]
  saveDialogCalls: () => number
}
interface ExportRecord {
  schema_version: number
  binary_sha256: string
  engine: string
  engine_version: string
  function_name: string | null
  function_address: string | null
  normalized_address: string | null
  assembly: unknown[] | null
  cfg: { blocks: unknown[] } | null
  pseudocode: string | null
  intermediate_representation: {
    language: string
    instructions?: unknown[]
    pcode?: unknown[]
  } | null
  provenance: { sessionId: string; analysisRevision: number; binarySha256: string }
  field_status: Record<string, string>
  status: string
  error: Record<string, string> | null
}

/** Real Electron/backend check. Only the operating-system save picker is supplied by the caller. */
export async function checkComparisonWorkspace(check: ComparisonCheck): Promise<void> {
  const { evaluate, exportPath, sourcePath, sessions, saveDialogCalls } = check
  const until = async (expression: string): Promise<void> =>
    check.until(`(() => {
    const error = document.querySelector('.comparison-error')?.textContent?.trim();
    if (error) throw new Error('Comparison UI failed: ' + error);
    return (${expression});
  })()`)
  const tab = async (name: string): Promise<void> => {
    await evaluate(`(() => {
      const button = [...document.querySelectorAll('.compare-actions button')].find(node => node.textContent.trim() === ${JSON.stringify(name)});
      if (!button) throw new Error('Missing comparison tab: ' + ${JSON.stringify(name)});
      button.click();
    })()`)
    await until(
      `document.querySelector('.compare-actions button.active')?.textContent.trim() === ${JSON.stringify(name)}`
    )
  }
  const oldWorkbench = await evaluate(`JSON.stringify({
    engine: document.querySelector('[aria-label="Analysis Engine"]')?.value,
    address: document.querySelector('footer span:nth-child(4)')?.textContent,
    function: document.querySelector('.chosen .fn-name')?.textContent
  })`)
  await evaluate(`(() => {
    const button = [...document.querySelectorAll('button')].find(node => node.textContent.trim() === 'Compare Engines');
    if (!button) throw new Error('Compare Engines toolbar action is missing');
    button.click();
  })()`)
  await until("document.querySelector('.compare-workspace')?.clientHeight > 100")
  await until(
    "document.querySelectorAll('.compare-toolbar input[type=checkbox]:not(:disabled)').length >= 3"
  )
  await evaluate(`(async () => {
    for (const checkbox of document.querySelectorAll('.compare-toolbar input[type=checkbox]')) {
      const selected = ['rizin', 'radare2', 'ghidra'].includes(checkbox.value);
      if (checkbox.checked !== selected) checkbox.click();
      await new Promise(resolve => requestAnimationFrame(resolve));
    }
    const concurrency = document.querySelector('.compare-toolbar select');
    concurrency.value = '2'; concurrency.dispatchEvent(new Event('change', {bubbles:true}));
    [...document.querySelectorAll('.compare-toolbar button')].find(node => node.textContent.trim() === 'Analyze selected').click();
  })()`)
  await until(
    "document.querySelectorAll('.comparison-overview .row:not(.head)').length === 3 && [...document.querySelectorAll('.comparison-overview .row:not(.head) > span:first-child small')].every(node => node.textContent.startsWith('ready'))"
  )
  console.log('Compare: three real engine tasks ready with concurrency two')

  await tab('Functions')
  await until("document.querySelector('.function-comparison input') !== null")
  await evaluate(`(() => {
    const search = document.querySelector('.function-comparison input');
    search.value = 'print_result'; search.dispatchEvent(new Event('input', {bubbles:true}));
  })()`)
  await until(
    "[...document.querySelectorAll('.function-comparison .row')].some(row => row.querySelectorAll('.candidate strong').length === 3 && !/Ambiguous|Unmappable|Unmatched/.test(row.querySelector('.match')?.textContent ?? ''))"
  )
  await evaluate(`(() => {
    const row = [...document.querySelectorAll('.function-comparison .row')].find(node => node.querySelectorAll('.candidate strong').length === 3 && !/Ambiguous|Unmappable|Unmatched/.test(node.querySelector('.match')?.textContent ?? ''));
    row.click();
  })()`)
  await until(
    "document.querySelector('.compare-actions button.active')?.textContent.trim() === 'Disassembly'"
  )
  await until(
    "[...document.querySelectorAll('.aligned-row')].some(row => row.querySelectorAll('.instructions button').length >= 3)"
  )
  assert.equal(await evaluate("document.querySelectorAll('.aligned-head > span').length"), 4)
  await evaluate("document.querySelector('.aligned-row .instructions button').click()")
  await until("document.querySelectorAll('.aligned-row .instructions button.current').length >= 3")
  console.log('Compare: matched real function and synchronized three instruction addresses')

  await tab('Decompiler')
  await evaluate(
    "[...document.querySelectorAll('.comparison .toolbar button')].find(node => node.textContent.trim() === 'Three panels').click()"
  )
  await until(
    "document.querySelectorAll('.comparison .panels .panel').length === 3 && [...document.querySelectorAll('.comparison .panels .panel')].every(panel => panel.querySelector('.monaco-editor')?.textContent.includes('printf'))"
  )
  assert.ok(
    await evaluate(
      "[...document.querySelectorAll('.comparison .lineage')].some(node => node.textContent.includes('share Ghidra decompiler technology'))"
    )
  )
  await evaluate(
    "[...document.querySelectorAll('.comparison .toolbar button')].find(node => node.textContent.trim() === 'Text diff').click()"
  )
  await until(
    "document.querySelector('.diff-host .monaco-diff-editor') !== null && document.querySelectorAll('.diff-host .monaco-editor').length >= 2"
  )
  assert.ok(await evaluate("document.querySelector('.diff-host')?.textContent.includes('printf')"))
  await evaluate(
    "[...document.querySelectorAll('.comparison .toolbar button')].find(node => node.textContent.trim() === 'Tabs').click()"
  )
  await until(
    "document.querySelector('.comparison .tabs') !== null && document.querySelectorAll('.comparison .panels .panel').length === 1"
  )
  await evaluate(
    "[...document.querySelectorAll('.comparison .toolbar button')].find(node => node.textContent.trim() === 'Three panels').click()"
  )
  await until("document.querySelectorAll('.comparison .panels .panel .monaco-editor').length === 3")
  console.log(
    'Compare: all real C outputs, Ghidra lineage, independent editors, native Monaco diff and tabs'
  )

  await tab('CFG')
  await until(
    "document.querySelectorAll('.cfg-comparison .panels > section').length === 3 && [...document.querySelectorAll('.cfg-comparison .panels > section')].every(panel => panel.querySelectorAll('.vue-flow__node').length > 0)"
  )
  assert.ok(
    await evaluate(
      "document.querySelector('.cfg-comparison .range-summary')?.textContent.includes('File range comparison')"
    )
  )
  console.log('Compare: three independently laid-out real CFGs and range comparison')

  await tab('IR')
  await until("document.querySelectorAll('.compare-ir .ir-engine-tabs button').length === 3")
  async function irEngine(name: string): Promise<void> {
    await evaluate(`(() => {
      const button = [...document.querySelectorAll('.compare-ir .ir-engine-tabs button')].find(node => node.textContent.trim().startsWith(${JSON.stringify(name)} + ' ·'));
      if (!button) throw new Error('IR engine tab missing');
      button.click();
    })()`)
    await until("document.querySelectorAll('.compare-ir > article').length === 1")
  }
  await irEngine('radare2')
  await until(
    "document.querySelector('.compare-ir .language')?.textContent === 'ESIL' && document.querySelectorAll('.compare-ir .ir-operation').length > 0"
  )
  await irEngine('Ghidra')
  await until(
    "document.querySelector('.compare-ir .language')?.textContent === 'Instruction P-code' && document.querySelectorAll('.compare-ir .ir-operation .opcode').length > 0"
  )
  await evaluate(
    "(()=>{const select=document.querySelector('.compare-ir [aria-label=\"IR language\"]');select.value='high-pcode';select.dispatchEvent(new Event('change',{bubbles:true}))})()"
  )
  await until(
    "document.querySelector('.compare-ir .language')?.textContent === 'High P-code' && document.querySelectorAll('.compare-ir .ir-operation .opcode').length > 0"
  )
  await irEngine('Rizin')
  await until(
    "document.querySelector('.compare-ir .language')?.textContent === 'Rizin IL' && document.querySelectorAll('.compare-ir .ir-operation').length > 0"
  )
  assert.ok(
    await evaluate(
      "document.querySelector('.ir-compatibility')?.textContent.includes('Not Comparable')"
    )
  )
  console.log(
    'Compare: actual ESIL, instruction/high P-code, RzIL and explicit cross-family Not Comparable'
  )

  const saveCallsBefore = saveDialogCalls()
  await evaluate(`(() => {
    const format = document.querySelector('[aria-label="Comparison export format"]');
    format.value = 'jsonl'; format.dispatchEvent(new Event('change', {bubbles:true}));
    const scope = document.querySelector('[aria-label="Comparison export scope"]');
    scope.value = 'queried'; scope.dispatchEvent(new Event('change', {bubbles:true}));
    [...document.querySelectorAll('.compare-actions button')].find(node => node.textContent.trim() === 'Export Dataset').click();
  })()`)
  await until("document.querySelector('.export-progress')?.textContent.includes('Export complete')")
  assert.equal(saveDialogCalls(), saveCallsBefore + 1, 'dataset export uses the native save dialog')
  const records = readFileSync(exportPath, 'utf8')
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line) as ExportRecord)
  const sha = createHash('sha256').update(readFileSync(sourcePath)).digest('hex')
  assert.ok(records.length > 3, 'export contains the actual function corpus')
  assert.equal(statSync(exportPath).mode & 0o077, 0, 'dataset is private to the current user')
  for (const engine of ['rizin', 'radare2', 'ghidra']) {
    const record = records.find(
      (row) =>
        row.engine === engine && row.function_name?.includes('print_result') && row.assembly?.length
    )
    assert.ok(record, `actual queried ${engine} function is present in JSONL`)
    assert.equal(record.schema_version, 1)
    assert.equal(record.binary_sha256, sha)
    assert.equal(record.provenance.binarySha256, sha)
    assert.equal(
      record.provenance.sessionId,
      sessions.find((session) => session.engine === engine)?.sessionId,
      `${engine} comparison reuses its workbench session`
    )
    assert.equal(record.provenance.analysisRevision, 1)
    assert.ok(record.engine_version.length > 0)
    assert.match(record.normalized_address!, /^0x[\da-f]+$/i)
    assert.ok(record.cfg?.blocks.length)
    assert.ok(record.pseudocode?.includes('printf'))
    assert.equal(record.field_status.assembly, 'fetched')
    assert.equal(record.field_status.cfg, 'fetched')
    assert.equal(record.field_status.pseudocode, 'fetched')
    if (engine === 'rizin') {
      assert.equal(record.intermediate_representation?.language, 'rizin-il')
      assert.ok(record.intermediate_representation.instructions?.length)
      const native = JSON.parse(record.intermediate_representation.instructions![0]!.text)
      assert.equal(typeof native.opcode, 'string')
    } else if (engine === 'radare2') {
      assert.equal(record.intermediate_representation?.language, 'esil')
      assert.ok(record.intermediate_representation.instructions?.length)
    } else {
      assert.equal(record.intermediate_representation?.language, 'pcode')
      assert.ok(record.intermediate_representation.pcode?.length)
    }
  }
  assert.ok(
    records.some(
      (row) => row.status === 'not-queried' && row.assembly === null && row.pseudocode === null
    ),
    'lazy export identifies untouched functions without synthesizing results'
  )
  console.log(
    `Compare: private JSONL dataset validated (${records.length} real records, original sessions and SHA-256)`
  )

  await evaluate(
    "[...document.querySelectorAll('.compare-toolbar button')].find(node => node.textContent.trim() === 'Return to Workbench').click()"
  )
  await until(
    "document.querySelector('.dock-host')?.clientHeight > 100 && !document.querySelector('.compare-workspace')?.getClientRects().length"
  )
  // v-show restores the host before TanStack's geometry observer restores its rows.
  // Wait for the same complete snapshot; do not accept a missing/changed selection.
  await until(`JSON.stringify({
    engine: document.querySelector('[aria-label="Analysis Engine"]')?.value,
    address: document.querySelector('footer span:nth-child(4)')?.textContent,
    function: document.querySelector('.chosen .fn-name')?.textContent
  }) === ${JSON.stringify(oldWorkbench)}`)
  assert.equal(
    await evaluate(`JSON.stringify({
    engine: document.querySelector('[aria-label="Analysis Engine"]')?.value,
    address: document.querySelector('footer span:nth-child(4)')?.textContent,
    function: document.querySelector('.chosen .fn-name')?.textContent
  })`),
    oldWorkbench,
    'returning from Compare preserves the workbench context'
  )
  console.log('Compare: returned to the preserved workbench before file/PID cleanup')
}
