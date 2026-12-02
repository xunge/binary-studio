import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, statSync } from 'node:fs'
import type { WebContents } from 'electron'

interface AngrWindowCheck {
  evaluate: (source: string) => Promise<unknown>
  until: (expression: string) => Promise<void>
  contents: WebContents
  sourcePath: string
  sessions: { sessionId: string; path: string; engine: string }[]
  analyzedSessions: string[]
  exportPath: (format: 'json' | 'jsonl' | 'csv') => string
  saveDialogCalls: () => number
}
interface DatasetRecord {
  schema_version: number
  binary_sha256: string
  engine: string
  engine_version: string
  function_name: string | null
  normalized_address: string | null
  assembly: { mnemonic: string; bytes: string }[] | null
  cfg: { blocks: unknown[] } | null
  pseudocode: string | null
  intermediate_representation: {
    language: string
    stage?: string
    statements?: { text: string; blockAddress: string; mapped: boolean }[]
  } | null
  provenance: {
    sessionId: string
    binarySha256: string
    engineId: string
    analysisRevision: number
    pythonVersion?: string
    dependencies?: Record<string, string | null>
  }
  status: string
  field_status: Record<string, string>
}

/** Read actual quoted CSV fields, including multiline source/error fields and doubled quotes. */
function parseCSV(text: string): string[][] {
  const rows: string[][] = []
  let row: string[] = [],
    cell = '',
    quoted = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (ch === '"') {
      if (quoted && text[i + 1] === '"') {
        cell += '"'
        i++
      } else quoted = !quoted
    } else if (ch === ',' && !quoted) {
      row.push(cell)
      cell = ''
    } else if (ch === '\n' && !quoted) {
      row.push(cell.replace(/\r$/, ''))
      rows.push(row)
      row = []
      cell = ''
    } else cell += ch
  }
  assert.equal(quoted, false, 'CSV closes every quoted field')
  if (cell || row.length) {
    row.push(cell)
    rows.push(row)
  }
  return rows
}

/** End-to-end real ELF and four-engine checks; callers supply only native file picker paths. */
export async function checkAngrWorkspace(check: AngrWindowCheck): Promise<void> {
  const { evaluate, until, contents, sourcePath, sessions, analyzedSessions } = check
  const button = async (selector: string, label: string): Promise<void> => {
    await evaluate(`(() => {
      const button = [...document.querySelectorAll(${JSON.stringify(selector)})].find(node => node.textContent.trim() === ${JSON.stringify(label)});
      if (!button) throw new Error('Missing button: ' + ${JSON.stringify(label)});
      button.click();
    })()`)
  }
  const select = async (selector: string, value: string): Promise<void> => {
    await evaluate(`(() => {
      const select = document.querySelector(${JSON.stringify(selector)});
      if (!select) throw new Error('Missing selector: ' + ${JSON.stringify(selector)});
      select.value = ${JSON.stringify(value)};
      select.dispatchEvent(new Event('change', {bubbles:true}));
    })()`)
  }
  const switchEngine = async (id: string): Promise<void> => {
    await select('[aria-label="Analysis Engine"]', id)
    await until(
      `document.querySelector('[aria-label="Analysis Engine"]')?.value === ${JSON.stringify(id)} && document.querySelector('.engine-tag')?.textContent.toLowerCase().includes(${JSON.stringify(id)}) && document.querySelector('.workbench-shell > footer')?.textContent.includes('Ready')`
    )
  }
  const selectFunction = async (): Promise<void> => {
    await evaluate(`(() => {
      const search = document.querySelector('input[placeholder="Filter functions"]');
      search.value = 'sum_values'; search.dispatchEvent(new Event('input', {bubbles:true}));
    })()`)
    await until(
      "[...document.querySelectorAll('.function-list button')].some(node => node.textContent.includes('sum_values'))"
    )
    await evaluate(
      "[...document.querySelectorAll('.function-list button')].find(node => node.textContent.includes('sum_values')).click()"
    )
    await until(
      "document.querySelector('.chosen .fn-name')?.textContent.includes('sum_values') && document.querySelectorAll('.instruction-row').length > 2"
    )
  }
  const compareTab = async (name: string): Promise<void> => {
    await button('.compare-actions button', name)
    await until(
      `document.querySelector('.compare-actions button.active')?.textContent.trim() === ${JSON.stringify(name)}`
    )
  }

  await button('button', 'Settings · Analysis Engines')
  await until("document.querySelectorAll('.engine-settings article').length === 4")
  await until(
    "[...document.querySelectorAll('.engine-settings article')].some(article => article.querySelector('strong')?.textContent.startsWith('angr') && article.textContent.includes('Available') && !article.textContent.includes('Not Installed'))"
  )
  await evaluate(`(() => {
    const article = [...document.querySelectorAll('.engine-settings article')].find(node => node.querySelector('strong')?.textContent.startsWith('angr'));
    if (!article) throw new Error('angr settings not detected');
    const enabled = article.querySelector('header input[type=checkbox]');
    if (!enabled.checked) enabled.click();
    if (!article.textContent.includes('Python interpreter') || !article.textContent.includes('Worker memory budget')) throw new Error('angr settings are incomplete');
  })()`)
  await button('.engine-settings footer button', 'Save & Test Connection')
  await until(
    "(() => { const error = document.querySelector('.engine-settings [role=alert]')?.textContent; if (error) throw new Error('Settings save failed: ' + error); return document.querySelector('.engine-settings')?.textContent.includes('Settings saved.') && !document.querySelector('.engine-settings footer button')?.disabled; })()"
  )
  await button('.engine-settings header button', 'Close')
  console.log('angr GUI: real environment detected and enabled through Settings')

  await evaluate("document.querySelector('.primary').click()")
  await until(
    "document.querySelector('.workbench-shell > footer')?.textContent.includes('demo_x86_64.elf') && document.querySelector('.workbench-shell > footer')?.textContent.includes('Ready')"
  )
  await switchEngine('rizin')
  await selectFunction()
  await switchEngine('angr')
  contents.send('app:command', 'view:disassembly')
  await selectFunction()
  const angrSessions = sessions.filter(
    (session) => session.path === sourcePath && session.engine === 'angr'
  )
  assert.equal(angrSessions.length, 1, 'one real angr ELF session opens')
  const angrSession = angrSessions[0]!.sessionId
  assert.equal(analyzedSessions.filter((id) => id === angrSession).length, 1)
  assert.ok(
    await evaluate(
      "[...document.querySelectorAll('.instruction-row')].every(row => row.querySelector('.ins-address')?.textContent.trim())"
    )
  )
  contents.send('app:command', 'view:graph')
  await until("document.querySelectorAll('.graph-view .vue-flow__node').length > 0")
  contents.send('app:command', 'view:decompiler')
  await until(
    "document.querySelector('.decompiler-view strong')?.textContent.includes('sum_values') && document.querySelector('.decompiler-view .monaco-editor')?.textContent.includes('{')"
  )
  contents.send('app:command', 'view:ir')
  await until(
    "document.querySelector('.ir-view .language')?.textContent.includes('VEX') && document.querySelectorAll('.ir-operation').length > 0"
  )
  assert.ok(
    await evaluate(
      "[...document.querySelectorAll('.ir-operation .ir-code')].some(node => /IMark|GET|PUT|t[0-9]+|if|STle/.test(node.textContent))"
    )
  )
  await select('[aria-label="IR presentation"]', 'text')
  await until("document.querySelector('.ir-view .raw-text pre')?.textContent.length > 10")
  await select('[aria-label="IR presentation"]', 'structured')
  await select('[aria-label="angr IR language"]', 'ail')
  await until(
    "document.querySelector('.ir-view .language')?.textContent.includes('AIL') && document.querySelectorAll('.ir-operation').length > 0"
  )
  assert.ok(
    await evaluate("document.querySelector('.ir-view .language')?.textContent.includes('clinic')")
  )
  const provenance = (await evaluate(
    `window.analysis.getAnalysisProvenance(${JSON.stringify(angrSession)})`
  )) as DatasetRecord['provenance']
  assert.equal(provenance.engineId, 'angr')
  assert.equal(provenance.analysisRevision, 1)
  assert.ok(provenance.pythonVersion)
  assert.ok(provenance.dependencies?.angr)
  console.log(
    'angr GUI: real ELF functions, assembly, CFG, C, VEX raw/structured and actual Clinic AIL rendered'
  )

  await switchEngine('rizin')
  await switchEngine('angr')
  assert.equal(
    sessions.filter((session) => session.path === sourcePath && session.engine === 'angr').length,
    1,
    'angr switch reuses the same session'
  )
  assert.equal(
    analyzedSessions.filter((id) => id === angrSession).length,
    1,
    'angr switch does not rerun CFGFast'
  )
  await switchEngine('rizin')
  contents.send('app:command', 'view:disassembly')
  await selectFunction()
  console.log('angr GUI: engine round trip reused the persistent analyzed session')

  await button('button', 'Compare Engines')
  await until(
    "document.querySelectorAll('.compare-toolbar input[type=checkbox]:not(:disabled)').length === 4"
  )
  await evaluate(`(async () => {
    for (const checkbox of document.querySelectorAll('.compare-toolbar input[type=checkbox]')) {
      if (!checkbox.checked) checkbox.click();
      await new Promise(resolve => requestAnimationFrame(resolve));
    }
  })()`)
  await until(
    "document.querySelectorAll('.compare-toolbar input[type=checkbox]:checked').length === 4"
  )
  await button('.compare-toolbar button', 'Analyze selected')
  await until(
    "document.querySelectorAll('.comparison-overview .row:not(.head)').length === 4 && [...document.querySelectorAll('.comparison-overview .row:not(.head) > span:first-child small')].every(node => node.textContent.startsWith('ready'))"
  )
  await compareTab('Functions')
  await evaluate(
    `(() => { const search = document.querySelector('.function-comparison input'); search.value = 'sum_values'; search.dispatchEvent(new Event('input', {bubbles:true})); })()`
  )
  await until(
    "[...document.querySelectorAll('.function-comparison .row')].some(row => row.querySelectorAll('.candidate strong').length === 4 && !/Ambiguous|Unmappable|Unmatched/.test(row.querySelector('.match')?.textContent ?? ''))"
  )
  await evaluate(
    "[...document.querySelectorAll('.function-comparison .row')].find(row => row.querySelectorAll('.candidate strong').length === 4 && !/Ambiguous|Unmappable|Unmatched/.test(row.querySelector('.match')?.textContent ?? '')).click()"
  )
  await until(
    "document.querySelector('.compare-actions button.active')?.textContent.trim() === 'Disassembly' && document.querySelectorAll('.aligned-head > span').length === 5 && document.querySelectorAll('.aligned-row .instructions button').length >= 4"
  )
  await compareTab('Decompiler')
  await button('.comparison .toolbar button', 'Four panels')
  await until(
    "document.querySelectorAll('.comparison .panels .panel').length === 4 && [...document.querySelectorAll('.comparison .panels .panel')].every(panel => panel.querySelector('.monaco-editor')?.textContent.includes('{'))"
  )
  await button('.comparison .toolbar button', 'Text diff')
  await select('.comparison [aria-label="Original engine"]', 'ghidra')
  await select('.comparison [aria-label="Compared engine"]', 'angr')
  await until(
    "document.querySelector('.diff-host .monaco-diff-editor') !== null && document.querySelectorAll('.diff-host .monaco-editor').length >= 2"
  )
  await button('.comparison .toolbar button', 'Tabs')
  await until(
    "document.querySelector('.comparison .tabs') !== null && document.querySelectorAll('.comparison .panels .panel').length === 1"
  )
  await button('.comparison .tabs button', 'angr · Ready')
  await until(
    "document.querySelector('.comparison .panel header strong')?.textContent.includes('angr') && document.querySelector('.comparison .panel .monaco-editor')?.textContent.includes('{')"
  )
  await compareTab('CFG')
  await until(
    "document.querySelectorAll('.cfg-comparison .panels > section').length === 4 && [...document.querySelectorAll('.cfg-comparison .panels > section')].every(panel => panel.querySelectorAll('.vue-flow__node').length > 0)"
  )
  await compareTab('IR')
  await evaluate(
    "[...document.querySelectorAll('.ir-engine-tabs button')].find(node => node.textContent.trim().startsWith('angr ·')).click()"
  )
  await until(
    "document.querySelector('.compare-ir .language')?.textContent.includes('VEX') && document.querySelectorAll('.compare-ir .ir-operation').length > 0"
  )
  await select('.compare-ir [aria-label="angr IR language"]', 'ail')
  await until(
    "document.querySelector('.compare-ir .language')?.textContent.includes('AIL') && document.querySelectorAll('.compare-ir .ir-operation').length > 0"
  )
  assert.ok(
    await evaluate(
      "document.querySelector('.ir-compatibility')?.textContent.includes('Not Comparable')"
    )
  )
  console.log(
    'angr GUI: four-engine unique match, four native C results, Ghidra/angr Monaco diff, tabs, CFG and IR rendered'
  )

  const sha = createHash('sha256').update(readFileSync(sourcePath)).digest('hex')
  const validate = (records: DatasetRecord[]): void => {
    assert.ok(records.length >= 4)
    for (const engine of ['rizin', 'radare2', 'ghidra', 'angr']) {
      const record = records.find(
        (row) =>
          row.engine === engine && row.function_name?.includes('sum_values') && row.assembly?.length
      )
      assert.ok(record, `${engine} queried sum_values is present`)
      assert.ok(record.schema_version >= 1)
      assert.equal(record.binary_sha256, sha)
      assert.equal(record.provenance.binarySha256, sha)
      assert.ok(record.provenance.sessionId)
      assert.equal(record.provenance.analysisRevision, 1)
      assert.ok(record.engine_version.length > 0)
      assert.match(record.normalized_address!, /^0x[\da-f]+$/i)
      assert.ok(record.cfg?.blocks.length)
      assert.match(record.pseudocode!, /\{[\s\S]+\}/)
      assert.notEqual(record.status, 'not-queried')
      assert.equal(record.field_status.assembly, 'fetched')
      assert.equal(record.field_status.cfg, 'fetched')
      assert.equal(record.field_status.pseudocode, 'fetched')
      if (engine === 'angr') {
        assert.equal(
          record.provenance.sessionId,
          angrSession,
          'Compare reuses the persistent angr workbench session'
        )
        assert.equal(record.intermediate_representation?.language, 'vex')
        assert.ok(
          record.intermediate_representation.statements?.some(
            (statement) => statement.text && statement.blockAddress
          )
        )
        assert.ok(record.provenance.dependencies?.angr)
      }
    }
  }
  for (const format of ['json', 'jsonl', 'csv'] as const) {
    const path = check.exportPath(format)
    const before = check.saveDialogCalls()
    await select('[aria-label="Comparison export format"]', format)
    await select('[aria-label="Comparison export scope"]', 'queried')
    await button('.compare-actions button', 'Export Dataset')
    // The completed status can be from the previous export until the click promise yields.
    for (let attempt = 0; check.saveDialogCalls() === before && attempt < 100; attempt++)
      await new Promise((resolve) => setTimeout(resolve, 50))
    assert.equal(check.saveDialogCalls(), before + 1, `${format} uses native save dialog`)
    for (let attempt = 0; !existsSync(path) && attempt < 400; attempt++)
      await new Promise((resolve) => setTimeout(resolve, 50))
    assert.ok(existsSync(path), `${format} export atomically published its actual file`)
    await until(
      "document.querySelector('.export-progress')?.textContent.includes('Export complete')"
    )
    const text = readFileSync(path, 'utf8')
    assert.equal(statSync(path).mode & 0o077, 0, `${format} dataset is private`)
    if (format === 'json') validate((JSON.parse(text) as { records: DatasetRecord[] }).records)
    else if (format === 'jsonl')
      validate(
        text
          .trim()
          .split('\n')
          .map((line) => JSON.parse(line) as DatasetRecord)
      )
    else {
      const rows = parseCSV(text),
        header = rows.shift()!
      for (const row of rows)
        assert.equal(row.length, header.length, 'CSV has consistent field count')
      const records = rows.map((row) =>
        Object.fromEntries(header.map((key, index) => [key, row[index]]))
      )
      for (const engine of ['rizin', 'radare2', 'ghidra', 'angr']) {
        const record = records.find(
          (row) => row.engine === engine && row.function_name?.includes('sum_values')
        )
        assert.ok(record, `${engine} has an actual CSV row`)
        assert.equal(record.binary_sha256, sha)
        assert.ok(record.status && record.engine_version)
      }
    }
    console.log(
      `angr GUI: actual native-dialog ${format.toUpperCase()} export parsed and SHA/engine/status/content validated`
    )
  }
  await button('.compare-toolbar button', 'Close Compare')
  await until(
    "!document.querySelector('.compare-workspace')?.getClientRects().length && document.querySelector('.dock-host')?.clientHeight > 100"
  )
  assert.equal(analyzedSessions.filter((id) => id === angrSession).length, 1)
}
