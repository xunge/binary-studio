import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { WebContents } from 'electron'
interface IRWindowCheck {
  evaluate: (source: string) => Promise<unknown>
  until: (expression: string) => Promise<void>
  contents: WebContents
  exportPath: () => string
  saveDialogCalls: () => number
}
/** Runs real IR controls and Main's native-dialog export handler in an open workspace. */
export async function checkIRWorkspace(check: IRWindowCheck): Promise<void> {
  const { evaluate, until, contents } = check
  const select = async (selector: string, value: string): Promise<void> => {
    await until(
      `(()=>{const select=document.querySelector(${JSON.stringify(selector)});return select&&!select.disabled&&[...select.options].some(option=>option.value===${JSON.stringify(value)}&&!option.disabled)})()`
    )
    await evaluate(
      `(()=>{const select=document.querySelector(${JSON.stringify(selector)});if(!select)throw new Error('Missing IR control');select.value=${JSON.stringify(value)};select.dispatchEvent(new Event('change',{bubbles:true}));})()`
    )
  }
  const button = async (label: string): Promise<void> => {
    await evaluate(
      `(()=>{const button=[...document.querySelectorAll('.ir-view button')].find(node=>node.textContent.trim()===${JSON.stringify(label)});if(!button)throw new Error('Missing IR button');button.click()})()`
    )
  }
  await select('[aria-label="Analysis Engine"]', 'rizin')
  await until(
    "document.querySelector('.engine-tag')?.textContent.toLowerCase().startsWith('rizin') && !document.querySelector('[aria-label=\"Analysis Engine\"]')?.disabled"
  )
  await evaluate(
    "(()=>{const fn=[...document.querySelectorAll('.fn-name')].find(node=>/sum_values|sum_selected/.test(node.textContent));if(!fn)throw new Error('Missing controlled IR function');fn.click()})()"
  )
  contents.send('app:command', 'view:ir')
  await until(
    "document.querySelector('.ir-view .language')?.textContent.includes('Rizin IL') && document.querySelectorAll('.ir-operation').length>0"
  )
  await select('[aria-label="IR page size"]', '1')
  await until(
    "document.querySelector('.ir-view .notice')?.textContent.includes('1 retained pages') && [...document.querySelectorAll('.ir-view button')].some(node=>node.textContent.trim()==='Load more IR'&&!node.disabled)"
  )
  await button('Load more IR')
  await until(
    "document.querySelector('.ir-view .notice')?.textContent.includes('2 retained pages')"
  )
  const nativeRaw = await evaluate(
    "(()=>{const details=document.querySelector('.ir-view .statement-details pre');return details?JSON.parse(details.textContent):null})()"
  )
  assert.ok(
    nativeRaw && typeof nativeRaw === 'object' && 'raw' in nativeRaw,
    'RzIL statement preserves real nested engine JSON'
  )
  const beforeDialogs = check.saveDialogCalls()
  await button('Export entire function')
  await until(
    "[...document.querySelectorAll('.ir-view [role=status]')].some(node=>/Exported [0-9]+ operations across [0-9]+ pages/.test(node.textContent))"
  )
  assert.equal(
    check.saveDialogCalls(),
    beforeDialogs + 1,
    'full IR export used Main native save dialog'
  )
  const document: unknown = JSON.parse(readFileSync(check.exportPath(), 'utf8'))
  assert.ok(
    document &&
      typeof document === 'object' &&
      'exportScope' in document &&
      document.exportScope === 'all-function-pages'
  )
  assert.ok('pages' in document && Array.isArray(document.pages) && document.pages.length > 0)
  assert.ok(
    'statementCount' in document &&
      typeof document.statementCount === 'number' &&
      document.statementCount > 2,
    'full export exceeds two loaded detail operations'
  )
  for (const page of document.pages) {
    assert.equal(page.language, 'rizin-il')
    assert.ok(
      page.statements.every(
        (row: { kind: string; details: { raw: unknown } }) =>
          row.kind === 'unsupported' || (row.details.raw && typeof row.details.raw === 'object')
      )
    )
  }
  await select('[aria-label="IR scope"]', 'instruction')
  await until(
    "document.querySelector('.ir-view .notice')?.textContent.includes('1 retained pages')"
  )
  assert.ok(
    await evaluate(
      "document.querySelector('.ir-view')?.textContent.includes('Only statements with engine-provided instruction mappings appear')"
    )
  )
  await select('[aria-label="IR scope"]', 'function')
  await select('[aria-label="Analysis Engine"]', 'ghidra')
  await until(
    "document.querySelector('[aria-label=\"Analysis Engine\"]')?.value === 'ghidra' && !document.querySelector('[aria-label=\"Analysis Engine\"]')?.disabled && document.querySelector('.engine-tag')?.textContent.toLowerCase().startsWith('ghidra') && document.querySelectorAll('.ir-operation').length>0"
  )
  await select('[aria-label="IR language"]', 'high-pcode')
  await until(
    "document.querySelector('.ir-view .language')?.textContent === 'High P-code' && document.querySelectorAll('.ir-operation').length>0"
  )
  assert.ok(
    await evaluate(
      "document.querySelector('.ir-view .statement-details pre')?.textContent.includes('inputs')"
    ),
    'native High P-code retains operands'
  )
  console.log(
    'IR GUI: native RzIL JSON, next-page controls, mapped scope, all-function native-dialog export and real High P-code verified'
  )
}
