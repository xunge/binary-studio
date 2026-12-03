import assert from 'node:assert/strict'
interface SearchWindowCheck {
  evaluate: (source: string) => Promise<unknown>
  until: (expression: string) => Promise<void>
  sessionId: string
  /** Existing real sample function; caller chooses a function actually in its current session. */
  functionName: string
  /** Optional known pattern outside the real binary's load mappings, to verify Hex file-offset navigation. */
  fileOffsetPattern?: string
}
/** Runs against an already opened real Electron analysis session; never substitutes engine data. */
export async function checkSearchWorkspace(check: SearchWindowCheck): Promise<void> {
  const { evaluate, sessionId, functionName } = check
  const until = async (expression: string): Promise<void> =>
    check.until(
      `(()=>{const error=document.querySelector('.search-view .error')?.textContent?.trim();if(error)throw Error(error);return (${expression})})()`
    )
  const open = async (): Promise<void> => {
    await evaluate(
      `(()=>{const select=document.querySelector('[aria-label="Open view"]');select.value='search';select.dispatchEvent(new Event('change',{bubbles:true}))})()`
    )
    await until(`document.querySelector('.search-view')?.clientHeight>100`)
  }
  const input = async (label: string, value: string): Promise<void> => {
    await evaluate(
      `(()=>{const node=document.querySelector('.search-view [aria-label='+${JSON.stringify(JSON.stringify(label))}+']');if(!node)throw Error('Missing search control');node.value=${JSON.stringify(value)};node.dispatchEvent(new Event(node.tagName==='SELECT'?'change':'input',{bubbles:true}))})()`
    )
  }
  const click = async (text: string): Promise<void> => {
    await evaluate(
      `(()=>{const button=[...document.querySelectorAll('.search-view button')].find(node=>node.textContent.trim()===${JSON.stringify(text)});if(!button||button.disabled)throw Error('Missing enabled '+${JSON.stringify(text)});button.click()})()`
    )
  }
  const submit = async (): Promise<void> => {
    await evaluate(
      `document.querySelector('.search-controls').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))`
    )
    await until(`!document.querySelector('.search-controls button')?.disabled`)
  }
  await open()
  await input('Search category', 'functions')
  await input('Search text', functionName)
  await submit()
  await until(
    `document.querySelector('.search-view .status')?.textContent.includes('completed')&&document.querySelectorAll('.search-result').length>0`
  )
  const address = await evaluate(`document.querySelector('.search-result code').textContent`)
  assert.match(String(address), /^0x[0-9a-f]+$/i)
  await input('Start address', String(address))
  await input('End address', '0x' + (BigInt(String(address)) + 1n).toString(16))
  await submit()
  await until(
    `document.querySelector('.search-view .status')?.textContent.includes('completed')&&document.querySelectorAll('.search-result').length===1`
  )
  await evaluate(`document.querySelector('.search-result').click()`)
  await until(
    `[...document.querySelectorAll('footer')].some(node=>node.textContent.includes(${JSON.stringify(String(address))}))`
  )
  await input('Start address', '')
  await input('End address', '')
  await input('Search category', 'strings')
  await input('Search text', 'Binary Studio')
  await submit()
  await until(
    `document.querySelector('.search-view .status')?.textContent.includes('completed')&&document.querySelectorAll('.search-result').length>0`
  )
  await input('Search category', 'mnemonic')
  await input('Search text', 'ret')
  await submit()
  await until(
    `document.querySelector('.search-view .status')?.textContent.includes('completed')&&document.querySelectorAll('.search-result').length>0`
  )
  assert.match(
    String(await evaluate(`document.querySelector('.search-result').textContent`)),
    /ret/i
  )
  await input('Search category', 'bytes')
  await input('Search text', check.fileOffsetPattern || 'cf fa ed fe')
  await submit()
  await until(
    `document.querySelector('.search-view .status')?.textContent.includes('completed')&&document.querySelectorAll('.search-result').length>0`
  )
  if (check.fileOffsetPattern) {
    await until(
      `[...document.querySelectorAll('.search-result')].some(node=>node.textContent.includes('offset'))`
    )
    const offset = await evaluate(
      `(()=>{const node=[...document.querySelectorAll('.search-result')].find(node=>node.textContent.includes('offset'));const address=node.querySelector('code').textContent;node.click();return address})()`
    )
    await until(
      `document.querySelector('.hex-view select')?.value==='offset'&&document.querySelector('[aria-label="Hex address"]')?.value===${JSON.stringify(String(offset))}`
    )
    await open()
  }
  // Explicit real index invocation plus cancellation via preload, with current native call left intact.
  const indexId = await evaluate(
    `(async()=>{const job=await window.analysis.startCIndex(${JSON.stringify(sessionId)},{maxFunctions:1});await window.analysis.cancelCIndex(${JSON.stringify(sessionId)},job.id);return job.id})()`
  )
  await check.until(
    `(async()=>{const job=await window.analysis.getCIndex(${JSON.stringify(sessionId)},${JSON.stringify(indexId)});if(job.state==='failed')throw Error(job.error);return job.state==='cancelled'||job.state==='completed'})()`
  )
  await input('Search category', 'cached-c')
  await click('Build C index…')
  await until(`document.querySelector('[role="alertdialog"]')?.textContent.includes('256 MiB')`)
  await click('Confirm and start indexing')
  await until(`document.querySelector('.index-controls')?.textContent.includes('completed')`)
  await evaluate(
    `(()=>{const node=document.querySelector('.index-controls select');node.value='indexed';node.dispatchEvent(new Event('change',{bubbles:true}))})()`
  )
  await input('Search text', 'return')
  await submit()
  await until(`document.querySelector('.search-view .status')?.textContent.includes('completed')`)
  assert.match(
    String(await evaluate(`document.querySelector('.search-view').textContent`)),
    /Explicit C index coverage:/
  )
  // Real backend strings are used for cancellation; no synthetic pathological text is injected.
  await input('Search category', 'strings')
  await input('Search text', '(.*)+THIS_NEVER_MATCHES_BS_E2E')
  await evaluate(
    `(()=>{const node=[...document.querySelectorAll('.search-controls label')].find(n=>n.textContent.includes('Regex')).querySelector('input');node.checked=true;node.dispatchEvent(new Event('change',{bubbles:true}))})()`
  )
  await submit()
  await until(
    `[...document.querySelectorAll('.search-view button')].some(node=>node.textContent.trim()==='Cancel')`
  )
  await click('Cancel')
  await until(`document.querySelector('.search-view .status')?.textContent.includes('cancelled')`)
  console.log(
    'Search GUI: real function/string/mnemonic/byte queries, VA range/navigation, explicit C index and cancellation passed; file-offset navigation ' +
      (check.fileOffsetPattern ? 'passed' : 'requires a known unmapped-file pattern')
  )
}
