import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { EngineManager } from '../../src/main/engines/core/EngineManager.ts'
import { RizinEngine } from '../../src/main/engines/RizinEngine.ts'
import { SearchService } from '../../src/main/search/SearchService.ts'
import type { SearchQuery, SearchPage, SearchAnnotation } from '../../src/shared/search.ts'
const sample = new URL('../samples/generated/demo_arm64_O0', import.meta.url).pathname
const executable = process.env.BINARY_STUDIO_RIZIN || '/opt/homebrew/bin/rizin'
async function search(
  service: SearchService,
  session: string,
  query: SearchQuery,
  notes: SearchAnnotation[] = []
): Promise<SearchPage> {
  const job = await service.startSearch(session, query, notes)
  for (let i = 0; i < 1000; i++) {
    const page = await service.getSearchPage(session, job.id)
    if (page.state !== 'running') {
      assert.equal(page.state, 'completed', page.error)
      return page
    }
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
  throw new Error('Real search timed out')
}
test(
  'real Rizin global searches use engine data, streamed file bytes and deliberate cached C',
  { skip: !existsSync(sample) || !existsSync(executable) },
  async () => {
    process.env.BINARY_STUDIO_RIZIN = executable
    const manager = new EngineManager()
    manager.register(new RizinEngine())
    const service = new SearchService(manager)
    const opened = await manager.openBinary(sample, 'rizin'),
      session = opened.sessionId
    try {
      await manager.analyzeBinary(session, 'fast')
      const backend = manager.backend(session)
      const functions = await backend.getFunctions(session),
        fn = functions.find((x) => x.name.includes('sum_selected'))!
      assert.ok(fn)
      assert.ok(
        (await search(service, session, { kind: 'functions', text: fn.name })).results.some(
          (r) => r.address === fn.address
        )
      )
      assert.ok(
        (await search(service, session, { kind: 'strings', text: 'Binary Studio' })).count > 0
      )
      const symbol = (await backend.getSymbols(session)).find((x) =>
        x.name.includes('sum_selected')
      )!
      assert.ok((await search(service, session, { kind: 'symbols', text: symbol.name })).count > 0)
      for (const kind of ['imports', 'exports'] as const) {
        const rows = await (kind === 'imports'
          ? backend.getImports(session)
          : backend.getExports(session))
        const item = rows.find((x) => ('plt' in x ? !!x.plt : 'address' in x))
        if (item) assert.ok((await search(service, session, { kind, text: item.name })).count > 0)
      }
      const bytes = await search(service, session, { kind: 'bytes', text: 'cf fa ed fe' })
      assert.ok(bytes.count > 0)
      const instructions = await backend.getDisassembly(session, fn.address),
        instruction = instructions[0]
      assert.ok(
        (
          await search(service, session, {
            kind: 'mnemonic',
            text: instruction.mnemonic,
            start: fn.address,
            end: '0x' + (BigInt(fn.address) + BigInt(fn.size)).toString(16)
          })
        ).count > 0
      )
      const sequence = instructions
        .slice(0, 2)
        .map((i) => `${i.mnemonic} ${i.operands}`.trim())
        .join('; ')
      assert.ok(
        (await search(service, session, { kind: 'sequence', text: sequence })).results.some(
          (x) => x.address === fn.address
        )
      )
      assert.equal(
        (
          await search(service, session, { kind: 'comments', text: 'review note' }, [
            { address: fn.address, comment: 'review note' }
          ])
        ).results[0].address,
        fn.address
      )
      assert.equal(
        (
          await search(service, session, { kind: 'bookmarks', text: 'target' }, [
            { address: fn.address, bookmark: 'target' }
          ])
        ).count,
        1
      )
      assert.equal(
        (await search(service, session, { kind: 'cached-c', text: 'sum_selected' })).count,
        0
      )
      const result = await backend.decompileFunction(session, fn.address)
      service.rememberDecompile(session, fn.address, result)
      assert.equal(
        (await search(service, session, { kind: 'cached-c', text: 'sum_selected' })).count,
        1
      )
    } finally {
      await service.closeAll()
      await manager.closeAll()
    }
  }
)
