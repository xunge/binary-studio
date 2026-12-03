import { randomUUID } from 'node:crypto'
import { mkdtemp, open, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { EngineManager } from '../engines/core/EngineManager.ts'
import type { DecompileResult, Instruction } from '../../shared/types/index.ts'
import type {
  SearchApi,
  SearchJob,
  SearchPage,
  SearchQuery,
  SearchResult,
  SearchAnnotation,
  CIndexJob,
  CIndexOptions
} from '../../shared/search.ts'
import { SearchWorker, type SearchMapping, type WorkerInput } from './SearchWorker.ts'
import { searchQuerySchema, searchAnnotationsSchema, cIndexOptionsSchema } from './validation.ts'
interface SearchEntry {
  request?: { query: SearchQuery; notes: SearchAnnotation[] }
  snapshotBytes: number
  job: SearchJob
  revision: string
  results: SearchResult[]
  worker?: SearchWorker
  started: number
}
interface IndexEntry {
  options?: CIndexOptions
  job: CIndexJob
  revision: string
  dir?: string
  path?: string
  cancelled: boolean
  started: number
  pending?: Promise<void>
}
interface CachedCode {
  revision: number
  rows: Map<string, string>
  bytes: number
}
export class SearchService implements SearchApi {
  private searches = new Map<string, SearchEntry>()
  private indexes = new Map<string, IndexEntry>()
  private startingIndexes = new Set<string>()
  private revisions = new Map<string, string>()
  private cache = new Map<string, CachedCode>()
  private listeners = new Set<(job: SearchJob | CIndexJob) => void>()
  private manager: EngineManager
  constructor(manager: EngineManager) {
    this.manager = manager
  }
  onProgress(listener: (job: SearchJob | CIndexJob) => void): () => void {
    this.listeners.add(listener)
    return (): void => {
      this.listeners.delete(listener)
    }
  }
  private publish(job: SearchJob | CIndexJob): void {
    for (const listener of this.listeners) {
      try {
        listener(structuredClone(job))
      } catch {
        /* Observers cannot break search lifecycle. */
      }
    }
  }
  private async revision(session: string): Promise<string> {
    const p = await this.manager.getProvenance(session)
    const sessionState = this.manager.getSession(session)
    if (sessionState.state === 'analyzing')
      throw new Error('Wait for analysis to complete before searching or indexing')
    const current = `${sessionState.analysisRevision}:${p.analysisConfigHash}:${p.backendType || ''}`
    const prior = this.revisions.get(session)
    this.revisions.set(session, current)
    if (prior && prior !== current) {
      this.cache.delete(session)
      for (const e of this.searches.values())
        if (e.job.sessionId === session && e.revision !== current) {
          e.request = undefined
          e.snapshotBytes = 0
        }
      for (const e of this.searches.values())
        if (e.job.sessionId === session && e.revision !== current && e.job.state === 'running') {
          e.job.state = 'cancelled'
          e.job.warnings.push('Analysis revision changed; restart search')
          await e.worker?.close()
          this.publish(e.job)
        }
      for (const e of this.indexes.values())
        if (e.job.sessionId === session && e.revision !== current) {
          e.options = undefined
          e.cancelled = true
          if (e.job.state === 'running') e.job.state = 'cancelling'
          this.publish(e.job)
          void (e.pending || Promise.resolve())
            .then(async (): Promise<void> => {
              if (e.dir) await rm(e.dir, { recursive: true, force: true })
              e.path = undefined
            })
            .catch(() => {})
        }
    }
    return current
  }
  private active(): number {
    return (
      [...this.searches.values()].filter((e) => e.job.state === 'running').length +
      [...this.indexes.values()].filter(
        (e) => e.job.state === 'running' || e.job.state === 'cancelling'
      ).length
    )
  }
  private prune(): void {
    for (const [id, e] of this.searches) {
      if (this.searches.size < 8) break
      if (e.job.state !== 'running') this.searches.delete(id)
    }
  }
  getTasks(session: string): (SearchJob | CIndexJob)[] {
    return [...this.searches.values(), ...this.indexes.values()]
      .filter((e) => e.job.sessionId === session)
      .map((e) => structuredClone(e.job))
  }
  rememberDecompile(session: string, address: string, result: Pick<DecompileResult, 'code'>): void {
    let revision: number
    try {
      revision = this.manager.getSession(session).analysisRevision
    } catch {
      return
    }
    if (!result.code || Buffer.byteLength(result.code) > 2 * 1024 * 1024) return
    let entry = this.cache.get(session)
    if (!entry || entry.revision !== revision) {
      entry = { revision, rows: new Map(), bytes: 0 }
      this.cache.set(session, entry)
    }
    const old = entry.rows.get(address)
    if (old) entry.bytes -= Buffer.byteLength(old)
    entry.rows.delete(address)
    entry.rows.set(address, result.code)
    entry.bytes += Buffer.byteLength(result.code)
    while (this.cache.size > 8) this.cache.delete(this.cache.keys().next().value!)
    while (
      [...this.cache.values()].reduce((n, e) => n + e.bytes, 0) + this.snapshotBytes() >
      16 * 1024 * 1024
    ) {
      const oldest = this.cache.values().next().value!
      const first = oldest.rows.entries().next().value
      if (!first) {
        this.cache.delete(this.cache.keys().next().value!)
        continue
      }
      oldest.rows.delete(first[0])
      oldest.bytes -= Buffer.byteLength(first[1])
    }
    while (entry.rows.size > 128 || entry.bytes > 16 * 1024 * 1024) {
      const first = entry.rows.entries().next().value
      if (!first) break
      entry.rows.delete(first[0])
      entry.bytes -= Buffer.byteLength(first[1])
    }
  }
  private snapshotBytes(): number {
    return [...this.searches.values()].reduce((n, e) => n + e.snapshotBytes, 0)
  }
  async retryTask(session: string, id: string): Promise<SearchJob | CIndexJob> {
    const revision = await this.revision(session),
      search = this.searches.get(id),
      index = this.indexes.get(id),
      entry = search || index
    if (!entry || entry.job.sessionId !== session)
      throw new Error('Task does not belong to session')
    if (entry.revision !== revision) throw new Error('Analysis revision changed; restart task')
    if (entry.job.state !== 'failed' && entry.job.state !== 'cancelled')
      throw new Error('Only failed or cancelled tasks can be retried')
    if (search?.request)
      return this.startSearch(session, search.request.query, search.request.notes)
    if (index?.options) return this.startCIndex(session, index.options)
    throw new Error('Task retry snapshot is no longer available')
  }
  async startSearch(
    session: string,
    value: SearchQuery,
    notes: SearchAnnotation[] = []
  ): Promise<SearchJob> {
    const query = searchQuerySchema.parse(value),
      annotations = searchAnnotationsSchema.parse(notes),
      revision = await this.revision(session)
    if (this.active() >= 2) throw new Error('Search/index concurrency budget reached (2)')
    this.prune()
    if (this.searches.size >= 8) throw new Error('Search result budget reached')
    const retainedNotes = query.kind === 'comments' || query.kind === 'bookmarks' ? annotations : []
    const snapshotBytes = Buffer.byteLength(JSON.stringify({ query, notes: retainedNotes }))
    if (this.snapshotBytes() + snapshotBytes > 4 * 1024 * 1024)
      throw new Error('Search retry snapshot budget reached (4 MiB)')
    while (
      [...this.cache.values()].reduce((n, e) => n + e.bytes, 0) +
        this.snapshotBytes() +
        snapshotBytes >
      16 * 1024 * 1024
    ) {
      const first = this.cache.keys().next().value
      if (!first) break
      this.cache.delete(first)
    }
    const entry: SearchEntry = {
      request: structuredClone({ query, notes: retainedNotes }),
      snapshotBytes,
      job: {
        id: randomUUID(),
        sessionId: session,
        taskType: 'search',
        state: 'running',
        count: 0,
        truncated: false,
        warnings: [],
        elapsedMs: 0
      },
      revision,
      results: [],
      started: performance.now()
    }
    this.searches.set(entry.job.id, entry)
    this.publish(entry.job)
    void this.execute(entry, query, annotations)
    return structuredClone(entry.job)
  }
  private async execute(
    entry: SearchEntry,
    q: SearchQuery,
    notes: SearchAnnotation[]
  ): Promise<void> {
    const session = entry.job.sessionId
    const check = async (): Promise<boolean> => {
      if (entry.job.state !== 'running') return false
      if ((await this.revision(session)) !== entry.revision)
        throw new Error('Analysis revision changed; restart search')
      return entry.job.state === 'running'
    }
    const run = async (input: WorkerInput): Promise<void> => {
      if (!(await check())) return
      const remaining = (q.maxResults || 1000) - entry.results.length
      if (remaining <= 0) {
        entry.job.truncated = true
        return
      }
      const worker = new SearchWorker(q.kind === 'bytes' ? 30000 : 5000)
      entry.worker = worker
      try {
        const output = await worker.run({ ...q, maxResults: remaining }, input)
        if (!(await check())) return
        entry.results.push(...output.results)
        entry.job.truncated ||= output.truncated
        entry.job.count = entry.results.length
        entry.job.elapsedMs = performance.now() - entry.started
        this.publish(entry.job)
      } finally {
        await worker.close()
        entry.worker = undefined
      }
    }
    const row = (address: string | null, text: string, context = ''): SearchResult => ({
      category: q.kind,
      address,
      text,
      context,
      navigation: address === null ? 'none' : 'virtual'
    })
    try {
      const backend = this.manager.backend(session)
      let mappings: SearchMapping[] = []
      if (q.kind === 'bytes' || q.section || q.segment) {
        const source = q.section
          ? await backend.getSections(session)
          : await backend.getSegments(session)
        mappings = source
          .filter((s) => (q.section ? s.name === q.section : !q.segment || s.name === q.segment))
          .map((s) => ({
            address: s.address,
            offset: s.offset,
            size:
              q.kind === 'bytes'
                ? 'fileSize' in s
                  ? String(s.fileSize)
                  : s.size
                : 'virtualSize' in s
                  ? String(s.virtualSize)
                  : s.vsize || s.size,
            name: s.name
          }))
        if (q.section && q.segment) {
          const segments = (await backend.getSegments(session)).filter((s) => s.name === q.segment)
          mappings = mappings.flatMap((m) =>
            segments.flatMap((segment) => {
              const start =
                BigInt(m.address) > BigInt(segment.address)
                  ? BigInt(m.address)
                  : BigInt(segment.address)
              const segmentSize = q.kind === 'bytes' ? segment.fileSize : segment.virtualSize
              const endA = BigInt(m.address) + BigInt(m.size),
                endB = BigInt(segment.address) + BigInt(segmentSize),
                end = endA < endB ? endA : endB
              return end > start
                ? [
                    {
                      ...m,
                      address: '0x' + start.toString(16),
                      offset: '0x' + (BigInt(m.offset) + start - BigInt(m.address)).toString(16),
                      size: String(end - start)
                    }
                  ]
                : []
            })
          )
        }
        if ((q.section || q.segment) && !mappings.length)
          throw new Error('Section/segment not found')
      }
      if (q.kind === 'bytes') await run({ path: this.manager.getIdentity(session).path, mappings })
      else if (['mnemonic', 'sequence', 'immediate'].includes(q.kind)) {
        entry.job.warnings.push(
          'Assembly scope: real instructions of discovered functions; no speculative decoding of data.'
        )
        const functions = await backend.getFunctions(session)
        const seen = new Set<string>()
        for (const fn of functions) {
          if (!(await check()) || entry.job.truncated) break
          if (performance.now() - entry.started > 120000) {
            entry.job.warnings.push(
              'Assembly search stopped at the 120-second budget; results are partial. Narrow the address range.'
            )
            entry.job.truncated = true
            break
          }
          if (q.start && BigInt(fn.address) + BigInt(fn.size || '0') < BigInt(q.start)) continue
          if (q.end && BigInt(fn.address) >= BigInt(q.end)) continue
          const instructions = await backend.getDisassembly(session, fn.address)
          const rows: SearchResult[] = []
          const length =
            q.kind === 'sequence' ? Math.min(64, q.text.split(/[;\n]+/).filter(Boolean).length) : 1
          for (let i = 0; i < instructions.length; i++) {
            const ins = instructions[i]
            if (seen.has(ins.address)) continue
            seen.add(ins.address)
            let text = ins.mnemonic
            if (q.kind === 'sequence')
              text = instructions
                .slice(i, i + length)
                .map((x) => `${x.mnemonic} ${x.operands}`.trim())
                .join('; ')
            if (q.kind === 'immediate') text = immediates(ins).join(' ')
            rows.push(row(ins.address, text, `${fn.name}: ${ins.mnemonic} ${ins.operands}`))
          }
          await run({ rows, mappings })
        }
      } else {
        let rows: SearchResult[] = []
        let indexPath: string | undefined
        switch (q.kind) {
          case 'functions':
            rows = (await backend.getFunctions(session)).map((x) =>
              row(x.address, x.name, x.signature || '')
            )
            break
          case 'strings':
            rows = (await backend.getStrings(session)).map((x) =>
              row(x.address, x.string, x.type || '')
            )
            break
          case 'symbols':
            rows = (await backend.getSymbols(session)).map((x) =>
              row(x.address, x.name, x.type || '')
            )
            break
          case 'imports':
            rows = (await backend.getImports(session)).map((x) =>
              row(
                x.plt || null,
                x.name,
                [x.library, !x.plt ? 'No engine-provided address; navigation unavailable' : '']
                  .filter(Boolean)
                  .join(' · ')
              )
            )
            break
          case 'exports':
            rows = (await backend.getExports(session)).map((x) =>
              row(x.address, x.name, x.type || '')
            )
            break
          case 'comments':
            rows = notes
              .filter((x) => !!x.comment)
              .map((x) => row(x.address, x.comment!, 'User comment'))
            break
          case 'bookmarks':
            rows = notes
              .filter((x) => !!x.bookmark)
              .map((x) => row(x.address, x.bookmark!, 'User bookmark'))
            break
          case 'cached-c': {
            if (q.cScope === 'indexed') {
              const index = [...this.indexes.values()].find(
                (e) =>
                  e.job.sessionId === session &&
                  e.revision === entry.revision &&
                  e.path &&
                  e.job.state !== 'running' &&
                  e.job.state !== 'cancelling'
              )
              if (!index)
                throw new Error('No completed explicit C index for this analysis revision')
              indexPath = index.path
              entry.job.warnings.push(
                `Explicit C index coverage: ${index.job.completedFunctions}/${index.job.totalFunctions} functions${index.job.partial ? ' (partial)' : ''}.`
              )
            } else {
              const cached = this.cache.get(session),
                revision = this.manager.getSession(session).analysisRevision
              if (cached?.revision === revision)
                rows = [...cached.rows].map(([address, code]) =>
                  row(address, code, 'Observed decompiler cache')
                )
              entry.job.warnings.push(
                `Scope: ${rows.length} observed cached functions; no automatic decompilation.`
              )
            }
            break
          }
        }
        // Bound each worker transfer without truncating the underlying result set.
        let batch: SearchResult[] = [],
          bytes = 0
        for (const r of rows) {
          const size = Buffer.byteLength(r.text)
          if (bytes + size > 4 * 1024 * 1024 && batch.length) {
            await run({ rows: batch, mappings })
            batch = []
            bytes = 0
            if (entry.job.truncated || !(await check())) break
          }
          batch.push(r)
          bytes += size
        }
        if (!entry.job.truncated) await run({ rows: batch, indexPath, mappings })
      }
      if (await check()) entry.job.state = 'completed'
    } catch (cause) {
      if (entry.job.state === 'running') {
        entry.job.state = 'failed'
        entry.job.error = String(cause instanceof Error ? cause.message : cause)
      }
    } finally {
      entry.job.elapsedMs = performance.now() - entry.started
      this.publish(entry.job)
    }
  }
  private async searchEntry(session: string, id: string): Promise<SearchEntry> {
    const e = this.searches.get(id)
    if (!e || e.job.sessionId !== session) throw new Error('Search does not belong to session')
    if ((await this.revision(session)) !== e.revision) {
      await this.cancelSearch(session, id)
      throw new Error('Analysis revision changed; restart search')
    }
    return e
  }
  async getSearchPage(session: string, id: string, offset = 0, limit = 100): Promise<SearchPage> {
    if (
      !Number.isInteger(offset) ||
      offset < 0 ||
      !Number.isInteger(limit) ||
      limit < 1 ||
      limit > 100
    )
      throw new Error('Invalid search page')
    const e = await this.searchEntry(session, id),
      end = Math.min(offset + limit, e.results.length)
    return {
      ...structuredClone(e.job),
      results: e.results.slice(offset, end),
      nextOffset: end < e.results.length ? end : undefined
    }
  }
  async cancelSearch(session: string, id: string): Promise<void> {
    const e = this.searches.get(id)
    if (!e || e.job.sessionId !== session) throw new Error('Search does not belong to session')
    if (e.job.state === 'running') {
      e.job.state = 'cancelled'
      await e.worker?.close()
      e.job.elapsedMs = performance.now() - e.started
      this.publish(e.job)
    }
  }
  async startCIndex(session: string, value: CIndexOptions = {}): Promise<CIndexJob> {
    if (this.startingIndexes.has(session)) throw new Error('C index is already starting')
    this.startingIndexes.add(session)
    try {
      const options = cIndexOptionsSchema.parse(value),
        revision = await this.revision(session)
      if (this.active() >= 2) throw new Error('Search/index concurrency budget reached (2)')
      if (
        this.indexes.size >= 8 &&
        ![...this.indexes.values()].some((e) => e.job.sessionId === session)
      )
        throw new Error('C index session budget reached (8)')
      const previous = [...this.indexes.values()].find((e) => e.job.sessionId === session)
      if (previous) {
        if (previous.job.state === 'running' || previous.job.state === 'cancelling')
          throw new Error('C index already running')
        if (previous.dir) await rm(previous.dir, { recursive: true, force: true })
        this.indexes.delete(previous.job.id)
      }
      if (this.active() >= 2) throw new Error('Search/index concurrency budget reached (2)')
      const entry: IndexEntry = {
        options: structuredClone(options),
        job: {
          id: randomUUID(),
          sessionId: session,
          taskType: 'indexing',
          state: 'running',
          completedFunctions: 0,
          totalFunctions: 0,
          failedFunctions: 0,
          bytes: 0,
          partial: true,
          warnings: [],
          elapsedMs: 0
        },
        revision,
        cancelled: false,
        started: performance.now()
      }
      this.indexes.set(entry.job.id, entry)
      this.publish(entry.job)
      entry.pending = this.index(entry, options)
      return structuredClone(entry.job)
    } finally {
      this.startingIndexes.delete(session)
    }
  }
  private async index(entry: IndexEntry, options: CIndexOptions): Promise<void> {
    const session = entry.job.sessionId
    try {
      const backend = this.manager.backend(session)
      const functions = await backend.getFunctions(session)
      entry.job.totalFunctions = functions.length
      entry.dir = await mkdtemp(join(tmpdir(), 'binary-studio-c-index-'))
      entry.path = join(entry.dir, 'code.jsonl')
      const file = await open(entry.path, 'wx', 0o600)
      try {
        for (const fn of functions.slice(0, options.maxFunctions || 20000)) {
          if (entry.cancelled) break
          if ((await this.revision(session)) !== entry.revision)
            throw new Error('Analysis revision changed during indexing')
          let writing = false
          try {
            const result = await backend.decompileFunction(session, fn.address)
            if (entry.cancelled) break
            if (!result.code.trim()) throw new Error('Engine returned no decompiled source')
            if ((await this.revision(session)) !== entry.revision)
              throw new Error('Analysis revision changed during indexing')
            const record =
                JSON.stringify({
                  category: 'cached-c',
                  address: fn.address,
                  navigation: 'virtual',
                  text: result.code,
                  context: `Explicit C index: ${fn.name}`
                }) + '\n',
              bytes = Buffer.byteLength(record)
            if (bytes > 2 * 1024 * 1024) {
              entry.job.failedFunctions++
              entry.job.warnings.push(`Function ${fn.address} exceeds the 2 MiB record budget`)
              continue
            }
            if (
              [...this.indexes.values()].reduce((n, e) => n + e.job.bytes, 0) + bytes >
              256 * 1024 * 1024
            ) {
              entry.job.warnings.push('Global 256 MiB index disk budget reached')
              break
            }
            entry.job.bytes += bytes
            writing = true
            await file.writeFile(record)
            writing = false
            entry.job.completedFunctions++
            this.rememberDecompile(session, fn.address, result)
          } catch (cause) {
            if (writing) throw cause
            entry.job.failedFunctions++
            entry.job.warnings.push(
              `${fn.address}: ${String(cause instanceof Error ? cause.message : cause).slice(0, 256)}`
            )
            if (entry.job.warnings.length > 100)
              entry.job.warnings.splice(0, entry.job.warnings.length - 100)
          }
          entry.job.elapsedMs = performance.now() - entry.started
          this.publish(entry.job)
        }
      } finally {
        await file.close()
      }
      entry.job.partial = entry.job.completedFunctions !== entry.job.totalFunctions
      entry.job.state = entry.cancelled ? 'cancelled' : 'completed'
      if (entry.job.partial)
        entry.job.warnings.push(
          `Partial index: ${entry.job.completedFunctions}/${entry.job.totalFunctions} functions`
        )
    } catch (cause) {
      entry.job.state = entry.cancelled ? 'cancelled' : 'failed'
      entry.job.error = String(cause instanceof Error ? cause.message : cause)
    } finally {
      entry.job.elapsedMs = performance.now() - entry.started
      this.publish(entry.job)
    }
  }
  async getCIndex(session: string, id: string): Promise<CIndexJob> {
    const e = this.indexes.get(id)
    if (!e || e.job.sessionId !== session) throw new Error('Index does not belong to session')
    if ((await this.revision(session)) !== e.revision)
      throw new Error('Analysis revision changed; rebuild C index')
    return structuredClone(e.job)
  }
  async cancelCIndex(session: string, id: string): Promise<void> {
    const e = this.indexes.get(id)
    if (!e || e.job.sessionId !== session) throw new Error('Index does not belong to session')
    if (e.job.state === 'running') {
      e.cancelled = true
      e.job.state = 'cancelling'
      e.job.warnings.push(
        'Cancellation requested; waiting for the current native decompile query to finish.'
      )
      this.publish(e.job)
    }
  }
  async closeSession(session: string): Promise<void> {
    for (const [id, e] of this.searches)
      if (e.job.sessionId === session) {
        await this.cancelSearch(session, id)
        this.searches.delete(id)
      }
    for (const [id, e] of this.indexes)
      if (e.job.sessionId === session) {
        await this.cancelCIndex(session, id)
        await e.pending
        if (e.dir) await rm(e.dir, { recursive: true, force: true })
        this.indexes.delete(id)
      }
    this.cache.delete(session)
    this.revisions.delete(session)
  }
  async closeAll(): Promise<void> {
    const sessions = new Set(
      [...this.searches.values(), ...this.indexes.values()].map((e) => e.job.sessionId)
    )
    for (const session of sessions) await this.closeSession(session)
    this.cache.clear()
    this.revisions.clear()
  }
}
function immediates(ins: Instruction): string[] {
  // Recognize numeric operand tokens without treating register digits (x10/r12) as immediates.
  return [...ins.operands.matchAll(/(?:^|[\s,#[+(])(-?(?:0x[\da-f]+|\d+))(?=$|[\s,\])+])/gi)].map(
    (match) => {
      try {
        const token = match[1],
          n = token.startsWith('-') ? -BigInt(token.slice(1)) : BigInt(token)
        return `${match[1]} ${n} ${n < 0n ? '-' : ''}0x${(n < 0n ? -n : n).toString(16)}`
      } catch {
        return match[1]
      }
    }
  )
}
