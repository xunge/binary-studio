/* eslint-disable @typescript-eslint/explicit-function-return-type -- Native ESM worker uses JavaScript. */
// This trusted worker is the only SQL boundary. Project files supply data, never SQL.
import { parentPort } from 'node:worker_threads'
import { DatabaseSync, backup } from 'node:sqlite'
import { existsSync, statSync, openSync, closeSync, unlinkSync, linkSync } from 'node:fs'
import { isAbsolute, resolve } from 'node:path'
import { randomUUID } from 'node:crypto'

const VERSION = 1
const MAX_VERSION = 2
const APPLICATION_ID = 0x42535455
const MAX_PAYLOAD = 64 * 1024 * 1024
let db,
  readOnly = false,
  generation = 0,
  filePath,
  fts5 = false
function json(value) {
  let count = 0
  function visit(v, depth) {
    if (++count > 1500000 || depth > 48)
      throw new Error('Project JSON depth or item limit exceeded')
    if (v === null || typeof v === 'boolean') return
    if (typeof v === 'number') {
      if (!Number.isFinite(v) || (!Number.isSafeInteger(v) && Number.isInteger(v)))
        throw new Error('Invalid finite or unsafe JSON number')
      return
    }
    if (typeof v === 'string') {
      if (v.length > 8 * 1024 * 1024) throw new Error('Project string limit exceeded')
      return
    }
    if (Array.isArray(v)) {
      for (const item of v) visit(item, depth + 1)
      return
    }
    if (typeof v !== 'object' || Object.getPrototypeOf(v) !== Object.prototype)
      throw new Error('Invalid JSON value')
    for (const [key, item] of Object.entries(v)) {
      if (['__proto__', 'constructor', 'prototype'].includes(key))
        throw new Error('Unsafe JSON key')
      visit(item, depth + 1)
    }
  }
  visit(value, 0)
  const text = JSON.stringify(value)
  if (Buffer.byteLength(text) > MAX_PAYLOAD) throw new Error('Project payload limit exceeded')
  return text
}
const schema = `
CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
CREATE TABLE project_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE saved_document(singleton INTEGER PRIMARY KEY CHECK(singleton=1), payload TEXT NOT NULL CHECK(length(payload)<=67108864));
CREATE TABLE recovery_document(singleton INTEGER PRIMARY KEY CHECK(singleton=1), payload TEXT NOT NULL CHECK(length(payload)<=67108864), created_at TEXT NOT NULL);
CREATE TABLE binaries(id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, payload TEXT NOT NULL);
CREATE INDEX binaries_sha256 ON binaries(sha256);
CREATE TABLE analysis_runs(id TEXT PRIMARY KEY, binary_id TEXT NOT NULL REFERENCES binaries(id) ON DELETE CASCADE, payload TEXT NOT NULL);
CREATE TABLE functions(id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE, address TEXT NOT NULL, name TEXT NOT NULL, identity TEXT NOT NULL, payload TEXT NOT NULL, UNIQUE(run_id,identity));
CREATE TABLE function_ranges(id TEXT PRIMARY KEY, function_id TEXT NOT NULL REFERENCES functions(id) ON DELETE CASCADE, payload TEXT NOT NULL);
CREATE TABLE annotations(id TEXT PRIMARY KEY, binary_id TEXT NOT NULL REFERENCES binaries(id), kind TEXT NOT NULL, address TEXT, content TEXT NOT NULL, payload TEXT NOT NULL);
CREATE INDEX annotations_binary_address ON annotations(binary_id,address);
CREATE TABLE bookmarks(id TEXT PRIMARY KEY REFERENCES annotations(id) ON DELETE CASCADE, group_name TEXT);
CREATE TABLE analysis_cache(id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE, method TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL);
CREATE INDEX cache_run_method ON analysis_cache(run_id,method);
CREATE TABLE ir_cache(id TEXT PRIMARY KEY REFERENCES analysis_cache(id) ON DELETE CASCADE, payload TEXT NOT NULL);
CREATE TABLE comparison_runs(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
CREATE TABLE function_matches(id TEXT PRIMARY KEY, comparison_id TEXT NOT NULL REFERENCES comparison_runs(id) ON DELETE CASCADE, payload TEXT NOT NULL);
CREATE TABLE workspace_state(key TEXT PRIMARY KEY, payload TEXT NOT NULL);
CREATE TABLE navigation_history(id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
CREATE TABLE edit_history(id INTEGER PRIMARY KEY, operation TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE search_index(kind TEXT NOT NULL,id TEXT NOT NULL,text TEXT NOT NULL,PRIMARY KEY(kind,id));
`
function transaction(action) {
  db.exec('BEGIN IMMEDIATE')
  try {
    const value = action()
    db.exec('COMMIT')
    return value
  } catch (error) {
    // SQLITE_FULL/IOERR can make SQLite roll back automatically. Preserve the original error.
    if (db.isTransaction) {
      try {
        db.exec('ROLLBACK')
      } catch {
        /* original failure is more useful */
      }
    }
    throw error
  }
}
function writable() {
  if (readOnly) throw new Error('Project is read-only')
}
function optimistic() {
  const current = Number(
    db.prepare("SELECT value FROM project_meta WHERE key='generation'").get()?.value ?? 0
  )
  if (current !== generation)
    throw new Error('Project changed in another window; reopen before saving')
}
function open(input) {
  if (db) throw new Error('Database already open')
  filePath = input.path
  readOnly = input.readOnly === true
  if (!isAbsolute(filePath) || filePath.includes('\0')) throw new Error('Invalid project path')
  const exists = existsSync(filePath)
  if (!exists && (!input.create || readOnly)) throw new Error('Project file does not exist')
  if (exists && statSync(filePath).size > 1024 * 1024 * 1024)
    throw new Error('Project exceeds 1 GiB open limit')
  db = new DatabaseSync(filePath, {
    readOnly,
    enableForeignKeyConstraints: true,
    enableDoubleQuotedStringLiterals: false,
    allowExtension: false
  })
  db.exec('PRAGMA busy_timeout=1500; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON')
  const version = db.prepare('PRAGMA user_version').get().user_version
  if (version > MAX_VERSION) throw new Error('Newer project schema is not supported')
  const application = db.prepare('PRAGMA application_id').get().application_id
  if (exists && (version === 0 || application !== APPLICATION_ID))
    throw new Error('Unrecognized Binary Studio project schema')
  if (!exists) {
    transaction(() => {
      db.exec(schema)
      db.exec(`PRAGMA application_id=${APPLICATION_ID}; PRAGMA user_version=${VERSION}`)
      db.prepare('INSERT INTO schema_migrations VALUES(?,?)').run(VERSION, new Date().toISOString())
      db.prepare('INSERT INTO project_meta VALUES(?,?)').run('generation', '0')
      try {
        db.exec('CREATE VIRTUAL TABLE search_fts USING fts5(kind UNINDEXED,id UNINDEXED,text)')
      } catch (error) {
        if (!String(error).includes('no such module: fts5')) throw error
      }
    })
  }
  if (db.prepare('PRAGMA quick_check(1)').get().quick_check !== 'ok')
    throw new Error('Project integrity check failed')
  if (db.prepare('PRAGMA foreign_key_check').get())
    throw new Error('Project foreign key integrity check failed')
  for (const table of [
    'project_meta',
    'saved_document',
    'recovery_document',
    'binaries',
    'analysis_runs',
    'functions',
    'annotations',
    'analysis_cache',
    'workspace_state'
  ])
    db.prepare(`SELECT * FROM ${table} LIMIT 0`).all()
  fts5 = !!db
    .prepare("SELECT name FROM sqlite_master WHERE name='search_fts' AND type='table'")
    .get()
  if (!readOnly) db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL')
  generation = Number(
    db.prepare("SELECT value FROM project_meta WHERE key='generation'").get()?.value ?? 0
  )
  indexRevision = indexMetadata()?.revision ?? indexMetadata()?.updatedAt ?? null
}
function index(kind, id, text) {
  if (!text) return
  text = String(text).slice(0, 1024 * 1024)
  db.prepare('INSERT INTO search_index VALUES(?,?,?)').run(kind, id, text)
  if (fts5) db.prepare('INSERT INTO search_fts VALUES(?,?,?)').run(kind, id, text)
}
function normalize(doc) {
  // Relational rows are rebuilt atomically from the validated saved document.
  for (const table of [
    'function_matches',
    'comparison_runs',
    'bookmarks',
    'annotations',
    'ir_cache',
    'analysis_cache',
    'function_ranges',
    'functions',
    'analysis_runs',
    'binaries',
    'workspace_state',
    'navigation_history',
    'search_index'
  ])
    db.exec(`DELETE FROM ${table}`)
  if (fts5) db.exec('DELETE FROM search_fts')
  for (const binary of doc.binaries ?? [])
    db.prepare('INSERT INTO binaries VALUES(?,?,?)').run(binary.id, binary.sha256, json(binary))
  for (const run of doc.runs ?? []) {
    const { functions, cache, ...metadata } = run
    db.prepare('INSERT INTO analysis_runs VALUES(?,?,?)').run(run.id, run.binaryId, json(metadata))
    for (const fn of functions ?? []) {
      const address = typeof fn.address === 'string' ? fn.address : String(fn.address)
      if (typeof fn.address === 'number' && !Number.isSafeInteger(fn.address))
        throw new Error('Unsafe function address')
      const identity = json([
        address,
        fn.addressSpace ?? run.provenance?.addressSpace ?? 'default',
        fn.instructionMode ?? '',
        run.provenance?.architectureSlice ?? '',
        fn.analysisSource ?? ''
      ])
      const id = `${run.id}:${identity}`
      db.prepare('INSERT INTO functions VALUES(?,?,?,?,?,?)').run(
        id,
        run.id,
        address,
        fn.name ?? '',
        identity,
        json(fn)
      )
      index('functions', id, `${fn.name ?? ''} ${address}`)
      for (const [n, range] of (fn.ranges ?? []).entries())
        db.prepare('INSERT INTO function_ranges VALUES(?,?,?)').run(`${id}:${n}`, id, json(range))
    }
    for (const entry of cache ?? []) {
      db.prepare('INSERT INTO analysis_cache VALUES(?,?,?,?,?)').run(
        entry.id,
        run.id,
        entry.method,
        entry.status,
        json(entry)
      )
      if (/ir/i.test(entry.method))
        db.prepare('INSERT INTO ir_cache VALUES(?,?)').run(entry.id, json(entry))
      if (/decomp|string|symbol|import|export/i.test(entry.method) && entry.value !== undefined)
        index(
          /decomp/i.test(entry.method)
            ? 'pseudocode'
            : /string/i.test(entry.method)
              ? 'strings'
              : /import/i.test(entry.method)
                ? 'imports'
                : /export/i.test(entry.method)
                  ? 'exports'
                  : 'symbols',
          entry.id,
          json(entry.value)
        )
    }
  }
  for (const annotation of doc.annotations ?? []) {
    db.prepare('INSERT INTO annotations VALUES(?,?,?,?,?,?)').run(
      annotation.id,
      annotation.binaryId,
      annotation.kind,
      annotation.address ?? null,
      annotation.content,
      json(annotation)
    )
    if (annotation.kind === 'bookmark')
      db.prepare('INSERT INTO bookmarks VALUES(?,?)').run(annotation.id, annotation.group ?? null)
    index(
      annotation.kind === 'bookmark' ? 'bookmarks' : 'comments',
      annotation.id,
      annotation.content
    )
  }
  for (const [n, comparison] of (doc.comparisons ?? []).entries()) {
    const id = typeof comparison?.id === 'string' ? comparison.id : `${doc.id}:comparison:${n}`
    db.prepare('INSERT INTO comparison_runs VALUES(?,?)').run(id, json(comparison))
    for (const [m, match] of (comparison?.matches ?? []).entries())
      db.prepare('INSERT INTO function_matches VALUES(?,?,?)').run(`${id}:${m}`, id, json(match))
  }
  for (const [key, value] of Object.entries(doc.workspace ?? {}))
    db.prepare('INSERT INTO workspace_state VALUES(?,?)').run(key, json(value))
  const navigation = doc.workspace?.navigationHistory
  if (Array.isArray(navigation))
    for (const [n, value] of navigation.entries())
      db.prepare('INSERT INTO navigation_history VALUES(?,?)').run(n, json(value))
}
function saved(table) {
  const size = db
    .prepare(`SELECT length(CAST(payload AS BLOB)) size FROM ${table} WHERE singleton=1`)
    .get()
  if (size?.size > MAX_PAYLOAD) throw new Error('Project stored payload exceeds limit')
  const row = db.prepare(`SELECT payload FROM ${table} WHERE singleton=1`).get()
  if (!row) return null
  if (Buffer.byteLength(row.payload) > MAX_PAYLOAD)
    throw new Error('Project stored payload exceeds limit')
  const value = JSON.parse(row.payload)
  json(value)
  return value
}
const INDEX_CATEGORIES = [
  'functions',
  'strings',
  'symbols',
  'comments',
  'bookmarks',
  'pseudocode',
  'imports',
  'exports'
]
const INDEX_VERSION = 1
let indexJob
let queuedIndex = false
let queuedCancel = false
let indexRevision = null
function indexMetadata() {
  try {
    return JSON.parse(
      db.prepare("SELECT value FROM index_metadata WHERE key='status'").get()?.value ?? 'null'
    )
  } catch {
    return null
  }
}
function indexHealthy() {
  try {
    const columns = db
      .prepare('PRAGMA table_info(search_index)')
      .all()
      .map((r) => r.name)
    if (columns.join(',') !== 'kind,id,text') return false
    db.prepare('SELECT kind,id,text FROM search_index LIMIT 1').all()
    return true
  } catch {
    return false
  }
}
function ftsHealthy() {
  try {
    const sql = db.prepare("SELECT sql FROM sqlite_master WHERE name='search_fts'").get()?.sql ?? ''
    if (!/USING fts5\s*\(/i.test(sql)) return false
    db.prepare(
      "SELECT kind,id,text FROM search_fts WHERE search_fts MATCH 'indexhealthprobe' LIMIT 1"
    ).all()
    return true
  } catch {
    return false
  }
}
function searchPattern(text) {
  return `%${text.replace(/[\\%_]/g, '\\$&')}%`
}
function searchTokens(text) {
  return (text.match(/[\p{L}\p{N}_]+/gu) ?? [])
    .map((token) => `"${token.replaceAll('"', '""')}"`)
    .join(' AND ')
}
function workspaceSearchVersion() {
  optimistic()
  const save = db.prepare("SELECT MAX(id) id FROM edit_history WHERE operation='save'").get()?.id
  const index = indexMetadata()
  return json([save ?? null, index?.revision ?? index?.updatedAt ?? null])
}
function searchWorkspace(input) {
  const { text, binaryIds, kinds = INDEX_CATEGORIES } = input ?? {}
  if (
    typeof text !== 'string' ||
    !text.trim() ||
    text.length > 512 ||
    !Array.isArray(binaryIds) ||
    binaryIds.length > 32 ||
    binaryIds.some((id) => typeof id !== 'string' || !/^[\da-f-]{36}$/i.test(id)) ||
    !Array.isArray(kinds) ||
    !kinds.length ||
    kinds.length > INDEX_CATEGORIES.length ||
    kinds.some((kind) => !INDEX_CATEGORIES.includes(kind))
  )
    throw new Error('Invalid saved project search')
  db.exec('BEGIN')
  try {
    const version = workspaceSearchVersion()
    if (!binaryIds.length) return { results: [], truncated: false, warnings: [], version }
    if (!indexHealthy())
      return {
        results: [],
        truncated: false,
        warnings: ['Saved project search index is unavailable'],
        version
      }
    const limit = 200
    const placeholders = (values) => values.map(() => '?').join(',')
    const rows = (table, predicate, value) =>
      db
        .prepare(
          `
      SELECT hit.kind, substr(hit.id,1,4097) id,
        substr(hit.text,1,8192) text, length(hit.text)>8192 previewTruncated,
        b.id binaryId, substr(COALESCE(json_extract(b.payload,'$.displayName'),
          json_extract(b.payload,'$.info.name'), b.id),1,512) binaryName,
        r.id runId, json_extract(r.payload,'$.provenance.engineId') engineId,
        substr(COALESCE(
          json_extract(a.payload,'$.addressSpace'),
          json_extract(f.payload,'$.addressSpace'),
          json_extract(r.payload,'$.provenance.addressSpace')
        ),1,257) addressSpace,
        substr(COALESCE(json_extract(a.payload,'$.instructionMode'),json_extract(f.payload,'$.instructionMode')),1,129) instructionMode,
        substr(COALESCE(json_extract(a.payload,'$.architectureSlice'),json_extract(r.payload,'$.provenance.architectureSlice')),1,257) architectureSlice,
        substr(COALESCE(f.address, a.address,
          CASE WHEN c.method='decompileFunction' THEN json_extract(c.payload,'$.args[0]') END
        ),1,19) address,
        substr(COALESCE(json_extract(a.payload,'$.fileOffset'),json_extract(f.payload,'$.fileOffset')),1,19) fileOffset,
        CASE WHEN a.id IS NOT NULL THEN 'complete'
             WHEN c.status='partial' THEN 'partial'
             ELSE json_extract(r.payload,'$.provenance.completeness') END completeness
      FROM ${table} AS hit
      LEFT JOIN functions f ON hit.kind='functions' AND f.id=hit.id
      LEFT JOIN annotations a ON hit.kind IN ('bookmarks','comments') AND a.id=hit.id
      LEFT JOIN analysis_cache c
        ON hit.kind IN ('imports','exports','symbols','strings','pseudocode') AND c.id=hit.id
      LEFT JOIN analysis_runs r
        ON r.id=COALESCE(f.run_id,c.run_id,json_extract(a.payload,'$.runId'))
        AND (a.id IS NULL OR r.binary_id=a.binary_id)
      JOIN binaries b ON b.id=COALESCE(a.binary_id,r.binary_id)
      WHERE hit.kind IN (${placeholders(kinds)})
        AND b.id IN (${placeholders(binaryIds)})
        AND (c.id IS NULL OR c.status IN ('saved','complete','partial'))
        AND ${predicate}
      ORDER BY b.id,hit.kind,hit.id LIMIT ${limit + 1}
    `
        )
        .all(...kinds, ...binaryIds, value)
    const literal = rows('search_index', "hit.text LIKE ? ESCAPE '\\'", searchPattern(text))
    const fts = ftsHealthy()
    const matched = new Map(literal.map((row) => [`${row.kind}:${row.id}`, row]))
    const tokens = searchTokens(text)
    if (fts && literal.length <= limit && tokens)
      for (const row of rows('search_fts', 'search_fts MATCH ?', tokens))
        matched.set(`${row.kind}:${row.id}`, row)
    const address = (value) =>
      typeof value === 'string' && /^0x[\da-f]{1,16}$/i.test(value) ? value : undefined
    const name = (value, max = 256) =>
      typeof value === 'string' && value.length <= max ? value : undefined
    const candidates = [...matched.values()]
    const oversizedIds = candidates.some((row) => row.id.length > 4096)
    const results = candidates
      .filter((row) => row.id.length <= 4096)
      .slice(0, limit)
      .map((row) => {
        const virtual = address(row.address)
        const fileOffset = address(row.fileOffset)
        return {
          id: row.id,
          kind: row.kind,
          binaryId: row.binaryId,
          binaryName: row.binaryName,
          runId: row.runId ?? undefined,
          engineId: ['rizin', 'radare2', 'ghidra', 'angr'].includes(row.engineId)
            ? row.engineId
            : undefined,
          addressSpace: name(row.addressSpace),
          instructionMode: name(row.instructionMode, 128),
          architectureSlice: name(row.architectureSlice),
          address: virtual,
          fileOffset,
          navigation: virtual ? 'virtual' : fileOffset ? 'offset' : 'none',
          text: row.text,
          source: 'saved-index',
          completeness: ['complete', 'partial'].includes(row.completeness)
            ? row.completeness
            : 'unknown',
          previewTruncated: !!row.previewTruncated
        }
      })
    const warnings = fts ? [] : ['FTS5 is unavailable. Results use literal text matching.']
    if (oversizedIds)
      warnings.push('The search omitted records whose identity exceeds the size limit.')
    return {
      results,
      truncated: matched.size > limit || oversizedIds,
      warnings,
      version
    }
  } finally {
    db.exec('ROLLBACK')
  }
}
function indexStatus() {
  const meta = indexMetadata()
  const healthy = indexHealthy()
  const hasFts = ftsHealthy()
  const categories = Object.fromEntries(
    INDEX_CATEGORIES.map((k) => [
      k,
      { count: 0, updatedAt: meta?.categories?.[k]?.updatedAt ?? null }
    ])
  )
  const reasons = []
  let count = 0
  if (healthy)
    for (const r of db.prepare('SELECT kind,COUNT(*) n FROM search_index GROUP BY kind').all()) {
      count += r.n
      if (categories[r.kind]) categories[r.kind].count = r.n
    }
  if (!healthy) reasons.push('Search index table is absent or malformed')
  const ftsExists = !!db.prepare("SELECT name FROM sqlite_master WHERE name='search_fts'").get()
  let ftsInvalid = ftsExists && !hasFts
  if (hasFts && healthy) {
    try {
      ftsInvalid = db.prepare('SELECT COUNT(*) n FROM search_fts').get().n !== count
    } catch {
      ftsInvalid = true
    }
  }
  if (ftsInvalid) reasons.push('FTS index is malformed or inconsistent; recovery required')
  if (!hasFts) reasons.push('FTS5 index unavailable; literal LIKE search remains available')
  if (!meta) reasons.push('Index metadata missing; rebuild required')
  if (meta?.version !== INDEX_VERSION) reasons.push('Index version mismatch')
  const savedGeneration = Number(
    db.prepare("SELECT value FROM project_meta WHERE key='generation'").get()?.value ?? 0
  )
  if (meta?.generation !== savedGeneration) reasons.push('Saved project changed since indexing')
  if (INDEX_CATEGORIES.some((k) => !meta?.categories?.[k]?.valid))
    reasons.push('One or more categories require rebuild')
  let bytes = null
  try {
    bytes = db
      .prepare(
        "SELECT COALESCE(SUM(pgsize),0) n FROM dbstat WHERE name='search_index' OR name='sqlite_autoindex_search_index_1' OR name LIKE 'search_fts%' OR name='index_metadata' OR name='sqlite_autoindex_index_metadata_1'"
      )
      .get().n
  } catch {
    /* dbstat is optional */
  }
  return {
    version: meta?.version ?? 0,
    updatedAt: meta?.updatedAt ?? null,
    state:
      !healthy || ftsInvalid
        ? 'invalid'
        : !meta
          ? 'missing'
          : meta.version !== INDEX_VERSION ||
              meta.generation !== savedGeneration ||
              INDEX_CATEGORIES.some((k) => !meta.categories?.[k]?.valid)
            ? 'stale'
            : 'ready',
    reasons,
    fts5: hasFts,
    count,
    bytes,
    bytesMethod: bytes === null ? 'unavailable' : 'dbstat',
    categories
  }
}
function* indexRows(doc) {
  for (const run of doc?.runs ?? []) {
    for (const fn of run.functions ?? []) {
      const address = String(fn.address)
      const identity = json([
        address,
        fn.addressSpace ?? run.provenance?.addressSpace ?? 'default',
        fn.instructionMode ?? '',
        run.provenance?.architectureSlice ?? '',
        fn.analysisSource ?? ''
      ])
      yield ['functions', `${run.id}:${identity}`, `${fn.name ?? ''} ${address}`]
    }
    for (const entry of run.cache ?? []) {
      if (entry.value === undefined || !['saved', 'complete', 'partial'].includes(entry.status))
        continue
      const method = entry.method.toLowerCase()
      const kind = /decomp|pseudo/.test(method)
        ? 'pseudocode'
        : /string/.test(method)
          ? 'strings'
          : /import/.test(method)
            ? 'imports'
            : /export/.test(method)
              ? 'exports'
              : /symbol/.test(method)
                ? 'symbols'
                : null
      if (kind) yield [kind, entry.id, json(entry.value).slice(0, 1024 * 1024)]
    }
  }
  for (const a of doc?.annotations ?? [])
    yield [
      a.kind === 'bookmark' ? 'bookmarks' : 'comments',
      a.id,
      String(a.content).slice(0, 1024 * 1024)
    ]
}
const yieldIndex = () => new Promise((resolve) => setImmediate(resolve))
async function rebuildIndex(input, id) {
  writable()
  if (!input || !['full', 'incremental', 'category', 'cleanup', 'recover'].includes(input.mode))
    throw new Error('Invalid index mode')
  const selected = input.categories ?? INDEX_CATEGORIES
  if (
    !Array.isArray(selected) ||
    !selected.length ||
    selected.length > 8 ||
    selected.some((k) => !INDEX_CATEGORIES.includes(k))
  )
    throw new Error('Invalid index categories')
  if (input.mode === 'category' && !input.categories?.length)
    throw new Error('Category rebuild requires categories')
  const categories = [...new Set(selected)]
  const all =
    input.mode === 'full' ||
    input.mode === 'recover' ||
    (!indexMetadata() && ['incremental', 'category'].includes(input.mode))
  if (all) categories.splice(0, categories.length, ...INDEX_CATEGORIES)
  const job = (indexJob = {
    status: indexStatus(),
    cancelled: queuedCancel,
    completed: 0,
    total: 0,
    changed: 0
  })
  const started = performance.now()
  const notify = () =>
    parentPort.postMessage({
      id,
      progress: { completed: job.completed, total: job.total, changed: job.changed }
    })
  const check = () => {
    if (job.cancelled) throw new Error('Index cancelled')
  }
  let begun = false
  try {
    db.exec('BEGIN IMMEDIATE')
    begun = true
    optimistic()
    if ((indexMetadata()?.revision ?? indexMetadata()?.updatedAt ?? null) !== indexRevision)
      throw new Error('Project index changed in another window; reopen before indexing')
    const doc = saved('saved_document')
    const healthy = indexHealthy()
    if (!healthy && !all) throw new Error('Index malformed; use full recovery')
    if (all) {
      db.exec(
        'DROP TABLE IF EXISTS search_index; CREATE TABLE search_index(kind TEXT NOT NULL,id TEXT NOT NULL,text TEXT NOT NULL,PRIMARY KEY(kind,id)); DROP TABLE IF EXISTS search_fts; DROP TABLE IF EXISTS index_metadata'
      )
      try {
        db.exec('CREATE VIRTUAL TABLE search_fts USING fts5(kind UNINDEXED,id UNINDEXED,text)')
      } catch (error) {
        if (!String(error).includes('no such module: fts5')) throw error
      }
    }
    fts5 = ftsHealthy()
    db.exec('CREATE TABLE IF NOT EXISTS index_metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
    const old = indexMetadata()
    const previous = new Map()
    if (input.mode === 'incremental')
      for (const row of db.prepare('SELECT kind,id,text FROM search_index').all())
        if (categories.includes(row.kind)) previous.set(`${row.kind}\0${row.id}`, row)
    const pendingDelete = new Map(previous)
    const remove = db.prepare('DELETE FROM search_index WHERE kind=? AND id=?')
    const removeFts = fts5 ? db.prepare('DELETE FROM search_fts WHERE kind=? AND id=?') : null
    const insert = db.prepare('INSERT OR REPLACE INTO search_index(kind,id,text) VALUES(?,?,?)')
    const insertFts = fts5 ? db.prepare('INSERT INTO search_fts(kind,id,text) VALUES(?,?,?)') : null
    if (input.mode !== 'incremental')
      for (const kind of categories) {
        job.changed += db.prepare('DELETE FROM search_index WHERE kind=?').run(kind).changes
        if (fts5) db.prepare('DELETE FROM search_fts WHERE kind=?').run(kind)
      }
    // Count source records, never functions decompiled; saved observed caches only.
    if (input.mode !== 'cleanup')
      for (const row of indexRows(doc)) {
        if (categories.includes(row[0])) job.total++
        if (job.total % 256 === 0) {
          await yieldIndex()
          check()
        }
      }
    job.total += previous.size
    notify()
    await yieldIndex()
    check()
    let batch = 0
    if (input.mode !== 'cleanup')
      for (const row of indexRows(doc)) {
        if (!categories.includes(row[0])) continue
        const [kind, key, text] = row
        const identity = `${kind}\0${key}`
        const prior = previous.get(identity)
        pendingDelete.delete(identity)
        if (!prior || prior.text !== text) {
          if (prior) {
            remove.run(kind, key)
            removeFts?.run(kind, key)
          }
          insert.run(kind, key, text)
          insertFts?.run(kind, key, text)
          job.changed++
        }
        job.completed++
        if (++batch % 128 === 0) {
          notify()
          await yieldIndex()
          check()
        }
      }
    for (const [key, row] of previous) {
      if (pendingDelete.has(key)) {
        remove.run(row.kind, row.id)
        removeFts?.run(row.kind, row.id)
        job.changed++
      }
      job.completed++
      if (++batch % 128 === 0) {
        notify()
        await yieldIndex()
        check()
      }
    }
    check()
    const now = new Date().toISOString()
    const metadata = {
      version: INDEX_VERSION,
      revision: randomUUID(),
      generation,
      updatedAt: now,
      categories: { ...old?.categories }
    }
    if (old?.generation !== generation)
      for (const k of INDEX_CATEGORIES)
        metadata.categories[k] = { ...metadata.categories[k], valid: false }
    for (const k of categories)
      metadata.categories[k] = { updatedAt: now, valid: input.mode !== 'cleanup' }
    db.prepare("INSERT OR REPLACE INTO index_metadata VALUES('status',?)").run(
      JSON.stringify(metadata)
    )
    db.exec('COMMIT')
    begun = false
    indexRevision = metadata.revision
    notify()
    return {
      state: 'completed',
      completed: job.completed,
      total: job.total,
      changed: job.changed,
      durationMs: performance.now() - started
    }
  } catch (error) {
    if (begun && db.isTransaction) {
      try {
        db.exec('ROLLBACK')
      } catch {
        /* preserve original failure */
      }
    }
    fts5 = ftsHealthy()
    if (job.cancelled)
      return {
        state: 'cancelled',
        completed: job.completed,
        total: job.total,
        changed: 0,
        durationMs: performance.now() - started
      }
    throw error
  } finally {
    indexJob = undefined
    queuedIndex = false
    queuedCancel = false
  }
}

function resourceUsage() {
  const groups = {
    userData: [
      'project_meta',
      'schema_migrations',
      'saved_document',
      'recovery_document',
      'binaries',
      'analysis_runs',
      'functions',
      'function_ranges',
      'annotations',
      'bookmarks',
      'comparison_runs',
      'function_matches',
      'edit_history'
    ],
    analysisCache: ['analysis_cache', 'ir_cache'],
    searchIndex: [
      'search_index',
      'search_fts',
      'search_fts_data',
      'search_fts_idx',
      'search_fts_content',
      'search_fts_docsize',
      'search_fts_config',
      'index_metadata'
    ],
    workspace: ['workspace_state', 'navigation_history']
  }
  const categories = Object.fromEntries(Object.keys(groups).map((k) => [k, null]))
  let bytesMethod = 'unavailable'
  try {
    const rows = db.prepare('SELECT name,SUM(pgsize) bytes FROM dbstat GROUP BY name').all()
    const indexes = db.prepare("SELECT name,tbl_name FROM sqlite_master WHERE type='index'").all()
    for (const [kind, tables] of Object.entries(groups))
      categories[kind] = rows.reduce(
        (sum, row) =>
          sum +
          (tables.includes(row.name) ||
          indexes.some((i) => i.name === row.name && tables.includes(i.tbl_name))
            ? row.bytes
            : 0),
        0
      )
    bytesMethod = 'dbstat'
  } catch {
    /* optional dbstat module; never label serialized JSON as allocated bytes */
  }
  const size = (path) => {
    try {
      return statSync(path).size
    } catch {
      return 0
    }
  }
  return {
    categories,
    databaseBytes: size(filePath),
    walBytes: size(`${filePath}-wal`),
    shmBytes: size(`${filePath}-shm`),
    bytesMethod
  }
}
async function dispatch(operation, input, messageId) {
  if (operation === 'open') return open(input)
  if (!db) throw new Error('Database is not open')
  if (operation === 'resourceUsage') return resourceUsage()
  if (operation === 'indexStatus') return indexStatus()
  if (operation === 'indexStart') return rebuildIndex(input, messageId)
  if (operation === 'runtime')
    return {
      node: process.versions.node,
      sqlite: db.prepare('SELECT sqlite_version() version').get().version,
      fts5,
      schemaVersion: db.prepare('PRAGMA user_version').get().user_version
    }
  if (operation === 'load') return saved('saved_document')
  if (operation === 'recovery') return saved('recovery_document')
  if (operation === 'save' || operation === 'autosave') {
    writable()
    const payload = json(input)
    const currentVersion = db.prepare('PRAGMA user_version').get().user_version
    if (input.schemaVersion !== undefined && ![1, 2].includes(input.schemaVersion))
      throw new Error('Unsupported project document schema')
    const upgrade = input.schemaVersion === 2 && currentVersion === 1
    if (upgrade && (saved('saved_document') || saved('recovery_document'))) {
      optimistic()
      const destination = `${filePath}.before-v2-${randomUUID()}.bstudio`
      const temporary = `${destination}.partial`
      try {
        await backup(db, temporary)
        const check = new DatabaseSync(temporary, { readOnly: true })
        try {
          if (check.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok')
            throw new Error('Migration backup integrity check failed')
        } finally {
          check.close()
        }
        linkSync(temporary, destination)
      } finally {
        if (existsSync(temporary)) unlinkSync(temporary)
      }
    }
    transaction(() => {
      optimistic()
      if (upgrade) {
        db.exec(`CREATE TABLE project_notes(id TEXT PRIMARY KEY,payload TEXT NOT NULL);
          CREATE TABLE binary_workspaces(binary_id TEXT PRIMARY KEY REFERENCES binaries(id) ON DELETE CASCADE,payload TEXT NOT NULL);
          CREATE TABLE workspace_manifest(singleton INTEGER PRIMARY KEY CHECK(singleton=1),payload TEXT NOT NULL);
          PRAGMA user_version=2;`)
        db.prepare('INSERT INTO schema_migrations VALUES(?,?)').run(2, new Date().toISOString())
      }
      const previous = saved('saved_document')
      if (previous && previous.id !== input.id) throw new Error('Project identity cannot change')
      if (operation === 'save') {
        if (db.prepare('PRAGMA user_version').get().user_version === 2)
          db.exec(
            'DELETE FROM binary_workspaces; DELETE FROM project_notes; DELETE FROM workspace_manifest'
          )
        normalize(input)
        if (input.schemaVersion === 2) {
          for (const row of input.binaryWorkspaces ?? [])
            db.prepare('INSERT INTO binary_workspaces VALUES(?,?)').run(row.binaryId, json(row))
          for (const row of input.notes ?? [])
            db.prepare('INSERT INTO project_notes VALUES(?,?)').run(row.id, json(row))
          if (input.tabs)
            db.prepare('INSERT INTO workspace_manifest VALUES(1,?)').run(json(input.tabs))
        }
        db.prepare('INSERT OR REPLACE INTO saved_document VALUES(1,?)').run(payload)
        db.exec('DELETE FROM recovery_document')
      } else
        db.prepare('INSERT OR REPLACE INTO recovery_document VALUES(1,?,?)').run(
          payload,
          new Date().toISOString()
        )
      db.prepare("UPDATE project_meta SET value=? WHERE key='generation'").run(
        String(generation + 1)
      )
      db.prepare('INSERT INTO edit_history(operation,created_at) VALUES(?,?)').run(
        operation,
        new Date().toISOString()
      )
      db.exec(
        'DELETE FROM edit_history WHERE id < (SELECT COALESCE(MAX(id),0)-1000 FROM edit_history)'
      )
    })
    generation++
    return
  }
  if (operation === 'search') {
    if (typeof input.text !== 'string' || input.text.length > 512)
      throw new Error('Invalid search text')
    if (!input.text.trim() || !indexHealthy()) return []
    // Literal substring matching preserves symbols, addresses and punctuation; FTS supplements words.
    const pattern = searchPattern(input.text)
    const rows = db
      .prepare(
        "SELECT kind,id,substr(text,1,8192) text FROM search_index WHERE text LIKE ? ESCAPE '\\' LIMIT 200"
      )
      .all(pattern)
    if (ftsHealthy() && rows.length < 200) {
      const query = searchTokens(input.text)
      if (query) {
        for (const row of db
          .prepare(
            'SELECT kind,id,substr(text,1,8192) text FROM search_fts WHERE search_fts MATCH ? LIMIT 200'
          )
          .all(query))
          if (!rows.some((r) => r.kind === row.kind && r.id === row.id) && rows.length < 200)
            rows.push(row)
      }
    }
    return rows.map((row) => ({
      ...row,
      kind:
        row.kind === 'functions'
          ? 'function'
          : ['strings', 'symbols', 'imports', 'exports', 'pseudocode'].includes(row.kind)
            ? 'cache'
            : row.kind,
      text: row.text.slice(0, 8192)
    }))
  }
  if (operation === 'workspaceSearch') return searchWorkspace(input)
  if (operation === 'workspaceSearchVersion') return workspaceSearchVersion()
  if (operation === 'backup') {
    const destination = input.path
    if (
      typeof destination !== 'string' ||
      !isAbsolute(destination) ||
      destination.includes('\0') ||
      resolve(destination) === resolve(filePath)
    )
      throw new Error('Invalid backup destination')
    if (existsSync(destination)) throw new Error('Backup destination already exists')
    const temporary = `${destination}.${randomUUID()}.tmp`
    const fd = openSync(temporary, 'wx', 0o600)
    closeSync(fd)
    try {
      await backup(db, temporary)
      linkSync(temporary, destination)
      unlinkSync(temporary)
    } finally {
      if (existsSync(temporary)) unlinkSync(temporary)
    }
    return
  }
  if (operation === 'close') {
    db.close()
    db = undefined
    return
  }
  throw new Error('Unknown database operation')
}
let chain = Promise.resolve()
parentPort.on('message', (message) => {
  if (message.operation === 'indexStatus' && indexJob?.status) {
    parentPort.postMessage({ id: message.id, value: indexJob.status })
    return
  }
  if (message.operation === 'indexStart') {
    queuedIndex = true
    queuedCancel = false
  }
  if (message.operation === 'indexCancel') {
    if (queuedIndex) queuedCancel = true
    if (indexJob) indexJob.cancelled = true
    parentPort.postMessage({ id: message.id, value: undefined })
    return
  }
  chain = chain.then(async () => {
    try {
      const value = await dispatch(message.operation, message.input, message.id)
      parentPort.postMessage({ id: message.id, value })
    } catch (error) {
      parentPort.postMessage({
        id: message.id,
        error: error instanceof Error ? error.message : String(error)
      })
    }
  })
})
