/* eslint-disable @typescript-eslint/explicit-function-return-type -- Native ESM worker uses JavaScript. */
// This trusted worker is the only SQL boundary. Project files supply data, never SQL.
import { parentPort } from 'node:worker_threads'
import { DatabaseSync, backup } from 'node:sqlite'
import { existsSync, statSync, openSync, closeSync, unlinkSync, linkSync } from 'node:fs'
import { isAbsolute, resolve } from 'node:path'
import { randomUUID } from 'node:crypto'

const VERSION = 1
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
    db.exec('ROLLBACK')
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
  if (version > VERSION) throw new Error('Newer project schema is not supported')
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
    'workspace_state',
    'search_index'
  ])
    db.prepare(`SELECT * FROM ${table} LIMIT 0`).all()
  fts5 = !!db
    .prepare("SELECT name FROM sqlite_master WHERE name='search_fts' AND type='table'")
    .get()
  if (!readOnly) db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL')
  generation = Number(
    db.prepare("SELECT value FROM project_meta WHERE key='generation'").get()?.value ?? 0
  )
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
      index('function', id, `${fn.name ?? ''} ${address}`)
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
        index('cache', entry.id, json(entry.value))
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
    index(annotation.kind, annotation.id, annotation.content)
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
async function dispatch(operation, input) {
  if (operation === 'open') return open(input)
  if (!db) throw new Error('Database is not open')
  if (operation === 'runtime')
    return {
      node: process.versions.node,
      sqlite: db.prepare('SELECT sqlite_version() version').get().version,
      fts5,
      schemaVersion: VERSION
    }
  if (operation === 'load') return saved('saved_document')
  if (operation === 'recovery') return saved('recovery_document')
  if (operation === 'save' || operation === 'autosave') {
    writable()
    const payload = json(input)
    transaction(() => {
      optimistic()
      const previous = saved('saved_document')
      if (previous && previous.id !== input.id) throw new Error('Project identity cannot change')
      if (operation === 'save') {
        normalize(input)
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
    if (!input.text.trim()) return []
    // Literal substring matching preserves symbols, addresses and punctuation; FTS supplements words.
    const pattern = `%${input.text.replace(/[\\%_]/g, '\\$&')}%`
    const rows = db
      .prepare(
        "SELECT kind,id,substr(text,1,8192) text FROM search_index WHERE text LIKE ? ESCAPE '\\' LIMIT 200"
      )
      .all(pattern)
    if (fts5 && rows.length < 200) {
      const tokens = input.text.match(/[\p{L}\p{N}_]+/gu) ?? []
      if (tokens.length) {
        const query = tokens.map((t) => `"${t.replaceAll('"', '""')}"`).join(' AND ')
        for (const row of db
          .prepare(
            'SELECT kind,id,substr(text,1,8192) text FROM search_fts WHERE search_fts MATCH ? LIMIT 200'
          )
          .all(query))
          if (!rows.some((r) => r.kind === row.kind && r.id === row.id) && rows.length < 200)
            rows.push(row)
      }
    }
    return rows.map((row) => ({ ...row, text: row.text.slice(0, 8192) }))
  }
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
  chain = chain.then(async () => {
    try {
      const value = await dispatch(message.operation, message.input)
      parentPort.postMessage({ id: message.id, value })
    } catch (error) {
      parentPort.postMessage({
        id: message.id,
        error: error instanceof Error ? error.message : String(error)
      })
    }
  })
})
