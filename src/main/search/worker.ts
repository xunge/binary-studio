import { parentPort, workerData } from 'node:worker_threads'
import { open } from 'node:fs/promises'
import { createReadStream } from 'node:fs'
import { createInterface } from 'node:readline'
import type { SearchQuery, SearchResult } from '../../shared/search.ts'
import type { WorkerInput, WorkerOutput } from './SearchWorker.ts'
function integer(text: string): bigint {
  const value = text.trim()
  return value.startsWith('-') ? -BigInt(value.slice(1)) : BigInt(value)
}
async function search(): Promise<WorkerOutput> {
  const { query: q, input } = workerData as { query: SearchQuery; input: WorkerInput }
  const max = Math.min(q.maxResults || 1000, 10000)
  const results: SearchResult[] = []
  let truncated = false
  let re: RegExp | undefined
  if (q.regex) {
    try {
      re = new RegExp(q.text, q.caseSensitive ? '' : 'i')
    } catch {
      throw new Error('Invalid regular expression')
    }
  }
  const matches = (text: string): boolean =>
    re
      ? re.test(text)
      : q.caseSensitive
        ? text.includes(q.text)
        : text.toLowerCase().includes(q.text.toLowerCase())
  const inRange = (address: string | null): boolean =>
    address === null
      ? !q.start && !q.end
      : (!q.start || BigInt(address) >= BigInt(q.start)) &&
        (!q.end || BigInt(address) < BigInt(q.end))
  const add = (row: SearchResult): boolean => {
    if (!inRange(row.address)) return false
    if (results.length >= max) {
      truncated = true
      return true
    }
    results.push({ ...row, text: row.text.slice(0, 512), context: row.context.slice(0, 1024) })
    return false
  }
  if (q.kind === 'bytes') {
    const tokens = q.text.trim().split(/\s+/)
    if (!tokens.length || tokens.length > 4096 || tokens.some((t) => !/^[0-9a-f?]{2}$/i.test(t)))
      throw new Error('Invalid wildcard byte pattern (use AB, A?, ?B or ??)')
    const masks = tokens.map((t) => [
      parseInt(t.replace(/\?/g, '0'), 16),
      parseInt(t.replace(/[0-9a-f]/gi, 'f').replace(/\?/g, '0'), 16)
    ])
    const file = await open(input.path!, 'r')
    let position = 0,
      carry = Buffer.alloc(0),
      stop = false
    try {
      while (!stop) {
        const chunk = Buffer.alloc(65536)
        const { bytesRead } = await file.read(chunk, 0, chunk.length, position)
        if (!bytesRead) break
        const data = Buffer.concat([carry, chunk.subarray(0, bytesRead)]),
          base = position - carry.length
        for (let i = 0; i <= data.length - tokens.length; i++) {
          let ok = true
          for (let j = 0; j < masks.length; j++)
            if ((data[i + j] & masks[j][1]) !== masks[j][0]) {
              ok = false
              break
            }
          if (!ok) continue
          const off = BigInt(base + i)
          const mappings = (input.mappings || []).filter(
            (m) =>
              off >= BigInt(m.offset) &&
              off + BigInt(tokens.length) <= BigInt(m.offset) + BigInt(m.size)
          )
          if ((q.section || q.segment || q.start || q.end) && !mappings.length) continue
          const mapped = mappings[0],
            address = mapped ? BigInt(mapped.address) + off - BigInt(mapped.offset) : off
          if (q.end && address + BigInt(tokens.length) > BigInt(q.end)) continue
          stop = add({
            category: 'bytes',
            address: '0x' + address.toString(16),
            navigation: mapped ? 'virtual' : 'offset',
            text: data.subarray(i, i + tokens.length).toString('hex'),
            context: `File offset 0x${off.toString(16)}${mapped ? ' · ' + mapped.name : ' · no virtual mapping'}`
          })
          if (stop) break
        }
        position += bytesRead
        carry = data.subarray(Math.max(0, data.length - tokens.length + 1))
      }
    } finally {
      await file.close()
    }
  } else {
    const consume = (row: SearchResult): boolean => {
      if (q.kind === 'immediate' && !q.regex) {
        let target: bigint
        try {
          target = integer(q.text)
        } catch {
          throw new Error('Immediate must be a decimal or hexadecimal integer')
        }
        if (
          !row.text.split(/\s+/).some((token) => {
            try {
              return integer(token) === target
            } catch {
              return false
            }
          })
        )
          return false
      } else if (!matches(row.text)) return false
      if (q.section || q.segment) {
        if (row.address === null) return false
        const a = BigInt(row.address)
        if (
          !(input.mappings || []).some(
            (m) => a >= BigInt(m.address) && a < BigInt(m.address) + BigInt(m.size)
          )
        )
          return false
      }
      const matchOffset = re
        ? row.text.search(re)
        : q.caseSensitive
          ? row.text.indexOf(q.text)
          : row.text.toLowerCase().indexOf(q.text.toLowerCase())
      return add({
        ...row,
        text: row.text.slice(Math.max(0, matchOffset - 80), Math.max(0, matchOffset - 80) + 512)
      })
    }
    for (const row of input.rows || []) if (consume(row)) break
    if (input.indexPath && !truncated) {
      const stream = createReadStream(input.indexPath)
      const lines = createInterface({ input: stream, crlfDelay: Infinity })
      try {
        for await (const line of lines) {
          if (!line) continue
          if (consume(JSON.parse(line))) break
        }
      } finally {
        lines.close()
        stream.destroy()
      }
    }
  }
  return { results, truncated }
}
search()
  .then((result) => parentPort!.postMessage(result))
  .catch((error) => parentPort!.postMessage({ error: String(error.message || error) }))
