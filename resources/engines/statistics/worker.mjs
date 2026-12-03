import { parentPort, workerData } from 'node:worker_threads'
import { open } from 'node:fs/promises'
import { createHash } from 'node:crypto'
Promise.resolve()
  .then(async () => {
    const file = await open(workerData.path, 'r')
    try {
      const before = await file.stat()
      if (!Number.isSafeInteger(before.size))
        throw Error('File exceeds supported stream offset range')
      const hashes = {
        md5: createHash('md5'),
        sha1: createHash('sha1'),
        sha256: createHash('sha256')
      }
      const ranges = [
        { name: 'file', offset: 0, size: before.size },
        ...workerData.sections.map((s) => ({
          name: s.name,
          offset: Number(BigInt(s.offset)),
          size: Number(BigInt(s.size))
        }))
      ]
      if (ranges.length > 4097) throw Error('Too many entropy ranges')
      const results = []
      const buffer = Buffer.alloc(256 * 1024)
      for (let index = 0; index < ranges.length; index++) {
        const range = ranges[index],
          counts = new Float64Array(256)
        if (
          !Number.isSafeInteger(range.offset) ||
          !Number.isSafeInteger(range.size) ||
          range.offset < 0 ||
          range.size < 0
        ) {
          results.push({ name: range.name, value: null })
          continue
        }
        let position = range.offset,
          total = 0
        const end = Math.min(before.size, range.offset + range.size)
        while (position < end) {
          const { bytesRead } = await file.read(
            buffer,
            0,
            Math.min(buffer.length, end - position),
            position
          )
          if (!bytesRead) throw Error('File changed or unexpected EOF during statistics')
          const data = buffer.subarray(0, bytesRead)
          if (index === 0) for (const hash of Object.values(hashes)) hash.update(data)
          for (const value of data) counts[value]++
          position += bytesRead
          total += bytesRead
        }
        let value = null
        if (total) {
          value = 0
          for (const count of counts)
            if (count) {
              const p = count / total
              value -= p * Math.log2(p)
            }
        }
        results.push({ name: range.name, value })
      }
      const after = await file.stat()
      if (before.size !== after.size || before.mtimeMs !== after.mtimeMs)
        throw Error('File changed during statistics')
      parentPort.postMessage({
        hashes: Object.fromEntries(
          Object.entries(hashes).map(([key, hash]) => [key, hash.digest('hex')])
        ),
        entropy: { file: results[0].value, sections: results.slice(1) }
      })
    } finally {
      await file.close()
    }
  })
  .catch((error) => parentPort.postMessage({ error: String(error) }))
