import { constants } from 'node:fs'
import { open } from 'node:fs/promises'
import { binaryIdentities } from '../analysis/BinaryIdentity.ts'
import type { BinaryDependencyInfo } from '../../shared/dependencies.ts'
import {
  BinaryReader,
  blank,
  clipLength,
  unsupported,
  type ParsedDependencies
} from './BinaryReader.ts'
import { inspectElf } from './elf.ts'
import { inspectPe } from './pe.ts'
import { inspectMachO } from './macho.ts'

async function readDependencies(reader: BinaryReader): Promise<ParsedDependencies> {
  const header = await reader.read(0n, clipLength(reader.size, 16))
  if (header.length >= 4) {
    const magic = header.readUInt32BE(0)
    if (magic === 0x7f454c46) return inspectElf(reader, header)
    if ([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe].includes(magic))
      return inspectMachO(reader, magic)
    if ([0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca].includes(magic))
      return unsupported(
        blank('Mach-O', 'universal', 0),
        'Inspect a selected Mach-O architecture slice to read its dependencies'
      )
  }
  if (header[0] === 0x4d && header[1] === 0x5a) return inspectPe(reader)
  return unsupported(blank('Unknown', 'unknown', 0), 'Binary dependency format is not recognized')
}

/** Inspects file-backed metadata without launching the binary, a loader, or an analysis engine. */
export class BinaryDependencyProvider {
  async inspect(path: string): Promise<BinaryDependencyInfo> {
    const identity = await binaryIdentities.capture(path)
    const file = await open(identity.path, constants.O_RDONLY | constants.O_NONBLOCK)
    try {
      const stat = await file.stat({ bigint: true })
      if (
        !stat.isFile() ||
        [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs].join(':') !==
          identity.fingerprint
      )
        throw Error('Binary changed during dependency inspection')
      const parsed = await readDependencies(new BinaryReader(file, stat.size))
      await binaryIdentities.verify(identity)
      return { ...parsed, binarySha256: identity.binarySha256 }
    } finally {
      await file.close()
    }
  }
}
