import { ipcMain, type IpcMainInvokeEvent } from 'electron'
import { z } from 'zod'
import type { ProjectManager } from '../project/ProjectManager'
import { BinaryDependencyProvider } from './BinaryDependencyProvider'
import {
  dependencyGraph,
  resolveDependencyCandidates,
  resolveSymbolCandidates
} from './DependencyResolver'
import type { ProjectDependencyReport } from '../../shared/project-dependencies'
const text = z.string().max(4096),
  ordinal = z.number().int().min(0).max(0xffffffff)
const symbol = z.object({
  name: text.optional(),
  ordinal: ordinal.optional(),
  address: z
    .string()
    .regex(/^0x[\da-f]{1,16}$/i)
    .optional(),
  addressSpace: z.literal('virtual').optional(),
  version: text.optional(),
  defaultVersion: z.boolean().optional(),
  forwarder: text.optional(),
  evidence: text
})
const info = z.object({
  format: z.enum(['ELF', 'PE', 'Mach-O', 'Unknown']),
  architecture: text,
  bits: z.number().int().min(0).max(256),
  endian: z.enum(['little', 'big']).optional(),
  binarySha256: z.string().regex(/^[a-f0-9]{64}$/),
  identityName: text.optional(),
  dependencies: z
    .array(
      z.object({
        name: text,
        kind: z.enum(['required', 'weak', 'reexport', 'upward', 'lazy', 'delay']),
        evidence: text
      })
    )
    .max(4096),
  imports: z
    .array(
      z.object({
        name: text.optional(),
        ordinal: ordinal.optional(),
        library: text.optional(),
        version: text.optional(),
        weak: z.boolean().optional(),
        evidence: text
      })
    )
    .max(200000),
  exports: z.array(symbol).max(200000),
  rpath: z.array(text).max(4096),
  runpath: z.array(text).max(4096),
  completeness: z.enum(['complete', 'partial', 'unsupported']),
  warnings: z.array(text).max(4096)
})
const rows = z.array(z.object({ binaryId: z.string().uuid(), name: text, info })).max(32)
export function registerProjectDependencyIpc(
  projects: ProjectManager,
  trusted: (event: IpcMainInvokeEvent) => boolean
): { close: (owner: number) => void } {
  const active = new Map<number, AbortController>(),
    cache = new Map<number, { epoch: number; report: ProjectDependencyReport }>()
  const provider = new BinaryDependencyProvider(),
    id = z.string().uuid()
  const ownerProject = (
    owner: number,
    projectId: string
  ): NonNullable<ReturnType<ProjectManager['get']>> => {
    projects.workspaceReadEpoch(owner, projectId)
    const h = projects.get(owner)
    if (!h || h.document.id !== projectId) throw Error('Wrong project owner')
    return h
  }
  ipcMain.handle(
    'analysis:projectDependencies',
    async (event, project: unknown, refresh: unknown = false): Promise<ProjectDependencyReport> => {
      if (!trusted(event)) throw Error('Untrusted dependency sender')
      const owner = event.sender.id,
        projectId = id.parse(project),
        h = ownerProject(owner, projectId),
        epoch = projects.epoch(owner)
      if (active.has(owner)) throw Error('Dependency inspection already running')
      const controller = new AbortController()
      active.set(owner, controller)
      const check = (): void => {
        if (
          controller.signal.aborted ||
          event.sender.isDestroyed() ||
          projects.epoch(owner) !== epoch
        )
          throw Error('Dependency inspection cancelled or project changed')
      }
      try {
        const saved = rows.safeParse(h.document.workspace.dependencyIndex)
        const binaries: z.infer<typeof rows> = []
        const failures: ProjectDependencyReport['failures'] = []
        let fileCount = 0
        for (const binary of h.document.binaries) {
          check()
          const previous = saved.success
            ? saved.data.find(
                (b) => b.binaryId === binary.id && b.info.binarySha256 === binary.sha256
              )
            : undefined
          if (!z.boolean().parse(refresh) && previous) {
            binaries.push(previous)
            continue
          }
          try {
            const verified = await projects.checkedBinary(owner, projectId, binary.id)
            check()
            const parsed = info.parse(await provider.inspect(verified.path))
            check()
            if (parsed.binarySha256 !== binary.sha256)
              throw Error('Binary changed during dependency inspection')
            binaries.push({ binaryId: binary.id, name: binary.info.name, info: parsed })
            fileCount++
          } catch (error) {
            check()
            failures.push({ binaryId: binary.id, error: String(error) })
          }
        }
        check()
        if (Buffer.byteLength(JSON.stringify(binaries)) > 16 * 1024 * 1024)
          throw Error('Dependency index exceeds 16 MiB result budget')
        const current = ownerProject(owner, projectId)
        if (
          binaries.some(
            (row) =>
              !current.document.binaries.some(
                (b) => b.id === row.binaryId && b.sha256 === row.info.binarySha256
              )
          )
        )
          throw Error('Project binary set changed during dependency inspection')
        const report: ProjectDependencyReport = {
          projectId,
          binaries,
          libraries: Object.fromEntries(
            binaries.map((b) => [b.binaryId, resolveDependencyCandidates(b, binaries)])
          ),
          edges: dependencyGraph(binaries),
          failures,
          warnings: [
            'Static candidates are not runtime-confirmed bindings. No loader, target execution or network download is used.'
          ],
          source: fileCount ? 'files' : 'saved-snapshot'
        }
        if (!current.readOnly && fileCount)
          await projects.update(owner, {
            ...current.document.workspace,
            dependencyIndex: JSON.parse(JSON.stringify(binaries))
          })
        check()
        cache.set(owner, { epoch, report })
        return report
      } finally {
        if (active.get(owner) === controller) active.delete(owner)
      }
    }
  )
  ipcMain.handle('analysis:projectDependenciesCancel', (event, project: unknown) => {
    if (!trusted(event)) throw Error('Untrusted dependency sender')
    ownerProject(event.sender.id, id.parse(project))
    active.get(event.sender.id)?.abort()
  })
  ipcMain.handle(
    'analysis:projectResolveImport',
    (event, project: unknown, binary: unknown, index: unknown) => {
      if (!trusted(event)) throw Error('Untrusted dependency sender')
      const owner = event.sender.id,
        projectId = id.parse(project),
        binaryId = id.parse(binary),
        n = ordinal.parse(index),
        h = ownerProject(owner, projectId),
        entry = cache.get(owner)
      if (!entry || entry.epoch !== projects.epoch(owner) || entry.report.projectId !== projectId)
        throw Error('Refresh dependency inspection first')
      const inputs = entry.report.binaries.filter((row) =>
        h.document.binaries.some((b) => b.id === row.binaryId && b.sha256 === row.info.binarySha256)
      )
      const source = inputs.find((row) => row.binaryId === binaryId),
        imported = source?.info.imports[n]
      if (!source || !imported) throw Error('Unknown dependency import')
      return resolveSymbolCandidates(source, imported, inputs)
    }
  )
  return {
    close: (owner): void => {
      active.get(owner)?.abort()
      cache.delete(owner)
    }
  }
}
