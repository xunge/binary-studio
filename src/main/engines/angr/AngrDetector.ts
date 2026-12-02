import { homedir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import type { EngineConfiguration } from '../../../shared/engines.ts'
import { AngrProcess } from './AngrProcess.ts'
import { detectionSchema } from './AngrAdapter.ts'
import type { z } from 'zod'
export interface AngrInstallation {
  pythonPath: string
  detection: z.infer<typeof detectionSchema>
}
export function pythonCandidates(
  config: Pick<EngineConfiguration, 'pythonPath'>,
  env: NodeJS.ProcessEnv = process.env,
  home = homedir(),
  platform = process.platform
): string[] {
  if (config.pythonPath) return [config.pythonPath]
  return [
    ...new Set(
      [
        env.BINARY_STUDIO_ANGR_PYTHON,
        join(
          home,
          '.binary-studio',
          'engines',
          'angr',
          platform === 'win32' ? 'Scripts/python.exe' : 'bin/python'
        ),
        ...(platform === 'win32'
          ? ['python.exe', 'python3.exe']
          : [
              'python3.12',
              'python3',
              'python',
              '/opt/homebrew/bin/python3.12',
              '/usr/local/bin/python3.12',
              '/usr/bin/python3'
            ])
      ].filter((value): value is string => !!value)
    )
  ]
}
export async function findAngr(
  config: EngineConfiguration,
  onProcess?: (worker: AngrProcess) => void,
  signal?: AbortSignal
): Promise<AngrInstallation> {
  const errors: string[] = []
  for (const pythonPath of pythonCandidates(config)) {
    if (signal?.aborted) throw new Error('angr detection cancelled')
    let worker: AngrProcess | undefined
    const cancel = (): void => {
      void worker?.close('angr detection cancelled')
    }
    try {
      worker = new AngrProcess({
        pythonPath,
        sessionId: randomUUID(),
        maxResponseBytes: config.maxResponseBytes,
        maxWorkerMemory: config.maxWorkerMemory
      })
      signal?.addEventListener('abort', cancel, { once: true })
      onProcess?.(worker)
      if (signal?.aborted) cancel()
      const packet = await worker.request('detect', {}, config.startupTimeoutMs ?? 60000)
      if (packet.status === 'failed' || packet.status === 'unsupported')
        throw new Error(
          `${packet.status === 'unsupported' ? 'Unsupported: ' : ''}${packet.error?.message ?? 'angr dependency/capability probe failed'}`
        )
      const detection = detectionSchema.parse(packet.data)
      if (!detection.verified.cfg || !detection.verified.decompiler)
        throw new Error('angr CFG/decompiler self-test did not pass')
      return { pythonPath, detection }
    } catch (error) {
      if (signal?.aborted) throw new Error('angr detection cancelled', { cause: error })
      errors.push(`${pythonPath}: ${error instanceof Error ? error.message : String(error)}`)
      if (config.pythonPath) throw new Error(`Misconfigured: ${errors.at(-1)}`, { cause: error })
    } finally {
      signal?.removeEventListener('abort', cancel)
      await worker?.close()
    }
  }
  throw new Error(
    `${errors.some((e) => /timed out/.test(e)) ? 'Timeout' : errors.every((e) => /ENOENT|No module named ['"]angr['"]/.test(e)) ? 'Not Installed' : errors.some((e) => /Unsupported:/.test(e)) ? 'Unsupported' : 'Misconfigured'}: no usable angr Python environment\n${errors.join('\n')}`
  )
}
