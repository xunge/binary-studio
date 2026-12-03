import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { JsonLineWorkerProcess } from '../core/JsonLineWorkerProcess.ts'
import type { EngineConfiguration } from '../../../shared/engines.ts'
import type { GhidraInstallation } from './GhidraDetector.ts'
import type { ChildProcess } from 'node:child_process'
export function ghidraWorkerPath(resourcesRoot?: string): string {
  for (const root of [
    resourcesRoot ?? (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath,
    typeof __dirname === 'string' ? resolve(__dirname, '../..') : undefined,
    process.cwd()
  ]) {
    if (!root) continue
    for (const folder of ['engines/ghidra', 'resources/engines/ghidra']) {
      const path = resolve(root, folder, 'worker.py')
      if (existsSync(path)) return path
    }
  }
  throw new Error('Binary Studio PyGhidra worker resources are missing')
}
export function createGhidraWorker(
  python: string,
  sessionId: string,
  config: EngineConfiguration,
  installation: GhidraInstallation,
  onProcess: (child: ChildProcess) => void,
  log?: (text: string) => void
): JsonLineWorkerProcess {
  return new JsonLineWorkerProcess({
    executablePath: python,
    args: ['-u', ghidraWorkerPath()],
    label: 'Ghidra resident',
    sessionId,
    onProcess,
    log,
    maxResponseBytes: config.maxResponseBytes ?? 8 * 1024 * 1024,
    maxWorkerMemory: config.maxWorkerMemory ?? 4096,
    maxQueuedRequests: 32,
    env: {
      ...process.env,
      JAVA_HOME: installation.javaHome,
      GHIDRA_INSTALL_DIR: installation.directory
    }
  })
}
