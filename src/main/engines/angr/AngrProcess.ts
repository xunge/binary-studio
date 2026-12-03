import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { JsonLineWorkerProcess, type JsonLineWorkerOptions } from '../core/JsonLineWorkerProcess.ts'
export function angrWorkerPath(resourcesRoot?: string): string {
  const roots = [
    resourcesRoot ?? (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath,
    typeof __dirname === 'string' ? resolve(__dirname, '../..') : undefined,
    process.cwd()
  ]
  for (const root of roots) {
    if (!root) continue
    for (const candidate of [
      resolve(root, 'engines/angr/worker.py'),
      resolve(root, 'resources/engines/angr/worker.py')
    ])
      if (existsSync(candidate)) return candidate
  }
  throw new Error('Misconfigured: Binary Studio angr worker resource is missing')
}
export interface AngrProcessOptions extends Omit<
  JsonLineWorkerOptions,
  'executablePath' | 'args' | 'label'
> {
  pythonPath: string
  /** Internal test harness only; never supplied by renderer configuration. */
  workerArgs?: string[]
}
export class AngrProcess extends JsonLineWorkerProcess {
  constructor(options: AngrProcessOptions) {
    super({
      ...options,
      executablePath: options.pythonPath,
      args: options.workerArgs ?? ['-u', angrWorkerPath()],
      label: 'angr'
    })
  }
}
