import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
export function ghidraScriptsDirectory(resourcesRoot?: string): string {
  const roots = [
    resourcesRoot ?? (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath,
    typeof __dirname === 'string' ? resolve(__dirname, '../..') : undefined,
    process.cwd()
  ]
  for (const root of roots) {
    if (!root) continue
    for (const candidate of [
      resolve(root, 'engines/ghidra/scripts'),
      resolve(root, 'resources/engines/ghidra/scripts')
    ])
      if (existsSync(resolve(candidate, 'BinaryStudio.java'))) return candidate
  }
  throw new Error('Binary Studio Ghidra scripts are missing')
}
export function killGhidra(child: ChildProcess): void {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return
  try {
    if (process.platform !== 'win32') process.kill(-child.pid, 'SIGKILL')
    else child.kill('SIGKILL')
  } catch {
    child.kill('SIGKILL')
  }
}
export async function runGhidra(
  executable: string,
  args: string[],
  options: {
    timeout: number
    javaHome?: string
    onProcess?: (child: ChildProcess) => void
    log?: (message: string) => void
  }
): Promise<number> {
  const start = performance.now()
  const env = {
    ...process.env,
    GHIDRA_HEADLESS_MAXMEM: '2G',
    ...(options.javaHome
      ? {
          JAVA_HOME: options.javaHome,
          PATH: `${resolve(options.javaHome, 'bin')}${process.platform === 'win32' ? ';' : ':'}${process.env.PATH ?? ''}`
        }
      : {})
  }
  const child = spawn(executable, args, {
    env,
    detached: process.platform !== 'win32',
    stdio: ['ignore', 'pipe', 'pipe']
  })
  options.onProcess?.(child)
  await new Promise<void>((accept, reject) => {
    let failure: Error | undefined
    let bytes = 0
    const timer = setTimeout(() => {
      failure = new Error('Ghidra process timed out')
      killGhidra(child)
    }, options.timeout)
    child.once('error', (cause) => {
      failure = cause
    })
    for (const stream of [child.stdout, child.stderr])
      stream?.on('data', (data: Buffer) => {
        bytes += data.length
        if (bytes > 8 * 1024 * 1024) {
          failure = new Error('Ghidra log size limit exceeded')
          killGhidra(child)
        } else options.log?.(data.toString('utf8'))
      })
    child.once('close', (code, signal) => {
      clearTimeout(timer)
      if (failure) reject(failure)
      else if (code !== 0 || signal) reject(new Error(`Ghidra process failed (${code ?? signal})`))
      else accept()
    })
  })
  return performance.now() - start
}
