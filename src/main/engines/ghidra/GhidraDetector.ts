import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { existsSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import type { EngineConfiguration } from '../../../shared/engines.ts'
export interface GhidraInstallation {
  executable: string
  directory: string
  version: string
  javaHome: string
  javaPath: string
  javaVersion: string
}
export function javaMajor(text: string): number {
  const match = text.match(/(?:version\s+"?|java\.version\s*=\s*)(\d+)(?:\.(\d+))?/)
  return match ? Number(match[1] === '1' ? match[2] : match[1]) : 0
}
export async function findGhidra(config: EngineConfiguration): Promise<GhidraInstallation> {
  const run = promisify(execFile)
  const command = process.platform === 'win32' ? 'analyzeHeadless.bat' : 'analyzeHeadless'
  let path = ''
  try {
    path =
      (
        await run(process.platform === 'win32' ? 'where' : 'which', [command], { timeout: 2000 })
      ).stdout
        .trim()
        .split('\n')[0] ?? ''
  } catch {
    /* Search explicit locations below. */
  }
  const roots = [
    config.executablePath,
    config.installDirectory,
    process.env.BINARY_STUDIO_GHIDRA_HEADLESS,
    process.env.GHIDRA_INSTALL_DIR,
    path,
    '/opt/homebrew/opt/ghidra',
    '/usr/local/opt/ghidra'
  ].filter((v): v is string => !!v)
  let executable = ''
  search: for (const root of roots)
    for (const candidate of [
      root,
      join(root, 'support', command),
      join(root, 'libexec/support', command)
    ])
      if (candidate.endsWith(command) && existsSync(candidate)) {
        executable = resolve(candidate)
        break search
      }
  if (!executable) throw new Error('Not Installed: Ghidra analyzeHeadless was not found')
  // A custom location is authoritative, never silently replaced with Homebrew.
  if (config.executablePath) executable = resolve(config.executablePath)
  else if (config.installDirectory) {
    executable =
      [
        join(config.installDirectory, 'support', command),
        join(config.installDirectory, 'libexec/support', command)
      ].find(existsSync) ?? ''
    if (!executable) throw new Error('Misconfigured: Ghidra install directory')
  }
  const directory = dirname(dirname(executable))
  const properties = await readFile(join(directory, 'Ghidra/application.properties'), 'utf8')
  const version = properties.match(/^application.version=(.+)$/m)?.[1]?.trim()
  const min = Number(properties.match(/^application.java.min=(.+)$/m)?.[1] ?? 0)
  if (!version) throw new Error('Misconfigured: invalid Ghidra application.properties')
  const java = config.javaHome
    ? join(config.javaHome, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')
    : 'java'
  const result = await run(java, ['-XshowSettings:properties', '-version'], {
    timeout: config.startupTimeoutMs ?? 10000
  })
  const text = result.stdout + result.stderr
  const major = javaMajor(text)
  const javaHome = text.match(/java.home\s*=\s*(.+)/)?.[1]?.trim() ?? config.javaHome ?? ''
  if (major < min)
    throw new Error(`Misconfigured: Ghidra ${version} requires JDK ${min}; detected ${major}`)
  return {
    executable,
    directory,
    version,
    javaHome,
    javaPath: join(javaHome, 'bin', process.platform === 'win32' ? 'java.exe' : 'java'),
    javaVersion: text.match(/(?:openjdk|java) version "([^"]+)/)?.[1] ?? String(major)
  }
}
