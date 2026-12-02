import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { prepareMacRuntime } from './macos-runtime.mts'

const require = createRequire(import.meta.url)
const args = process.argv.slice(2)
if (args.includes('--mac') && process.platform !== 'darwin') {
  console.error('dev:mac requires macOS. Use npm run dev on this platform.')
  process.exitCode = 1
} else {
  try {
    const runtime = process.platform === 'darwin' ? await prepareMacRuntime() : undefined
    if (runtime) console.log(`Using isolated macOS runtime: ${runtime.bundle}`)
    const cli = join(dirname(require.resolve('electron-vite/package.json')), 'bin/electron-vite.js')
    const command = args.includes('--preview') ? 'preview' : 'dev'
    const child = spawn(
      process.execPath,
      [cli, command, ...args.filter((arg) => !['--mac', '--preview'].includes(arg))],
      {
        cwd: fileURLToPath(new URL('../', import.meta.url)),
        stdio: 'inherit',
        env: { ...process.env, ...(runtime ? { ELECTRON_EXEC_PATH: runtime.executable } : {}) }
      }
    )
    const signals: NodeJS.Signals[] = ['SIGINT', 'SIGTERM']
    const forward = (signal: NodeJS.Signals): void => {
      if (!child.killed) child.kill(signal)
    }
    for (const signal of signals) process.on(signal, forward)
    child.once('error', (error) => {
      console.error(error)
      process.exitCode = 1
    })
    child.once('exit', (code, signal) => {
      for (const name of signals) process.off(name, forward)
      process.exitCode = code ?? (signal === 'SIGINT' ? 130 : 1)
    })
  } catch (error) {
    console.error('Development startup failed:', error)
    process.exitCode = 1
  }
}
