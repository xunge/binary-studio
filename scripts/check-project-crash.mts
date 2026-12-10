import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

// Node owns the controller; every crash child is a normal Electron main process.
const require = createRequire(import.meta.url)
const electron: string = require('electron')
const env = { ...process.env, BSTUDIO_CRASH_ELECTRON: electron }
delete env.ELECTRON_RUN_AS_NODE
const run = spawn(
  process.execPath,
  [
    '--disable-warning=ExperimentalWarning',
    '--disable-warning=MODULE_TYPELESS_PACKAGE_JSON',
    '--experimental-strip-types',
    '--test',
    fileURLToPath(new URL('../tests/integration/project-crash.test.ts', import.meta.url))
  ],
  { env, stdio: 'inherit' }
)
run.on('error', (error) => {
  console.error(error)
  process.exitCode = 1
})
run.on('exit', (code, signal) => {
  if (signal) console.error(`Crash controller terminated: ${signal}`)
  process.exitCode = code ?? 1
})
