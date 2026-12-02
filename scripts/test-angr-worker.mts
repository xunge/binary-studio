import { spawn } from 'node:child_process'
import { defaultEngineSettings } from '../src/shared/engines.ts'
import { findAngr } from '../src/main/engines/angr/AngrDetector.ts'
const installation = await findAngr(defaultEngineSettings().engines.angr)
console.log(`Testing actual angr environment: ${installation.pythonPath}`)
const child = spawn(
  installation.pythonPath,
  ['-m', 'unittest', 'discover', '-s', 'tests/python', '-v'],
  { stdio: 'inherit', shell: false, detached: process.platform !== 'win32' }
)
const stop = (): void => {
  try {
    process.kill(process.platform === 'win32' ? child.pid! : -child.pid!, 'SIGTERM')
  } catch {
    /* The test interpreter may have already exited. */
  }
}
process.once('SIGINT', stop)
process.once('SIGTERM', stop)
child.once('error', (error) => {
  console.error(error)
  process.exitCode = 1
})
child.once('close', (code) => {
  process.removeListener('SIGINT', stop)
  process.removeListener('SIGTERM', stop)
  process.exitCode = code ?? 1
})
