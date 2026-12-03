import { spawn } from 'node:child_process'
import { defaultEngineSettings } from '../src/shared/engines.ts'
import { findGhidra } from '../src/main/engines/ghidra/GhidraDetector.ts'
import { findPyGhidraPython } from '../src/main/engines/ghidra/PyGhidraDetector.ts'
const configuration = defaultEngineSettings().engines.ghidra
const installation = await findGhidra(configuration)
const python = await findPyGhidraPython(configuration)
console.log(`Testing actual PyGhidra environment: ${python}; Ghidra ${installation.version}`)
const child = spawn(python, ['-m', 'unittest', 'discover', '-s', 'tests/python/ghidra', '-v'], {
  stdio: 'inherit',
  shell: false,
  detached: process.platform !== 'win32',
  env: {
    ...process.env,
    BINARY_STUDIO_TEST_PYGHIDRA: '1',
    GHIDRA_INSTALL_DIR: installation.directory,
    JAVA_HOME: installation.javaHome,
    PYTHONDONTWRITEBYTECODE: '1'
  }
})
const stop = (): void => {
  try {
    process.kill(process.platform === 'win32' ? child.pid! : -child.pid!, 'SIGTERM')
  } catch {
    /* Already reaped. */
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
