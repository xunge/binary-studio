import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { configureApplicationIdentity } from '../../src/main/app-identity.ts'

function checkProfile(name: string, profile?: string, sessionProfile?: string): void {
  const appData = mkdtempSync(join(tmpdir(), 'binary-studio-identity-'))
  const paths = new Map([
    ['appData', appData],
    ['userData', profile ?? join(appData, name)],
    ['sessionData', sessionProfile ?? profile ?? join(appData, name)]
  ])
  const app = {
    getName: (): string => name,
    getPath: (key: 'appData' | 'userData' | 'sessionData'): string => paths.get(key)!,
    setName: (value: string): void => {
      name = value
    },
    setPath: (key: 'userData' | 'sessionData', value: string): void => {
      paths.set(key, value)
    }
  }
  try {
    configureApplicationIdentity(app)
    assert.equal(name, 'Binary Studio')
    assert.equal(paths.get('userData'), profile ?? join(appData, 'binary-studio'))
    assert.equal(
      paths.get('sessionData'),
      sessionProfile ?? profile ?? join(appData, 'binary-studio')
    )
  } finally {
    rmSync(appData, { recursive: true, force: true })
  }
}

test('retains the historical profile after productName changes the default name', () => {
  checkProfile('Binary Studio')
})
test('retains profiles from the old package name', () => {
  checkProfile('binary-studio')
})
test('does not replace explicitly supplied userData and sessionData paths', () => {
  const root = mkdtempSync(join(tmpdir(), 'binary-studio-custom-profile-'))
  try {
    checkProfile('Binary Studio', join(root, 'profile'), join(root, 'session'))
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
