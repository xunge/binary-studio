import { mkdirSync } from 'node:fs'
import { join } from 'node:path'

interface ApplicationIdentity {
  getName(): string
  setName(name: string): void
  getPath(name: 'appData' | 'userData' | 'sessionData'): string
  setPath(name: 'userData' | 'sessionData', path: string): void
}

/** Changing productName must not silently create a new profile or lose localStorage. */
export function configureApplicationIdentity(app: ApplicationIdentity): void {
  const defaultProfile = join(app.getPath('appData'), app.getName())
  const previousProfile = app.getPath('userData')
  const previousSession = app.getPath('sessionData')
  const profile =
    previousProfile === defaultProfile
      ? join(app.getPath('appData'), 'binary-studio')
      : previousProfile
  mkdirSync(profile, { recursive: true })
  app.setName('Binary Studio')
  app.setPath('userData', profile)
  if (previousSession === defaultProfile || previousSession === previousProfile)
    app.setPath('sessionData', profile)
}
