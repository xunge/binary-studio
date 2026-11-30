export interface WindowLifecycleTarget {
  readonly webContents: { readonly id: number }
  once(event: 'closed', listener: () => void): unknown
}

export function releaseSessionsWhenWindowCloses(
  window: WindowLifecycleTarget,
  release: (contentsId: number) => void
): void {
  const contentsId = window.webContents.id
  window.once('closed', () => release(contentsId))
}
