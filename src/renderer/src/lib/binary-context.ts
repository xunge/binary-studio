/** Presentation generations are never persisted or inferred from addresses. */
export interface BinaryRequestToken {
  projectId: string
  projectEpoch: number
  binaryId: string
  sessionId: string
  analysisRevision: number
  requestGeneration: number
  incarnation: number
  sessionGeneration: number
}
interface Entry extends Omit<BinaryRequestToken, 'requestGeneration'> {}
export class BinaryContextRegistry {
  private entries = new Map<string, Entry>()
  private projectId = ''
  private epoch = 0
  private active: string | null = null
  private generation = 0
  private sequence = 0
  reset(projectId: string, epoch: number): void {
    this.entries.clear()
    this.projectId = projectId
    this.epoch = epoch
    this.active = null
    this.generation++
  }
  open(projectId: string, epoch: number, binaryId: string): void {
    if (this.projectId !== projectId || this.epoch !== epoch) this.reset(projectId, epoch)
    if (!this.entries.has(binaryId))
      this.entries.set(binaryId, {
        projectId,
        projectEpoch: epoch,
        binaryId,
        sessionId: '',
        analysisRevision: 0,
        incarnation: ++this.sequence,
        sessionGeneration: 0
      })
    this.activate(binaryId)
  }
  activate(binaryId: string): void {
    if (!this.entries.has(binaryId)) throw Error('Unknown binary context')
    this.active = binaryId
    this.generation++
  }
  bind(binaryId: string, sessionId: string, revision: number): BinaryRequestToken {
    const entry = this.entries.get(binaryId)
    if (!entry) throw Error('Unknown binary context')
    if (entry.sessionId !== sessionId || entry.analysisRevision !== revision)
      entry.sessionGeneration++
    entry.sessionId = sessionId
    entry.analysisRevision = revision
    return this.capture(binaryId)
  }
  capture(binaryId: string): BinaryRequestToken {
    const entry = this.entries.get(binaryId)
    if (!entry) throw Error('Unknown binary context')
    return { ...entry, requestGeneration: this.generation }
  }
  isValid(token: BinaryRequestToken): boolean {
    const entry = this.entries.get(token.binaryId)
    return (
      !!entry &&
      entry.projectId === token.projectId &&
      entry.projectEpoch === token.projectEpoch &&
      entry.incarnation === token.incarnation &&
      entry.sessionGeneration === token.sessionGeneration &&
      entry.sessionId === token.sessionId &&
      entry.analysisRevision === token.analysisRevision
    )
  }
  isCurrent(token: BinaryRequestToken): boolean {
    return (
      this.isValid(token) &&
      this.active === token.binaryId &&
      this.generation === token.requestGeneration
    )
  }
  remove(binaryId: string): void {
    this.entries.delete(binaryId)
    if (this.active === binaryId) {
      this.active = null
      this.generation++
    }
  }
}
