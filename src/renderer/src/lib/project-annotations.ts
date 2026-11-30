export interface FunctionAnnotation {
  name?: string
  comment?: string
}

export interface ProjectAnnotations {
  functions: Record<string, FunctionAnnotation>
  instructions: Record<string, string>
  bookmarkNotes: Record<string, string>
}

export interface StringStorage {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
}

export function emptyProjectAnnotations(): ProjectAnnotations {
  return { functions: {}, instructions: {}, bookmarkNotes: {} }
}

export function loadProjectAnnotations(storage: StringStorage, path: string): ProjectAnnotations {
  try {
    const raw: unknown = JSON.parse(storage.getItem(`binary-studio-annotations:${path}`) || 'null')
    if (!isRecord(raw)) return emptyProjectAnnotations()
    const functions: Record<string, FunctionAnnotation> = {}
    if (isRecord(raw.functions)) {
      for (const [address, value] of Object.entries(raw.functions)) {
        if (!isRecord(value)) continue
        const annotation: FunctionAnnotation = {}
        if (typeof value.name === 'string' && value.name.trim()) annotation.name = value.name.trim()
        if (typeof value.comment === 'string' && value.comment.trim())
          annotation.comment = value.comment.trim()
        if (annotation.name || annotation.comment) functions[address] = annotation
      }
    }
    return {
      functions,
      instructions: readStringMap(raw.instructions),
      bookmarkNotes: readStringMap(raw.bookmarkNotes)
    }
  } catch {
    return emptyProjectAnnotations()
  }
}

export function saveProjectAnnotations(
  storage: StringStorage,
  path: string,
  annotations: ProjectAnnotations
): void {
  storage.setItem(`binary-studio-annotations:${path}`, JSON.stringify(annotations))
}

export function setFunctionAnnotation(
  current: ProjectAnnotations,
  address: string,
  patch: FunctionAnnotation
): ProjectAnnotations {
  const next = { ...current.functions[address], ...patch }
  for (const [key, value] of Object.entries(next)) {
    if (typeof value !== 'string' || !value.trim()) delete next[key as keyof FunctionAnnotation]
    else next[key as keyof FunctionAnnotation] = value.trim()
  }
  const functions = { ...current.functions }
  if (next.name || next.comment) functions[address] = next
  else delete functions[address]
  return { ...current, functions }
}

export function setInstructionComment(
  current: ProjectAnnotations,
  address: string,
  comment: string
): ProjectAnnotations {
  return { ...current, instructions: updateStringMap(current.instructions, address, comment) }
}

export function setBookmarkNote(
  current: ProjectAnnotations,
  address: string,
  note: string
): ProjectAnnotations {
  return { ...current, bookmarkNotes: updateStringMap(current.bookmarkNotes, address, note) }
}

function updateStringMap(
  current: Record<string, string>,
  key: string,
  value: string
): Record<string, string> {
  const next = { ...current }
  if (value.trim()) next[key] = value.trim()
  else delete next[key]
  return next
}

function readStringMap(value: unknown): Record<string, string> {
  if (!isRecord(value)) return {}
  return Object.fromEntries(
    Object.entries(value).filter(
      (entry): entry is [string, string] => typeof entry[1] === 'string' && Boolean(entry[1].trim())
    )
  )
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}
