import { projectAnnotationSchema } from '../../shared/project-schema.ts'
import type { ProjectAnnotation, ProjectDocument } from '../../shared/project.ts'
/** User records are independent of regenerable engine caches and never modify native symbols. */
export class AnnotationService {
  replace(document: ProjectDocument, values: unknown[]): ProjectAnnotation[] {
    if (values.length > 100000) throw Error('Annotation count limit exceeded')
    const rows = values.map((value) => projectAnnotationSchema.parse(value))
    if (new Set(rows.map((row) => row.id)).size !== rows.length)
      throw Error('Duplicate annotation ID')
    const binaries = new Set(document.binaries.map((binary) => binary.id))
    for (const row of rows) {
      if (!binaries.has(row.binaryId))
        throw Error('Orphan annotation: binary does not belong to project')
      const prior = document.annotations.find((item) => item.id === row.id)
      if (prior && prior.binaryId !== row.binaryId)
        throw Error('Cannot move an existing annotation to another binary')
    }
    return rows
  }
  search(records: ProjectAnnotation[], text: string): ProjectAnnotation[] {
    if (text.length > 1024) throw Error('Search input limit exceeded')
    const term = text.toLocaleLowerCase()
    return records
      .filter((row) =>
        [row.content, row.group, row.address, row.kind].some((value) =>
          value?.toLocaleLowerCase().includes(term)
        )
      )
      .slice(0, 1000)
  }
}
