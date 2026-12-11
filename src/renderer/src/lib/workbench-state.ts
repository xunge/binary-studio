import { searchKinds, type SearchQuery } from '../../../shared/search.ts'
import { z } from 'zod'
const address = z.string().regex(/^0x[\da-f]{1,16}$/i)
export const editorPositionSchema = z
  .object({
    lineNumber: z.number().int().min(1).max(10000000),
    column: z.number().int().min(1).max(10000000),
    scrollTop: z.number().finite().min(0).max(1000000000),
    scrollLeft: z.number().finite().min(0).max(1000000000)
  })
  .strict()
export type EditorPosition = z.infer<typeof editorPositionSchema>
const ir = z
  .object({
    engineId: z.string().max(32),
    functionAddress: address,
    language: z.enum(['esil', 'rizin-il', 'pcode', 'high-pcode', 'vex', 'ail']),
    level: z.enum(['instruction', 'high']),
    scope: z.enum(['function', 'block', 'instruction']),
    selectedBlock: z.string().max(64),
    presentation: z.enum(['text', 'structured']),
    query: z.string().max(4096),
    groupBlocks: z.boolean()
  })
  .strict()
export function irWorkspace(value: unknown): z.infer<typeof ir> | undefined {
  const result = ir.safeParse(value)
  return result.success ? result.data : undefined
}
export function hexWorkspace(
  value: unknown
): { address: string; mode: 'virtual' | 'offset'; revision: number } | null {
  const result = z
    .object({
      address,
      mode: z.enum(['virtual', 'offset']),
      revision: z.number().int().nonnegative()
    })
    .safeParse(value)
  return result.success ? result.data : null
}

const searchState = z
  .object({
    kind: z.enum(searchKinds),
    text: z.string().max(1024),
    regex: z.boolean().optional(),
    caseSensitive: z.boolean().optional(),
    start: address.optional(),
    end: address.optional(),
    section: z.string().max(256).optional(),
    segment: z.string().max(256).optional(),
    maxResults: z.number().int().min(1).max(10000).optional(),
    cScope: z.enum(['observed', 'indexed']).optional()
  })
  .strict()
export function searchWorkspace(value: unknown): SearchQuery | undefined {
  const result = searchState.safeParse(value)
  return result.success ? result.data : undefined
}
