import { z } from 'zod'
import { searchKinds } from '../../shared/search.ts'
const address = z.string().regex(/^0x[0-9a-f]{1,16}$/i)
export const searchQuerySchema = z
  .object({
    kind: z.enum(searchKinds),
    text: z.string().min(1).max(1024),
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
  .superRefine((q, ctx): void => {
    if (q.start && q.end && BigInt(q.end) <= BigInt(q.start))
      ctx.addIssue({ code: 'custom', message: 'Range end must exceed start' })
    if (
      q.kind === 'bytes' &&
      (q.regex ||
        !q.text
          .trim()
          .split(/\s+/)
          .every((t) => /^[\da-f?]{2}$/i.test(t)))
    )
      ctx.addIssue({
        code: 'custom',
        message: 'Invalid wildcard byte pattern; use AB, A?, ?B or ??'
      })
  })
export const searchAnnotationsSchema = z
  .array(
    z
      .object({
        address,
        comment: z.string().max(8192).optional(),
        bookmark: z.string().max(8192).optional()
      })
      .strict()
  )
  .max(10000)
  .refine(
    (rows) =>
      rows.reduce(
        (n, r) => n + Buffer.byteLength(r.comment || '') + Buffer.byteLength(r.bookmark || ''),
        0
      ) <=
      2 * 1024 * 1024,
    'Annotation payload exceeds 2 MiB'
  )
export const cIndexOptionsSchema = z
  .object({ maxFunctions: z.number().int().min(1).max(20000).optional() })
  .strict()
