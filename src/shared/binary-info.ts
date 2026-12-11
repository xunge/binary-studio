import { z } from 'zod'
import type { BinaryInfo } from './types'
const address = z.string().regex(/^0x[\da-f]{1,16}$/i)
const text = z.string().max(1048576)
export const schema = z.object({
  path: text,
  name: text,
  format: text,
  arch: text,
  bits: z.number().int().min(0).max(256),
  entry: address,
  base: address.optional(),
  linkedBase: address.optional(),
  mappedBase: address.optional(),
  endian: text.optional(),
  size: z.string().regex(/^\d+$/),
  engineVersion: text,
  decompilerAvailable: z.boolean(),
  addressSpace: text.optional(),
  loaderObject: text.optional(),
  engineId: z.enum(['rizin', 'radare2', 'ghidra', 'angr']).optional(),
  languageId: text.optional(),
  compilerSpec: text.optional()
})
/** Cached JSON is external data even after the project envelope has been validated. */
export function cachedBinaryInfo(value: unknown): BinaryInfo | undefined {
  const parsed = schema.safeParse(value)
  return parsed.success ? parsed.data : undefined
}
