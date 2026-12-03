export function csvCell(value: unknown): string {
  const text =
    value === undefined || value === null
      ? 'Unknown'
      : typeof value === 'object'
        ? JSON.stringify(value)
        : String(value)
  const safe = /^\s*[-=+@]/.test(text) ? `'${text}` : text
  return `"${safe.replaceAll('"', '""')}"`
}
export function jsonLine(value: unknown): string {
  return JSON.stringify(value) + '\n'
}
export const comparisonCsvFields = [
  'binary_sha256',
  'binary_format',
  'architecture',
  'engine',
  'engine_version',
  'backend_type',
  'decompiler_version',
  'session_id',
  'analysis_revision',
  'configuration_hash',
  'analysis_configuration',
  'analysis_mode',
  'python_version',
  'dependencies',
  'address_space',
  'function_ranges',
  'normalized_function_ranges',
  'field_status',
  'metadata_field_status',
  'completeness',
  'ir_stage',
  'differences',
  'function_name',
  'function_address',
  'normalized_address',
  'match_status',
  'status',
  'error',
  'analysis_time_ms',
  'query_time_ms',
  'warnings'
] as const
export function comparisonCsvRow(value: Record<string, unknown>): string {
  return comparisonCsvFields.map((key) => csvCell(value[key])).join(',') + '\n'
}
