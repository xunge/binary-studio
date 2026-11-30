const instructionPrefixes = new Set([
  'lock',
  'rep',
  'repe',
  'repz',
  'repne',
  'repnz',
  'bnd',
  'notrack',
  'data16',
  'addr16',
  'addr32'
])

export interface ParsedAssembly {
  mnemonic: string
  operands: string
}

export function parseAssemblyText(source: string): ParsedAssembly {
  const text = source.trim().replace(/\s+/g, ' ')
  if (!text) return { mnemonic: '', operands: '' }
  const parts = text.split(' ')
  let mnemonicEnd = 1
  while (
    mnemonicEnd < parts.length - 1 &&
    instructionPrefixes.has(parts[mnemonicEnd - 1].toLowerCase()) &&
    instructionPrefixes.has(parts[mnemonicEnd].toLowerCase())
  )
    mnemonicEnd++
  if (instructionPrefixes.has(parts[0].toLowerCase()) && parts.length > 1) mnemonicEnd++
  const mnemonic = parts.slice(0, mnemonicEnd).join(' ')
  return { mnemonic, operands: parts.slice(mnemonicEnd).join(' ') }
}

export function formatInstructionParts(mnemonic: string, operands: string): ParsedAssembly {
  const cleanMnemonic = mnemonic.trim()
  const cleanOperands = operands.trim()
  if (!cleanOperands) return parseAssemblyText(cleanMnemonic)
  if (/\s/.test(cleanMnemonic)) {
    const parsed = parseAssemblyText(cleanMnemonic)
    return {
      mnemonic: parsed.operands ? parsed.mnemonic : cleanMnemonic,
      operands: parsed.operands ? `${parsed.operands} ${cleanOperands}` : cleanOperands
    }
  }
  return { mnemonic: cleanMnemonic, operands: cleanOperands }
}

export function formatInstructionLine(mnemonic: string, operands: string): string {
  const parsed = formatInstructionParts(mnemonic, operands)
  return parsed.operands ? `${parsed.mnemonic} ${parsed.operands}` : parsed.mnemonic
}
