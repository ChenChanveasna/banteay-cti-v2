/**
 * How a node looks and is named, following VirusTotal Graph (docs.virustotal.com/docs/graph-nodes):
 *  - an IP address is drawn as its country's flag (a black rectangle when the country is unknown);
 *  - a file is a rectangle with its file-type icon, named by its file name when one is known;
 *  - types are called file / url / domain / IP address, not md5 / sha256 / ipv4.
 * One deliberate difference: VirusTotal draws a domain as its favicon. Fetching a favicon means
 * contacting the (possibly malicious) domain from the analyst's browser, so domains keep a drawn icon.
 *
 * Flags are the `flag-icons` SVGs (MIT), bundled at build time: nothing is fetched from a CDN, so
 * the offline demo keeps its flags.
 */
import { Box, Tooltip } from '@mui/material'

const FLAG_FILES = import.meta.glob('../node_modules/flag-icons/flags/4x3/*.svg',
  { eager: true, query: '?url', import: 'default' }) as Record<string, string>
const FLAGS: Record<string, string> = Object.fromEntries(
  Object.entries(FLAG_FILES).map(([path, url]) => [path.slice(path.lastIndexOf('/') + 1, -4).toUpperCase(), url]))

let countryNames: Intl.DisplayNames | null = null
export function countryName(code: string): string {
  try {
    countryNames ??= new Intl.DisplayNames(['en'], { type: 'region' })
    return countryNames.of(code.toUpperCase()) ?? code
  } catch {
    return code
  }
}

/** The bundled flag for an ISO 3166 alpha-2 code, or undefined. */
export const flagUrl = (code?: string | null) => (code ? FLAGS[code.toUpperCase()] : undefined)

/** A small flag with the country's name on hover; nothing when the country is unknown. */
export function Flag({ country, height = 14 }: { country?: string | null; height?: number }) {
  const url = flagUrl(country)
  if (!country || !url) return null
  return <Tooltip title={`${countryName(country)} (IP geolocation)`}>
    <Box component="img" src={url} alt={country} sx={{ height, width: height * 4 / 3, verticalAlign: 'middle',
      borderRadius: '2px', boxShadow: '0 0 0 1px rgba(255,255,255,0.15)' }} />
  </Tooltip>
}

const FILE_TYPES = ['md5', 'sha1', 'sha256', 'sha512']

/** VirusTotal's name for a node type. */
export function vtType(type: string): string {
  if (type === 'ipv4' || type === 'ipv6') return 'IP address'
  if (FILE_TYPES.includes(type)) return 'file'
  if (type === 'url' || type === 'domain') return type === 'url' ? 'URL' : 'domain'
  return type.replace(/_/g, ' ')
}

export const isFile = (type: string) => FILE_TYPES.includes(type)
export const isIp = (type: string) => type === 'ipv4' || type === 'ipv6'

/** The badge on a file icon, from VirusTotal's `type_description` ("Win32 EXE" -> EXE, "RAR" -> RAR). */
export function fileBadge(fileType?: string | null): string {
  const t = (fileType ?? '').toLowerCase()
  const rules: [RegExp, string][] = [
    [/dll/, 'DLL'], [/exe|pe32|win32|win64/, 'EXE'], [/\bmsi\b|installer/, 'MSI'], [/pdf/, 'PDF'],
    [/word|docx?|rtf/, 'DOC'], [/excel|xlsx?/, 'XLS'], [/powerpoint|pptx?/, 'PPT'], [/\bzip\b/, 'ZIP'],
    [/\brar\b/, 'RAR'], [/7-?zip|\b7z\b/, '7Z'], [/gzip|\btar\b/, 'TGZ'], [/\biso\b|disk image/, 'ISO'],
    [/android|apk|dex/, 'APK'], [/elf/, 'ELF'], [/mach-?o|macos|dmg/, 'MAC'], [/javascript|\bjs\b/, 'JS'],
    [/powershell/, 'PS1'], [/shell script|\bbash\b/, 'SH'], [/python/, 'PY'], [/vba|vbs|visual basic/, 'VBS'],
    [/html/, 'HTML'], [/lnk|shortcut/, 'LNK'], [/\bjar\b|java/, 'JAR'], [/batch|\bbat\b/, 'BAT'], [/text/, 'TXT'],
  ]
  return rules.find(([re]) => re.test(t))?.[1] ?? 'FILE'
}

/** A file's label: its name when a source reported one, else its hash (VirusTotal does the same). */
export const fileLabel = (hash: string, name?: string | null) => name || hash

/** A type chip's text: VirusTotal's name, keeping the hash algorithm for files ("file · sha256"). */
export const typeText = (type: string) => (isFile(type) ? `file · ${type}` : vtType(type))
