/** Small pieces every page uses: loading data, verdict chips, sections, paging, dates. */
import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { Alert, Box, Chip, CircularProgress, Paper, Stack, TablePagination, Typography } from '@mui/material'
import { useSearchParams } from 'react-router-dom'
import DotIcon from '@mui/icons-material/Circle'
import LockIcon from '@mui/icons-material/LockOutlined'
import { request } from './api'
import { TLP_COLORS, VERDICT_COLORS } from './theme'

/** GET `path` (null = do not load yet). `reload()` fetches again; an older answer never overwrites a newer one. */
export function useApi<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [nonce, setNonce] = useState(0)
  useEffect(() => {
    if (!path) return
    let live = true
    setLoading(true); setError(null)
    request<T>(path)
      .then((d) => { if (live) setData(d) })
      .catch((e) => { if (live) setError((e as Error).message) })
      .finally(() => { if (live) setLoading(false) })
    return () => { live = false }
  }, [path, nonce])
  return { data, error, loading, reload: () => setNonce((n) => n + 1) }
}

/** Query string from an object, skipping empty values. */
export function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const sp = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') sp.set(k, String(v))
  const s = sp.toString()
  return s ? `?${s}` : ''
}

export const lookupLink = (q: string) => `/lookup?q=${encodeURIComponent(q)}`
/** What the search bar accepts, one of each kind; shown on the dashboard and an empty lookup page. */
export const SEARCH_EXAMPLES = ['facaai3.com', '154.23.182.117', 'CVE-2021-44228', 'T1059', 'APT28', 'lockbit']
export const graphLink = (q: string) => `/graph?q=${encodeURIComponent(q)}`

export function ago(iso: string | null | undefined): string {
  if (!iso) return 'never'
  const diff = (Date.now() - new Date(iso).getTime()) / 1000
  const s = Math.abs(diff)   // negative = in the future (a feed's next run)
  const [n, unit] = s < 3600 ? [s / 60, 'minute'] : s < 86400 ? [s / 3600, 'hour'] : [s / 86400, 'day']
  const k = Math.floor(n)
  if (k < 1) return diff < 0 ? 'in under a minute' : 'just now'
  const text = `${k} ${unit}${k === 1 ? '' : 's'}`
  return diff < 0 ? `in ${text}` : `${text} ago`
}

export const day = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleDateString() : '—')

/** A 0-1 probability as a percentage (EPSS): 0.85974 -> "86.0%", 0.00027 -> "0.03%" (small values keep a digit). */
export const pct = (v: number) => `${(v * 100).toFixed(v < 0.01 ? 2 : 1)}%`

/** ATT&CK text carries markdown links and "(Citation: …)"; show the words only (a link or citation cut
 *  off by a server-side preview included). */
export const plain = (text: string) =>
  text.replace(/\[([^\]]+)\]\([^)\s]*\)?/g, '$1').replace(/\(Citation:[^)]*\)?/g, '')

export function VerdictChip({ verdict, score }: { verdict: string | null; score?: number | null }) {
  const color = VERDICT_COLORS[verdict ?? 'unknown'] ?? VERDICT_COLORS.unknown
  return <Chip size="small" label={`${(verdict ?? 'unknown').toUpperCase()}${score != null && verdict !== 'unknown' ? ` ${score}` : ''}`}
    sx={{ color, bgcolor: `${color}1f`, border: '1px solid', borderColor: `${color}55` }} />
}

/** An indicator's TLP. Outlined, unlike the filled verdict chip, so TLP:GREEN beside BENIGN does not read
 *  as a second verdict; a lock marks what never leaves Banteay (AMBER and RED: no STIX, no Telegram). */
export function TlpChip({ tlp }: { tlp: string }) {
  const color = TLP_COLORS[tlp] ?? TLP_COLORS.amber
  const locked = !['clear', 'green'].includes(tlp)
  return <Chip size="small" variant="outlined" label={`TLP:${tlp.toUpperCase()}`}
    icon={locked ? <LockIcon /> : <DotIcon />}
    sx={{ color, borderColor: `${color}55`, fontWeight: 600, letterSpacing: '0.03em',
          '& .MuiChip-icon': { color, fontSize: locked ? 14 : 8, ml: '6px' } }} />
}

export function Section({ title, action, children }: { title: ReactNode; action?: ReactNode; children: ReactNode }) {
  return <Paper sx={{ p: 2 }}>
    <Stack direction="row" alignItems="center" sx={{ mb: 1 }}>
      <Typography variant="subtitle2" color="text.secondary" sx={{ textTransform: 'uppercase', flex: 1 }}>{title}</Typography>
      {action}
    </Stack>
    {children}
  </Paper>
}

export function PageTitle({ title, subtitle }: { title: string; subtitle?: ReactNode }) {
  return <Box sx={{ mb: 2 }}>
    <Typography variant="h5">{title}</Typography>
    {subtitle && <Typography variant="body2" color="text.secondary">{subtitle}</Typography>}
  </Box>
}

/** Spinner / error line for a useApi result. */
export function Loading({ loading, error }: { loading: boolean; error: string | null }) {
  if (error) return <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>
  if (loading) return <CircularProgress size={22} sx={{ m: 2 }} />
  return null
}

/** Paging for the browse lists ({items, total, limit, offset}). */
export function Pager({ total, page, rows, onPage, onRows }: {
  total: number; page: number; rows: number; onPage: (p: number) => void; onRows: (r: number) => void
}) {
  return <TablePagination component="div" count={total} page={page} rowsPerPage={rows}
    rowsPerPageOptions={[25, 50, 100, 200]} onPageChange={(_, p) => onPage(p)}
    onRowsPerPageChange={(e) => onRows(Number(e.target.value))} />
}

export interface Page<T> { items: T[]; total: number; limit: number; offset: number }

/** A list page's filters, kept in the URL (so a link can open a filtered view). Changing any filter
 *  goes back to the first page. */
export function useFilters(defaultRows = 50) {
  const [p, setP] = useSearchParams()
  const get = (k: string) => p.get(k) ?? ''
  const set = (k: string, v: string | number) => {
    const next = new URLSearchParams(p)
    if (v === '' || (k === 'page' && v === 0)) next.delete(k); else next.set(k, String(v))
    if (k !== 'page') next.delete('page')
    setP(next, { replace: true })
  }
  const page = Number(p.get('page') ?? 0)
  const rows = Number(p.get('rows') ?? defaultRows)
  return { get, set, page, rows, offset: page * rows }
}
