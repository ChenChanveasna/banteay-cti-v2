/** Every indicator in the database (GET /observables). Filters live in the URL so a link can open a view. */
import { Box, Chip, Link as MuiLink, MenuItem, Paper, Stack, Table, TableBody, TableCell, TableHead, TableRow,
  TextField } from '@mui/material'
import { Link } from 'react-router-dom'
import { typeColor } from '../theme'
import { Loading, PageTitle, Pager, VerdictChip, ago, lookupLink, qs, useApi, useFilters } from '../ui'
import { typeText } from '../vt'
import type { Page } from '../ui'

interface Observable {
  node_id: number; lookup_key: string; type: string; value: string; verdict: string; score: number
  confidence: number; assessed_at: string | null; first_seen: string; last_seen: string; is_synthetic: boolean
  provenance: string
}

const TYPES = ['ipv4', 'ipv6', 'cidr', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256', 'sha512', 'file_name',
  'file_path', 'asn', 'btc_address', 'registry_key', 'mutex']

export default function Observables() {
  const { get, set, page, rows, offset } = useFilters()
  const { data, error, loading } = useApi<Page<Observable>>('/observables' + qs({
    q: get('q'), type: get('type'), verdict: get('verdict'), sort: get('sort') || 'last_seen',
    limit: rows, offset }))

  return (
    <Box sx={{ maxWidth: 1300 }}>
      <PageTitle title="Indicators" subtitle="IPs, domains, URLs and hashes in the database. An indicator never scored is
        'unknown', never clean." />
      <Paper sx={{ p: 1.5, mb: 2 }}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5}>
          <TextField label="Value contains" defaultValue={get('q')} sx={{ flex: 1 }}
            onKeyDown={(e) => { if (e.key === 'Enter') set('q', (e.target as HTMLInputElement).value.trim()) }}
            helperText="Press Enter (e.g. 154.23 or .cn)" />
          <TextField select label="Type" value={get('type')} onChange={(e) => set('type', e.target.value)} sx={{ minWidth: 150 }}>
            <MenuItem value="">Any</MenuItem>{TYPES.map((t) => <MenuItem key={t} value={t}>{t}</MenuItem>)}
          </TextField>
          <TextField select label="Verdict" value={get('verdict')} onChange={(e) => set('verdict', e.target.value)} sx={{ minWidth: 150 }}>
            <MenuItem value="">Any</MenuItem>
            {['malicious', 'suspicious', 'benign', 'unknown'].map((v) => <MenuItem key={v} value={v}>{v}</MenuItem>)}
          </TextField>
          <TextField select label="Sort" value={get('sort') || 'last_seen'} onChange={(e) => set('sort', e.target.value)} sx={{ minWidth: 150 }}>
            <MenuItem value="last_seen">Last seen</MenuItem><MenuItem value="score">Score</MenuItem>
            <MenuItem value="first_seen">First seen</MenuItem><MenuItem value="value">Value</MenuItem>
          </TextField>
        </Stack>
      </Paper>
      <Loading loading={loading && !data} error={error} />
      {data && <Paper>
        <Table size="small">
          <TableHead><TableRow><TableCell>Indicator</TableCell><TableCell>Type</TableCell><TableCell>Verdict</TableCell>
            <TableCell>Confidence</TableCell><TableCell>From</TableCell><TableCell>Last seen</TableCell></TableRow></TableHead>
          <TableBody>
            {data.items.map((o) => <TableRow key={o.node_id} hover>
              <TableCell sx={{ overflowWrap: 'anywhere' }}>
                <MuiLink component={Link} to={lookupLink(o.lookup_key)}>{o.value}</MuiLink>
                {o.is_synthetic && <Chip size="small" label="DEMO" sx={{ ml: 1 }} />}
              </TableCell>
              <TableCell><Chip size="small" label={typeText(o.type)} sx={{ color: typeColor(o.type) }} /></TableCell>
              <TableCell><VerdictChip verdict={o.verdict} score={o.score} /></TableCell>
              <TableCell>{o.assessed_at ? `${o.confidence}%` : '—'}</TableCell>
              <TableCell>{o.provenance}</TableCell>
              <TableCell>{ago(o.last_seen)}</TableCell>
            </TableRow>)}
          </TableBody>
        </Table>
        <Pager total={data.total} page={page} rows={rows} onPage={(n) => set('page', n)} onRows={(r) => set('rows', r)} />
      </Paper>}
    </Box>
  )
}
