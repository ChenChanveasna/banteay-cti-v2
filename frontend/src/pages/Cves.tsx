/** Vulnerabilities from CISA KEV, NVD and EPSS, with patch-priority filters (GET /cves). */
import { Box, Chip, FormControlLabel, Link as MuiLink, MenuItem, Paper, Stack, Switch, Table, TableBody, TableCell,
  TableHead, TableRow, TextField, Tooltip, Typography } from '@mui/material'
import { Link } from 'react-router-dom'
import { SEVERITY_COLORS } from '../theme'
import { Loading, PageTitle, Pager, lookupLink, pct, qs, useApi, useFilters } from '../ui'
import type { Page } from '../ui'

interface Cve {
  node_id: number; cve_id: string; name: string | null; description: string | null; vendor: string | null
  product: string | null; cvss: number | null; severity: string | null; in_kev: boolean; kev_date_added: string | null
  kev_due_date: string | null; ransomware_use: boolean; epss: number | null; epss_percentile: number | null
  epss_date: string | null
}

export default function Cves() {
  const { get, set, page, rows, offset } = useFilters()
  const { data, error, loading } = useApi<Page<Cve>>('/cves' + qs({
    q: get('q'), kev: get('kev'), ransomware: get('ransomware'), sort: get('sort') || 'added', limit: rows, offset }))
  const toggle = (k: string) => set(k, get(k) === 'true' ? '' : 'true')

  return (
    <Box sx={{ maxWidth: 1300 }}>
      <PageTitle title="Vulnerabilities" subtitle="CISA Known Exploited Vulnerabilities, NVD and FIRST EPSS. 'Patch by' is
        CISA's deadline for US federal agencies; EPSS is the chance of exploitation in the next 30 days." />
      <Paper sx={{ p: 1.5, mb: 2 }}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5} alignItems={{ md: 'flex-start' }}>
          <TextField label="CVE id, vendor, product or words" defaultValue={get('q')} sx={{ flex: 1 }} helperText="Press Enter (fortinet, log4j)"
            onKeyDown={(e) => { if (e.key === 'Enter') set('q', (e.target as HTMLInputElement).value.trim()) }} />
          <FormControlLabel sx={{ minHeight: { md: 56 } }} control={<Switch checked={get('kev') === 'true'} onChange={() => toggle('kev')} />} label="In KEV" />
          <FormControlLabel sx={{ minHeight: { md: 56 } }} control={<Switch checked={get('ransomware') === 'true'} onChange={() => toggle('ransomware')} />}
            label="Used by ransomware" />
          <TextField select label="Sort" value={get('sort') || 'added'} onChange={(e) => set('sort', e.target.value)} sx={{ minWidth: 170 }}>
            <MenuItem value="added">Added to KEV</MenuItem><MenuItem value="due">Patch deadline</MenuItem>
            <MenuItem value="cvss">CVSS</MenuItem><MenuItem value="epss">EPSS (likelihood)</MenuItem>
            <MenuItem value="newest">Published</MenuItem>
          </TextField>
        </Stack>
      </Paper>
      <Loading loading={loading && !data} error={error} />
      {data && <Paper>
        <Table size="small">
          <TableHead><TableRow><TableCell>CVE</TableCell><TableCell>Name</TableCell><TableCell>Vendor / product</TableCell>
            <TableCell>CVSS</TableCell><TableCell>EPSS</TableCell><TableCell>KEV added</TableCell><TableCell>Patch by</TableCell></TableRow></TableHead>
          <TableBody>
            {data.items.map((c) => <TableRow key={c.node_id} hover>
              <TableCell sx={{ whiteSpace: 'nowrap' }}><MuiLink component={Link} to={lookupLink(c.cve_id)}>{c.cve_id}</MuiLink></TableCell>
              <TableCell>{c.name ?? <Typography variant="body2" color="text.secondary">{c.description?.slice(0, 140)}</Typography>}
                {c.ransomware_use && <Chip size="small" color="error" label="ransomware" sx={{ ml: 1 }} />}</TableCell>
              <TableCell>{[c.vendor, c.product].filter(Boolean).join(' · ')}</TableCell>
              <TableCell>{c.cvss != null
                ? <Chip size="small" label={`${c.cvss} ${c.severity ?? ''}`} sx={{ color: SEVERITY_COLORS[(c.severity ?? '').toLowerCase()] }} />
                : '—'}</TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{c.epss != null
                ? <Tooltip title={`Higher than ${pct(c.epss_percentile ?? 0)} of all CVEs (scored ${c.epss_date})`}>
                  <span>{pct(c.epss)}</span></Tooltip>
                : '—'}</TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{c.kev_date_added ?? '—'}</TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{c.kev_due_date ?? '—'}</TableCell>
            </TableRow>)}
          </TableBody>
        </Table>
        <Pager total={data.total} page={page} rows={rows} onPage={(n) => set('page', n)} onRows={(r) => set('rows', r)} />
      </Paper>}
    </Box>
  )
}
