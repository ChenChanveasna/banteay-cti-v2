/** Feed reports (RSS posts, advisories, ransomware trackers): the list, and one report with what it mentions. */
import { Alert, Box, Button, Chip, FormControlLabel, Link as MuiLink, MenuItem, Paper, Stack, Switch, Table, TableBody,
  TableCell, TableHead, TableRow, TextField, Typography } from '@mui/material'
import OpenInNewIcon from '@mui/icons-material/OpenInNew'
import { Link, useParams } from 'react-router-dom'
import { safeUrl } from '../api'
import { typeColor } from '../theme'
import { Loading, PageTitle, Pager, Section, TlpChip, VerdictChip, ago, day, lookupLink, qs, useApi, useFilters } from '../ui'
import { typeText } from '../vt'
import type { Page } from '../ui'

interface Report {
  id: number; title: string; url: string; publisher: string | null; published_at: string | null; ingested_at: string
  tlp: string; summary: string; source: string; source_name: string; indicator_count: number; victim_count: number
}

interface ReportDetail extends Report {
  excerpt: string | null; source_grade: string
  mentions: { node_id: number; lookup_key: string; type: string; display_name: string; verdict: string | null
              threat_score: number | null; context: string; role: string }[]
}

export default function Reports() {
  const { id } = useParams()
  return id ? <ReportView id={id} /> : <ReportList />
}

function ReportList() {
  const { get, set, page, rows, offset } = useFilters()
  const feeds = useApi<{ feeds: { slug: string; name: string }[] }>('/feeds')
  const { data, error, loading } = useApi<Page<Report>>('/reports' + qs({
    q: get('q'), source: get('source'), has_indicators: get('has_indicators'), sort: get('sort') || 'newest', limit: rows, offset }))

  return (
    <Box sx={{ maxWidth: 1300 }}>
      <PageTitle title="Intel reports" subtitle="Collected from the feeds on their schedule. Indicators in a report's text are
        extracted and linked to the graph." />
      <Paper sx={{ p: 1.5, mb: 2 }}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5} alignItems={{ md: 'flex-start' }}>
          <TextField label="Words in the title or summary" defaultValue={get('q')} sx={{ flex: 1 }}
            helperText='Press Enter (lockbit healthcare, "new victim", -test)'
            onKeyDown={(e) => { if (e.key === 'Enter') set('q', (e.target as HTMLInputElement).value.trim()) }} />
          <TextField select label="Feed" value={get('source')} onChange={(e) => set('source', e.target.value)} sx={{ minWidth: 200 }}>
            <MenuItem value="">Any</MenuItem>
            {feeds.data?.feeds.map((f) => <MenuItem key={f.slug} value={f.slug}>{f.name}</MenuItem>)}
          </TextField>
          <FormControlLabel sx={{ minHeight: { md: 56 } }} label="With indicators" control={<Switch checked={get('has_indicators') === 'true'}
            onChange={() => set('has_indicators', get('has_indicators') === 'true' ? '' : 'true')} />} />
          <TextField select label="Sort" value={get('sort') || 'newest'} onChange={(e) => set('sort', e.target.value)} sx={{ minWidth: 140 }}>
            <MenuItem value="newest">Newest</MenuItem><MenuItem value="oldest">Oldest</MenuItem>
            <MenuItem value="ingested">Collected</MenuItem>
          </TextField>
        </Stack>
      </Paper>
      <Loading loading={loading && !data} error={error} />
      {data && <Paper>
        <Table size="small">
          <TableHead><TableRow><TableCell>Title</TableCell><TableCell>Feed</TableCell><TableCell>Published</TableCell>
            <TableCell>Indicators</TableCell></TableRow></TableHead>
          <TableBody>
            {data.items.map((r) => <TableRow key={r.id} hover>
              <TableCell>
                <MuiLink component={Link} to={`/reports/${r.id}`}>{r.title}</MuiLink>
                {r.summary && <Typography variant="caption" color="text.secondary" component="div">{r.summary.slice(0, 200)}</Typography>}
              </TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{r.source_name}</TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>{day(r.published_at)}</TableCell>
              <TableCell>{r.indicator_count || '—'}{r.victim_count > 0 && ` · ${r.victim_count} victim${r.victim_count === 1 ? '' : 's'}`}</TableCell>
            </TableRow>)}
          </TableBody>
        </Table>
        <Pager total={data.total} page={page} rows={rows} onPage={(n) => set('page', n)} onRows={(r) => set('rows', r)} />
      </Paper>}
    </Box>
  )
}

function ReportView({ id }: { id: string }) {
  const { data: r, error, loading } = useApi<ReportDetail>(`/reports/${encodeURIComponent(id)}`)
  const mentions = r?.mentions.filter((m) => m.role === 'mention') ?? []
  const groups = r?.mentions.filter((m) => m.role === 'group') ?? []   // who posted a leak-site listing (ADR 0037)
  const victims = r?.mentions.filter((m) => m.role === 'victim') ?? []
  return (
    <Box sx={{ maxWidth: 1100 }}>
      <Button component={Link} to="/reports" sx={{ mb: 1 }}>← All reports</Button>
      <Loading loading={loading} error={error} />
      {r && <Stack spacing={2}>
        <Paper sx={{ p: 2.5 }}>
          <Typography variant="h5">{r.title}</Typography>
          <Stack direction="row" spacing={1} alignItems="center" sx={{ mt: 0.5, flexWrap: 'wrap', gap: 1 }}>
            <Typography variant="body2" color="text.secondary">
              {r.source_name} (grade {r.source_grade}) · published {day(r.published_at)} · collected {ago(r.ingested_at)}
            </Typography>
            <TlpChip tlp={r.tlp} />
            {groups.map((m) => <Chip key={m.node_id} size="small" color="error" variant="outlined" clickable component={Link}
              to={lookupLink(m.lookup_key)} label={`Posted by ${m.display_name}`} />)}
          </Stack>
          {safeUrl(r.url) && <Button sx={{ mt: 1 }} variant="outlined" endIcon={<OpenInNewIcon />} href={safeUrl(r.url)!}
            target="_blank" rel="noopener noreferrer">Read the original</Button>}
        </Paper>
        {(r.excerpt || r.summary) && <Section title="Text">
          <Typography variant="body2" sx={{ whiteSpace: 'pre-line' }}>{r.excerpt || r.summary}</Typography>
        </Section>}
        <Section title={`Indicators mentioned (${mentions.length})`}>
          {mentions.length === 0 && <Typography variant="body2" color="text.secondary">None were found in the text.</Typography>}
          {mentions.length > 0 && <Table size="small"><TableBody>
            {mentions.map((m) => <TableRow key={m.node_id}>
              <TableCell sx={{ overflowWrap: 'anywhere' }}><MuiLink component={Link} to={lookupLink(m.lookup_key)}>{m.display_name}</MuiLink></TableCell>
              <TableCell><Chip size="small" label={typeText(m.type)} sx={{ color: typeColor(m.type) }} /></TableCell>
              <TableCell>{m.verdict ? <VerdictChip verdict={m.verdict} score={m.threat_score} /> : '—'}</TableCell>
            </TableRow>)}
          </TableBody></Table>}
        </Section>
        {victims.length > 0 && <Section title={`Named as victims (${victims.length})`}>
          <Alert severity="info" sx={{ mb: 1 }}>A leak-site tracker lists these organisations as victims. They are not indicators
            of compromise and are not counted as sightings.</Alert>
          {victims.map((m) => <Chip key={m.node_id} label={m.display_name} sx={{ mr: 1, mb: 1 }} />)}
        </Section>}
      </Stack>}
    </Box>
  )
}
