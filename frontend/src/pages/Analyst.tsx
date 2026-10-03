/**
 * What the team has decided (ADR 0025): every current analyst verdict beside the sources' own
 * verdict, and a feed of every verdict change and note. Read-only; decisions are made on an
 * indicator's lookup page. Filters live in the URL so a link can open a view.
 */
import { Box, Chip, FormControlLabel, Link as MuiLink, MenuItem, Paper, Stack, Switch, Tab, Table, TableBody,
  TableCell, TableHead, TableRow, Tabs, TextField, Typography } from '@mui/material'
import { Link } from 'react-router-dom'
import { typeColor } from '../theme'
import { Loading, PageTitle, Pager, VerdictChip, ago, lookupLink, qs, useApi, useFilters } from '../ui'
import type { Page } from '../ui'
import { typeText } from '../vt'

interface Decision {
  id: number; node_id: number; lookup_key: string; type: string; value: string; source_verdict: string
  score: number; verdict: string; reason: string; username: string; created_at: string
}
interface Activity {
  kind: 'verdict' | 'note'; id: number; node_id: number; lookup_key: string; verdict: string | null
  text: string; username: string; created_at: string
}

/** The value part of "domain:facaai3.com". */
const valueOf = (key: string) => key.slice(key.indexOf(':') + 1)

export default function Analyst() {
  const { get, set } = useFilters()
  const tab = get('tab') || 'decisions'
  return (
    <Box sx={{ maxWidth: 1300 }}>
      <PageTitle title="Analyst decisions" subtitle="What the team has decided about indicators, and why. The sources'
        own verdicts are never changed; decide on an indicator's lookup page." />
      <Tabs value={tab} onChange={(_, v) => set('tab', v)} sx={{ mb: 2 }}>
        <Tab value="decisions" label="Current verdicts" />
        <Tab value="activity" label="Activity" />
      </Tabs>
      {tab === 'activity' ? <ActivityList /> : <Decisions />}
    </Box>
  )
}

function Decisions() {
  const { get, set, page, rows, offset } = useFilters()
  const { data, error, loading } = useApi<Page<Decision>>('/analyst/decisions' + qs({
    verdict: get('verdict'), disagreeing: get('disagreeing'), limit: rows, offset }))
  return <>
    <Paper sx={{ p: 1.5, mb: 2 }}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} alignItems={{ md: 'center' }}>
        <TextField select label="Analyst verdict" value={get('verdict')} onChange={(e) => set('verdict', e.target.value)}
          sx={{ minWidth: 180 }}>
          <MenuItem value="">Any</MenuItem>
          {['malicious', 'suspicious', 'benign'].map((v) => <MenuItem key={v} value={v}>{v}</MenuItem>)}
        </TextField>
        <FormControlLabel label="Only where the analyst and the sources disagree (false positives, missed threats)"
          control={<Switch checked={get('disagreeing') === 'true'}
            onChange={(e) => set('disagreeing', e.target.checked ? 'true' : '')} />} />
      </Stack>
    </Paper>
    <Loading loading={loading && !data} error={error} />
    {data && <Paper>
      {data.items.length === 0 ? <Typography sx={{ p: 2 }} color="text.secondary">No decisions match.</Typography> :
      <Table size="small">
        <TableHead><TableRow><TableCell>Indicator</TableCell><TableCell>Type</TableCell><TableCell>Sources</TableCell>
          <TableCell>Analyst</TableCell><TableCell>Reason</TableCell><TableCell>By</TableCell><TableCell>When</TableCell>
        </TableRow></TableHead>
        <TableBody>
          {data.items.map((d) => <TableRow key={d.id} hover>
            <TableCell sx={{ overflowWrap: 'anywhere' }}>
              <MuiLink component={Link} to={lookupLink(d.lookup_key)}>{d.value}</MuiLink></TableCell>
            <TableCell><Chip size="small" label={typeText(d.type)} sx={{ color: typeColor(d.type) }} /></TableCell>
            <TableCell><VerdictChip verdict={d.source_verdict} score={d.score} /></TableCell>
            <TableCell sx={{ whiteSpace: 'nowrap' }}><VerdictChip verdict={d.verdict} />
              {d.verdict === 'benign' && ['malicious', 'suspicious'].includes(d.source_verdict) &&
                <Chip size="small" variant="outlined" label="FALSE POSITIVE" sx={{ ml: 1 }} />}</TableCell>
            <TableCell sx={{ maxWidth: 420 }}>{d.reason}</TableCell>
            <TableCell>{d.username || 'deleted account'}</TableCell>
            <TableCell sx={{ whiteSpace: 'nowrap' }}>{ago(d.created_at)}</TableCell>
          </TableRow>)}
        </TableBody>
      </Table>}
      <Pager total={data.total} page={page} rows={rows} onPage={(n) => set('page', n)} onRows={(r) => set('rows', r)} />
    </Paper>}
  </>
}

function ActivityList() {
  const { set, page, rows, offset } = useFilters()
  const { data, error, loading } = useApi<Page<Activity>>('/analyst/activity' + qs({ limit: rows, offset }))
  return <>
    <Loading loading={loading && !data} error={error} />
    {data && <Paper>
      {data.items.length === 0 ? <Typography sx={{ p: 2 }} color="text.secondary">Nothing yet.</Typography> :
      <Table size="small">
        <TableHead><TableRow><TableCell>When</TableCell><TableCell>Who</TableCell><TableCell>Indicator</TableCell>
          <TableCell>What</TableCell><TableCell>Text</TableCell></TableRow></TableHead>
        <TableBody>
          {data.items.map((a) => <TableRow key={`${a.kind}-${a.id}`} hover>
            <TableCell sx={{ whiteSpace: 'nowrap' }}>{ago(a.created_at)}</TableCell>
            <TableCell>{a.username || 'deleted account'}</TableCell>
            <TableCell sx={{ overflowWrap: 'anywhere' }}>
              <MuiLink component={Link} to={lookupLink(a.lookup_key)}>{valueOf(a.lookup_key)}</MuiLink></TableCell>
            <TableCell sx={{ whiteSpace: 'nowrap' }}>{a.kind === 'note' ? <Chip size="small" variant="outlined" label="note" />
              : a.verdict ? <VerdictChip verdict={a.verdict} /> : <Chip size="small" label="withdrawn" />}</TableCell>
            <TableCell sx={{ maxWidth: 520, whiteSpace: 'pre-line' }}>{a.text}</TableCell>
          </TableRow>)}
        </TableBody>
      </Table>}
      <Pager total={data.total} page={page} rows={rows} onPage={(n) => set('page', n)} onRows={(r) => set('rows', r)} />
    </Paper>}
  </>
}
