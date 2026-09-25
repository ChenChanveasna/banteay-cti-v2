/**
 * Bulk lookup (ADR 0014): paste many indicators, get one batch that runs in the background.
 * VirusTotal's free tier is 4 requests a minute, so a big batch of new indicators takes a while: the
 * page polls every 3 s while it runs, and a batch paused by quota or a server restart can be resumed.
 */
import { useEffect, useState } from 'react'
import { Alert, Box, Button, Checkbox, Chip, FormControlLabel, LinearProgress, Link as MuiLink, Paper, Stack, Table,
  TableBody, TableCell, TableHead, TableRow, TextField, Typography } from '@mui/material'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { request, token } from '../api'
import { useAuth } from '../auth'
import { Loading, PageTitle, Section, VerdictChip, ago, lookupLink, useApi } from '../ui'

const FINISHED = ['completed', 'completed_with_errors', 'failed', 'cancelled']

interface BatchSummary { id: number; status: string; label: string | null; started_at: string; finished_at: string | null
                         total: number; pending: number; errors: number }
interface BatchReport {
  job: { id: number; status: string; label: string | null; refresh: boolean; paused: unknown; started_at: string
         finished_at: string | null; errors: number; events: { at: string; level: string; message: string }[] }
  counts: Record<string, number>
  verdicts: Record<string, number>
  rows: { line: number; raw_input: string; status: string; note: string | null; ioc_type: string | null
          lookup_key: string | null; verdict: string | null; score: number | null; confidence: number | null }[]
}

export default function Batches() {
  const { id } = useParams()
  return id ? <BatchView id={id} /> : <BatchList />
}

function BatchList() {
  const { can } = useAuth()
  const navigate = useNavigate()
  const list = useApi<{ batches: BatchSummary[] }>('/batches?limit=50')
  const [text, setText] = useState('')
  const [label, setLabel] = useState('')
  const [refresh, setRefresh] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const lines = text.split('\n').filter((l) => l.trim()).length

  const submit = async () => {
    setBusy(true); setError(null)
    try {
      const r = await request<{ id: number }>('/batches', { method: 'POST', body: JSON.stringify({ text, label: label || null, refresh }) })
      navigate(`/batch/${r.id}`)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Box sx={{ maxWidth: 1200 }}>
      <PageTitle title="Bulk lookup" subtitle="Paste up to 1000 indicators, one per line (defanged is fine: 1.2.3[.]4, hxxp://…).
        Known ones are served from the database; new ones are sent to the sources in the background." />
      <Stack spacing={2}>
        {can('batch:write') && <Section title="New batch">
          <Stack spacing={1.5}>
            {error && <Alert severity="error">{error}</Alert>}
            <TextField multiline minRows={6} maxRows={16} value={text} onChange={(e) => setText(e.target.value)}
              placeholder={'facaai3.com\n154.23.182[.]117\n44d88612fea8a8f36de82e1278abb02f'}
              inputProps={{ style: { fontFamily: 'monospace', fontSize: 13 } }} />
            <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5} alignItems={{ md: 'center' }}>
              <TextField label="Label (optional)" value={label} onChange={(e) => setLabel(e.target.value)} sx={{ minWidth: 260 }} />
              <FormControlLabel control={<Checkbox checked={refresh} onChange={(e) => setRefresh(e.target.checked)} />}
                label="Refresh indicators already in the database (spends quota)" />
              <Box sx={{ flex: 1 }} />
              <Typography variant="body2" color="text.secondary">{lines} line{lines === 1 ? '' : 's'}</Typography>
              <Button variant="contained" disabled={busy || lines === 0} onClick={submit}>{busy ? 'Starting…' : 'Start batch'}</Button>
            </Stack>
          </Stack>
        </Section>}
        <Section title="Recent batches">
          <Loading loading={list.loading && !list.data} error={list.error} />
          {list.data && <Table size="small">
            <TableHead><TableRow><TableCell>#</TableCell><TableCell>Label</TableCell><TableCell>Status</TableCell>
              <TableCell>Progress</TableCell><TableCell>Errors</TableCell><TableCell>Started</TableCell></TableRow></TableHead>
            <TableBody>
              {list.data.batches.length === 0 && <TableRow><TableCell colSpan={6}>No batches yet.</TableCell></TableRow>}
              {list.data.batches.map((b) => <TableRow key={b.id} hover>
                <TableCell><MuiLink component={Link} to={`/batch/${b.id}`}>{b.id}</MuiLink></TableCell>
                <TableCell>{b.label ?? '—'}</TableCell>
                <TableCell><Chip size="small" label={b.status.replace(/_/g, ' ')} /></TableCell>
                <TableCell>{b.total - b.pending} / {b.total}</TableCell>
                <TableCell>{b.errors}</TableCell>
                <TableCell>{ago(b.started_at)}</TableCell>
              </TableRow>)}
            </TableBody>
          </Table>}
        </Section>
      </Stack>
    </Box>
  )
}

function BatchView({ id }: { id: string }) {
  const { can } = useAuth()
  const { data, error, loading, reload } = useApi<BatchReport>(`/batches/${encodeURIComponent(id)}`)
  const [actionError, setActionError] = useState<string | null>(null)
  const running = data && !FINISHED.includes(data.job.status)

  useEffect(() => {   // poll while it runs
    if (!running) return
    const t = setTimeout(reload, 3000)
    return () => clearTimeout(t)
  }, [data]) // eslint-disable-line

  const act = async (what: 'resume' | 'cancel') => {
    setActionError(null)
    try { await request(`/batches/${id}/${what}`, { method: 'POST' }); reload() } catch (e) { setActionError((e as Error).message) }
  }

  // The CSV route needs the token, so it is fetched and saved rather than opened as a plain link.
  const downloadCsv = async () => {
    const res = await fetch(`/api/v1/batches/${id}?format=csv`, { headers: { Authorization: `Bearer ${token.get()}` } })
    if (!res.ok) { setActionError(`Download failed (${res.status})`); return }
    const a = document.createElement('a')
    a.href = URL.createObjectURL(await res.blob())
    a.download = `banteay-batch-${id}.csv`
    a.click()
    URL.revokeObjectURL(a.href)
  }

  const total = data?.rows.length ?? 0
  const done = data?.rows.filter((r) => r.status !== 'pending').length ?? 0
  return (
    <Box sx={{ maxWidth: 1200 }}>
      <Button component={Link} to="/batch" sx={{ mb: 1 }}>← All batches</Button>
      <Loading loading={loading && !data} error={error} />
      {data && <Stack spacing={2}>
        <Paper sx={{ p: 2.5 }}>
          <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} justifyContent="space-between">
            <Box>
              <Typography variant="h5">Batch {data.job.id}{data.job.label ? ` — ${data.job.label}` : ''}</Typography>
              <Typography variant="body2" color="text.secondary">
                {data.job.status.replace(/_/g, ' ')} · started {ago(data.job.started_at)}{data.job.refresh ? ' · refreshing known indicators' : ''}
              </Typography>
            </Box>
            <Stack direction="row" spacing={1} alignItems="flex-start">
              <Button variant="outlined" onClick={downloadCsv}>Download CSV</Button>
              {can('batch:write') && running && <Button color="warning" variant="outlined" onClick={() => act('cancel')}>Cancel</Button>}
              {can('batch:write') && !FINISHED.includes(data.job.status) && data.job.status !== 'running' &&
                <Button variant="contained" onClick={() => act('resume')}>Resume</Button>}
            </Stack>
          </Stack>
          <LinearProgress variant="determinate" value={total ? (100 * done) / total : 0} sx={{ mt: 2, height: 8 }} />
          <Stack direction="row" sx={{ mt: 1.5, flexWrap: 'wrap', gap: 1 }}>
            <Typography variant="body2">{done} / {total} lines</Typography>
            {Object.entries(data.verdicts).map(([v, n]) => <Box key={v}><VerdictChip verdict={v} /> {n}</Box>)}
            {Object.entries(data.counts).map(([s, n]) => <Chip key={s} size="small" variant="outlined" label={`${s.replace(/_/g, ' ')}: ${n}`} />)}
          </Stack>
          {actionError && <Alert severity="error" sx={{ mt: 1 }}>{actionError}</Alert>}
          {data.job.events.filter((e) => e.level !== 'info').slice(-3).map((e, i) =>
            <Alert key={i} severity="warning" sx={{ mt: 1 }}>{e.message}</Alert>)}
        </Paper>
        <Paper>
          <Table size="small">
            <TableHead><TableRow><TableCell>Line</TableCell><TableCell>Input</TableCell><TableCell>Status</TableCell>
              <TableCell>Verdict</TableCell><TableCell>Note</TableCell></TableRow></TableHead>
            <TableBody>
              {data.rows.map((r) => <TableRow key={r.line}>
                <TableCell>{r.line}</TableCell>
                <TableCell sx={{ overflowWrap: 'anywhere', fontFamily: 'monospace' }}>
                  {r.lookup_key ? <MuiLink component={Link} to={lookupLink(r.lookup_key)}>{r.raw_input}</MuiLink> : r.raw_input}
                </TableCell>
                <TableCell><Chip size="small" variant="outlined" label={r.status.replace(/_/g, ' ')} /></TableCell>
                <TableCell>{r.verdict ? <VerdictChip verdict={r.verdict} score={r.score} /> : '—'}</TableCell>
                <TableCell><Typography variant="caption" color="text.secondary">{r.note}</Typography></TableCell>
              </TableRow>)}
            </TableBody>
          </Table>
        </Paper>
      </Stack>}
    </Box>
  )
}
