/**
 * Retro-hunt (ADR 0033): paste a firewall, proxy or DNS log and see which of its indicators the
 * database already knows. Database only: nothing from the log is sent to any source, so the answer
 * is immediate and costs no quota. The indicators the database does not know can be sent to a batch.
 */
import { useState } from 'react'
import { Alert, Box, Button, Chip, Link as MuiLink, Paper, Stack, Table, TableBody, TableCell, TableHead, TableRow,
  TextField, Tooltip, Typography } from '@mui/material'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { request } from '../api'
import { useAuth } from '../auth'
import { Loading, PageTitle, Section, VerdictChip, ago, lookupLink, useApi } from '../ui'

const MAX_BYTES = 2 * 1024 * 1024

interface Hit { lookup_key: string; value: string; ioc_type: string; line_count: number; lines: number[]; example: string
                verdict: string | null; score: number | null; analyst_verdict: string | null; analyst_reason: string | null
                flagged: boolean; assessed_at: string | null }
interface HuntResult { id: number; label: string | null; started_at: string; lines: number; lines_cut: number
                       indicators: number; known: number; flagged: number; unknown_count: number; internal_unknown: number
                       hits: Hit[]; hits_total: number; unknown: string[] }
interface HuntSummary { id: number; label: string | null; started_at: string; lines: number; indicators: number
                        known: number; flagged: number }

export default function Hunts() {
  const { id } = useParams()
  return id ? <HuntView id={id} /> : <HuntList />
}

function HuntList() {
  const { can } = useAuth()
  const navigate = useNavigate()
  const list = useApi<{ hunts: HuntSummary[] }>('/hunts?limit=50')
  const [text, setText] = useState('')
  const [label, setLabel] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const lines = text.split('\n').filter((l) => l.trim()).length

  // A file is read in the browser and pasted into the box, so it goes through the same route and limits.
  const openFile = async (file: File | undefined) => {
    if (!file) return
    if (file.size > MAX_BYTES) { setError(`${file.name} is larger than 2 MB; split it into parts.`); return }
    setError(null)
    setText(await file.text())
    if (!label) setLabel(file.name)
  }

  const submit = async () => {
    setBusy(true); setError(null)
    try {
      const r = await request<HuntResult>('/hunts', { method: 'POST', body: JSON.stringify({ text, label: label || null }) })
      navigate(`/hunt/${r.id}`)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Box sx={{ maxWidth: 1200 }}>
      <PageTitle title="Retro-hunt" subtitle="Paste a firewall, proxy or DNS log (up to 2 MB). Every indicator in it is matched
        against what Banteay already knows. Nothing from the log is sent to any source." />
      <Stack spacing={2}>
        {can('batch:write') && <Section title="New hunt">
          <Stack spacing={1.5}>
            {error && <Alert severity="error">{error}</Alert>}
            <TextField multiline minRows={8} maxRows={18} value={text} onChange={(e) => setText(e.target.value)}
              placeholder={'2026-10-01 09:14:02 ALLOW TCP 10.0.5.22:51234 -> 154.23.182.117:443\n' +
                '10.0.5.22 - - [01/Oct/2026:09:20:00 +0000] "CONNECT facaai3.com:443 HTTP/1.1" 200'}
              inputProps={{ style: { fontFamily: 'monospace', fontSize: 13 } }} />
            <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5} alignItems={{ md: 'center' }}>
              <TextField label="Label (optional)" value={label} onChange={(e) => setLabel(e.target.value)} sx={{ minWidth: 260 }} />
              <Button variant="outlined" component="label">Open a log file
                <input hidden type="file" accept=".log,.txt,.csv,text/*" onChange={(e) => openFile(e.target.files?.[0])} />
              </Button>
              <Box sx={{ flex: 1 }} />
              <Typography variant="body2" color="text.secondary">{lines} line{lines === 1 ? '' : 's'}</Typography>
              <Button variant="contained" disabled={busy || lines === 0} onClick={submit}>{busy ? 'Hunting…' : 'Hunt'}</Button>
            </Stack>
          </Stack>
        </Section>}
        <Section title="Recent hunts">
          <Loading loading={list.loading && !list.data} error={list.error} />
          {list.data && <Table size="small">
            <TableHead><TableRow><TableCell>#</TableCell><TableCell>Label</TableCell><TableCell>Lines</TableCell>
              <TableCell>Indicators</TableCell><TableCell>Known</TableCell><TableCell>Flagged</TableCell><TableCell>When</TableCell></TableRow></TableHead>
            <TableBody>
              {list.data.hunts.length === 0 && <TableRow><TableCell colSpan={7}>No hunts yet.</TableCell></TableRow>}
              {list.data.hunts.map((h) => <TableRow key={h.id} hover>
                <TableCell><MuiLink component={Link} to={`/hunt/${h.id}`}>{h.id}</MuiLink></TableCell>
                <TableCell>{h.label ?? '—'}</TableCell>
                <TableCell>{h.lines}</TableCell>
                <TableCell>{h.indicators}</TableCell>
                <TableCell>{h.known}</TableCell>
                <TableCell>{h.flagged > 0 ? <Chip size="small" color="error" label={h.flagged} /> : 0}</TableCell>
                <TableCell>{ago(h.started_at)}</TableCell>
              </TableRow>)}
            </TableBody>
          </Table>}
        </Section>
      </Stack>
    </Box>
  )
}

function HuntView({ id }: { id: string }) {
  const { can } = useAuth()
  const navigate = useNavigate()
  const { data, error, loading } = useApi<HuntResult>(`/hunts/${encodeURIComponent(id)}`)
  const [batchError, setBatchError] = useState<string | null>(null)

  const lookUpUnknown = async () => {
    if (!data) return
    setBatchError(null)
    try {
      const r = await request<{ id: number }>('/batches', { method: 'POST', body: JSON.stringify(
        { text: data.unknown.join('\n'), label: `unknown from hunt ${data.id}` }) })
      navigate(`/batch/${r.id}`)
    } catch (e) {
      setBatchError((e as Error).message)
    }
  }

  return (
    <Box sx={{ maxWidth: 1200 }}>
      <Button component={Link} to="/hunt" sx={{ mb: 1 }}>← All hunts</Button>
      <Loading loading={loading && !data} error={error} />
      {data && <Stack spacing={2}>
        <Paper sx={{ p: 2.5 }}>
          <Typography variant="h5">Hunt {data.id}{data.label ? ` — ${data.label}` : ''}</Typography>
          <Typography variant="body2" color="text.secondary">
            {ago(data.started_at)} · verdicts as they were when the hunt ran · nothing was sent to any source
          </Typography>
          <Stack direction="row" sx={{ mt: 1.5, flexWrap: 'wrap', gap: 1 }}>
            <Chip size="small" variant="outlined" label={`${data.lines} lines`} />
            <Chip size="small" variant="outlined" label={`${data.indicators} indicators`} />
            <Chip size="small" variant="outlined" label={`${data.known} known`} />
            <Chip size="small" color={data.flagged ? 'error' : 'default'} label={`${data.flagged} flagged`} />
            <Chip size="small" variant="outlined" label={`${data.unknown_count} not in the database`} />
            {data.internal_unknown > 0 && <Chip size="small" variant="outlined" label={`${data.internal_unknown} internal`} />}
          </Stack>
          {data.flagged > 0 && <Alert severity="error" sx={{ mt: 1.5 }}>
            {data.flagged} indicator{data.flagged === 1 ? '' : 's'} in this log {data.flagged === 1 ? 'is' : 'are'} known to be
            malicious or suspicious. Check the hosts on those lines.</Alert>}
          {data.lines_cut > 0 && <Alert severity="info" sx={{ mt: 1 }}>
            {data.lines_cut} very long line{data.lines_cut === 1 ? ' was' : 's were'} cut to 8192 characters before matching.</Alert>}
        </Paper>
        <Section title={`Known indicators (${data.hits_total})`}>
          <Table size="small">
            <TableHead><TableRow><TableCell>Indicator</TableCell><TableCell>Verdict</TableCell><TableCell>Lines</TableCell>
              <TableCell>First line</TableCell></TableRow></TableHead>
            <TableBody>
              {data.hits.length === 0 && <TableRow><TableCell colSpan={4}>None of the indicators in this log is in the database.</TableCell></TableRow>}
              {data.hits.map((h) => <TableRow key={h.lookup_key} sx={h.flagged ? { bgcolor: 'rgba(244,67,54,0.06)' } : undefined}>
                <TableCell sx={{ overflowWrap: 'anywhere', fontFamily: 'monospace' }}>
                  <MuiLink component={Link} to={lookupLink(h.lookup_key)}>{h.value}</MuiLink></TableCell>
                <TableCell>
                  <Stack direction="row" spacing={0.5} sx={{ flexWrap: 'wrap', gap: 0.5 }}>
                    <VerdictChip verdict={h.verdict} score={h.score} />
                    {h.analyst_verdict && <Tooltip title={h.analyst_reason ?? ''}>
                      <Chip size="small" variant="outlined" label={`ANALYST: ${h.analyst_verdict.toUpperCase()}`} /></Tooltip>}
                  </Stack>
                </TableCell>
                <TableCell>{h.lines.join(', ')}{h.line_count > h.lines.length ? ` … (${h.line_count} lines)` : ''}</TableCell>
                <TableCell sx={{ overflowWrap: 'anywhere', fontFamily: 'monospace', fontSize: 12 }}>{h.example}</TableCell>
              </TableRow>)}
            </TableBody>
          </Table>
          {data.hits_total > data.hits.length && <Typography variant="caption" color="text.secondary">
            Showing the first {data.hits.length} of {data.hits_total} (flagged first).</Typography>}
        </Section>
        {data.unknown_count > 0 && <Section title={`Not in the database (${data.unknown_count})`}>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
            Unknown is not clean: Banteay has simply never looked these up.</Typography>
          <Typography variant="body2" sx={{ fontFamily: 'monospace', overflowWrap: 'anywhere', mb: 1.5 }}>
            {data.unknown.join(', ')}{data.unknown_count > data.unknown.length ? ' …' : ''}</Typography>
          {batchError && <Alert severity="error" sx={{ mb: 1 }}>{batchError}</Alert>}
          {can('batch:write') && <Button variant="outlined" onClick={lookUpUnknown}>
            Look up {data.unknown.length === 1 ? 'it' : `these ${data.unknown.length}`} in a batch (spends quota)</Button>}
        </Section>}
      </Stack>}
    </Box>
  )
}
