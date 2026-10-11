/**
 * Scheduled searches (ADR 0022): save a query, run it every N hours, see what is new each run.
 * Three views: the list (+ new schedule), one schedule's runs, one run's results and assessment.
 * Telegram alerts (ADR 0028): anyone sees whether a schedule alerts and what each run's alert did;
 * only an admin can switch it (the server refuses anyone else; hiding the control is cosmetic).
 */
import { useState } from 'react'
import { Alert, Box, Button, Checkbox, Chip, FormControlLabel, Link as MuiLink, MenuItem, Paper, Stack, Switch, Table,
  TableBody, TableCell, TableHead, TableRow, TextField, Tooltip, Typography } from '@mui/material'
import NotificationsActiveIcon from '@mui/icons-material/NotificationsActive'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { request, safeUrl } from '../api'
import { useAuth } from '../auth'
import { typeColor } from '../theme'
import { Loading, PageTitle, Section, VerdictChip, ago, lookupLink, useApi } from '../ui'
import { typeText } from '../vt'

interface Assessment { engine: string; summary: string; findings: string[]; recommendations: { action: string; why: string }[] }
interface RunSummary { results: number; new: number; removed: number; first_run: boolean; assessment: Assessment
                       removed_items?: { kind: string; label: string; detail: Record<string, unknown> }[] }
/** What a run's Telegram alert did (ADR 0028). Absent when the schedule does not alert. */
interface AlertResult { status: 'sent' | 'failed' | 'skipped'; reason: string; at: string }
interface ScheduleRow { id: number; name: string; query: string; every_hours: number; refresh: boolean; is_active: boolean; notify: boolean
                        next_run_at: string; created_by: string | null; run_count: number; last_job_id: number | null
                        last_status: string | null; last_run_at: string | null; last_summary: RunSummary | null }
interface Schedule { id: number; name: string; query: string; every_hours: number; refresh: boolean; is_active: boolean
                     notify: boolean; next_run_at: string; runs: { id: number; status: string; trigger: string; started_at: string
                     duration_ms: number | null; summary: RunSummary | null; alert: AlertResult | null }[] }
interface Hit { kind: 'node' | 'report'; ref_id: number; label: string; is_new: boolean
                detail: { type?: string; lookup_key?: string; verdict?: string; score?: number; role?: string
                          rel_type?: string; url?: string; source?: string; published_at?: string } }
interface Run { job_id: number; status: string; trigger: string; started_at: string; duration_ms: number | null
                events: { level: string; message: string }[]; summary: RunSummary | null; alert: AlertResult | null
                schedule: { id: number; name: string; query: string } | null; hits: Hit[] }

const EVERY = [1, 6, 12, 24, 72, 168]
const everyText = (h: number) => (h % 168 === 0 ? `every ${h / 168} week${h > 168 ? 's' : ''}` : h % 24 === 0
  ? `every ${h / 24} day${h > 24 ? 's' : ''}` : `every ${h} hour${h > 1 ? 's' : ''}`)

function Diff({ s }: { s: RunSummary | null }) {
  if (!s) return <>—</>
  if (s.first_run) return <Chip size="small" variant="outlined" label={`baseline · ${s.results}`} />
  return <Stack direction="row" spacing={0.5}>
    <Chip size="small" color={s.new ? 'warning' : 'default'} variant={s.new ? 'filled' : 'outlined'} label={`+${s.new} new`} />
    {s.removed > 0 && <Chip size="small" variant="outlined" label={`−${s.removed}`} />}
    <Chip size="small" variant="outlined" label={`${s.results} total`} />
  </Stack>
}

function AlertChip({ a }: { a: AlertResult | null | undefined }) {
  if (!a) return null
  const look = { sent: { color: 'success', label: 'alert sent' }, failed: { color: 'error', label: 'alert failed' },
                 skipped: { color: 'default', label: 'no alert' } }[a.status] ?? { color: 'default', label: a.status }
  return <Tooltip title={a.reason}>
    <Chip size="small" variant={a.status === 'skipped' ? 'outlined' : 'filled'} label={look.label}
      color={look.color as 'success' | 'error' | 'default'} icon={a.status === 'sent' ? <NotificationsActiveIcon /> : undefined} />
  </Tooltip>
}

const AlertsOn = () => <Tooltip title="Telegram alerts are on for this search">
  <Chip size="small" color="info" variant="outlined" icon={<NotificationsActiveIcon />} label="alerts" sx={{ ml: 1 }} />
</Tooltip>

export default function Schedules() {
  const { id, jobId } = useParams()
  if (jobId) return <RunView id={jobId} />
  if (id) return <ScheduleView id={id} />
  return <ScheduleList />
}

function ScheduleList() {
  const { can } = useAuth()
  const navigate = useNavigate()
  const { data, error, loading } = useApi<{ schedules: ScheduleRow[] }>('/schedules')
  const [f, setF] = useState({ name: '', query: '', every_hours: 24, refresh: true, notify: false })
  const [msg, setMsg] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const create = async () => {
    setBusy(true); setMsg(null)
    try {
      const r = await request<{ id: number }>('/schedules', { method: 'POST', body: JSON.stringify({ ...f, run_now: true }) })
      navigate(`/schedules/${r.id}`)
    } catch (e) { setMsg((e as Error).message) } finally { setBusy(false) }
  }

  return (
    <Box sx={{ maxWidth: 1300 }}>
      <PageTitle title="Scheduled searches" subtitle="Save a search and it runs again on its own; each run shows what is new
        since the previous one. Runs happen while the server (banteay serve) is running." />
      <Stack spacing={2}>
        {can('schedule:write') && <Section title="New scheduled search">
          {msg && <Alert severity="error" sx={{ mb: 1.5 }}>{msg}</Alert>}
          <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5} alignItems={{ md: 'flex-start' }}>
            <TextField label="Name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} sx={{ minWidth: 200 }} />
            <TextField label="Query" value={f.query} onChange={(e) => setF({ ...f, query: e.target.value })} sx={{ flex: 1 }}
              helperText="An indicator (IP, domain, URL, hash), a CVE, an ATT&CK id, or a name such as LockBit" />
            <TextField select label="Runs" value={f.every_hours} sx={{ minWidth: 160 }}
              onChange={(e) => setF({ ...f, every_hours: Number(e.target.value) })}>
              {EVERY.map((h) => <MenuItem key={h} value={h}>{everyText(h)}</MenuItem>)}
            </TextField>
            <Box>
              <FormControlLabel control={<Checkbox checked={f.refresh} onChange={(e) => setF({ ...f, refresh: e.target.checked })} />}
                label="Ask the sources each run" />
              <Typography variant="caption" color="text.secondary" component="div" sx={{ maxWidth: 260 }}>
                An indicator is looked up again (one request per source). Off: stored data only. Names never spend quota.
              </Typography>
            </Box>
            {can('alert:admin') && <Box>
              <FormControlLabel control={<Checkbox checked={f.notify} onChange={(e) => setF({ ...f, notify: e.target.checked })} />}
                label="Send Telegram alerts" />
              <Typography variant="caption" color="text.secondary" component="div" sx={{ maxWidth: 220 }}>
                The team chat gets a message when a run finds something worse or new. Admins only.
              </Typography>
            </Box>}
            <Button variant="contained" disabled={busy || !f.name.trim() || !f.query.trim()} onClick={create} sx={{ mt: { md: 0.5 } }}>
              {busy ? 'Running the first time…' : 'Save and run'}</Button>
          </Stack>
        </Section>}
        <Section title="Schedules">
          <Loading loading={loading && !data} error={error} />
          {data && <Table size="small">
            <TableHead><TableRow><TableCell>Name</TableCell><TableCell>Query</TableCell><TableCell>Runs</TableCell>
              <TableCell>Last run</TableCell><TableCell>Last result</TableCell><TableCell>Next</TableCell></TableRow></TableHead>
            <TableBody>
              {data.schedules.length === 0 && <TableRow><TableCell colSpan={6}>No scheduled searches yet.</TableCell></TableRow>}
              {data.schedules.map((s) => <TableRow key={s.id} hover>
                <TableCell><MuiLink component={Link} to={`/schedules/${s.id}`}>{s.name}</MuiLink>
                  {!s.is_active && <Chip size="small" label="paused" sx={{ ml: 1 }} />}
                  {s.notify && <AlertsOn />}
                  <Typography variant="caption" color="text.secondary" component="div">by {s.created_by ?? '—'}</Typography></TableCell>
                <TableCell sx={{ overflowWrap: 'anywhere' }}><code>{s.query}</code></TableCell>
                <TableCell sx={{ whiteSpace: 'nowrap' }}>{everyText(s.every_hours)} · {s.run_count}</TableCell>
                <TableCell sx={{ whiteSpace: 'nowrap' }}>{s.last_job_id
                  ? <MuiLink component={Link} to={`/schedules/runs/${s.last_job_id}`}>{ago(s.last_run_at)}</MuiLink> : 'never'}
                  {s.last_status === 'failed' && <Chip size="small" color="error" label="failed" sx={{ ml: 1 }} />}</TableCell>
                <TableCell><Diff s={s.last_summary} /></TableCell>
                <TableCell sx={{ whiteSpace: 'nowrap' }}>{s.is_active ? ago(s.next_run_at) : '—'}</TableCell>
              </TableRow>)}
            </TableBody>
          </Table>}
        </Section>
      </Stack>
    </Box>
  )
}

function ScheduleView({ id }: { id: string }) {
  const { can } = useAuth()
  const navigate = useNavigate()
  const { data: s, error, loading, reload } = useApi<Schedule>(`/schedules/${encodeURIComponent(id)}`)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [running, setRunning] = useState(false)

  const patch = async (body: object) => {
    setMsg(null)
    try { await request(`/schedules/${id}`, { method: 'PATCH', body: JSON.stringify(body) }); reload() }
    catch (e) { setMsg({ ok: false, text: (e as Error).message }) }
  }
  const runNow = async () => {
    setRunning(true); setMsg(null)
    try {
      const r = await request<{ job_id: number; summary: RunSummary | null }>(`/schedules/${id}/run`, { method: 'POST' })
      setMsg({ ok: true, text: r.summary?.assessment.summary ?? 'Run finished.' }); reload()
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }) } finally { setRunning(false) }
  }
  const remove = async () => {
    if (!s || !window.confirm(`Delete "${s.name}" and all its runs?`)) return
    try { await request(`/schedules/${id}`, { method: 'DELETE' }); navigate('/schedules') }
    catch (e) { setMsg({ ok: false, text: (e as Error).message }) }
  }

  return (
    <Box sx={{ maxWidth: 1200 }}>
      <Button component={Link} to="/schedules" sx={{ mb: 1 }}>← All scheduled searches</Button>
      <Loading loading={loading && !s} error={error} />
      {s && <Stack spacing={2}>
        <Paper sx={{ p: 2.5 }}>
          <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} justifyContent="space-between">
            <Box>
              <Typography variant="h5">{s.name}{s.notify && <AlertsOn />}</Typography>
              <Typography variant="body2" color="text.secondary">
                <code>{s.query}</code> · {everyText(s.every_hours)} · {s.refresh ? 'asks the sources each run' : 'uses stored data'}
                {' '}· {s.is_active ? `next run ${ago(s.next_run_at)}` : 'paused'}
              </Typography>
            </Box>
            {can('schedule:write') && <Stack direction="row" spacing={1} alignItems="center" sx={{ flexShrink: 0 }}>
              <TextField select size="small" label="Runs" value={s.every_hours} onChange={(e) => patch({ every_hours: Number(e.target.value) })}>
                {[...new Set([...EVERY, s.every_hours])].sort((a, b) => a - b).map((h) => <MenuItem key={h} value={h}>{everyText(h)}</MenuItem>)}
              </TextField>
              <FormControlLabel control={<Switch checked={s.is_active} onChange={(e) => patch({ is_active: e.target.checked })} />} label="Active" />
              {can('alert:admin') && <Tooltip title="Send a message to the team's Telegram chat when a run finds something worse or new">
                <FormControlLabel control={<Switch checked={s.notify} onChange={(e) => patch({ notify: e.target.checked })} />} label="Alerts" />
              </Tooltip>}
              <Button variant="contained" disabled={running} onClick={runNow}>{running ? 'Running…' : 'Run now'}</Button>
              <Button color="error" onClick={remove}>Delete</Button>
            </Stack>}
          </Stack>
          {msg && <Alert severity={msg.ok ? 'success' : 'error'} sx={{ mt: 1.5 }}>{msg.text}</Alert>}
        </Paper>
        <Section title={`Runs (${s.runs.length})`}>
          <Table size="small">
            <TableHead><TableRow><TableCell>When</TableCell><TableCell>How</TableCell><TableCell>Status</TableCell>
              <TableCell>Result</TableCell><TableCell>Summary</TableCell><TableCell>Alert</TableCell></TableRow></TableHead>
            <TableBody>
              {s.runs.length === 0 && <TableRow><TableCell colSpan={6}>Not run yet.</TableCell></TableRow>}
              {s.runs.map((r) => <TableRow key={r.id} hover>
                <TableCell sx={{ whiteSpace: 'nowrap' }}><MuiLink component={Link} to={`/schedules/runs/${r.id}`}>{ago(r.started_at)}</MuiLink></TableCell>
                <TableCell>{r.trigger === 'manual' ? 'run now' : 'on schedule'}</TableCell>
                <TableCell><Chip size="small" variant="outlined" color={r.status === 'failed' ? 'error' : 'default'} label={r.status.replace(/_/g, ' ')} /></TableCell>
                <TableCell><Diff s={r.summary} /></TableCell>
                <TableCell><Typography variant="body2" color="text.secondary">{r.summary?.assessment.summary}</Typography></TableCell>
                <TableCell><AlertChip a={r.alert} /></TableCell>
              </TableRow>)}
            </TableBody>
          </Table>
        </Section>
      </Stack>}
    </Box>
  )
}

function RunView({ id }: { id: string }) {
  const { data: r, error, loading } = useApi<Run>(`/schedules/runs/${encodeURIComponent(id)}`)
  const [onlyNew, setOnlyNew] = useState(false)
  // new first, then the watched item itself, then the rest (the server's order within each)
  const rank = (h: Hit) => (h.is_new ? 0 : h.detail.role === 'subject' ? 1 : 2)
  const hits = (r?.hits ?? []).filter((h) => !onlyNew || h.is_new).sort((x, y) => rank(x) - rank(y))
  const a = r?.summary?.assessment
  return (
    <Box sx={{ maxWidth: 1200 }}>
      {r?.schedule && <Button component={Link} to={`/schedules/${r.schedule.id}`} sx={{ mb: 1 }}>← {r.schedule.name}</Button>}
      <Loading loading={loading} error={error} />
      {r && <Stack spacing={2}>
        <Paper sx={{ p: 2.5 }}>
          <Typography variant="h5">Run of {r.started_at ? new Date(r.started_at).toLocaleString() : '—'}</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
            <code>{r.schedule?.query}</code> · {r.trigger === 'manual' ? 'run now' : 'on schedule'} · {r.status.replace(/_/g, ' ')}
            {r.duration_ms != null && ` · ${(r.duration_ms / 1000).toFixed(1)} s`}
          </Typography>
          <Stack direction="row" spacing={1} alignItems="center"><Diff s={r.summary} /><AlertChip a={r.alert} /></Stack>
          {r.alert && <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 0.5 }}>
            Telegram: {r.alert.status} — {r.alert.reason}</Typography>}
          {r.events.filter((e) => e.level === 'error').map((e, i) => <Alert key={i} severity="error" sx={{ mt: 1 }}>{e.message}</Alert>)}
        </Paper>
        {a && <Section title={`Assessment · ${a.engine}`}>
          <Typography variant="body2" sx={{ mb: 1 }}>{a.summary}</Typography>
          {a.findings.length > 0 && <ul style={{ margin: '4px 0', paddingLeft: 20 }}>
            {a.findings.map((f, i) => <li key={i}><Typography variant="body2">{f}</Typography></li>)}</ul>}
          {a.recommendations.map((x, i) => <Typography key={i} variant="body2" sx={{ mt: 0.5 }}><b>{x.action}</b> — {x.why}</Typography>)}
        </Section>}
        <Section title={`What this run found (${r.hits.length})`} action={<FormControlLabel label="Only new"
          control={<Switch checked={onlyNew} onChange={(e) => setOnlyNew(e.target.checked)} />} />}>
          <Table size="small">
            <TableHead><TableRow><TableCell /><TableCell>Found</TableCell><TableCell>Kind</TableCell>
              <TableCell>Verdict / source</TableCell></TableRow></TableHead>
            <TableBody>
              {hits.length === 0 && <TableRow><TableCell colSpan={4}>{onlyNew ? 'Nothing new in this run.' : 'Nothing found.'}</TableCell></TableRow>}
              {hits.map((h) => <TableRow key={`${h.kind}${h.ref_id}`} sx={h.is_new ? { bgcolor: 'rgba(255,167,38,0.08)' } : undefined}>
                <TableCell sx={{ width: 60 }}>{h.is_new && <Chip size="small" color="warning" label="NEW" />}</TableCell>
                <TableCell sx={{ overflowWrap: 'anywhere' }}>
                  {h.kind === 'report'
                    ? <MuiLink component={Link} to={`/reports/${h.ref_id}`}>{h.label}</MuiLink>
                    : <MuiLink component={Link} to={lookupLink(h.detail.lookup_key ?? h.label)}>{h.label}</MuiLink>}
                  {h.detail.role === 'subject' && <Chip size="small" label="watched" sx={{ ml: 1 }} />}
                  {h.detail.rel_type && <Typography variant="caption" color="text.secondary"> · {h.detail.rel_type}</Typography>}
                </TableCell>
                <TableCell>{h.kind === 'report' ? <Chip size="small" variant="outlined" label="report" />
                  : <Chip size="small" label={typeText(h.detail.type ?? 'node')} sx={{ color: typeColor(h.detail.type) }} />}</TableCell>
                <TableCell>{h.kind === 'report'
                  ? <Typography variant="caption" color="text.secondary">{h.detail.source}{safeUrl(h.detail.url) &&
                    <> · <MuiLink href={safeUrl(h.detail.url)} target="_blank" rel="noopener noreferrer">original</MuiLink></>}</Typography>
                  : h.detail.verdict ? <VerdictChip verdict={h.detail.verdict} score={h.detail.score} /> : '—'}</TableCell>
              </TableRow>)}
            </TableBody>
          </Table>
        </Section>
        {(r.summary?.removed_items?.length ?? 0) > 0 && <Section title={`No longer returned (${r.summary!.removed})`}>
          {r.summary!.removed_items!.map((h, i) => <Chip key={i} variant="outlined" label={h.label} sx={{ mr: 1, mb: 1 }} />)}
        </Section>}
      </Stack>}
    </Box>
  )
}
