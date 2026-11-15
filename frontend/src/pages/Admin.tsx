/**
 * Administration: accounts, sources, source health, feeds, Telegram alerts, audit log. Every action here is checked and audited by the
 * server (ADR 0017, 0018, 0020); the tabs are hidden from other roles only for tidiness.
 * A temporary password is shown ONCE, in the answer that created it; it is never stored in clear.
 */
import { Fragment, useState } from 'react'
import { Alert, Box, Button, Chip, Collapse, Dialog, DialogActions, DialogContent, DialogTitle, IconButton, MenuItem, Paper, Stack, Switch,
  Tab, Table, TableBody, TableCell, TableHead, TableRow, Tabs, TextField, Tooltip, Typography } from '@mui/material'
import KeyboardArrowDownIcon from '@mui/icons-material/KeyboardArrowDown'
import KeyboardArrowRightIcon from '@mui/icons-material/KeyboardArrowRight'
import { request } from '../api'
import type { DarkwebEngineHealth, SearxngTree, User } from '../api'
import { useAuth } from '../auth'
import { useDarkweb } from '../darkweb'
import { Loading, PageTitle, ago, qs, useApi, useFilters } from '../ui'

export default function Admin() {
  const { can } = useAuth()
  const tabs = [
    ['users', 'Users', can('user:admin')], ['sources', 'Sources', true], ['health', 'Source health', true], ['darkweb', 'Dark-web engines', true],
    ['feeds', 'Feeds', true], ['alerts', 'Alerts', can('alert:admin')], ['audit', 'Audit log', can('audit:read')],
  ].filter(([, , ok]) => ok) as [string, string, boolean][]
  const { get, set } = useFilters()
  const tab = tabs.some(([k]) => k === get('tab')) ? get('tab') : tabs[0][0]
  return (
    <Box sx={{ maxWidth: 1300 }}>
      <PageTitle title="Administration" />
      <Tabs value={tab} onChange={(_, v) => set('tab', v)} sx={{ mb: 2 }}>
        {tabs.map(([k, label]) => <Tab key={k} value={k} label={label} />)}
      </Tabs>
      {tab === 'users' && <Users />}
      {tab === 'sources' && <Sources />}
      {tab === 'health' && <Health />}
      {tab === 'darkweb' && <DarkwebEngines />}
      {tab === 'feeds' && <Feeds />}
      {tab === 'alerts' && <Alerts />}
      {tab === 'audit' && <Audit />}
    </Box>
  )
}

// ------------------------------------------------------------------ users
type Account = User & { is_active: boolean; last_login_at: string | null; locked_until: string | null; created_at: string }

function Users() {
  const { user: me } = useAuth()
  const { data, error, loading, reload } = useApi<{ users: Account[] }>('/admin/users')
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [secret, setSecret] = useState<{ username: string; password: string } | null>(null)
  const [creating, setCreating] = useState(false)

  const call = async (path: string, init: RequestInit, done?: (r: any) => void) => {   // eslint-disable-line
    setMsg(null)
    try { const r = await request(path, init); done?.(r); reload() } catch (e) { setMsg({ ok: false, text: (e as Error).message }) }
  }
  const patch = (u: Account, body: object) => call(`/admin/users/${u.id}`, { method: 'PATCH', body: JSON.stringify(body) })

  return <Paper sx={{ p: 2 }}>
    <Stack direction="row" sx={{ mb: 1.5 }} alignItems="center">
      <Typography variant="body2" color="text.secondary" sx={{ flex: 1 }}>
        There is no public sign-up: accounts are created here, with a temporary password the owner must change at first login.
      </Typography>
      <Button variant="contained" onClick={() => setCreating(true)}>New account</Button>
    </Stack>
    {msg && <Alert severity={msg.ok ? 'success' : 'error'} sx={{ mb: 1 }}>{msg.text}</Alert>}
    {secret && <Alert severity="warning" sx={{ mb: 1 }} onClose={() => setSecret(null)}>
      Temporary password for <b>{secret.username}</b>: <code style={{ fontSize: 15, userSelect: 'all' }}>{secret.password}</code>
      {' '}— copy it now and hand it over; it is not shown again.
    </Alert>}
    <Loading loading={loading && !data} error={error} />
    {data && <Table size="small">
      <TableHead><TableRow><TableCell>User</TableCell><TableCell>Role</TableCell><TableCell>Active</TableCell>
        <TableCell>Last login</TableCell><TableCell>State</TableCell><TableCell /></TableRow></TableHead>
      <TableBody>
        {data.users.map((u) => {
          const self = u.id === me?.id
          return <TableRow key={u.id}>
            <TableCell><b>{u.username}</b>{u.display_name && ` (${u.display_name})`}
              <Typography variant="caption" color="text.secondary" component="div">{u.email}</Typography></TableCell>
            <TableCell>
              <TextField select value={u.role} disabled={self} onChange={(e) => patch(u, { role: e.target.value })}>
                {['viewer', 'analyst', 'admin'].map((r) => <MenuItem key={r} value={r}>{r}</MenuItem>)}
              </TextField>
            </TableCell>
            <TableCell><Switch checked={u.is_active} disabled={self} onChange={(e) => patch(u, { is_active: e.target.checked })} /></TableCell>
            <TableCell>{ago(u.last_login_at)}</TableCell>
            <TableCell>
              {u.must_change_password && <Chip size="small" label="must change password" sx={{ mr: 0.5 }} />}
              {u.locked_until && new Date(u.locked_until) > new Date() && <Chip size="small" color="error" label="locked" />}
            </TableCell>
            <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
              <Button onClick={() => call(`/admin/users/${u.id}/reset-password`, { method: 'POST' },
                (r) => setSecret({ username: r.username, password: r.temporary_password }))}>Reset password</Button>
              <Button color="error" disabled={self} onClick={() => {
                if (window.confirm(`Delete the account ${u.username}? Its audit entries stay.`))
                  void call(`/admin/users/${u.id}`, { method: 'DELETE' }, () => setMsg({ ok: true, text: `${u.username} deleted.` }))
              }}>Delete</Button>
            </TableCell>
          </TableRow>
        })}
      </TableBody>
    </Table>}
    {creating && <NewAccount onClose={() => setCreating(false)} onCreated={(u, p) => { setSecret({ username: u, password: p }); reload() }} />}
  </Paper>
}

function NewAccount({ onClose, onCreated }: { onClose: () => void; onCreated: (username: string, password: string) => void }) {
  const [f, setF] = useState({ username: '', role: 'analyst', display_name: '', email: '' })
  const [error, setError] = useState<string | null>(null)
  const submit = async () => {
    setError(null)
    try {
      const r = await request<{ username: string; temporary_password: string }>('/admin/users', {
        method: 'POST', body: JSON.stringify({ ...f, email: f.email || null }) })
      onCreated(r.username, r.temporary_password)
      onClose()
    } catch (e) { setError((e as Error).message) }
  }
  return <Dialog open onClose={onClose} fullWidth maxWidth="xs">
    <DialogTitle>New account</DialogTitle>
    <DialogContent>
      <Stack spacing={2} sx={{ mt: 1 }}>
        {error && <Alert severity="error">{error}</Alert>}
        <TextField label="Username" value={f.username} autoFocus onChange={(e) => setF({ ...f, username: e.target.value })} />
        <TextField select label="Role" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}
          helperText="viewer: reads only · analyst: can query sources and run batches · admin: everything">
          {['viewer', 'analyst', 'admin'].map((r) => <MenuItem key={r} value={r}>{r}</MenuItem>)}
        </TextField>
        <TextField label="Display name (optional)" value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} />
        <TextField label="Email (optional)" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />
      </Stack>
    </DialogContent>
    <DialogActions>
      <Button onClick={onClose}>Cancel</Button>
      <Button variant="contained" disabled={f.username.trim().length < 3} onClick={submit}>Create</Button>
    </DialogActions>
  </Dialog>
}

// ------------------------------------------------------------------ source health
interface Health { slug: string; name: string; category: string; status: string; reason: string; requests: number
                   answered: number; failures: number; timeouts: number; throttled: number; quota_refused: number
                   success_rate: number | null; p50_ms: number | null; p95_ms: number | null; timeout_seconds: number
                   last_ok_at: string | null; last_failure_at: string | null; last_failure: string | null
                   recent: { at: string; status: string; latency_ms: number | null }[] }

const HEALTH_COLOR: Record<string, 'error' | 'warning' | 'success' | 'default' | 'info'> =
  { failing: 'error', degraded: 'warning', no_key: 'warning', ok: 'success', idle: 'default', off: 'default' }
const ATTEMPT_COLOR: Record<string, string> =
  { ok: '#4caf50', not_found: '#81c784', error: '#f44336', timeout: '#ff9800', rate_limited: '#ab47bc' }
const secs = (ms: number | null) => (ms == null ? '—' : `${(ms / 1000).toFixed(1)} s`)

function Health() {
  const [days, setDays] = useState(7)
  const { data, error, loading } = useApi<{ days: number; sources: Health[] }>(`/sources/health?days=${days}`)
  return <Paper sx={{ p: 2 }}>
    <Stack direction="row" spacing={2} alignItems="center" sx={{ mb: 1.5 }}>
      <Typography variant="body2" color="text.secondary" sx={{ flex: 1 }}>
        Read from the log every request leaves: lookups, Refresh, batches, graph expansions and feed runs. A failing
        source keeps serving its old answers from the database, so this is where it shows.
      </Typography>
      <TextField select size="small" label="Window" value={days} onChange={(e) => setDays(Number(e.target.value))}>
        {[1, 7, 30, 90].map((d) => <MenuItem key={d} value={d}>{d === 1 ? 'last 24 hours' : `last ${d} days`}</MenuItem>)}
      </TextField>
    </Stack>
    <Loading loading={loading && !data} error={error} />
    {data && <Table size="small">
      <TableHead><TableRow><TableCell>Source</TableCell><TableCell>Health</TableCell><TableCell>Answered</TableCell>
        <TableCell>Failed</TableCell><TableCell>Speed (typical / slowest 5%)</TableCell><TableCell>Last answer</TableCell>
        <TableCell>Last requests</TableCell></TableRow></TableHead>
      <TableBody>
        {data.sources.map((h) => <TableRow key={h.slug}>
          <TableCell><b>{h.name}</b> <Typography variant="caption" color="text.secondary">{h.category}</Typography></TableCell>
          <TableCell sx={{ maxWidth: 320 }}>
            <Chip size="small" color={HEALTH_COLOR[h.status] ?? 'default'} label={h.status.replace('_', ' ')}
              variant={h.status === 'idle' || h.status === 'off' ? 'outlined' : 'filled'} />
            <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 0.5 }}>{h.reason}</Typography>
          </TableCell>
          <TableCell sx={{ whiteSpace: 'nowrap' }}>{h.requests ? `${h.answered} / ${h.requests}` : '—'}
            {h.success_rate != null && <Typography variant="caption" color="text.secondary"> ({Math.round(h.success_rate * 100)}%)</Typography>}
            {h.quota_refused > 0 && <Typography variant="caption" color="text.secondary" component="div">
              {h.quota_refused} held back by our budget</Typography>}</TableCell>
          <TableCell sx={{ whiteSpace: 'nowrap' }}>{h.failures}
            {h.timeouts > 0 && <Typography variant="caption" color="warning.main"> · {h.timeouts} timeout{h.timeouts > 1 ? 's' : ''}</Typography>}
            {h.throttled > 0 && <Typography variant="caption" color="text.secondary"> · {h.throttled} throttled</Typography>}</TableCell>
          <TableCell sx={{ whiteSpace: 'nowrap' }}>{secs(h.p50_ms)} / {secs(h.p95_ms)}
            <Typography variant="caption" color="text.secondary" component="div">timeout {h.timeout_seconds} s</Typography></TableCell>
          <TableCell sx={{ whiteSpace: 'nowrap' }}>{h.last_ok_at ? ago(h.last_ok_at) : '—'}
            {h.last_failure_at && <Tooltip title={h.last_failure ?? ''}>
              <Typography variant="caption" color="error.main" component="div">failed {ago(h.last_failure_at)}</Typography>
            </Tooltip>}</TableCell>
          <TableCell>
            <Stack direction="row" spacing={0.25}>
              {h.recent.map((a, i) => <Tooltip key={i}
                title={`${new Date(a.at).toLocaleString()} · ${a.status.replace('_', ' ')}${a.latency_ms != null ? ` · ${secs(a.latency_ms)}` : ''}`}>
                <Box sx={{ width: 7, height: 16, borderRadius: 0.5, bgcolor: ATTEMPT_COLOR[a.status] ?? 'grey.600' }} />
              </Tooltip>)}
            </Stack>
          </TableCell>
        </TableRow>)}
      </TableBody>
    </Table>}
  </Paper>
}

// ------------------------------------------------------------------ Telegram alerts (ADR 0028)
interface AlertChat { chat_id: number; title: string; type: string; state: 'active' | 'candidate' | 'left'
                      first_seen: string; last_seen: string }
interface AlertStatus { configured: boolean; problem: string | null; public_url: string | null
                        chat: AlertChat | null; chats: AlertChat[]; changes?: string[] }

function Alerts() {
  const { data, error, loading, reload } = useApi<AlertStatus>('/admin/alerts')
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState<string | null>(null)

  const act = async (what: string, path: string, done: (r: any) => string) => {   // eslint-disable-line
    setMsg(null); setBusy(what)
    try { setMsg({ ok: true, text: done(await request(path, { method: 'POST' })) }); reload() }
    catch (e) { setMsg({ ok: false, text: (e as Error).message }) } finally { setBusy(null) }
  }
  const discover = () => act('discover', '/admin/alerts/discover', (r: AlertStatus) =>
    r.changes?.length ? r.changes.join('; ') : r.chat ? 'Nothing changed: no group was joined or left since the last check.'
      : 'No group found yet. Add the bot to the group (or, if it is already there, send /start@<bot> in it) and check again.')
  const test = () => act('test', '/admin/alerts/test', (r: { status: string; reason: string; chat?: AlertChat }) => {
    if (r.status !== 'sent') throw new Error(r.reason)
    return `Test message sent to ${r.chat?.title || 'the team chat'}.`
  })
  const use = (c: AlertChat) => {
    if (window.confirm(`Send every alert to "${c.title || c.chat_id}" from now on?`))
      void act(`use${c.chat_id}`, `/admin/alerts/chats/${c.chat_id}/use`, () => `Alerts now go to ${c.title || c.chat_id}.`)
  }
  const stateChip = (st: AlertChat['state']) => <Chip size="small" label={st === 'active' ? 'team chat' : st}
    color={st === 'active' ? 'success' : st === 'candidate' ? 'warning' : 'default'} variant={st === 'left' ? 'outlined' : 'filled'} />

  return <Paper sx={{ p: 2 }}>
    <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
      Scheduled searches with alerts on post to the team's Telegram group when a run finds a worse verdict, a new
      malicious or suspicious indicator, or a new report. Indicators are defanged; internal values and TLP:AMBER/RED
      items are never sent. The group is found by itself: add the bot to it, then check for groups.
    </Typography>
    {msg && <Alert severity={msg.ok ? 'success' : 'error'} sx={{ mb: 1 }}>{msg.text}</Alert>}
    <Loading loading={loading && !data} error={error} />
    {data && <Stack spacing={2}>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} alignItems={{ md: 'center' }}>
        <Box sx={{ flex: 1 }}>
          <Typography variant="body2" component="div"><b>Bot token:</b>{' '}
            <Chip size="small" variant="outlined" color={data.configured ? 'success' : 'warning'}
              label={data.configured ? 'configured' : 'not configured'} /></Typography>
          {data.problem && <Typography variant="caption" color="text.secondary" component="div">
            {data.problem} Set <code>TELEGRAM_BOT_TOKEN</code> in <code>.env</code> on the server and restart it.</Typography>}
          <Typography variant="body2" sx={{ mt: 1 }}><b>Team chat:</b>{' '}
            {data.chat ? data.chat.title || data.chat.chat_id : 'none yet'}</Typography>
          <Typography variant="caption" color="text.secondary" component="div">
            Link in messages: {data.public_url ?? <>none (set <code>BANTEAY_PUBLIC_URL</code>)</>}</Typography>
        </Box>
        <Stack direction="row" spacing={1} sx={{ flexShrink: 0 }}>
          <Button variant="outlined" disabled={!data.configured || busy !== null} onClick={discover}>
            {busy === 'discover' ? 'Checking…' : 'Check for groups'}</Button>
          <Button variant="contained" disabled={!data.configured || !data.chat || busy !== null} onClick={test}>
            {busy === 'test' ? 'Sending…' : 'Send test message'}</Button>
        </Stack>
      </Stack>
      {data.chats.some((c) => c.state === 'candidate') && <Alert severity="warning">
        The bot was added to another group. It does not receive alerts unless you choose it: if you do not know that group,
        remove the bot from it, and disable "Allow Groups" for the bot in @BotFather (<code>/setjoingroups</code>).
      </Alert>}
      <Table size="small">
        <TableHead><TableRow><TableCell>Group</TableCell><TableCell>State</TableCell><TableCell>Type</TableCell>
          <TableCell>First seen</TableCell><TableCell>Last seen</TableCell><TableCell /></TableRow></TableHead>
        <TableBody>
          {data.chats.length === 0 && <TableRow><TableCell colSpan={6}>The bot has not been seen in any group yet.</TableCell></TableRow>}
          {data.chats.map((c) => <TableRow key={c.chat_id}>
            <TableCell><b>{c.title || '—'}</b> <Typography variant="caption" color="text.secondary">{c.chat_id}</Typography></TableCell>
            <TableCell>{stateChip(c.state)}</TableCell>
            <TableCell>{c.type}</TableCell>
            <TableCell>{ago(c.first_seen)}</TableCell>
            <TableCell>{ago(c.last_seen)}</TableCell>
            <TableCell align="right">{c.state === 'candidate' &&
              <Button disabled={busy !== null} onClick={() => use(c)}>Use as team chat</Button>}</TableCell>
          </TableRow>)}
        </TableBody>
      </Table>
    </Stack>}
  </Paper>
}

// ------------------------------------------------------------------ sources
interface Source { slug: string; name: string; category: string; grade: string; weight: number; enabled: boolean
                   requires_api_key: boolean; key_configured: boolean
                   // a window is missing when the source has no limit for it (ATT&CK: none; NVD: per minute only)
                   quota: { minute?: { used: number; limit: number | null }; day?: { used: number; limit: number | null } } }

const used = (w?: { used: number; limit: number | null }) => (w ? `${w.used}${w.limit != null ? ` / ${w.limit}` : ''}` : '—')

function Sources() {
  const { can } = useAuth()
  const darkweb = useDarkweb()   // the Tor switch beside the search bar reads the same `darkweb` source row
  const { data, error, loading, reload } = useApi<{ sources: Source[] }>('/sources')
  const [msg, setMsg] = useState<string | null>(null)
  const [open, setOpen] = useState<string | null>(null)   // the source whose sub-tree is shown (SearXNG)
  const toggle = async (s: Source) => {
    setMsg(null)
    try {
      await request(`/sources/${s.slug}`, { method: 'PATCH', body: JSON.stringify({ enabled: !s.enabled }) })
      reload()
      if (s.slug === 'darkweb') darkweb.reload()   // so the search-bar switch changes at once, not within a minute
    }
    catch (e) { setMsg((e as Error).message) }
  }
  const rows = [...(data?.sources ?? [])].sort((a, b) => (a.category === 'reputation' ? 0 : 1) - (b.category === 'reputation' ? 0 : 1))
  return <Paper sx={{ p: 2 }}>
    <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
      Switched off: nothing asks the source (lookups, Refresh, expansion, batches, schedule). Its stored answers stay.
      Keys are set in <code>.env</code> on the server and are never shown here.
      <b> Dark-web search (Tor)</b> starts off: switch it on here to let people use the Tor switch beside the search
      bar (each person chooses it for their own searches). The Tor address is <code>TOR_SOCKS_URL</code> in <code>.env</code>.
    </Typography>
    {msg && <Alert severity="error" sx={{ mb: 1 }}>{msg}</Alert>}
    <Loading loading={loading && !data} error={error} />
    {data && <Table size="small">
      <TableHead><TableRow><TableCell>Source</TableCell><TableCell>Kind</TableCell><TableCell>Grade</TableCell>
        <TableCell>API key</TableCell><TableCell>Used this minute</TableCell><TableCell>Used today</TableCell><TableCell>On</TableCell></TableRow></TableHead>
      <TableBody>
        {rows.map((s) => <Fragment key={s.slug}><TableRow>
          <TableCell>
            {s.slug === 'searxng' && <Tooltip title="What is searched through it"><IconButton size="small" onClick={() => setOpen(open === s.slug ? null : s.slug)}
              aria-label="show what SearXNG searches" sx={{ mr: 0.5 }}>{open === s.slug ? <KeyboardArrowDownIcon fontSize="small" /> : <KeyboardArrowRightIcon fontSize="small" />}</IconButton></Tooltip>}
            <b>{s.name}</b> <Typography variant="caption" color="text.secondary">{s.slug}</Typography></TableCell>
          <TableCell>{s.category}</TableCell>
          <TableCell><Tooltip title={`Admiralty reliability ${s.grade}, weight ${s.weight}`}><span>{s.grade}</span></Tooltip></TableCell>
          <TableCell>{s.requires_api_key
            ? <Chip size="small" color={s.key_configured ? 'success' : 'warning'} variant="outlined" label={s.key_configured ? 'configured' : 'missing'} />
            : <Typography variant="caption" color="text.secondary">{s.key_configured ? 'configured (optional)' : 'not needed'}</Typography>}</TableCell>
          <TableCell>{used(s.quota.minute)}</TableCell>
          <TableCell>{used(s.quota.day)}</TableCell>
          <TableCell><Switch checked={s.enabled} disabled={!can('source:admin')} onChange={() => toggle(s)} /></TableCell>
        </TableRow>
        {s.slug === 'searxng' && <TableRow><TableCell colSpan={7} sx={{ py: 0, borderBottom: open === s.slug ? undefined : 'none' }}>
          <Collapse in={open === s.slug} unmountOnExit><SearxngSubTree sourceOn={s.enabled} canEdit={can('source:admin')} /></Collapse>
        </TableCell></TableRow>}</Fragment>)}
      </TableBody>
    </Table>}
  </Paper>
}

/** What sits under SearXNG: the places an open-web search asks it about (a switch each) and the engines it asks, read from the running
 *  service (ADR 0058). Nothing is searched to draw this. */
function SearxngSubTree({ sourceOn, canEdit }: { sourceOn: boolean; canEdit: boolean }) {
  const { data, error, loading, reload } = useApi<SearxngTree>('/mentions/searxng')
  const [msg, setMsg] = useState<string | null>(null)
  const place = async (name: string, enabled: boolean) => {
    setMsg(null)
    try { await request(`/mentions/searxng/places/${encodeURIComponent(name)}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }); reload() }
    catch (e) { setMsg((e as Error).message) }
  }
  const branch = { listStyle: 'none', m: 0, pl: 2.5, borderLeft: '1px solid', borderColor: 'divider' } as const
  const live = sourceOn && data?.enabled !== false
  return <Box sx={{ py: 1.5, pl: 3 }}>
    <Loading loading={loading && !data} error={error} />
    {msg && <Alert severity="error" sx={{ mb: 1 }}>{msg}</Alert>}
    {data && <Box>
      {!data.configured && <Alert severity="warning" sx={{ mb: 1 }}>No SearXNG is configured here (<code>BANTEAY_SEARXNG_URL</code>), so nothing below is asked.</Alert>}
      {data.brave_instead && <Alert severity="info" sx={{ mb: 1 }}>A <code>BRAVE_API_KEY</code> is set, so Brave answers for these places and SearXNG is not asked.
        Switches on the places still apply.</Alert>}
      <Typography variant="body2" sx={{ fontWeight: 600 }}>SearXNG <Chip size="small" sx={{ ml: 1, height: 18 }} color={live ? 'success' : 'default'} variant="outlined"
        label={live ? 'on' : 'off'} /></Typography>
      <Box component="ul" sx={branch}>
        <Box component="li" sx={{ mt: 0.5 }}>
          <Typography variant="caption" color="text.secondary">Places it is asked about (a <code>site:</code> search each, results kept only from these sites)</Typography>
          <Box component="ul" sx={branch}>
            {data.places.map((p) => <Box component="li" key={p.name} sx={{ display: 'flex', alignItems: 'center', gap: 1, opacity: p.enabled ? 1 : 0.55 }}>
              <Switch size="small" checked={p.enabled} disabled={!canEdit} onChange={() => void place(p.name, !p.enabled)}
                inputProps={{ 'aria-label': `search ${p.name}` }} />
              <Typography variant="body2"><b>{p.name}</b></Typography>
              <Typography variant="caption" color="text.secondary">{p.hosts.join(', ')}</Typography>
            </Box>)}
          </Box>
        </Box>
        <Box component="li" sx={{ mt: 1 }}>
          <Typography variant="caption" color="text.secondary">Engines it asks (from the running SearXNG; set in <code>docker/searxng/settings.yml</code>)</Typography>
          {data.error && <Typography variant="caption" color="warning.main" component="div">{data.error}</Typography>}
          <Box component="ul" sx={branch}>
            {data.engines.map((e) => <Box component="li" key={e.name} sx={{ display: 'flex', alignItems: 'center', gap: 1, py: 0.25, opacity: e.enabled ? 1 : 0.55 }}>
              <Chip size="small" variant="outlined" color={e.enabled ? 'success' : 'default'} label={e.enabled ? 'asked' : 'off'} sx={{ height: 18, minWidth: 48 }} />
              <Typography variant="body2">{e.name}</Typography>
            </Box>)}
          </Box>
        </Box>
      </Box>
      <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
        These engines see this server's address and may refuse it (CAPTCHA, rate limit); the Open web panel on a search says which did not answer.
      </Typography>
    </Box>}
  </Box>
}

// ------------------------------------------------------------------ feeds
interface Feed { slug: string; name: string; category: string; description: string; enabled: boolean; every_seconds: number
                 last_run: { started_at: string; status: string; trigger: string } | null; next_due_at: string | null; due: boolean }

const every = (s: number) => (s === 0 ? 'on demand' : s % 3600 === 0 ? `every ${s / 3600} h` : `every ${Math.round(s / 60)} min`)

function Feeds() {
  const { can } = useAuth()
  const { data, error, loading, reload } = useApi<{ feeds: Feed[] }>('/feeds')
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [running, setRunning] = useState<string | null>(null)
  const toggle = async (f: Feed) => {
    setMsg(null)
    try { await request(`/feeds/${f.slug}`, { method: 'PATCH', body: JSON.stringify({ enabled: !f.enabled }) }); reload() }
    catch (e) { setMsg({ ok: false, text: (e as Error).message }) }
  }
  const run = async (f: Feed) => {
    setMsg(null); setRunning(f.slug)
    try {
      const r = await request<{ status: string; stats: Record<string, number> }>(`/feeds/${f.slug}/run`, { method: 'POST' })
      const st = r.stats
      setMsg({ ok: r.status === 'completed', text: `${f.name}: ${r.status} — ${st.items ?? 0} items, ${st.reports_created ?? 0} new, ` +
        `${st.reports_changed ?? 0} changed.` })
      reload()
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }) } finally { setRunning(null) }
  }
  return <Paper sx={{ p: 2 }}>
    <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
      Feeds are collected by <code>banteay serve</code> on their schedule. "Run now" collects one immediately (NVD: the latest 50).
    </Typography>
    {msg && <Alert severity={msg.ok ? 'success' : 'error'} sx={{ mb: 1 }}>{msg.text}</Alert>}
    <Loading loading={loading && !data} error={error} />
    {data && <Table size="small">
      <TableHead><TableRow><TableCell>Feed</TableCell><TableCell>Schedule</TableCell><TableCell>Last run</TableCell>
        <TableCell>Next</TableCell><TableCell>On</TableCell><TableCell /></TableRow></TableHead>
      <TableBody>
        {data.feeds.map((f) => <TableRow key={f.slug}>
          <TableCell sx={{ maxWidth: 420 }}><b>{f.name}</b>
            <Typography variant="caption" color="text.secondary" component="div">{f.description}</Typography></TableCell>
          <TableCell sx={{ whiteSpace: 'nowrap' }}>{every(f.every_seconds)}</TableCell>
          <TableCell sx={{ whiteSpace: 'nowrap' }}>{f.last_run
            ? <>{ago(f.last_run.started_at)} <Chip size="small" variant="outlined" label={f.last_run.status}
              color={f.last_run.status === 'completed' ? 'success' : 'warning'} /></> : 'never'}</TableCell>
          <TableCell sx={{ whiteSpace: 'nowrap' }}>{!f.enabled ? 'off' : f.every_seconds === 0 ? '—' : f.due ? 'due now' : ago(f.next_due_at)}</TableCell>
          <TableCell><Switch checked={f.enabled} disabled={!can('feed:run')} onChange={() => toggle(f)} /></TableCell>
          <TableCell>{can('feed:run') && <Button disabled={running !== null} onClick={() => run(f)}>
            {running === f.slug ? 'Running…' : 'Run now'}</Button>}</TableCell>
        </TableRow>)}
      </TableBody>
    </Table>}
  </Paper>
}

// ------------------------------------------------------------------ audit
interface AuditEntry { id: number; at: string; username: string; action: string; target: string | null; outcome: string
                       client_ip: string | null; detail: Record<string, unknown> | null }

function Audit() {
  const { get, set, page, rows, offset } = useFilters(100)
  const { data, error, loading } = useApi<{ entries: AuditEntry[] }>('/admin/audit' + qs({ action: get('action'), limit: rows, offset }))
  return <Paper sx={{ p: 2 }}>
    <TextField label="Action (e.g. auth.login, lookup.fetch, user.create)" defaultValue={get('action')} sx={{ mb: 1.5, minWidth: 380 }}
      onKeyDown={(e) => { if (e.key === 'Enter') set('action', (e.target as HTMLInputElement).value.trim()) }} helperText="Press Enter" />
    <Loading loading={loading && !data} error={error} />
    {data && <>
      <Table size="small">
        <TableHead><TableRow><TableCell>When</TableCell><TableCell>Who</TableCell><TableCell>Action</TableCell>
          <TableCell>Target</TableCell><TableCell>Outcome</TableCell><TableCell>From</TableCell><TableCell>Detail</TableCell></TableRow></TableHead>
        <TableBody>
          {data.entries.map((e) => <TableRow key={e.id}>
            <TableCell sx={{ whiteSpace: 'nowrap' }}><Tooltip title={new Date(e.at).toLocaleString()}><span>{ago(e.at)}</span></Tooltip></TableCell>
            <TableCell>{e.username || '—'}</TableCell>
            <TableCell><code>{e.action}</code></TableCell>
            <TableCell sx={{ overflowWrap: 'anywhere' }}>{e.target}</TableCell>
            <TableCell><Chip size="small" variant="outlined" color={e.outcome === 'ok' ? 'success' : 'error'} label={e.outcome} /></TableCell>
            <TableCell>{e.client_ip}</TableCell>
            <TableCell sx={{ maxWidth: 360 }}><Typography variant="caption" color="text.secondary" sx={{ overflowWrap: 'anywhere' }}>
              {e.detail ? JSON.stringify(e.detail) : ''}</Typography></TableCell>
          </TableRow>)}
        </TableBody>
      </Table>
      <Stack direction="row" spacing={1} sx={{ pt: 1 }} justifyContent="flex-end">
        <Button disabled={page === 0} onClick={() => set('page', page - 1)}>Newer</Button>
        <Button disabled={data.entries.length < rows} onClick={() => set('page', page + 1)}>Older</Button>
      </Stack>
    </>}
  </Paper>
}

// ------------------------------------------------------------------ dark-web engines (ADR 0049)
function DarkwebEngines() {
  const [days, setDays] = useState(7)
  const { data, error, loading } = useApi<{ days: number; engines: DarkwebEngineHealth[] }>(`/darkweb/engines?days=${days}`)
  const pct = (a: number, b: number) => (b ? `${Math.round((a / b) * 100)}%` : '—')
  return <Paper sx={{ p: 2 }}>
    <Stack direction="row" spacing={2} alignItems="center" sx={{ mb: 1.5 }}>
      <Typography variant="body2" color="text.secondary" sx={{ flex: 1 }}>
        How each dark-web search engine did in the stored searches (nothing is sent to check). A search no engine
        answered is never stored, so it is not counted here. Inactive engines are not asked.
      </Typography>
      <TextField select size="small" label="Period" value={days} onChange={(e) => setDays(Number(e.target.value))} sx={{ width: 140 }}>
        {[1, 7, 30, 90].map((d) => <MenuItem key={d} value={d}>{d === 1 ? 'Last day' : `Last ${d} days`}</MenuItem>)}
      </TextField>
    </Stack>
    <Loading loading={loading && !data} error={error} />
    {data && <Table size="small">
      <TableHead><TableRow><TableCell>Engine</TableCell><TableCell>State</TableCell><TableCell align="right">Searches</TableCell>
        <TableCell align="right">Answered</TableCell><TableCell align="right">Gave links</TableCell><TableCell align="right">Links</TableCell>
        <TableCell align="right">Ads skipped</TableCell><TableCell align="right">Typical time</TableCell><TableCell>Last error</TableCell></TableRow></TableHead>
      <TableBody>{data.engines.map((e) => <TableRow key={e.name} sx={{ opacity: e.active ? 1 : 0.55 }}>
        <TableCell><b>{e.name}</b>{e.same_index_as && <Typography variant="caption" color="text.secondary"> · same index as {e.same_index_as}</Typography>}</TableCell>
        <TableCell>{e.active
          ? <Chip size="small" variant="outlined" color={e.searches && !e.answered ? 'error' : e.unreadable ? 'warning' : 'success'}
              label={e.searches && !e.answered ? 'not answering' : e.unreadable ? 'page not understood' : e.searches ? 'ok' : 'no searches yet'} />
          : <Tooltip title={e.inactive_reason ?? ''}><Chip size="small" label="inactive" /></Tooltip>}</TableCell>
        <TableCell align="right">{e.searches}</TableCell>
        <TableCell align="right">{pct(e.answered, e.searches)}</TableCell>
        <TableCell align="right">{pct(e.with_links, e.searches)}</TableCell>
        <TableCell align="right">{e.links}</TableCell>
        <TableCell align="right">{e.ads}</TableCell>
        <TableCell align="right">{e.median_ms != null ? `${(e.median_ms / 1000).toFixed(1)} s` : '—'}</TableCell>
        <TableCell sx={{ maxWidth: 260 }}><Typography variant="caption" color="text.secondary">{e.inactive_reason ?? e.last_error ?? ''}</Typography></TableCell>
      </TableRow>)}</TableBody>
    </Table>}
  </Paper>
}
