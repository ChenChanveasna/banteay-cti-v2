/**
 * Administration: accounts, sources, feeds, audit log. Every action here is checked and audited by the
 * server (ADR 0017, 0018, 0020); the tabs are hidden from other roles only for tidiness.
 * A temporary password is shown ONCE, in the answer that created it; it is never stored in clear.
 */
import { useState } from 'react'
import { Alert, Box, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle, MenuItem, Paper, Stack, Switch,
  Tab, Table, TableBody, TableCell, TableHead, TableRow, Tabs, TextField, Tooltip, Typography } from '@mui/material'
import { request } from '../api'
import type { User } from '../api'
import { useAuth } from '../auth'
import { Loading, PageTitle, ago, qs, useApi, useFilters } from '../ui'

export default function Admin() {
  const { can } = useAuth()
  const tabs = [
    ['users', 'Users', can('user:admin')], ['sources', 'Sources', true],
    ['feeds', 'Feeds', true], ['audit', 'Audit log', can('audit:read')],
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
      {tab === 'feeds' && <Feeds />}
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

// ------------------------------------------------------------------ sources
interface Source { slug: string; name: string; category: string; grade: string; weight: number; enabled: boolean
                   requires_api_key: boolean; key_configured: boolean
                   // a window is missing when the source has no limit for it (ATT&CK: none; NVD: per minute only)
                   quota: { minute?: { used: number; limit: number | null }; day?: { used: number; limit: number | null } } }

const used = (w?: { used: number; limit: number | null }) => (w ? `${w.used}${w.limit != null ? ` / ${w.limit}` : ''}` : '—')

function Sources() {
  const { can } = useAuth()
  const { data, error, loading, reload } = useApi<{ sources: Source[] }>('/sources')
  const [msg, setMsg] = useState<string | null>(null)
  const toggle = async (s: Source) => {
    setMsg(null)
    try { await request(`/sources/${s.slug}`, { method: 'PATCH', body: JSON.stringify({ enabled: !s.enabled }) }); reload() }
    catch (e) { setMsg((e as Error).message) }
  }
  const rows = [...(data?.sources ?? [])].sort((a, b) => (a.category === 'reputation' ? 0 : 1) - (b.category === 'reputation' ? 0 : 1))
  return <Paper sx={{ p: 2 }}>
    <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
      Switched off: nothing asks the source (lookups, Refresh, expansion, batches, schedule). Its stored answers stay.
      Keys are set in <code>.env</code> on the server and are never shown here.
    </Typography>
    {msg && <Alert severity="error" sx={{ mb: 1 }}>{msg}</Alert>}
    <Loading loading={loading && !data} error={error} />
    {data && <Table size="small">
      <TableHead><TableRow><TableCell>Source</TableCell><TableCell>Kind</TableCell><TableCell>Grade</TableCell>
        <TableCell>API key</TableCell><TableCell>Used this minute</TableCell><TableCell>Used today</TableCell><TableCell>On</TableCell></TableRow></TableHead>
      <TableBody>
        {rows.map((s) => <TableRow key={s.slug}>
          <TableCell><b>{s.name}</b> <Typography variant="caption" color="text.secondary">{s.slug}</Typography></TableCell>
          <TableCell>{s.category}</TableCell>
          <TableCell><Tooltip title={`Admiralty reliability ${s.grade}, weight ${s.weight}`}><span>{s.grade}</span></Tooltip></TableCell>
          <TableCell>{s.requires_api_key
            ? <Chip size="small" color={s.key_configured ? 'success' : 'warning'} variant="outlined" label={s.key_configured ? 'configured' : 'missing'} />
            : <Typography variant="caption" color="text.secondary">{s.key_configured ? 'configured (optional)' : 'not needed'}</Typography>}</TableCell>
          <TableCell>{used(s.quota.minute)}</TableCell>
          <TableCell>{used(s.quota.day)}</TableCell>
          <TableCell><Switch checked={s.enabled} disabled={!can('source:admin')} onChange={() => toggle(s)} /></TableCell>
        </TableRow>)}
      </TableBody>
    </Table>}
  </Paper>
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
