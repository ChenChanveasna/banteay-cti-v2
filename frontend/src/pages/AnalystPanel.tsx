/**
 * The team's own word on an indicator (ADR 0025): verdict with a reason, notes, tags.
 * Shown first on the case page, beside - never instead of - the sources' verdict.
 * Hiding the forms from a viewer is cosmetic; the server checks `annotation:write` again.
 */
import { useState } from 'react'
import { Alert, Box, Button, Chip, IconButton, MenuItem, Stack, TextField, Typography } from '@mui/material'
import DeleteIcon from '@mui/icons-material/DeleteOutline'
import { Link } from 'react-router-dom'
import { request } from '../api'
import type { Analyst } from '../api'
import { useAuth } from '../auth'
import { Section, VerdictChip } from '../ui'

const day = (v: string) => new Date(v).toLocaleDateString()

export default function AnalystPanel({ nodeId, analyst, canJudge, flagged, onChange }: {
  nodeId: number; analyst: Analyst; canJudge: boolean; flagged: boolean; onChange: (a: Analyst) => void
}) {
  const { user, can } = useAuth()
  const [verdict, setVerdict] = useState('benign')
  const [reason, setReason] = useState('')
  const [note, setNote] = useState('')
  const [tag, setTag] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const write = can('annotation:write')
  const v = analyst.verdict

  const send = async (path: string, method: string, body?: unknown) => {
    setBusy(true); setError(null)
    try {
      const res = await request<Analyst | null>(path, { method, body: body === undefined ? undefined : JSON.stringify(body) })
      if (res) onChange(res)
      return true
    } catch (err) {
      setError((err as Error).message)
      return false
    } finally {
      setBusy(false)
    }
  }
  if (!write && !v && analyst.notes.length === 0 && analyst.tags.length === 0) return null
  const label = v?.verdict === 'benign' && flagged ? 'FALSE POSITIVE' : v?.verdict === 'malicious' ? 'CONFIRMED MALICIOUS' : null

  return (
    <Section title="Analyst">
      {error && <Alert severity="error" sx={{ mb: 1 }}>{error}</Alert>}
      {v ? <Box sx={{ mb: 1.5 }}>
        <Stack direction="row" spacing={1} alignItems="center" sx={{ flexWrap: 'wrap', gap: 1 }}>
          <VerdictChip verdict={v.verdict} />
          {label && <Chip size="small" variant="outlined" label={label} />}
          <Typography variant="body2">by <b>{v.username || 'a deleted account'}</b> on {day(v.created_at)}</Typography>
        </Stack>
        <Typography variant="body2" sx={{ mt: 0.5, whiteSpace: 'pre-line' }}>{v.reason}</Typography>
        <Typography variant="caption" color="text.secondary">
          The team's decision. The sources' own answers below are unchanged.</Typography>
      </Box> : <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>No analyst verdict yet.</Typography>}

      {write && canJudge && <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1} sx={{ mb: 1.5 }}>
        <TextField select size="small" label="Verdict" value={verdict} onChange={(e) => setVerdict(e.target.value)}
          sx={{ minWidth: 150 }}>
          <MenuItem value="benign">Benign / false positive</MenuItem>
          <MenuItem value="suspicious">Suspicious</MenuItem>
          <MenuItem value="malicious">Malicious (confirmed)</MenuItem>
          {v && <MenuItem value="withdraw">Withdraw the verdict</MenuItem>}
        </TextField>
        <TextField size="small" label="Reason (required)" value={reason} onChange={(e) => setReason(e.target.value)}
          inputProps={{ maxLength: 2000 }} sx={{ flex: 1 }} />
        <Button variant="outlined" disabled={busy || !reason.trim()} onClick={async () => {
          if (await send(`/nodes/${nodeId}/verdict`, 'POST',
            { verdict: verdict === 'withdraw' ? null : verdict, reason })) { setReason(''); setVerdict('benign') }
        }}>Save</Button>
      </Stack>}

      {analyst.history.length > 1 && <details style={{ marginBottom: 12 }}>
        <summary><Typography variant="caption" component="span">History ({analyst.history.length})</Typography></summary>
        {analyst.history.map((h) => <Typography key={h.id} variant="body2" color="text.secondary">
          {day(h.created_at)} · {h.username || 'deleted account'} · {h.verdict ? h.verdict.toUpperCase() : 'withdrawn'} — {h.reason}
        </Typography>)}
      </details>}

      <Stack direction="row" alignItems="center" sx={{ flexWrap: 'wrap', gap: 1, mb: 1.5 }}>
        <Typography variant="body2">Tags</Typography>
        {analyst.tags.map((t) => <Chip key={t.tag} size="small" label={t.tag} component={Link}
          to={`/observables?tag=${encodeURIComponent(t.tag)}`} clickable
          onDelete={write ? () => void send(`/nodes/${nodeId}/tags/${encodeURIComponent(t.tag)}`, 'DELETE') : undefined} />)}
        {write && <TextField size="small" placeholder="add a tag" value={tag} onChange={(e) => setTag(e.target.value)}
          inputProps={{ maxLength: 50 }} sx={{ width: 180 }}
          onKeyDown={async (e) => {
            if (e.key === 'Enter' && tag.trim() &&
              await send(`/nodes/${nodeId}/tags/${encodeURIComponent(tag.trim())}`, 'PUT')) setTag('')
          }} />}
      </Stack>

      {analyst.notes.map((n) => <Box key={n.id} sx={{ mb: 1, pl: 1.5, borderLeft: '2px solid', borderColor: 'divider' }}>
        <Stack direction="row" alignItems="center">
          <Typography variant="caption" color="text.secondary" sx={{ flex: 1 }}>
            {n.username || 'deleted account'} · {day(n.created_at)}</Typography>
          {write && (n.username === user?.username || user?.role === 'admin') &&
            <IconButton size="small" aria-label="delete note" disabled={busy} onClick={async () => {
              if (await send(`/notes/${n.id}`, 'DELETE'))
                onChange({ ...analyst, notes: analyst.notes.filter((x) => x.id !== n.id) })
            }}><DeleteIcon fontSize="small" /></IconButton>}
        </Stack>
        <Typography variant="body2" sx={{ whiteSpace: 'pre-line' }}>{n.body}</Typography>
      </Box>)}
      {write && <Stack direction="row" spacing={1}>
        <TextField size="small" multiline placeholder="Add a note for colleagues" value={note}
          onChange={(e) => setNote(e.target.value)} inputProps={{ maxLength: 5000 }} sx={{ flex: 1 }} />
        <Button variant="outlined" disabled={busy || !note.trim()} onClick={async () => {
          if (await send(`/nodes/${nodeId}/notes`, 'POST', { body: note })) setNote('')
        }}>Add note</Button>
      </Stack>}
    </Section>
  )
}
