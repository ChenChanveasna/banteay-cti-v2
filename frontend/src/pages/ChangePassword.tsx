import { useState } from 'react'
import { Alert, Box, Button, Paper, Stack, TextField, Typography } from '@mui/material'
import { request } from '../api'
import type { TokenResponse } from '../api'
import { useAuth } from '../auth'

/**
 * `forced`: a new account's first login (or after an admin reset). It replaces the whole app until
 * the password is changed. The rules (10+ characters, a letter and a digit, not the username) are
 * checked by the server, which explains any problem in words; the page only shows that message.
 */
export default function ChangePassword({ forced = false }: { forced?: boolean }) {
  const { user, signedIn, logout } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [again, setAgain] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (next !== again) { setError('The two new passwords are not the same.'); return }
    setBusy(true)
    setError(null)
    try {
      signedIn(await request<TokenResponse>('/auth/password', {
        method: 'POST', body: JSON.stringify({ current_password: current, new_password: next }) }))
      setDone(true)
      setCurrent(''); setNext(''); setAgain('')
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const form = (
    <Paper sx={{ width: '100%', maxWidth: 420, p: 3.5 }}>
      <Typography variant="h6">{forced ? 'Choose your own password' : 'Change password'}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        {forced ? `Welcome, ${user?.username}. Your account has a temporary password; replace it before continuing.`
          : 'Other sessions logged in with the old password are signed out.'}
      </Typography>
      <Stack component="form" onSubmit={submit} spacing={2}>
        {error && <Alert severity="error">{error}</Alert>}
        {done && <Alert severity="success">Password changed.</Alert>}
        <TextField label="Current password" type="password" value={current} autoComplete="current-password"
          onChange={(e) => setCurrent(e.target.value)} />
        <TextField label="New password" type="password" value={next} autoComplete="new-password"
          helperText="At least 10 characters, with a letter and a digit, not containing your username."
          onChange={(e) => setNext(e.target.value)} />
        <TextField label="New password again" type="password" value={again} autoComplete="new-password"
          onChange={(e) => setAgain(e.target.value)} />
        <Button type="submit" variant="contained" disabled={busy || !current || !next || !again}>
          {busy ? 'Saving…' : 'Change password'}
        </Button>
        {forced && <Button onClick={logout}>Sign out</Button>}
      </Stack>
    </Paper>
  )
  return forced
    ? <Box sx={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', p: 2 }}>{form}</Box>
    : form
}
