import { useState } from 'react'
import { Alert, Box, Button, Paper, Stack, TextField, Typography } from '@mui/material'
import RadarIcon from '@mui/icons-material/RadarOutlined'
import { useAuth } from '../auth'

/** There is no sign-up link: accounts are created by an admin (ADR 0017). */
export default function Login() {
  const { login } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(username.trim(), password)
    } catch (err) {
      setError((err as Error).message)
      setPassword('')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Box sx={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', p: 2,
      background: 'radial-gradient(1100px 560px at 18% -10%, #0f2430 0%, #0b1017 55%)' }}>
      <Paper sx={{ width: '100%', maxWidth: 380, p: 3.5 }}>
        <Stack direction="row" spacing={1.2} alignItems="center" sx={{ mb: 1 }}>
          <RadarIcon sx={{ fontSize: 34, color: 'primary.main' }} />
          <Typography variant="h5">Banteay<Box component="span" sx={{ color: 'primary.main' }}>CTI</Box></Typography>
        </Stack>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
          On-demand CTI aggregator. Accounts are created by an administrator.
        </Typography>
        <Stack component="form" onSubmit={submit} spacing={2}>
          {error && <Alert severity="error">{error}</Alert>}
          <TextField label="Username" value={username} autoFocus autoComplete="username"
            onChange={(e) => setUsername(e.target.value)} />
          <TextField label="Password" type="password" value={password} autoComplete="current-password"
            onChange={(e) => setPassword(e.target.value)} />
          <Button type="submit" variant="contained" size="large" disabled={busy || !username || !password}>
            {busy ? 'Signing in…' : 'Sign in'}
          </Button>
        </Stack>
      </Paper>
    </Box>
  )
}
