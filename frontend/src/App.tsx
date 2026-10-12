import { Box, CircularProgress } from '@mui/material'
import { Navigate, Route, Routes } from 'react-router-dom'
import { useAuth } from './auth'
import Shell from './Shell'
import Login from './pages/Login'
import ChangePassword from './pages/ChangePassword'
import Lookup from './pages/Lookup'
import Dashboard from './pages/Dashboard'
import Graph from './pages/Graph'
import Observables from './pages/Observables'
import Entities from './pages/Entities'
import Reports from './pages/Reports'
import Cves from './pages/Cves'
import AttackMatrix from './pages/AttackMatrix'
import Batches from './pages/Batches'
import Hunts from './pages/Hunts'
import History from './pages/History'
import Admin from './pages/Admin'
import Schedules from './pages/Schedules'
import Analyst from './pages/Analyst'

export default function App() {
  const { user, loading } = useAuth()

  if (loading) {
    return <Box sx={{ display: 'flex', height: '100vh', alignItems: 'center', justifyContent: 'center' }}>
      <CircularProgress />
    </Box>
  }
  if (!user) return <Login />
  // Rendered for every URL while the flag is set, so a bookmark or a reload cannot skip it. The
  // server refuses every other route for this account anyway (ADR 0017).
  if (user.must_change_password) return <ChangePassword forced />

  return (
    <Shell>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/lookup" element={<Lookup />} />
        <Route path="/graph" element={<Graph />} />
        <Route path="/observables" element={<Observables />} />
        <Route path="/entities" element={<Entities />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/reports/:id" element={<Reports />} />
        <Route path="/cves" element={<Cves />} />
        <Route path="/attack" element={<AttackMatrix />} />
        <Route path="/batch" element={<Batches />} />
        <Route path="/batch/:id" element={<Batches />} />
        <Route path="/hunt" element={<Hunts />} />
        <Route path="/hunt/:id" element={<Hunts />} />
        <Route path="/schedules" element={<Schedules />} />
        <Route path="/schedules/runs/:jobId" element={<Schedules />} />
        <Route path="/schedules/:id" element={<Schedules />} />
        <Route path="/analyst" element={<Analyst />} />
        <Route path="/history" element={<History />} />
        <Route path="/admin" element={<Admin />} />
        <Route path="/account/password" element={<ChangePassword />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Shell>
  )
}
