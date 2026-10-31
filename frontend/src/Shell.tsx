/** The frame around every page: navigation rail, search bar, account menu, ATT&CK attribution. */
import { useState } from 'react'
import type { ReactNode } from 'react'
import { AppBar, Avatar, Box, Chip, Divider, IconButton, InputBase, Menu, MenuItem, Paper, Toolbar,
  Tooltip, Typography } from '@mui/material'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import RadarIcon from '@mui/icons-material/RadarOutlined'
import SearchIcon from '@mui/icons-material/Search'
import DashboardIcon from '@mui/icons-material/GridViewOutlined'
import HubIcon from '@mui/icons-material/HubOutlined'
import FingerprintIcon from '@mui/icons-material/FingerprintOutlined'
import BugReportIcon from '@mui/icons-material/BugReportOutlined'
import ArticleIcon from '@mui/icons-material/ArticleOutlined'
import SecurityUpdateIcon from '@mui/icons-material/GppMaybeOutlined'
import GridOnIcon from '@mui/icons-material/GridOnOutlined'
import PlaylistAddCheckIcon from '@mui/icons-material/PlaylistAddCheckOutlined'
import HistoryIcon from '@mui/icons-material/HistoryOutlined'
import ScheduleIcon from '@mui/icons-material/ScheduleOutlined'
import GavelIcon from '@mui/icons-material/GavelOutlined'
import ManageSearchIcon from '@mui/icons-material/ManageSearch'
import AdminIcon from '@mui/icons-material/ShieldOutlined'
import { useAuth } from './auth'
import { DarkwebToggle } from './darkweb'

// One entry per page. `perm` only hides the entry; the server refuses what a role may not do.
const NAV = [
  { to: '/', label: 'Dashboard', icon: DashboardIcon, perm: 'intel:read' },
  { to: '/graph', label: 'Graph explorer', icon: HubIcon, perm: 'intel:read' },
  { to: '/observables', label: 'Indicators', icon: FingerprintIcon, perm: 'intel:read' },
  { to: '/entities', label: 'Threats (actors, malware, ATT&CK)', icon: BugReportIcon, perm: 'intel:read' },
  { to: '/reports', label: 'Intel reports', icon: ArticleIcon, perm: 'intel:read' },
  { to: '/cves', label: 'Vulnerabilities (KEV, NVD)', icon: SecurityUpdateIcon, perm: 'intel:read' },
  { to: '/attack', label: 'ATT&CK matrix', icon: GridOnIcon, perm: 'intel:read' },
  { to: '/batch', label: 'Bulk lookup', icon: PlaylistAddCheckIcon, perm: 'intel:read' },
  { to: '/hunt', label: 'Retro-hunt (logs)', icon: ManageSearchIcon, perm: 'intel:read' },
  { to: '/schedules', label: 'Scheduled searches', icon: ScheduleIcon, perm: 'intel:read' },
  { to: '/analyst', label: 'Analyst decisions', icon: GavelIcon, perm: 'intel:read' },
  { to: '/history', label: 'Search history', icon: HistoryIcon, perm: 'intel:read' },
  { to: '/admin', label: 'Administration', icon: AdminIcon, perm: 'user:admin' },
]

export default function Shell({ children }: { children: ReactNode }) {
  const { user, logout, can } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [term, setTerm] = useState('')
  const [menu, setMenu] = useState<HTMLElement | null>(null)

  const search = (e: React.FormEvent) => {
    e.preventDefault()
    if (term.trim()) navigate(`/lookup?q=${encodeURIComponent(term.trim())}`)
  }

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh' }}>
      <Paper square sx={{ width: 64, flexShrink: 0, borderTop: 0, borderBottom: 0, borderLeft: 0,
        display: 'flex', flexDirection: 'column', alignItems: 'center', py: 1.2, gap: 0.5,
        position: 'sticky', top: 0, height: '100vh' }}>
        <RadarIcon sx={{ fontSize: 30, color: 'primary.main', mb: 1 }} />
        {NAV.filter((n) => can(n.perm)).map(({ to, label, icon: Icon }) => {
          const active = to === '/' ? location.pathname === '/' : location.pathname.startsWith(to)
          return (
            <Tooltip key={to} title={label} placement="right">
              <IconButton component={Link} to={to} aria-label={label}
                sx={{ borderRadius: 1.5, color: active ? 'primary.main' : 'text.secondary',
                  bgcolor: active ? 'rgba(0,184,212,0.13)' : 'transparent' }}>
                <Icon fontSize="small" />
              </IconButton>
            </Tooltip>
          )
        })}
      </Paper>

      <Box sx={{ flex: 1, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
        <AppBar position="sticky" elevation={0}
          sx={{ bgcolor: '#0d141d', borderBottom: '1px solid', borderColor: 'divider' }}>
          <Toolbar variant="dense" sx={{ gap: { xs: 1, sm: 2 }, minHeight: 54, px: { xs: 1, sm: 2 } }}>
            <Typography variant="h6" sx={{ display: { xs: 'none', md: 'block' } }}>
              Banteay<Box component="span" sx={{ color: 'primary.main' }}>CTI</Box>
            </Typography>
            <Paper component="form" onSubmit={search} sx={{ flex: 1, maxWidth: 720, display: 'flex',
              alignItems: 'center', px: 1.2, py: 0.2, bgcolor: '#0b1017' }}>
              <SearchIcon fontSize="small" sx={{ color: 'text.secondary', mr: 1 }} />
              <InputBase value={term} onChange={(e) => setTerm(e.target.value)} sx={{ flex: 1, fontSize: '0.86rem' }}
                placeholder="IP, domain, URL, hash, CVE, ATT&CK id, actor or malware name…"
                inputProps={{ 'aria-label': 'search' }} />
            </Paper>
            <DarkwebToggle />
            {/* on a phone the search box keeps the width: no spacer, no role chip */}
            <Box sx={{ flex: 1, display: { xs: 'none', sm: 'block' } }} />
            <Chip size="small" label={user?.role.toUpperCase()} sx={{ color: 'primary.main', display: { xs: 'none', sm: 'flex' } }} />
            <IconButton size="small" onClick={(e) => setMenu(e.currentTarget)} aria-label="account">
              <Avatar sx={{ width: 30, height: 30, fontSize: '0.78rem', bgcolor: 'primary.dark' }}>
                {user?.username.slice(0, 2).toUpperCase()}
              </Avatar>
            </IconButton>
            <Menu anchorEl={menu} open={!!menu} onClose={() => setMenu(null)}>
              <Box sx={{ px: 2, py: 1 }}>
                <Typography variant="body2" fontWeight={700}>{user?.display_name || user?.username}</Typography>
                <Typography variant="caption" color="text.secondary">{user?.email}</Typography>
              </Box>
              <Divider />
              <MenuItem onClick={() => { setMenu(null); navigate('/account/password') }}>Change password</MenuItem>
              <MenuItem onClick={() => { setMenu(null); logout() }}>Sign out</MenuItem>
            </Menu>
          </Toolbar>
        </AppBar>

        <Box sx={{ p: 2, flex: 1, minWidth: 0 }}>{children}</Box>
        {/* Mandatory wherever ATT&CK data can appear (NOTICE.md); every page can show it via search. */}
        <Typography variant="caption" color="text.secondary" sx={{ px: 2, py: 1, borderTop: 1, borderColor: 'divider' }}>
          MITRE ATT&CK® © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission
          of The MITRE Corporation.
        </Typography>
      </Box>
    </Box>
  )
}
