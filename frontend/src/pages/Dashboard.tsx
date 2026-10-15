/** The landing page: headline numbers and what is new, from one call (GET /dashboard, database only). */
import { Box, Chip, Link as MuiLink, List, ListItem, ListItemText, Paper, Stack, Typography } from '@mui/material'
import { Link } from 'react-router-dom'
import { Loading, PageTitle, SEARCH_EXAMPLES, Section, VerdictChip, ago, day, lookupLink, useApi } from '../ui'

interface Dashboard {
  counts: Record<string, number>
  latest_reports: { id: number; title: string; url: string; source_name: string; published_at: string | null
                    indicator_count: number; victim_count: number }[]
  latest_malicious: { node_id: number; lookup_key: string; type: string; value: string; verdict: string
                      score: number; assessed_at: string | null }[]
  kev_recently_added: { node_id: number; cve_id: string; name: string; vendor: string; product: string
                        kev_date_added: string; kev_due_date: string; ransomware_use: boolean }[]
  my_recent_searches: { query: string; lookup_key: string | null; status: string; verdict: string | null; at: string }[]
}

const TILES: [string, string, string][] = [
  ['indicators', 'Indicators', '/observables'],
  ['malicious', 'Malicious', '/observables?verdict=malicious'],
  ['reports', 'Reports', '/reports'],
  ['reports_7d', 'Reports (7 days)', '/reports'],
  ['kev', 'Known exploited CVEs', '/cves?kev=true'],
  ['kev_added_30d', 'KEV added (30 days)', '/cves?kev=true'],
  ['kev_ransomware', 'KEV used by ransomware', '/cves?kev=true&ransomware=true'],
  ['actors', 'Threat actors', '/entities'],
  ['malware', 'Malware', '/entities'],
  ['ransomware_groups', 'Ransomware groups', '/entities?type=ransomware_group'],
  ['relationships', 'Relationships', '/graph'],
  ['lookups_24h', 'Lookups (24 h)', '/history'],
]

export default function DashboardPage() {
  const { data, error, loading } = useApi<Dashboard>('/dashboard')
  return (
    <Box sx={{ maxWidth: 1300 }}>
      <PageTitle title="Dashboard" subtitle="What is in the database, and what came in most recently." />
      {/* The search bar is the only way in to a lookup (no "Lookup" page in the navigation): show what it takes. */}
      <Stack direction="row" alignItems="center" sx={{ flexWrap: 'wrap', gap: 1, mb: 2 }}>
        <Typography variant="body2" color="text.secondary">Search for an IP, domain, URL, hash, CVE, ATT&amp;CK id or
          actor in the bar above, for example:</Typography>
        {SEARCH_EXAMPLES.map((e) => <Chip key={e} size="small" label={e} component={Link} to={lookupLink(e)} clickable />)}
      </Stack>
      <Loading loading={loading && !data} error={error} />
      {data && <Stack spacing={2}>
        <Box sx={{ display: 'grid', gap: 1.5, gridTemplateColumns: 'repeat(auto-fill, minmax(170px, 1fr))' }}>
          {TILES.filter(([k]) => k in data.counts).map(([k, label, to]) => (
            <Paper key={k} component={Link} to={to} sx={{ p: 1.5, textDecoration: 'none', '&:hover': { borderColor: 'primary.main' } }}>
              <Typography variant="h5" color={k === 'malicious' || k === 'kev_ransomware' ? 'error.main' : 'text.primary'}>
                {data.counts[k].toLocaleString()}</Typography>
              <Typography variant="caption" color="text.secondary">{label}</Typography>
            </Paper>
          ))}
        </Box>

        <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', lg: '1fr 1fr' } }}>
          <Section title="Latest reports" action={<MuiLink component={Link} to="/reports">All reports</MuiLink>}>
            <List dense disablePadding>
              {data.latest_reports.map((r) => <ListItem key={r.id} disableGutters>
                <ListItemText primary={<MuiLink component={Link} to={`/reports/${r.id}`}>{r.title}</MuiLink>}
                  secondary={`${r.source_name} · ${day(r.published_at)}${r.indicator_count ? ` · ${r.indicator_count} indicators` : ''}`} />
              </ListItem>)}
            </List>
          </Section>

          <Section title="Latest malicious indicators" action={<MuiLink component={Link} to="/observables?verdict=malicious">All</MuiLink>}>
            <List dense disablePadding>
              {data.latest_malicious.length === 0 && <Typography variant="body2" color="text.secondary">None yet.</Typography>}
              {data.latest_malicious.map((o) => <ListItem key={o.node_id} disableGutters secondaryAction={<VerdictChip verdict={o.verdict} score={o.score} />}>
                <ListItemText primary={<MuiLink component={Link} to={lookupLink(o.lookup_key)} sx={{ wordBreak: 'break-all' }}>{o.value}</MuiLink>}
                  secondary={`${o.type} · assessed ${ago(o.assessed_at)}`} />
              </ListItem>)}
            </List>
          </Section>

          <Section title="Recently added to CISA KEV" action={<MuiLink component={Link} to="/cves?kev=true">All CVEs</MuiLink>}>
            <List dense disablePadding>
              {data.kev_recently_added.map((c) => <ListItem key={c.node_id} disableGutters>
                <ListItemText primary={<><MuiLink component={Link} to={lookupLink(c.cve_id)}>{c.cve_id}</MuiLink> {c.name}
                  {c.ransomware_use && <Chip size="small" color="error" label="ransomware" sx={{ ml: 1 }} />}</>}
                  secondary={`Added ${c.kev_date_added} · patch by ${c.kev_due_date}`} />
              </ListItem>)}
            </List>
          </Section>

          <Section title="My recent searches" action={<MuiLink component={Link} to="/history">History</MuiLink>}>
            <List dense disablePadding>
              {data.my_recent_searches.length === 0 && <Typography variant="body2" color="text.secondary">No searches yet.</Typography>}
              {data.my_recent_searches.map((h, i) => <ListItem key={i} disableGutters
                secondaryAction={h.verdict ? <VerdictChip verdict={h.verdict} /> : <Chip size="small" variant="outlined" label={h.status} />}>
                <ListItemText primary={<MuiLink component={Link} to={lookupLink(h.lookup_key ?? h.query)}>{h.query}</MuiLink>}
                  secondary={ago(h.at)} />
              </ListItem>)}
            </List>
          </Section>
        </Box>
      </Stack>}
    </Box>
  )
}
