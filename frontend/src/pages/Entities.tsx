/** Named things: threat actors, malware, ATT&CK groups/software/techniques (GET /entities). */
import { Box, Chip, Link as MuiLink, MenuItem, Paper, Stack, Table, TableBody, TableCell, TableHead, TableRow,
  TextField, Typography } from '@mui/material'
import { Link } from 'react-router-dom'
import { typeColor } from '../theme'
import { Loading, PageTitle, Pager, ago, graphLink, lookupLink, plain, qs, useApi, useFilters } from '../ui'
import type { Page } from '../ui'

interface Entity {
  node_id: number; lookup_key: string; type: string; name: string; external_id: string | null
  aliases: string[]; description: string | null; last_seen: string; edge_count: number; is_synthetic: boolean
}

const TYPES: [string, string][] = [['threat_actor', 'Threat actor (from sources)'], ['malware_family', 'Malware family (from sources)'],
  ['ransomware_group', 'Ransomware group (leak-site trackers)'],
  ['attack_group', 'ATT&CK group'], ['attack_software', 'ATT&CK software'], ['attack_technique', 'ATT&CK technique'],
  ['attack_tactic', 'ATT&CK tactic']]

export default function Entities() {
  const { get, set, page, rows, offset } = useFilters()
  const { data, error, loading } = useApi<Page<Entity>>('/entities' + qs({
    q: get('q'), type: get('type'), sort: get('sort') || 'name', limit: rows, offset }))

  return (
    <Box sx={{ maxWidth: 1300 }}>
      <PageTitle title="Threats" subtitle="Threat actors and malware named by our sources, and MITRE ATT&CK reference data." />
      <Paper sx={{ p: 1.5, mb: 2 }}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5}>
          <TextField label="Name, alias or id" defaultValue={get('q')} sx={{ flex: 1 }} helperText="Press Enter (apt2 finds APT28 and APT29)"
            onKeyDown={(e) => { if (e.key === 'Enter') set('q', (e.target as HTMLInputElement).value.trim()) }} />
          <TextField select label="Type" value={get('type')} onChange={(e) => set('type', e.target.value)} sx={{ minWidth: 230 }}>
            <MenuItem value="">Any</MenuItem>{TYPES.map(([v, l]) => <MenuItem key={v} value={v}>{l}</MenuItem>)}
          </TextField>
          <TextField select label="Sort" value={get('sort') || 'name'} onChange={(e) => set('sort', e.target.value)} sx={{ minWidth: 150 }}>
            <MenuItem value="name">Name</MenuItem><MenuItem value="last_seen">Last seen</MenuItem>
            <MenuItem value="external_id">ATT&CK id</MenuItem>
          </TextField>
        </Stack>
      </Paper>
      <Loading loading={loading && !data} error={error} />
      {data && <Paper>
        <Table size="small">
          <TableHead><TableRow><TableCell>Name</TableCell><TableCell>Type</TableCell><TableCell>Description</TableCell>
            <TableCell>Links</TableCell><TableCell>Last seen</TableCell></TableRow></TableHead>
          <TableBody>
            {data.items.map((e) => <TableRow key={e.node_id} hover>
              <TableCell sx={{ minWidth: 180 }}>
                <MuiLink component={Link} to={lookupLink(e.lookup_key)}>{e.name}</MuiLink>
                {e.external_id && <Typography variant="caption" color="text.secondary"> {e.external_id}</Typography>}
                {e.aliases.length > 0 && <Typography variant="caption" color="text.secondary" component="div">
                  {e.aliases.slice(0, 4).join(', ')}{e.aliases.length > 4 ? '…' : ''}</Typography>}
              </TableCell>
              <TableCell><Chip size="small" label={e.type.replace(/_/g, ' ')} sx={{ color: typeColor(e.type) }} /></TableCell>
              <TableCell sx={{ maxWidth: 560 }}><Typography variant="body2" color="text.secondary">
                {e.description ? plain(e.description) : ''}</Typography></TableCell>
              <TableCell><MuiLink component={Link} to={graphLink(e.lookup_key)}>{e.edge_count}</MuiLink></TableCell>
              <TableCell>{ago(e.last_seen)}</TableCell>
            </TableRow>)}
          </TableBody>
        </Table>
        <Pager total={data.total} page={page} rows={rows} onPage={(n) => set('page', n)} onRows={(r) => set('rows', r)} />
      </Paper>}
    </Box>
  )
}
