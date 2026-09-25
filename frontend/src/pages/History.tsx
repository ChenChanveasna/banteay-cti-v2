/** Your own searches, newest first (GET /history). Nobody else's are shown. */
import { Box, Button, Chip, Link as MuiLink, Paper, Stack, Table, TableBody, TableCell, TableHead, TableRow } from '@mui/material'
import { Link } from 'react-router-dom'
import { Loading, PageTitle, VerdictChip, ago, lookupLink, qs, useApi, useFilters } from '../ui'

interface Entry { query: string; lookup_key: string | null; status: string; verdict: string | null; at: string }

export default function History() {
  const { set, page, rows, offset } = useFilters(50)
  const { data, error, loading } = useApi<{ items: Entry[] }>('/history' + qs({ limit: rows, offset }))
  return (
    <Box sx={{ maxWidth: 1000 }}>
      <PageTitle title="Search history" subtitle="Your own searches. Click one to open it again (served from the database)." />
      <Loading loading={loading && !data} error={error} />
      {data && <Paper>
        <Table size="small">
          <TableHead><TableRow><TableCell>Search</TableCell><TableCell>Result</TableCell><TableCell>Verdict</TableCell>
            <TableCell>When</TableCell></TableRow></TableHead>
          <TableBody>
            {data.items.length === 0 && <TableRow><TableCell colSpan={4}>No searches yet.</TableCell></TableRow>}
            {data.items.map((h, i) => <TableRow key={i} hover>
              <TableCell sx={{ overflowWrap: 'anywhere' }}><MuiLink component={Link} to={lookupLink(h.lookup_key ?? h.query)}>{h.query}</MuiLink></TableCell>
              <TableCell><Chip size="small" variant="outlined" label={h.status} /></TableCell>
              <TableCell>{h.verdict ? <VerdictChip verdict={h.verdict} /> : '—'}</TableCell>
              <TableCell>{ago(h.at)}</TableCell>
            </TableRow>)}
          </TableBody>
        </Table>
        <Stack direction="row" spacing={1} sx={{ p: 1 }} justifyContent="flex-end">
          <Button disabled={page === 0} onClick={() => set('page', page - 1)}>Newer</Button>
          <Button disabled={data.items.length < rows} onClick={() => set('page', page + 1)}>Older</Button>
        </Stack>
      </Paper>}
    </Box>
  )
}
