/**
 * The ATT&CK Enterprise matrix (GET /attack/matrix). Colour = `seen`: how many of OUR indicators and
 * source-named actors/malware are linked to the technique (the heatmap). `used_by` is ATT&CK's own
 * reference data (groups/software that use it), shown in the tooltip, never as the heat.
 * v19 has 15 tactics (Stealth and Defense Impairment replaced Defense Evasion); do not "fix" it to 14.
 */
import { useState } from 'react'
import { Box, FormControlLabel, Paper, Stack, Switch, TextField, Tooltip, Typography } from '@mui/material'
import { useNavigate } from 'react-router-dom'
import { Loading, PageTitle, lookupLink, useApi } from '../ui'

interface Technique { node_id: number; external_id: string; name: string; is_subtechnique: boolean
                      parent: string | null; seen: number; used_by: number }
interface Tactic { external_id: string; name: string; techniques: Technique[] }

export default function AttackMatrix() {
  const { data, error, loading } = useApi<{ tactics: Tactic[]; attribution: string }>('/attack/matrix')
  const [subs, setSubs] = useState(false)
  const [onlySeen, setOnlySeen] = useState(false)
  const [filter, setFilter] = useState('')
  const navigate = useNavigate()
  const max = Math.max(1, ...(data?.tactics.flatMap((t) => t.techniques.map((x) => x.seen)) ?? [1]))
  const totalSeen = data?.tactics.reduce((n, t) => n + t.techniques.filter((x) => x.seen > 0).length, 0) ?? 0
  const f = filter.trim().toLowerCase()

  return (
    <Box>
      <PageTitle title="MITRE ATT&CK matrix" subtitle={<>Enterprise, v19. Coloured cells are techniques linked to
        something in our data: {totalSeen ? `${totalSeen} so far` : 'none yet'} (they come mostly from the sandbox reports of
        files, fetched from the graph page). Click a technique to open it.</>} />
      <Paper sx={{ p: 1.5, mb: 2 }}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} alignItems={{ md: 'center' }}>
          <TextField label="Filter techniques" value={filter} onChange={(e) => setFilter(e.target.value)} sx={{ minWidth: 260 }} />
          <FormControlLabel control={<Switch checked={subs} onChange={(e) => setSubs(e.target.checked)} />} label="Sub-techniques" />
          <FormControlLabel control={<Switch checked={onlySeen} onChange={(e) => setOnlySeen(e.target.checked)} />} label="Only seen in our data" />
        </Stack>
      </Paper>
      <Loading loading={loading} error={error} />
      {data && <Box sx={{ overflowX: 'auto', pb: 1 }}>
        <Stack direction="row" spacing={0.75} sx={{ minWidth: data.tactics.length * 150 }}>
          {data.tactics.map((t) => {
            const shown = t.techniques.filter((x) => (subs || !x.is_subtechnique) && (!onlySeen || x.seen > 0) &&
              (!f || x.name.toLowerCase().includes(f) || x.external_id.toLowerCase().includes(f)))
            return <Box key={t.external_id} sx={{ flex: 1, minWidth: 140 }}>
              <Paper sx={{ p: 1, mb: 0.75, textAlign: 'center', cursor: 'pointer' }} onClick={() => navigate(lookupLink(t.external_id))}>
                <Typography variant="body2" fontWeight={700}>{t.name}</Typography>
                <Typography variant="caption" color="text.secondary">{t.external_id} · {shown.length}</Typography>
              </Paper>
              <Stack spacing={0.5}>
                {shown.map((x) => {
                  const heat = x.seen > 0 ? 0.25 + 0.75 * (x.seen / max) : 0
                  return <Tooltip key={x.external_id} placement="right"
                    title={`${x.external_id} ${x.name} — seen in our data: ${x.seen}; used by ${x.used_by} ATT&CK groups/software`}>
                    <Box onClick={() => navigate(lookupLink(x.external_id))} sx={{
                      p: 0.6, pl: x.is_subtechnique ? 1.5 : 0.75, borderRadius: 1, cursor: 'pointer', fontSize: '0.7rem',
                      lineHeight: 1.25, border: '1px solid', borderColor: x.seen ? '#ff525288' : 'divider',
                      bgcolor: x.seen ? `rgba(255,82,82,${heat})` : 'background.paper', '&:hover': { borderColor: 'primary.main' } }}>
                      <b>{x.external_id}</b> {x.name}{x.seen > 0 && <b> ({x.seen})</b>}
                    </Box>
                  </Tooltip>
                })}
              </Stack>
            </Box>
          })}
        </Stack>
      </Box>}
    </Box>
  )
}
