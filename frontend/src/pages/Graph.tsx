/**
 * The relationship graph around one indicator or name (GET /graph, database only; ADR 0016).
 *
 * Tier-2 relationship groups ("communicating files", "passive DNS"…) are NOT fetched on a lookup, to
 * protect the free-tier quota. They are fetched here, one page per click (POST /expand, one request,
 * analysts and admins only), and the graph is redrawn from the database.
 */
import { useMemo, useState } from 'react'
import { Alert, Box, Button, Chip, Link as MuiLink, MenuItem, Paper, Stack, TextField, Typography } from '@mui/material'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { request } from '../api'
import { useAuth } from '../auth'
import ForceGraph from '../components/ForceGraph'
import type { GraphNode } from '../components/ForceGraph'
import { VERDICT_COLORS, typeColor } from '../theme'
import { Loading, PageTitle, Section, VerdictChip, graphLink, lookupLink, plain, qs, useApi } from '../ui'
import { Flag, countryName, fileBadge, fileLabel, flagUrl, isFile, isIp, vtType } from '../vt'

interface ApiNode { id: number; lookup_key: string; kind: string; type: string; label: string; hop: number; is_root: boolean
                    verdict: string | null; score: number | null; external_id: string | null; description: string
                    is_synthetic: boolean; degree: number; hidden: number
                    country: string | null; file_type: string | null; file_name: string | null }
interface ApiEdge { id: number; source: number; target: number; rel_type: string; confidence: number; is_inferred: boolean
                    sources: string[] }
interface Expansion { source: string; source_name: string; group: string; fetched: number; total: number | null
                      has_more: boolean; ever_fetched: boolean; last_status: string | null; last_summary: string }
interface GraphResult {
  status: string; message: string; matches: { lookup_key: string; name: string; ent_type: string }[]
  expansions: Expansion[]
  graph: { root_id: number; nodes: ApiNode[]; edges: ApiEdge[]; counts: { nodes: number; edges: number }
           truncated: Record<string, boolean>; limits: Record<string, number> } | null
}

// The canvas draws one glyph per kind of thing (glyph names are the canvas's own, from v1).
const ICON: Record<string, string> = {
  ipv4: 'ip', ipv6: 'ip', cidr: 'ip', domain: 'domain', url: 'url', md5: 'file', sha1: 'file', sha256: 'file',
  sha512: 'file', file_name: 'file', email: 'email', asn: 'asn', registry_key: 'registry', btc_address: 'wallet',
  threat_actor: 'actor', attack_group: 'actor', ransomware_group: 'actor', malware_family: 'malware', attack_software: 'malware',
  attack_technique: 'technique', attack_tactic: 'technique', cve: 'vuln',
}
const GROUP_LABEL = (g: string) => g.replace(/_/g, ' ')

type CanvasNode = GraphNode & { api: ApiNode }

export default function Graph() {
  const [params, setParams] = useSearchParams()
  const q = (params.get('q') ?? '').trim()
  const depth = params.get('depth') ?? '1'
  const { can } = useAuth()
  const navigate = useNavigate()
  const { data, error, loading, reload } = useApi<GraphResult>(q ? '/graph' + qs({ q, depth }) : null)
  const [selected, setSelected] = useState<ApiNode | null>(null)
  const [expanding, setExpanding] = useState<string | null>(null)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const nodes: CanvasNode[] = useMemo(() => (data?.graph?.nodes ?? []).map((n) => {
    const judged = n.verdict && n.verdict !== 'unknown'
    return {
      id: n.id, kind: n.kind, type_label: vtType(n.type), is_root: n.is_root,
      label: isFile(n.type) ? fileLabel(n.label, n.file_name) : n.label,
      score: n.score ?? 0, is_synthetic: n.is_synthetic, icon: ICON[n.type] ?? 'generic',
      // As in VirusTotal: an IP is its country's flag, a file its type icon (vt.tsx).
      shape: isIp(n.type) ? 'flag' as const : isFile(n.type) ? 'file' as const : 'circle' as const,
      flag: flagUrl(n.country), badge: fileBadge(n.file_type),
      // Coloured by verdict when there is one. Unjudged files and IPs stay neutral (VirusTotal: black
      // until something detects them); other things take their type's colour.
      color: judged ? VERDICT_COLORS[n.verdict!] : isFile(n.type) || isIp(n.type) ? '#b0bec5' : typeColor(n.type),
      api: n,
    }
  }), [data])
  const edges = useMemo(() => data?.graph?.edges ?? [], [data])

  const expand = async (e: Expansion, more: boolean) => {
    setExpanding(e.source + e.group); setMsg(null)
    try {
      const r = await request<{ status: string; summary: string; returned: number; total: number | null; nodes_created: number }>(
        '/expand', { method: 'POST', body: JSON.stringify({ q, source: e.source, group: e.group, more }) })
      setMsg({ ok: r.status === 'ok' || r.status === 'not_found', text: `${e.source_name} ${GROUP_LABEL(e.group)}: ${r.summary ||
        r.status} (${r.returned} returned${r.total != null ? ` of ${r.total}` : ''}, ${r.nodes_created} new nodes)` })
      reload()
    } catch (err) { setMsg({ ok: false, text: (err as Error).message }) } finally { setExpanding(null) }
  }

  if (!q) {
    return <Box sx={{ maxWidth: 700 }}>
      <PageTitle title="Graph explorer" subtitle="How an indicator connects to infrastructure, files, actors and techniques." />
      <Paper sx={{ p: 2 }} component="form" onSubmit={(e: React.FormEvent<HTMLFormElement>) => {
        e.preventDefault(); const v = new FormData(e.currentTarget).get('q'); if (v) navigate(graphLink(String(v).trim())) }}>
        <Stack direction="row" spacing={1}>
          <TextField name="q" label="Indicator or name" fullWidth autoFocus placeholder="facaai3.com, APT28, T1059…" />
          <Button type="submit" variant="contained">Draw</Button>
        </Stack>
      </Paper>
    </Box>
  }

  const root = data?.graph?.nodes.find((n) => n.is_root)
  const truncated = data?.graph && Object.values(data.graph.truncated).some(Boolean)
  return (
    <Box>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} alignItems={{ md: 'center' }} sx={{ mb: 1.5 }}>
        <Box sx={{ flex: 1, minWidth: 0 }}>
          <Typography variant="h5" sx={{ overflowWrap: 'anywhere' }}>Graph: {root?.label ?? q}</Typography>
          {data?.graph && <Typography variant="body2" color="text.secondary">
            {data.graph.counts.nodes} nodes, {data.graph.counts.edges} relationships
            {truncated && ` (cut to ${data.graph.limits.max_nodes} nodes / ${data.graph.limits.per_node} per node)`} · drag to move,
            scroll to zoom, click a node for details</Typography>}
        </Box>
        <TextField select label="Depth" value={depth} sx={{ width: 120 }}
          onChange={(e) => { const n = new URLSearchParams(params); n.set('depth', e.target.value); setParams(n) }}>
          <MenuItem value="1">1 hop</MenuItem><MenuItem value="2">2 hops</MenuItem><MenuItem value="3">3 hops</MenuItem>
        </TextField>
        {root && <Button variant="outlined" component={Link} to={lookupLink(root.lookup_key)}>Open case file</Button>}
      </Stack>

      <Loading loading={loading && !data} error={error} />
      {data && !data.graph && <Alert severity="info" sx={{ mb: 2 }}>{data.message || 'Nothing to draw.'}
        {data.matches?.length > 0 && <Stack direction="row" sx={{ mt: 1, flexWrap: 'wrap', gap: 1 }}>
          {data.matches.map((m) => <Chip key={m.lookup_key} label={m.name} component={Link} to={graphLink(m.lookup_key)} clickable />)}
        </Stack>}</Alert>}

      {data?.graph && <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', lg: '1fr 340px' } }}>
        <Paper sx={{ height: 'calc(100vh - 220px)', minHeight: 480, overflow: 'hidden' }}>
          <ForceGraph nodes={nodes} edges={edges} selectedId={selected?.id ?? null}
            onSelect={(n) => setSelected(n ? (n as CanvasNode).api : null)}
            onExpand={(n) => navigate(graphLink((n as CanvasNode).api.lookup_key))} />
        </Paper>

        <Stack spacing={2}>
          {selected && <Section title="Selected">
            <Chip size="small" label={isFile(selected.type) ? `file · ${selected.type}` : vtType(selected.type)}
              sx={{ color: typeColor(selected.type), mb: 1 }} />
            <Typography variant="body1" fontWeight={700} sx={{ overflowWrap: 'anywhere' }}>
              {isFile(selected.type) ? fileLabel(selected.label, selected.file_name) : selected.label}</Typography>
            {isFile(selected.type) && selected.file_name && <Typography variant="caption" color="text.secondary"
              component="div" sx={{ overflowWrap: 'anywhere' }}>{selected.label}</Typography>}
            {isFile(selected.type) && selected.file_type && <Typography variant="caption" color="text.secondary"
              component="div">{selected.file_type}</Typography>}
            {isIp(selected.type) && <Typography variant="body2" sx={{ mt: 0.5 }}>
              {selected.country ? <><Flag country={selected.country} /> {countryName(selected.country)}</>
                : <Typography component="span" variant="caption" color="text.secondary">Country unknown</Typography>}
            </Typography>}
            {selected.external_id && <Typography variant="caption" color="text.secondary">{selected.external_id}</Typography>}
            {selected.kind === 'observable' && <Box sx={{ my: 1 }}><VerdictChip verdict={selected.verdict} score={selected.score} /></Box>}
            {selected.description && <Typography variant="body2" color="text.secondary" sx={{ my: 1 }}>
              {plain(selected.description).slice(0, 300)}</Typography>}
            <Typography variant="caption" color="text.secondary" component="div">
              {selected.degree} relationships{selected.hidden > 0 && `, ${selected.hidden} not drawn`}</Typography>
            <Stack direction="row" spacing={1} sx={{ mt: 1 }}>
              <Button size="small" variant="outlined" component={Link} to={lookupLink(selected.lookup_key)}>Case file</Button>
              {!selected.is_root && <Button size="small" variant="outlined" component={Link} to={graphLink(selected.lookup_key)}>
                Centre here</Button>}
            </Stack>
          </Section>}

          {data.expansions.length > 0 && <Section title="Fetch more relationships">
            <Typography variant="caption" color="text.secondary" component="div" sx={{ mb: 1 }}>
              Each click asks the source for one page (one request of its quota).</Typography>
            {msg && <Alert severity={msg.ok ? 'success' : 'warning'} sx={{ mb: 1 }}>{msg.text}</Alert>}
            <Stack spacing={1}>
              {data.expansions.map((e) => {
                const busy = expanding === e.source + e.group
                return <Stack key={e.source + e.group} direction="row" alignItems="center" spacing={1}>
                  <Box sx={{ flex: 1, minWidth: 0 }}>
                    <Typography variant="body2">{e.source_name}: {GROUP_LABEL(e.group)}</Typography>
                    <Typography variant="caption" color="text.secondary">
                      {e.ever_fetched ? `${e.fetched}${e.total != null ? ` of ${e.total}` : ''} fetched` : 'not fetched yet'}
                      {e.last_status && e.last_status !== 'ok' && ` · last: ${e.last_status}`}</Typography>
                  </Box>
                  {can('graph:expand') && (!e.ever_fetched || e.has_more) && <Button size="small" disabled={expanding !== null}
                    onClick={() => expand(e, e.ever_fetched && e.has_more)}>{busy ? 'Fetching…' : e.ever_fetched ? 'More' : 'Fetch'}</Button>}
                </Stack>
              })}
            </Stack>
          </Section>}

          <Section title="Legend">
            <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1 }}>
              {Object.entries(VERDICT_COLORS).map(([v, c]) => <Chip key={v} size="small" label={v} sx={{ color: c, border: '1px solid', borderColor: c }} />)}
            </Stack>
            <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
              As in VirusTotal Graph: an IP address is drawn as its country's flag (black when unknown), a file as a
              page with its type (EXE, DLL, PDF…) and named by its file name when known. Borders and icons take the
              verdict colour. Actors, malware, techniques and CVEs are coloured by type. Dashed line: inferred.
              Double-click a node to centre the graph on it.</Typography>
            {data.graph.nodes.some((n) => n.type.startsWith('attack_')) && <Typography variant="caption" color="text.secondary"
              component="div" sx={{ mt: 1 }}>Includes MITRE ATT&CK® data.</Typography>}
          </Section>
          <MuiLink component={Link} to="/graph" variant="body2">Draw another</MuiLink>
        </Stack>
      </Box>}
    </Box>
  )
}
