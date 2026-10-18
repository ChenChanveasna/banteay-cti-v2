/**
 * The relationship graph around one indicator or name (GET /graph, database only; ADR 0016), drawn as
 * groups of relationships - "Communicating files", "Contacted domains", "Techniques"... (ADR 0038).
 *
 * Filters (node types, sources, minimum confidence) live in the URL and are applied by the server DURING the
 * walk (ADR 0016), so a filtered graph is still connected.
 *
 * Tier-2 relationship groups ("communicating files", "passive DNS"…) are NOT fetched on a lookup, to
 * protect the free-tier quota. They are fetched here, one page per click (POST /expand, one request,
 * analysts and admins only), and the graph is redrawn from the database.
 */
import { useEffect, useMemo, useState } from 'react'
import {
  Alert, Box, Button, Chip, Link as MuiLink, List, ListItemButton, MenuItem, Paper, Stack, TextField, Tooltip,
  Typography,
} from '@mui/material'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { request } from '../api'
import { useAuth } from '../auth'
import GraphCanvas from '../components/GraphCanvas'
import type { DrawNode } from '../components/GraphCanvas'
import { buildPicture, groupTotals } from '../graphGroups'
import type { ApiEdge, ApiNode } from '../graphGroups'
import { VERDICT_COLORS, typeColor } from '../theme'
import { Loading, PageTitle, Section, VerdictChip, graphLink, lookupLink, plain, useApi } from '../ui'
import { Flag, countryName, fileBadge, fileLabel, flagUrl, isFile, isIp, vtType } from '../vt'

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
/** The node-type filter, in families an analyst thinks in; each is sent as its node types. */
const TYPE_FAMILIES: Record<string, [string, string[]]> = {
  ip: ['IP addresses', ['ipv4', 'ipv6', 'cidr', 'asn']], domain: ['Domains', ['domain']], url: ['URLs', ['url']],
  file: ['Files', ['md5', 'sha1', 'sha256', 'sha512', 'file_name']],
  actor: ['Actors and groups', ['threat_actor', 'attack_group', 'ransomware_group']],
  malware: ['Malware and tools', ['malware_family', 'attack_software']],
  technique: ['Techniques', ['attack_technique', 'attack_tactic']], cve: ['CVEs', ['cve']],
}
const CONFIDENCE = ['', '50', '70', '90']

const toggled = (s: Set<string>, key: string) => {
  const next = new Set(s)
  if (next.has(key)) next.delete(key); else next.add(key)
  return next
}
const Dot = ({ color, hollow = false }: { color: string; hollow?: boolean }) =>
  <Box component="span" sx={{ display: 'inline-block', width: 9, height: 9, borderRadius: '50%', flex: 'none',
    bgcolor: hollow ? 'transparent' : color, border: `1.5px solid ${color}` }} />

export default function Graph() {
  const [params, setParams] = useSearchParams()
  const q = (params.get('q') ?? '').trim()
  const depth = params.get('depth') ?? '1'
  const families = params.getAll('type').filter((f) => f in TYPE_FAMILIES)
  const onlySources = params.getAll('source')
  const minConfidence = params.get('minconf') ?? ''
  const { can } = useAuth()
  const navigate = useNavigate()
  const graphUrl = useMemo(() => {
    if (!q) return null
    const sp = new URLSearchParams({ q, depth })
    families.forEach((f) => TYPE_FAMILIES[f][1].forEach((t) => sp.append('type', t)))
    onlySources.forEach((s) => sp.append('source', s))
    if (minConfidence) sp.set('min_confidence', minConfidence)
    return `/graph?${sp}`
  }, [q, depth, params]) // eslint-disable-line react-hooks/exhaustive-deps
  const { data, error, loading, reload } = useApi<GraphResult>(graphUrl)
  const sourceList = useApi<{ sources: { slug: string; name: string }[] }>(q ? '/sources' : null).data?.sources ?? []
  const setFilter = (key: string, values: string[]) => {
    const n = new URLSearchParams(params)
    n.delete(key)
    values.filter(Boolean).forEach((v) => n.append(key, v))
    setParams(n)
  }
  const filtered = families.length > 0 || onlySources.length > 0 || minConfidence !== ''

  const [selectedKey, setSelectedKey] = useState<string | null>(null)
  /** hubs whose members are put away, and groups left out of the picture everywhere */
  const [folded, setFolded] = useState<Set<string>>(new Set())
  const [hidden, setHidden] = useState<Set<string>>(new Set())
  const [expanding, setExpanding] = useState<string | null>(null)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  useEffect(() => { setSelectedKey(null); setFolded(new Set()); setHidden(new Set()) }, [q])

  const picture = useMemo(() => (data?.graph ? buildPicture(data.graph.nodes, data.graph.edges, folded, hidden) : null),
                          [data, folded, hidden])
  const drawn: DrawNode[] = useMemo(() => (picture?.nodes ?? []).map((p) => {
    const n = p.node
    if (!n) return p   // a hub: the canvas draws it from its group
    const judged = n.verdict && n.verdict !== 'unknown'
    return { ...p, look: {
      kind: n.kind, type_label: vtType(n.type), is_root: n.is_root,
      label: isFile(n.type) ? fileLabel(n.label, n.file_name) : n.label,
      score: n.score ?? 0, is_synthetic: n.is_synthetic, icon: ICON[n.type] ?? 'generic',
      // As in VirusTotal: an IP is its country's flag, a file its type icon (vt.tsx).
      shape: isIp(n.type) ? 'flag' as const : isFile(n.type) ? 'file' as const : 'circle' as const,
      flag: flagUrl(n.country), badge: fileBadge(n.file_type),
      // Coloured by verdict when there is one. Unjudged files and IPs stay neutral (VirusTotal: black until
      // something detects them); other things take their type's colour.
      color: judged ? VERDICT_COLORS[n.verdict!] : isFile(n.type) || isIp(n.type) ? '#b0bec5' : typeColor(n.type),
    } }
  }), [picture])
  const selected = drawn.find((n) => n.key === selectedKey) ?? null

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
  const sel = selected?.node
  const hub = selected?.hub
  const hubParent = hub && selected?.parent ? drawn.find((n) => n.key === selected.parent)?.look?.label : undefined
  return (
    <Box>
      <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} alignItems={{ md: 'center' }} sx={{ mb: 1.5 }}>
        <Box sx={{ flex: 1, minWidth: 0 }}>
          <Typography variant="h5" sx={{ overflowWrap: 'anywhere' }}>Graph: {root?.label ?? q}</Typography>
          {data?.graph && <Typography variant="body2" color="text.secondary">
            {data.graph.counts.nodes} nodes, {data.graph.counts.edges} relationships
            {truncated && ` (cut to ${data.graph.limits.max_nodes} nodes / ${data.graph.limits.per_node} per node)`} · each
            spoke is one kind of relationship · click a group or a node for details, double-click a group to fold it</Typography>}
        </Box>
        <TextField select label="Depth" value={depth} sx={{ width: 120 }}
          onChange={(e) => { const n = new URLSearchParams(params); n.set('depth', e.target.value); setParams(n) }}>
          <MenuItem value="1">1 hop</MenuItem><MenuItem value="2">2 hops</MenuItem><MenuItem value="3">3 hops</MenuItem>
        </TextField>
        <TextField select label="Types" value={families} sx={{ width: 170 }}
          slotProps={{ select: { multiple: true, renderValue: (v) => (v as string[]).length ? `${(v as string[]).length} chosen` : 'All' } }}
          onChange={(e) => setFilter('type', e.target.value as unknown as string[])}>
          {Object.entries(TYPE_FAMILIES).map(([key, [label]]) => <MenuItem key={key} value={key}>{label}</MenuItem>)}
        </TextField>
        <TextField select label="Asserted by" value={onlySources} sx={{ width: 170 }}
          slotProps={{ select: { multiple: true, renderValue: (v) => (v as string[]).length ? `${(v as string[]).length} chosen` : 'Any source' } }}
          onChange={(e) => setFilter('source', e.target.value as unknown as string[])}>
          {sourceList.map((s) => <MenuItem key={s.slug} value={s.slug}>{s.name}</MenuItem>)}
        </TextField>
        <TextField select label="Min. confidence" value={minConfidence} sx={{ width: 140 }}
          slotProps={{ select: { displayEmpty: true }, inputLabel: { shrink: true } }}
          onChange={(e) => setFilter('minconf', [e.target.value])}>
          {CONFIDENCE.map((c) => <MenuItem key={c} value={c}>{c ? `${c}+` : 'Any'}</MenuItem>)}
        </TextField>
        {filtered && <Button onClick={() => { const n = new URLSearchParams(params); ['type', 'source', 'minconf'].forEach((k) => n.delete(k)); setParams(n) }}>
          Clear filters</Button>}
        {root && <Button variant="outlined" component={Link} to={lookupLink(root.lookup_key)}>Open case file</Button>}
      </Stack>

      <Loading loading={loading && !data} error={error} />
      {data && !data.graph && <Alert severity="info" sx={{ mb: 2 }}>{data.message || 'Nothing to draw.'}
        {data.matches?.length > 0 && <Stack direction="row" sx={{ mt: 1, flexWrap: 'wrap', gap: 1 }}>
          {data.matches.map((m) => <Chip key={m.lookup_key} label={m.name} component={Link} to={graphLink(m.lookup_key)} clickable />)}
        </Stack>}</Alert>}

      {data?.graph && picture && <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: { xs: '1fr', lg: '1fr 340px' } }}>
        <Paper sx={{ height: 'calc(100vh - 220px)', minHeight: 480, overflow: 'hidden' }}>
          <GraphCanvas nodes={drawn} edges={picture.edges} selectedKey={selectedKey}
            onSelect={(n) => setSelectedKey(n?.key ?? null)}
            onOpen={(n) => { if (n.hub) setFolded((s) => toggled(s, n.key)); else if (n.node) navigate(graphLink(n.node.lookup_key)) }} />
        </Paper>

        <Stack spacing={2}>
          {sel && <Section title="Selected">
            <Chip size="small" label={isFile(sel.type) ? `file · ${sel.type}` : vtType(sel.type)}
              sx={{ color: typeColor(sel.type), mb: 1 }} />
            <Typography variant="body1" fontWeight={700} sx={{ overflowWrap: 'anywhere' }}>
              {isFile(sel.type) ? fileLabel(sel.label, sel.file_name) : sel.label}</Typography>
            {isFile(sel.type) && sel.file_name && <Typography variant="caption" color="text.secondary"
              component="div" sx={{ overflowWrap: 'anywhere' }}>{sel.label}</Typography>}
            {isFile(sel.type) && sel.file_type && <Typography variant="caption" color="text.secondary"
              component="div">{sel.file_type}</Typography>}
            {isIp(sel.type) && <Typography variant="body2" sx={{ mt: 0.5 }}>
              {sel.country ? <><Flag country={sel.country} /> {countryName(sel.country)}</>
                : <Typography component="span" variant="caption" color="text.secondary">Country unknown</Typography>}
            </Typography>}
            {sel.external_id && <Typography variant="caption" color="text.secondary">{sel.external_id}</Typography>}
            {sel.kind === 'observable' && <Box sx={{ my: 1 }}><VerdictChip verdict={sel.verdict} score={sel.score} /></Box>}
            {sel.description && <Typography variant="body2" color="text.secondary" sx={{ my: 1 }}>
              {plain(sel.description).slice(0, 300)}</Typography>}
            <Typography variant="caption" color="text.secondary" component="div">
              {sel.degree} relationships{sel.hidden > 0 && `, ${sel.hidden} not drawn`}</Typography>
            {/* what it has, group by group, drawn or not: "Techniques 93" says what centring on it would show */}
            <Stack spacing={0.25} sx={{ mt: 0.5 }}>
              {groupTotals(sel).map(({ group, total }) => <Stack key={group.key} direction="row" spacing={1} alignItems="center">
                <Dot color={group.color} />
                <Typography variant="caption" sx={{ flex: 1 }}>{group.label}</Typography>
                <Typography variant="caption" color="text.secondary">{total}</Typography>
              </Stack>)}
            </Stack>
            <Stack direction="row" spacing={1} sx={{ mt: 1 }}>
              <Button size="small" variant="outlined" component={Link} to={lookupLink(sel.lookup_key)}>Case file</Button>
              {!sel.is_root && <Button size="small" variant="outlined" component={Link} to={graphLink(sel.lookup_key)}>
                Centre here</Button>}
            </Stack>
          </Section>}

          {hub && selected && <Section title={<Stack component="span" direction="row" spacing={1} alignItems="center">
              <Dot color={hub.group.color} /><span>{hub.group.label}</span></Stack>}
            action={<Button size="small" onClick={() => setFolded((s) => toggled(s, selected.key))}>
              {hub.folded ? 'Unfold' : 'Fold'}</Button>}>
            {hub.group.hint && <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{hub.group.hint}</Typography>}
            <Typography variant="caption" color="text.secondary" component="div" sx={{ mb: 0.5, overflowWrap: 'anywhere' }}>
              {hub.members.length} {hub.folded ? 'folded away' : 'drawn'}{hub.more > 0 && `, ${hub.more} more in the database not drawn`}
              {hubParent && ` · of ${hubParent}`}</Typography>
            <List dense disablePadding sx={{ maxHeight: 360, overflow: 'auto' }}>
              {hub.members.map((m) => <ListItemButton key={m.id} sx={{ px: 0.5, gap: 1, borderRadius: 1 }}
                onClick={() => { if (hub.folded) setFolded((s) => toggled(s, selected.key)); setSelectedKey(`n${m.id}`) }}>
                {m.kind === 'observable' ? <VerdictChip verdict={m.verdict} score={m.score} />
                  : <Chip size="small" label={vtType(m.type)} sx={{ color: typeColor(m.type) }} />}
                <Typography variant="body2" noWrap sx={{ minWidth: 0 }}>
                  {isFile(m.type) ? fileLabel(m.label, m.file_name) : m.label}</Typography>
              </ListItemButton>)}
            </List>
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

          {picture.groups.length > 0 && <Section title="Groups">
            <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 0.75 }}>
              {picture.groups.map(({ group, count }) => {
                const off = hidden.has(group.key)
                return <Tooltip key={group.key} title={group.hint || group.label}>
                  <Chip size="small" variant="outlined" label={`${group.label} ${count}`} icon={<Dot color={group.color} hollow={off} />}
                    onClick={() => setHidden((s) => toggled(s, group.key))}
                    sx={{ color: off ? 'text.disabled' : group.color, borderColor: off ? 'divider' : `${group.color}66`,
                          textDecoration: off ? 'line-through' : 'none', '& .MuiChip-icon': { ml: '7px' } }} />
                </Tooltip>
              })}
            </Stack>
            <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
              Click a group to hide or show it everywhere in the picture.</Typography>
          </Section>}

          <Section title="Legend">
            <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1 }}>
              {Object.entries(VERDICT_COLORS).map(([v, c]) => <Chip key={v} size="small" label={v} sx={{ color: c, border: '1px solid', borderColor: c }} />)}
            </Stack>
            <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
              Each spoke is one kind of relationship: its name is on the spoke, the number of members in the circle at
              its end, and the members fan out beyond it. Grey curves through the middle are links between nodes of
              different groups. As in VirusTotal Graph, an IP address is drawn as its country's flag (black when
              unknown) and a file as a page with its type (EXE, DLL, PDF…), named by its file name when known. Borders
              and icons take the verdict colour. Dashed line: inferred. Double-click a node to centre the graph on it.</Typography>
            {data.graph.nodes.some((n) => n.type.startsWith('attack_')) && <Typography variant="caption" color="text.secondary"
              component="div" sx={{ mt: 1 }}>Includes MITRE ATT&CK® data.</Typography>}
          </Section>
          <MuiLink component={Link} to="/graph" variant="body2">Draw another</MuiLink>
        </Stack>
      </Box>}
    </Box>
  )
}
