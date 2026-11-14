/**
 * The lookup page: one indicator or name in, everything we know out (the case file, ADR 0012).
 *
 * The server decides everything (DB first, cooldown, which sources, the verdict); this page only
 * shows the answer. Three things it must never hide:
 *  - "Last analysis date" is when WE last pulled the data (`last_analysed_at`), not the source's date;
 *  - a source that did not answer is listed as such, never shown as clean;
 *  - Refresh is refused by the server during the cooldown (429). The body still carries the case file,
 *    so the page keeps showing it and counts down to when Refresh is allowed again. Each source cools
 *    down on its own (ADR 0039): Refresh asks the ones that are free, "Refresh only…" picks some.
 *
 * Layout: the page reads as a story. The written summary comes first, with numbered citations on every
 * finding; the supporting detail (about, facts, relationships) follows; the last section lists every source
 * the story cites (provider answers, reports, passages), numbered to match, then the ones it does not cite.
 */
import { Fragment, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Alert, Box, Button, ButtonGroup, Checkbox, Chip, CircularProgress, Link as MuiLink, List, ListItemButton,
  ListItemText, Menu, MenuItem, Paper,
  Stack, Table, TableBody, TableCell, TableHead, TableRow, Tooltip, Typography } from '@mui/material'
import HubIcon from '@mui/icons-material/HubOutlined'
import RefreshIcon from '@mui/icons-material/Refresh'
import DownloadIcon from '@mui/icons-material/Download'
import AutoAwesomeIcon from '@mui/icons-material/AutoAwesome'
import ArrowDropDownIcon from '@mui/icons-material/ArrowDropDown'
import { Link, useSearchParams } from 'react-router-dom'
import { ApiError, request, safeUrl, token } from '../api'
import type { Analyst, Assessment, CaseFile, Decay, DarkwebAi, DarkwebView, LlmSummary, LookupResult, Passage, SourceRow } from '../api'
import AnalystPanel from './AnalystPanel'
import { DarkwebPanel, useDarkweb } from '../darkweb'
import { MentionsSection, NewsSection, RelatedSection, buildNumbers, useMentions, useNews, useRelated } from '../openweb'
import { SearchStory } from '../searchStory'
import { SearchDownload } from '../searchDownload'
import { useAuth } from '../auth'
import { CITABLE, Cites, RefNo, refId } from '../citations'
import { typeColor } from '../theme'
import { SEARCH_EXAMPLES, Section, TlpChip, VerdictChip, ago, graphLink, lookupLink, pct, plain } from '../ui'
import { Flag, countryName, isIp, typeText } from '../vt'

const EDGES_SHOWN = 25
// On a phone the side columns of a table fold into the main cell as a caption; `scroll` keeps
// anything still too wide inside its card instead of widening the page.
const wide = { display: { xs: 'none', sm: 'table-cell' } }
const narrow = { display: { xs: 'block', sm: 'none' } }
const scroll = { overflowX: 'auto', '& .MuiTableCell-root': { px: { xs: 1, sm: 2 } } }
/** "2026-05-22T10:15:06+00:00" -> "2026-05-22 10:15 UTC"; anything else unchanged. */
const when = (v: string) => v.replace(/^(\d{4}-\d\d-\d\d)T(\d\d:\d\d)[\d:.]*\+00:00$/, '$1 $2 UTC')

export default function Lookup() {
  const [params] = useSearchParams()
  const q = (params.get('q') ?? '').trim()
  const { can } = useAuth()
  const [result, setResult] = useState<LookupResult | null>(null)
  const [assessment, setAssessment] = useState<Assessment | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [cooldown, setCooldown] = useState(0)
  const [dw, setDw] = useState<DarkwebView | null>(null)   // the dark-web panel's answer, for the free-text storyline
  // The AI reading of the dark-web links (ADR 0051), asked by a click. Kept with the search it read, so a newer
  // search (Search again) never shows an answer about the old links.
  const [dwAi, setDwAi] = useState<{ sid: string; busy: boolean; note: string; res: DarkwebAi | null } | null>(null)
  const { active: torOn } = useDarkweb()
  // News headlines and what is stored about the parent organisation of a sub-domain (ADR 0052); neither is a verdict input.
  const { news } = useNews(q, can('lookup:fetch'))
  // GitHub, Telegram, X, Facebook, Hudson Rock (ADR 0058): leads too, never a verdict input.
  const { mentions } = useMentions(q, can('lookup:fetch'))
  const { related, reload: reloadRelated } = useRelated(q, torOn)
  const latest = useRef(0)   // answers to an older query that arrive late are dropped

  const run = async (refresh: boolean, only: string[] = []) => {
    const id = ++latest.current
    setBusy(true); setError(null); setNotice(null)
    if (!refresh) { setResult(null); setAssessment(null) }
    let res: LookupResult | null = null
    try {
      res = await request<LookupResult>(`/lookup?q=${encodeURIComponent(q)}${refresh ? '&refresh=true' : ''}`
        + only.map((s) => `&sources=${encodeURIComponent(s)}`).join(''))
    } catch (err) {
      if (id !== latest.current) return
      if (err instanceof ApiError && err.status === 429 && err.body) {
        res = err.body as LookupResult   // cooled down: the body still holds the case file
        setNotice(err.message || res.message)
      } else {
        setError((err as Error).message)
      }
    }
    if (id !== latest.current) return
    setBusy(false)
    if (!res) return
    setResult(res)
    setCooldown(res.casefile?.refresh.retry_after_seconds ?? res.retry_after_seconds ?? 0)
    const key = res.casefile?.indicator.lookup_key
    if (key) loadAssessment(key, id)
  }

  // The written assessment (ADR 0019) reads the database only; a failure hides the panel, nothing else.
  const loadAssessment = (key: string, id: number) => {
    request<Assessment>(`/analysis?q=${encodeURIComponent(key)}`)
      .then((a) => { if (id === latest.current) setAssessment(a) })
      .catch(() => { if (id === latest.current) setAssessment(null) })
  }

  // An analyst changed the verdict, a note or a tag: update the page and re-read the assessment, which leads with it.
  const onAnalyst = (analyst: Analyst) => {
    setResult((r) => (r?.casefile ? { ...r, casefile: { ...r.casefile, analyst } } : r))
    const key = result?.casefile?.indicator.lookup_key
    if (key) loadAssessment(key, latest.current)
  }

  useEffect(() => { setDwAi(null) }, [q])
  useEffect(() => { if (q) void run(false); else { setResult(null); setError(null) } }, [q]) // eslint-disable-line

  useEffect(() => {
    if (cooldown <= 0) return
    const t = setTimeout(() => setCooldown((c) => c - 1), 1000)
    return () => clearTimeout(t)
  }, [cooldown])

  if (!q) {
    return <Paper sx={{ p: 3, maxWidth: 760 }}>
      <Typography variant="h5" sx={{ mb: 1 }}>Look something up</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Type an IP, domain, URL, file hash, CVE, ATT&CK id, or an actor or malware name in the search bar.
        What is already in the database is shown straight away; something new is sent to the sources.
      </Typography>
      <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1 }}>
        {SEARCH_EXAMPLES.map((e) => <Chip key={e} label={e} component={Link} to={lookupLink(e)} clickable />)}
      </Stack>
    </Paper>
  }

  const c = result?.casefile ?? null
  // Free text (no case file): a storyline over the feed reports, the news, and the dark-web links, listed last as its
  // numbered Sources. With a case file the case file keeps its own storyline and a second card adds what lies outside it,
  // with its own numbers ([W1]) so two lists on one page never both say [1].
  const freeText = !!result && !c
  const reports = result?.reports ?? []
  const { nums: storyNums, base } = buildNumbers({ reports: freeText ? reports : [], news, mentions, related, hits: dw?.hits ?? [] })
  const tag = c ? 'W' : ''
  const sid = `${dw?.search?.id ?? 0}|${news?.fetched_at ?? ''}|${mentions?.fetched_at ?? ''}|${related?.links.length ?? 0}`
  const aiNow = dwAi && dwAi.sid === sid ? dwAi : null
  const relevant = aiNow?.res?.status === 'ok' ? aiNow.res.relevant : undefined
  const askDwAi = () => {
    setDwAi({ sid, busy: true, note: '', res: null })
    request<DarkwebAi>('/darkweb/summary', { method: 'POST', body: JSON.stringify({ q }) })
      .then((r) => setDwAi({ sid, busy: false, res: r, note: r.status === 'ok' ? '' : [r.message, ...(r.dropped ?? []).slice(0, 2).map((d) => `Reason: ${d}`)].join(' ') }))
      .catch((e) => setDwAi({ sid, busy: false, res: null, note: e instanceof ApiError ? e.message : String(e) }))
  }
  const story = result && (freeText || c) ? <SearchStory q={q} mode={c ? 'case' : 'free'} reports={reports}
    total={result.report_total ?? reports.length} hasMatches={!!result.matches?.length} dw={dw} news={news} mentions={mentions} related={related}
    nums={storyNums} tag={tag}
    ai={{ canAsk: can('lookup:fetch'), busy: !!aiNow?.busy, note: aiNow?.note ?? '', result: aiNow?.res ?? null, ask: askDwAi }} /> : null
  const outside = <>
    <NewsSection news={news} nums={storyNums} tag={tag} relevant={relevant} />
    <MentionsSection mentions={mentions} nums={storyNums} tag={tag} relevant={relevant} />
    <RelatedSection related={related} nums={storyNums} tag={tag} relevant={relevant} onSearched={reloadRelated}
      canSearch={can('lookup:fetch') && torOn} />
  </>
  return (
    <Stack spacing={2} sx={{ maxWidth: 1200 }}>
      {busy && !result && <Stack direction="row" spacing={1.5} alignItems="center">
        <CircularProgress size={20} /><Typography>Looking up {q}… (a new indicator can take up to 45 s)</Typography>
      </Stack>}
      {error && <Alert severity="error">{error}</Alert>}
      {notice && <Alert severity="info">{notice}</Alert>}
      {result && !c && <Alert severity={result.status === 'not_found' ? 'warning' : 'info'}>{result.message}</Alert>}

      {freeText && story}
      {freeText && story && <SearchDownload snapshot={{ q, mode: 'free', reports, total: result?.report_total ?? reports.length, hasMatches: !!result?.matches?.length,
        dw, news, mentions, related, nums: storyNums, ai: aiNow?.res ?? null }} />}

      {result?.matches && result.matches.length > 0 && !c && (
        <Section title={`Matches for "${q}"`}>
          <List dense disablePadding>
            {result.matches.map((m) => (
              <ListItemButton key={m.node_id} component={Link} to={lookupLink(m.lookup_key)}>
                <ListItemText primary={<>{m.name} {m.external_id && <Chip size="small" label={m.external_id} sx={{ ml: 1 }} />}
                  <Chip size="small" label={m.ent_type} sx={{ ml: 1, color: typeColor(m.ent_type) }} /></>}
                  secondary={m.description ? plain(m.description).slice(0, 200) : m.aliases.join(', ')} />
              </ListItemButton>
            ))}
          </List>
        </Section>
      )}

      {result?.reports && result.reports.length > 0 && (
        <Section title={`${freeText ? 'Sources · ' : ''}${result.report_total} report${result.report_total === 1 ? '' : 's'} mention "${q}"`}>
          <List dense disablePadding>
            {result.reports.map((r) => (
              <ListItemButton key={r.id} id={refId(`report:${r.id}`)} component={Link} to={`/reports/${r.id}`}>
                <ListItemText primary={<><RefNo n={storyNums.get(`report:${r.id}`)} />{r.title}</>} secondary={`${r.source_name} · ${r.published_at ? new Date(r.published_at).toLocaleDateString() : 'undated'}`} />
              </ListItemButton>
            ))}
          </List>
          {(result.report_total ?? 0) > result.reports.length &&
            <Button component={Link} to={`/reports?q=${encodeURIComponent(q)}`} size="small">All reports</Button>}
        </Section>
      )}

      {c && result?.matches && result.matches.length > 1 && <Stack direction="row" sx={{ flexWrap: 'wrap', gap: 1 }}
        alignItems="center">
        <Typography variant="body2" color="text.secondary">Other matches:</Typography>
        {result.matches.filter((m) => m.lookup_key !== c.indicator.lookup_key).map((m) =>
          <Chip key={m.node_id} size="small" label={m.name} component={Link} to={lookupLink(m.lookup_key)} clickable
            sx={{ color: typeColor(m.ent_type) }} />)}
      </Stack>}

      {c && <CaseFileView c={c} message={result!.message} busy={busy} cooldown={cooldown}
        canRefresh={can('lookup:fetch')} onRefresh={(only) => void run(true, only)} assessment={assessment} onAnalyst={onAnalyst}
        afterSummary={story} afterSources={outside} />}
      {freeText && outside}

      {/* Only when this person has the Tor switch on (and an admin allows it): stored links first, Tor if none are fresh. */}
      <DarkwebPanel q={q} onView={setDw} numberFrom={result ? base.hits : undefined} numberTag={tag} relevant={relevant} />
    </Stack>
  )
}

const DECAY_NAMES: Record<string, string> = { ip: 'IP address', url: 'URL', domain: 'Domain' }

/** The ageing rule in words, for the AGED chip's tooltip (ADR 0027). */
function decayText(d: Decay): string {
  return `The sources' answers are old (newest ${d.newest_age_days} days), so they count for less in the confidence: `
    + `${DECAY_NAMES[d.kind ?? ''] ?? 'This'} evidence keeps its full weight for ${d.grace_days} days, then loses half every `
    + `${d.half_life_days} days (never below ${Math.round(d.floor * 100)}%). Without ageing it would be ${d.confidence_before}%. `
    + 'The score and verdict are unchanged. Refresh re-checks the sources.'
}

const EXPORTS = {
  stix: { label: 'STIX', file: 'banteay.stix.json',
          help: 'STIX 2.1 bundle for OpenCTI, MISP or a SIEM: this indicator, its relationships, actors, ATT&CK techniques and reports' },
  markdown: { label: 'Markdown', file: 'banteay.md',
              help: 'A report to paste into a ticket or wiki: the verdict and why, the assessment, sources, facts, '
                + 'relationships and reports. Indicator values are made unclickable.' },
}

/** "Download as STIX" (ADR 0029) or as Markdown (ADR 0040). The route needs the token, so the file is fetched
 *  and saved rather than opened as a plain link. Internal values and TLP:AMBER/RED data are never in it (server-side). */
/** MalwareBazaar's sample record: each vendor's own verdict and family, which the summary sentence can
 *  only list by name (six at most). Evidence, not a score: only MalwareBazaar's own verdict counts. */
function SampleDetails({ s }: { s: SourceRow }) {
  const x = s.sample!
  const vendors = Object.entries(x.vendors ?? {})
  const about: [string, ReactNode][] = ([
    ['Family', x.signature],
    ['Origin', x.origin_country && <><Flag country={x.origin_country} /> {countryName(x.origin_country)}</>],
    ['Delivered by', x.delivery_method?.replace(/_/g, ' ')],
    ['Reported by', x.reporter],
  ] as [string, ReactNode][]).filter(([, v]) => v)
  return <Section title="Sample details" action={safeUrl(s.evidence_url) &&
    <MuiLink href={safeUrl(s.evidence_url)} target="_blank" rel="noopener noreferrer" variant="body2">Open in MalwareBazaar</MuiLink>}>
    <Stack direction="row" useFlexGap flexWrap="wrap" sx={{ mb: 1.5, columnGap: 4, rowGap: 1 }}>
      {about.map(([k, v]) => <Box key={k}>
        <Typography variant="caption" color="text.secondary" component="div">{k}</Typography>
        <Typography variant="body2" component="div">{v}</Typography>
      </Box>)}
    </Stack>
    {(x.tags ?? []).length > 0 && <Box sx={{ mb: 1.5 }}>
      {x.tags!.map((t) => <Chip key={t} size="small" variant="outlined" label={t} sx={{ mr: 0.5, mb: 0.5 }} />)}
    </Box>}
    {vendors.length > 0 && <Box sx={{ overflowX: 'auto' }}><Table size="small">
      <TableHead><TableRow>
        <TableCell>Vendor</TableCell><TableCell>Their verdict</TableCell><TableCell>Their family name</TableCell><TableCell>Report</TableCell>
      </TableRow></TableHead>
      <TableBody>
        {vendors.map(([name, v]) => <TableRow key={name}>
          <TableCell>{name.replace(/_/g, ' ')}</TableCell>
          <TableCell>{v.verdict && <Chip size="small" variant="outlined" label={/^\d+$/.test(v.verdict) ? `${v.verdict} / 10` : v.verdict}
            color={/malic|malware/i.test(v.verdict) ? 'error' : 'default'} />}</TableCell>
          <TableCell>{v.family}</TableCell>
          <TableCell>{safeUrl(v.link) && <MuiLink href={safeUrl(v.link)} target="_blank" rel="noopener noreferrer">open</MuiLink>}</TableCell>
        </TableRow>)}
      </TableBody>
    </Table></Box>}
    {(x.clamav ?? []).length > 0 && <Typography variant="body2" sx={{ mt: 1.5 }}>ClamAV: {x.clamav!.join(', ')}</Typography>}
    {(x.imphash || x.tlsh) && <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1.5, overflowWrap: 'anywhere' }}>
      {x.imphash && <>imphash {x.imphash}</>}{x.imphash && x.tlsh && ' · '}{x.tlsh && <>TLSH {x.tlsh}</>}
    </Typography>}
    {/* The download stays on MalwareBazaar's site, in the analyst's browser: this server never holds a sample. */}
    {safeUrl(s.evidence_url) && <Typography variant="body2" sx={{ mt: 1.5 }}>
      Download the sample from <MuiLink href={safeUrl(s.evidence_url)} target="_blank" rel="noopener noreferrer">its
      MalwareBazaar page</MuiLink>: a ZIP with password <code>infected</code> (AES-encrypted; open it with 7-Zip).
      It is live malware: open it only on an isolated analysis machine.
    </Typography>}
    <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
      Each vendor's own words, as MalwareBazaar reports them. They are evidence: only MalwareBazaar's own verdict counts in the score.
    </Typography>
  </Section>
}

function ExportButton({ lookupKey, format }: { lookupKey: string; format: keyof typeof EXPORTS }) {
  const [state, setState] = useState<{ busy: boolean; note: string | null; error: boolean }>({ busy: false, note: null, error: false })
  const download = async () => {
    setState({ busy: true, note: null, error: false })
    try {
      const res = await fetch(`/api/v1/export/${format}?q=${encodeURIComponent(lookupKey)}`,
        { headers: { Authorization: `Bearer ${token.get()}` } })
      if (!res.ok) {
        const body = await res.json().catch(() => null)
        setState({ busy: false, note: body?.error?.message ?? `Export failed (${res.status})`, error: true }); return
      }
      const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')?.[1] ?? EXPORTS[format].file
      const withheld = Number(res.headers.get('x-banteay-withheld') ?? 0)
      const a = document.createElement('a')
      a.href = URL.createObjectURL(await res.blob())
      a.download = name
      a.click()
      URL.revokeObjectURL(a.href)
      setState({ busy: false, error: false, note: withheld
        ? `${withheld} related item${withheld > 1 ? 's were' : ' was'} left out (internal value or TLP:AMBER/RED).` : null })
    } catch { setState({ busy: false, note: 'The server cannot be reached.', error: true }) }
  }
  return <>
    <Tooltip title={EXPORTS[format].help}>
      <Button sx={{ mt: 1, mr: 1 }} variant="outlined" disabled={state.busy} onClick={download}
        startIcon={state.busy ? <CircularProgress size={14} /> : <DownloadIcon />}>{EXPORTS[format].label}</Button>
    </Tooltip>
    {state.note && <Typography variant="caption" component="div" color={state.error ? 'error' : 'text.secondary'}>{state.note}</Typography>}
  </>
}

const SOURCE_NAMES: Record<string, string> = { virustotal: 'VirusTotal', abuseipdb: 'AbuseIPDB', otx: 'AlienVault OTX',
  threatfox: 'ThreatFox', urlhaus: 'URLhaus', malwarebazaar: 'MalwareBazaar', 'shodan-internetdb': 'Shodan InternetDB',
  rdap: 'RDAP', nvd: 'NVD' }
const mmss = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`

/** Refresh asks every source that is not cooling down; the menu asks only the ones ticked (ADR 0020, 0039).
 *  The server decides: a cooling source is skipped there too, whatever this page shows. */
function RefreshButtons({ c, busy, cooldown, onRefresh }: {
  c: CaseFile; busy: boolean; cooldown: number; onRefresh: (only?: string[]) => void
}) {
  const sources = c.refresh.sources ?? []
  const [anchor, setAnchor] = useState<HTMLElement | null>(null)
  const [picked, setPicked] = useState<string[]>([])
  // seconds left per cooling source, counted down from when this case file arrived
  const [since, setSince] = useState(() => Date.now())
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => { setSince(Date.now()); setNow(Date.now()); setPicked([]) }, [c])
  const left = (slug: string) => Math.max(0, (c.refresh.cooling?.[slug] ?? 0) - Math.floor((now - since) / 1000))
  const cooling = sources.filter((s) => left(s) > 0)
  useEffect(() => {
    if (!cooling.length) return
    const t = setTimeout(() => setNow(Date.now()), 1000)
    return () => clearTimeout(t)
  }, [now, cooling.length])
  const name = (slug: string) => c.sources.find((s) => s.source === slug)?.name ?? SOURCE_NAMES[slug] ?? slug
  const note = cooling.length && cooling.length < sources.length
    ? `Still cooling down: ${cooling.map((s) => `${name(s)} ${mmss(left(s))}`).join(', ')}. Refresh asks the others.` : ''
  return <>
    <Tooltip title={note}>
      <ButtonGroup sx={{ mt: 1 }} variant="outlined" disabled={busy}>
        <Button startIcon={busy ? <CircularProgress size={14} /> : <RefreshIcon />} disabled={busy || cooldown > 0}
          onClick={() => onRefresh()}>
          {busy ? 'Refreshing…' : cooldown > 0 ? `Refresh in ${mmss(cooldown)}` : 'Refresh'}
        </Button>
        {sources.length > 1 && <Button size="small" aria-label="Refresh only some sources"
          onClick={(e) => setAnchor(e.currentTarget)}><ArrowDropDownIcon fontSize="small" /></Button>}
      </ButtonGroup>
    </Tooltip>
    <Menu anchorEl={anchor} open={anchor !== null} onClose={() => setAnchor(null)}>
      <Typography variant="caption" color="text.secondary" sx={{ px: 2, display: 'block' }}>Refresh only…</Typography>
      {sources.map((s) => <MenuItem key={s} dense disabled={left(s) > 0}
        onClick={() => setPicked((p) => (p.includes(s) ? p.filter((x) => x !== s) : [...p, s]))}>
        <Checkbox size="small" checked={picked.includes(s)} sx={{ p: 0.5, mr: 1 }} />
        <ListItemText primary={name(s)} secondary={left(s) > 0 ? `cooling down, ${mmss(left(s))}` : null} />
      </MenuItem>)}
      <Box sx={{ px: 2, pt: 1 }}>
        <Button size="small" variant="contained" disabled={!picked.length}
          onClick={() => { setAnchor(null); onRefresh(picked) }}>Refresh {picked.length || ''} selected</Button>
      </Box>
    </Menu>
  </>
}

const KIND_LABELS: Record<string, string> = { judgment: 'Judgment', caveat: 'Caveat' }

const TLP_HELP = 'How freely this indicator may be shared, from its most restricted source. It only ever rises; '
  + 'AMBER or RED is never exported (STIX) or sent to Telegram.'

function CaseFileView({ c, message, busy, cooldown, canRefresh, onRefresh, assessment, onAnalyst, afterSummary, afterSources }: {
  c: CaseFile; message: string; busy: boolean; cooldown: number; canRefresh: boolean
  onRefresh: (only?: string[]) => void; assessment: Assessment | null; onAnalyst: (a: Analyst) => void
  /** Cards the page adds around the case file: the news and parent-organisation card after the summary, its sources after ours. */
  afterSummary?: ReactNode; afterSources?: ReactNode
}) {
  const ind = c.indicator
  const agg = c.aggregate
  const facts = Object.entries(c.facts ?? {}).filter(([k, v]) =>
    !['field_sources', 'updated_at'].includes(k) && v != null && !(Array.isArray(v) && v.length === 0))
  const [allEdges, setAllEdges] = useState(false)
  const problems = (c.last_job?.events ?? []).filter((e) => e.level !== 'info')
  // AI summary (ADR 0036): written by DeepSeek, checked against this case file; the server falls back to
  // the rules and says why. Kept per indicator, so opening another one shows its own assessment again.
  const [ai, setAi] = useState<{ key: string; busy: boolean; note: string; assessment: Assessment | null;
    passages: Passage[] }>({ key: '', busy: false, note: '', assessment: null, passages: [] })
  const mine = ai.key === ind.lookup_key
  const shown = (mine && ai.assessment) || assessment
  const askAi = () => {
    const key = ind.lookup_key
    setAi({ key, busy: true, note: '', assessment: null, passages: [] })
    request<LlmSummary>('/analysis/llm', { method: 'POST', body: JSON.stringify({ q: key }) })
      .then((r) => setAi({ key, busy: false, note: r.status === 'ok' ? '' : r.message, assessment: r.assessment,
        passages: r.passages ?? [] }))
      .catch((e) => setAi({ key, busy: false, note: e instanceof ApiError ? e.message : String(e), assessment: null,
        passages: [] }))
  }

  // Citations are numbered in the order the story first uses them, and only when the Sources section has the
  // entry (an id the case file cannot show is left unnumbered rather than pointing nowhere).
  const passages = mine ? ai.passages : []
  const available = new Set([...c.sources.map((s) => `source:${s.source}`), ...c.reports.map((r) => `report:${r.id}`),
    ...passages.map((p) => `passage:${p.id}`)])
  const nums = new Map<string, number>()
  for (const f of shown?.findings ?? [])
    for (const e of f.evidence) if (CITABLE.test(e) && available.has(e) && !nums.has(e)) nums.set(e, nums.size + 1)

  return (
    <>
      <Paper sx={{ p: 2.5 }}>
        <Stack direction={{ xs: 'column', md: 'row' }} spacing={2} justifyContent="space-between">
          <Box sx={{ minWidth: 0 }}>
            <Stack direction="row" spacing={1} alignItems="center" sx={{ flexWrap: 'wrap', gap: 1 }}>
              <Chip size="small" label={typeText(ind.type)} sx={{ color: typeColor(ind.type) }} />
              {c.entity?.ent_type == null && <VerdictChip verdict={agg.verdict} score={agg.score} />}
              {ind.tlp && <Tooltip title={TLP_HELP}>
                <span><TlpChip tlp={ind.tlp} /></span></Tooltip>}
              {agg.disagreement && <Tooltip title="Sources with an opinion disagree; see the table below">
                <Chip size="small" color="warning" label="SOURCES DISAGREE" /></Tooltip>}
              {agg.benign_context && <Chip size="small" color="success" variant="outlined" label="KNOWN BENIGN INFRASTRUCTURE" />}
              {c.analyst?.verdict && <Tooltip title={`${c.analyst.verdict.username || 'a deleted account'}: ${c.analyst.verdict.reason}`}>
                <Chip size="small" color={c.analyst.verdict.verdict === 'benign' ? 'success' : c.analyst.verdict.verdict === 'malicious' ? 'error' : 'warning'}
                  label={`ANALYST: ${c.analyst.verdict.verdict === 'benign' && ['malicious', 'suspicious'].includes(agg.verdict)
                    ? 'FALSE POSITIVE' : (c.analyst.verdict.verdict ?? '').toUpperCase()}`} /></Tooltip>}
            </Stack>
            <Typography variant="h5" sx={{ mt: 1, overflowWrap: 'anywhere' }}>
              {isIp(ind.type) && <><Flag country={c.facts?.country as string | undefined} height={20} />{' '}</>}
              {c.entity?.name ?? ind.display}</Typography>
            {c.entity && <Typography variant="body2" color="text.secondary">{ind.display}</Typography>}
            <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>{message}</Typography>
            {c.host && <Stack direction="row" spacing={1} alignItems="center" sx={{ mt: 1, flexWrap: 'wrap', gap: 1 }}>
              <Typography variant="body2">Host{' '}
                <MuiLink component={Link} to={lookupLink(c.host.value)}>{c.host.value}</MuiLink></Typography>
              <VerdictChip verdict={c.host.verdict} score={c.host.score} />
              <Typography variant="caption" color="text.secondary">its own lookup; not counted in this verdict</Typography>
            </Stack>}
            {(c.warninglists ?? []).length > 0 && <Stack direction="row" alignItems="center" sx={{ mt: 1, flexWrap: 'wrap', gap: 1 }}>
              <Typography variant="body2">Warninglists</Typography>
              {(c.warninglists ?? []).map((w) => <Tooltip key={w.name} title={`${w.note} Matched ${w.matched}${w.via_host ? ' (the host)' : ''}.`}>
                <Chip size="small" variant="outlined" label={w.title}
                      color={w.kind === 'context' || w.via_host ? 'default' : 'success'} /></Tooltip>)}
            </Stack>}
            {!ind.sendable && ind.block_reason && <Alert severity="info" sx={{ mt: 1 }}>
              Never sent to a third party: {ind.block_reason}</Alert>}
            {ind.notes.map((n) => <Typography key={n} variant="caption" color="text.secondary" component="div">{n}</Typography>)}
          </Box>
          <Box sx={{ textAlign: { md: 'right' }, flexShrink: 0 }}>
            {c.entity?.ent_type == null && <Typography variant="body2">
              Confidence <b>{agg.confidence}%</b>
              {agg.decay?.applied && <Tooltip title={decayText(agg.decay)}>
                <span> <Typography component="span" variant="body2" color="text.secondary"
                  sx={{ textDecoration: 'line-through' }}>{agg.decay.confidence_before}%</Typography>{' '}
                  <Chip size="small" color="warning" variant="outlined" label="AGED" /></span>
              </Tooltip>}</Typography>}
            {agg.decay?.applied && <Typography variant="caption" color="warning.main" component="div">
              Lowered by age: newest answer {agg.decay.newest_age_days} days old{canRefresh && ind.sendable ? ' · Refresh restores it' : ''}
            </Typography>}
            {(c.last_analysed_at || c.sources.length > 0) && <Tooltip title={c.last_analysed_at ? new Date(c.last_analysed_at).toLocaleString() : ''}>
              <Typography variant="body2" color={c.stale ? 'warning.main' : 'text.secondary'}>
                Last analysis date: {c.last_analysed_at ? new Date(c.last_analysed_at).toLocaleDateString() : 'never'}
                {' '}({ago(c.last_analysed_at)}){c.stale && ' · data may be out of date'}
              </Typography>
            </Tooltip>}
            <Button sx={{ mt: 1, mr: 1 }} variant="outlined" startIcon={<HubIcon />} component={Link}
              to={graphLink(ind.lookup_key)}>Graph</Button>
            {!ind.block_reason && <><ExportButton lookupKey={ind.lookup_key} format="stix" />
              <ExportButton lookupKey={ind.lookup_key} format="markdown" /></>}
            {canRefresh && ind.sendable && <RefreshButtons c={c} busy={busy} cooldown={cooldown} onRefresh={onRefresh} />}
          </Box>
        </Stack>
      </Paper>

      {shown && <Paper sx={{ p: 2.5 }}>
        <Stack direction="row" alignItems="center" spacing={1} sx={{ mb: 1.5, flexWrap: 'wrap', gap: 1 }}>
          <Typography variant="subtitle2" color="text.secondary" sx={{ textTransform: 'uppercase', flex: 1 }}>
            Summary</Typography>
          <Chip size="small" variant="outlined" label={shown.engine === 'llm' ? 'AI · citations checked' : shown.engine} />
          {canRefresh && shown.engine !== 'llm' && <Tooltip title={
            'DeepSeek writes the summary from this case file; every finding must cite it. Verdict and actions stay '
            + "the rules'. TLP:AMBER/RED data, internal values and team notes are never sent."}>
            <span><Button size="small" startIcon={ai.busy && mine ? <CircularProgress size={14} /> : <AutoAwesomeIcon />}
              disabled={ai.busy} onClick={askAi}>AI summary</Button></span></Tooltip>}
        </Stack>
        {mine && ai.note && <Alert severity="info" sx={{ mb: 1 }}>{ai.note}</Alert>}
        <Typography variant="body1" sx={{ lineHeight: 1.65 }}>{plain(shown.summary)}</Typography>
        {shown.findings.map((f, i) => <Typography key={i} variant="body2" sx={{ mt: 1.25, lineHeight: 1.65 }}>
          {KIND_LABELS[f.kind] && <Typography component="span" variant="caption" color="text.secondary"
            sx={{ textTransform: 'uppercase', mr: 0.75 }}>{KIND_LABELS[f.kind]}</Typography>}
          {plain(f.text)}<Cites ids={f.evidence} nums={nums} />
        </Typography>)}
        {shown.recommendations.length > 0 && <Box sx={{ mt: 2 }}>
          <Typography variant="subtitle2">What to do</Typography>
          <ul style={{ margin: '4px 0 0', paddingLeft: 20 }}>
            {shown.recommendations.map((r, i) => <li key={i}><Typography variant="body2">
              <b>{r.action}</b> — {r.why}</Typography></li>)}
          </ul>
        </Box>}
        <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1.5 }}>
          Confidence: {shown.confidence_label}. Numbers in brackets point to the sources at the bottom of the page.
        </Typography>
      </Paper>}

      {afterSummary}

      {c.analyst && <AnalystPanel nodeId={c.node_id} analyst={c.analyst} onChange={onAnalyst}
        canJudge={c.entity == null && ind.type !== 'cve'}
        flagged={agg.verdict === 'malicious' || agg.verdict === 'suspicious'} />}

      {problems.length > 0 && <Alert severity="warning">
        {problems.map((e, i) => <div key={i}>{e.message}</div>)}
      </Alert>}

      {c.entity && <Section title="About">
        {c.entity.external_id && <Typography variant="body2" sx={{ mb: 1 }}>
          {safeUrl(c.entity.external_url)
            ? <MuiLink href={safeUrl(c.entity.external_url)} target="_blank" rel="noopener noreferrer">{c.entity.external_id}</MuiLink>
            : c.entity.external_id}
        </Typography>}
        {c.entity.attributes?.deprecated === true && <Alert severity="warning" sx={{ mb: 1 }}>
          Deprecated in MITRE ATT&CK, with no replacement named. Kept so a source that still cites it is
          recognised; it is left out of the matrix.</Alert>}
        {c.entity.aliases.length > 0 && <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
          Also known as: {c.entity.aliases.join(', ')}</Typography>}
        {c.entity.description && <Typography variant="body2" sx={{ whiteSpace: 'pre-line' }}>{plain(c.entity.description)}</Typography>}
      </Section>}

      {facts.length > 0 && <Section title="Facts">
        <Box sx={scroll}><Table size="small"><TableBody>
          {facts.map(([k, v]) => {
            const from = c.facts?.field_sources?.[k]
            return <TableRow key={k}>
              <TableCell sx={{ width: { xs: 110, sm: 200 }, color: 'text.secondary' }}>{k.replace(/_/g, ' ')}</TableCell>
              <TableCell sx={{ overflowWrap: 'anywhere' }}>{k === 'country' && typeof v === 'string' ? <><Flag country={v} /> {countryName(v)} ({v})</>
                : k === 'epss_score' && typeof v === 'number' ? `${pct(v)} chance of exploitation in the next 30 days`
                : k === 'epss_percentile' && typeof v === 'number' ? `higher than ${pct(v)} of all CVEs`
                : Array.isArray(v) ? v.join(', ') : when(String(v))}
                {from && <Typography variant="caption" color="text.secondary" sx={narrow}>{from.source} ({from.grade})</Typography>}
              </TableCell>
              <TableCell sx={{ ...wide, width: 160 }}>{from && <Typography variant="caption" color="text.secondary">
                {from.source} ({from.grade})</Typography>}</TableCell>
            </TableRow>
          })}
        </TableBody></Table></Box>
      </Section>}

      {c.edges.length > 0 && <Section title={`Relationships (${c.edges.length})`}>
        {c.edges.length > 0 && <Box sx={scroll}><Table size="small">
          <TableHead><TableRow><TableCell>Relation</TableCell><TableCell>Other end</TableCell>
            <TableCell sx={wide}>Said by</TableCell><TableCell sx={wide}>Last seen</TableCell></TableRow></TableHead>
          <TableBody>
            {(allEdges ? c.edges : c.edges.slice(0, EDGES_SHOWN)).map((e) => <TableRow key={e.id}>
              <TableCell>{e.direction === 'out' ? `${e.rel_type} →` : `← ${e.rel_type}`}</TableCell>
              <TableCell sx={{ overflowWrap: 'anywhere' }}>
                <Chip size="small" label={typeText(e.other_type)} sx={{ mr: 1, color: typeColor(e.other_type) }} />
                <MuiLink component={Link} to={lookupLink(e.other_key)}>{e.other_name}</MuiLink>
                <Typography variant="caption" color="text.secondary" sx={narrow}>
                  {e.sources.join(', ')} · {ago(e.last_seen)}</Typography>
              </TableCell>
              <TableCell sx={wide}>{e.sources.join(', ')}</TableCell>
              <TableCell sx={wide}>{ago(e.last_seen)}</TableCell>
            </TableRow>)}
          </TableBody>
        </Table></Box>}
        {c.edges.length > EDGES_SHOWN && <Button sx={{ mt: 1 }} onClick={() => setAllEdges(!allEdges)}>
          {allEdges ? 'Show fewer' : `Show all ${c.edges.length}`}</Button>}
      </Section>}

      {c.sources.filter((s) => s.sample).map((s) => <SampleDetails key={s.source} s={s} />)}


      {(c.sources.length > 0 || c.reports.length > 0 || passages.length > 0) && <Section title="Sources">
        {c.sources.length > 0 && <>
          <Typography variant="subtitle2" sx={{ mb: 0.5 }}>Intelligence sources</Typography>
        <Box sx={scroll}><Table size="small">
          <TableHead><TableRow>
            <TableCell>Source</TableCell><TableCell>Answer</TableCell><TableCell sx={wide}>Summary</TableCell><TableCell sx={wide}>Pulled</TableCell>
          </TableRow></TableHead>
          <TableBody>
            {c.sources.map((s) => {
              const share = agg.opinions.find((o) => o.source === s.source)?.decay_factor
              const pulled = <>
                <Tooltip title={s.checked_at ? new Date(s.checked_at).toLocaleString() : ''}><span>{ago(s.checked_at)}</span></Tooltip>
                {share != null && share < 1 && <Tooltip title={`This answer keeps ${Math.round(share * 100)}% of its
                  weight in the confidence because it is old. The score still counts it in full.`}>
                  <Typography variant="caption" color="warning.main" component="div">counts {Math.round(share * 100)}%</Typography>
                </Tooltip>}
              </>
              return <Fragment key={s.source}>
              <TableRow id={refId(`source:${s.source}`)} sx={{ '& td': { borderBottomWidth: { xs: 0, sm: 1 } } }}>
                <TableCell>
                  <RefNo n={nums.get(`source:${s.source}`)} />
                  {safeUrl(s.evidence_url)
                    ? <MuiLink href={safeUrl(s.evidence_url)} target="_blank" rel="noopener noreferrer">{s.name}</MuiLink> : s.name}
                  <Typography variant="caption" color="text.secondary"> grade {s.grade}</Typography>
                  {!s.enabled && <Chip size="small" label="switched off" sx={{ ml: 1 }} />}
                </TableCell>
                <TableCell>{s.context_only && s.status === 'ok'
                  ? <Tooltip title="Describes the indicator (open ports and CVEs, or who registered it and when) but never judges it: exposure or a registration is not malice. Not counted in the verdict.">
                    <Chip size="small" variant="outlined" color="info" label="context" /></Tooltip>
                  : s.status === 'ok' && s.verdict !== 'unknown'
                  ? <VerdictChip verdict={s.verdict} score={s.score} />
                  : <Chip size="small" variant="outlined" label={s.status === 'ok' ? 'no opinion' : s.status.replace('_', ' ')} />}
                </TableCell>
                <TableCell sx={{ ...wide, maxWidth: 520, overflowWrap: 'anywhere' }}>{s.summary}</TableCell>
                <TableCell sx={{ ...wide, whiteSpace: 'nowrap' }}>{pulled}</TableCell>
              </TableRow>
              <TableRow sx={{ display: { xs: 'table-row', sm: 'none' } }}>
                <TableCell colSpan={2} sx={{ pt: 0, overflowWrap: 'anywhere', color: 'text.secondary' }}>
                  {s.summary}<Typography variant="caption" component="div">pulled {pulled}</Typography></TableCell>
              </TableRow>
            </Fragment>
            })}
          </TableBody>
        </Table></Box>
        {agg.rationale.length > 0 && <Box sx={{ mt: 1.5 }}>
          {agg.rationale.map((r) => <Typography key={r} variant="caption" color="text.secondary" component="div">{r}</Typography>)}
        </Box>}
        </>}
        {c.reports.length > 0 && <>
        <Typography variant="subtitle2" sx={{ mt: 2.5, mb: 0.5 }}>
          {`Mentioned in ${c.report_count} report${c.report_count === 1 ? '' : 's'}`}</Typography>
        <List dense disablePadding>
          {c.reports.map((r) => <ListItemText id={refId(`report:${r.id}`)} key={r.id} sx={{ mb: 1 }}
            primary={<><RefNo n={nums.get(`report:${r.id}`)} />{safeUrl(r.url)
              ? <MuiLink href={safeUrl(r.url)} target="_blank" rel="noopener noreferrer">{r.title}</MuiLink> : r.title}</>}
            secondary={`${r.source_name}${r.published_at ? ' · ' + new Date(r.published_at).toLocaleDateString() : ''}${r.role === 'victim' ? ' · named as a victim' : r.role === 'group' ? ' · leak-site posting by this group' : ''}`} />)}
        </List>
        </>}
        {passages.length > 0 && <>
          <Tooltip title={'Found in the database by searching for the names in this case file, also spelled another '
            + 'way (ADR 0044, 0046). A report that only mentions a name may be about a namesake or another campaign.'}>
            <Typography variant="subtitle2" sx={{ mt: 2.5 }}>
              {shown?.engine === 'llm' ? 'Passages given to the model' : 'Related passages'}</Typography>
          </Tooltip>
          {passages.map((p) => <Box key={p.id} id={refId(`passage:${p.id}`)} sx={{ mt: 0.75 }}>
            <Typography variant="body2">
              <RefNo n={nums.get(`passage:${p.id}`)} />{safeUrl(p.url)
                ? <MuiLink href={safeUrl(p.url)} target="_blank" rel="noopener noreferrer">{p.title}</MuiLink> : p.title}
              <Typography component="span" variant="caption" color="text.secondary">
                {' '}· {p.publisher}{p.published_at ? ` · ${p.published_at.slice(0, 10)}` : ''} · {p.kind === 'entity'
                  ? (p.same_name_as ? `matched by name to ${p.same_name_as}, not linked` : 'reference text')
                  : p.linked ? 'names this indicator' : `mentions ${p.matched.join(', ') || 'a name'}`}
              </Typography>
            </Typography>
            <Typography variant="caption" color="text.secondary" component="div"
              sx={{ display: '-webkit-box', WebkitLineClamp: 3, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>
              {p.text}</Typography>
          </Box>)}
        </>}
      </Section>}

      {afterSources}
    </>
  )
}
