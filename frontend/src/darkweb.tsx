/**
 * Dark-web search through Tor (ADR 0045).
 *
 * Two switches. The admin's master switch (Administration -> Sources) decides whether the feature exists
 * at all; the Tor switch beside the search bar is each person's own choice, kept in THIS browser, so one
 * person turning it on or off never changes what anyone else sees or sends.
 *
 * With it on, a search shows the normal case file AND a "Dark web" panel. The panel reads what is stored
 * first; Tor is asked only when nothing fresh is stored (or on "Search again"), and only by an analyst
 * or admin. With it off, none of these routes is called: no query reaches Tor, no stored link is read.
 */
import { createContext, useContext, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Alert, Box, Button, Chip, CircularProgress, Collapse, IconButton, Stack, Switch, Table, TableBody, TableCell,
  TableHead, TableRow, Tooltip, Typography } from '@mui/material'
import VpnLockIcon from '@mui/icons-material/VpnLock'
import ContentCopyIcon from '@mui/icons-material/ContentCopy'
import RefreshIcon from '@mui/icons-material/Refresh'
import { useLocation } from 'react-router-dom'
import { request } from './api'
import type { DarkwebHit, DarkwebStatus, DarkwebView } from './api'
import { useAuth } from './auth'
import { Section, ago } from './ui'
import { RefNo, refId } from './citations'
import { orderHits } from './searchStory'

const POLL_MS = 60_000

interface Ctx {
  status: DarkwebStatus | null
  /** This person's own choice. */
  on: boolean
  setOn: (v: boolean) => void
  /** On, and the admin allows it: what decides whether anything is shown or sent. */
  active: boolean
  reload: () => void
}

const DarkwebContext = createContext<Ctx>({ status: null, on: false, setOn: () => {}, active: false, reload: () => {} })
export const useDarkweb = () => useContext(DarkwebContext)

const prefKey = (username: string) => `banteay.darkweb.${username}`
const readPref = (username: string | undefined) => {
  try { return !!username && localStorage.getItem(prefKey(username)) === '1' } catch { return false }
}

export function DarkwebProvider({ children }: { children: ReactNode }) {
  const { user } = useAuth()
  const [status, setStatus] = useState<DarkwebStatus | null>(null)
  const [on, setOnState] = useState(false)
  const [nonce, setNonce] = useState(0)
  const { pathname } = useLocation()

  useEffect(() => { setOnState(readPref(user?.username)) }, [user?.username])

  useEffect(() => {
    if (!user) { setStatus(null); return }
    let live = true
    const load = () => request<DarkwebStatus>('/darkweb/status').then((s) => { if (live) setStatus(s) }).catch(() => {})
    void load()
    const t = setInterval(() => { if (document.visibilityState === 'visible') void load() }, POLL_MS)
    // The admin's switch may have changed in another tab or while this one was in the background.
    const onFocus = () => { void load() }
    window.addEventListener('focus', onFocus)
    return () => { live = false; clearInterval(t); window.removeEventListener('focus', onFocus) }
    // `pathname`: opening another page re-reads the status, so it is never older than one navigation.
  }, [user?.username, nonce, pathname]) // eslint-disable-line

  const setOn = (v: boolean) => {
    setOnState(v)
    try { if (user) localStorage.setItem(prefKey(user.username), v ? '1' : '0') } catch { /* private mode: it lasts this tab */ }
    if (v) setNonce((n) => n + 1)   // check Tor now, so the dot is right as it turns on
  }
  return <DarkwebContext.Provider value={{ status, on, setOn, active: on && !!status?.enabled, reload: () => setNonce((n) => n + 1) }}>
    {children}
  </DarkwebContext.Provider>
}

/** The switch beside the search bar. */
export function DarkwebToggle() {
  const { status, on, setOn } = useDarkweb()
  const { can } = useAuth()
  if (!status) return null
  const allowed = status.enabled
  const tor = status.tor
  const down = on && allowed && tor && !tor.reachable
  const color = !allowed ? 'text.disabled' : down ? 'error.main' : on ? 'success.main' : 'text.secondary'
  const help = !allowed
    ? `The dark-web search is switched off by an admin${can('source:admin') ? ' (Administration → Sources)' : ''}.`
    : on
      ? `Searches also ask the dark-web engines through Tor, and show what they find, for you only. ${tor?.detail ?? ''}`
      : 'Also search the dark web through Tor. This is your own setting: it does not change anyone else\'s searches. '
        + 'The text you search is sent to third-party engines.'
  return <Tooltip title={help}>
    <Stack direction="row" alignItems="center" sx={{ color, flexShrink: 0 }}>
      <VpnLockIcon fontSize="small" />
      <Typography variant="caption" sx={{ ml: 0.5, display: { xs: 'none', md: 'block' } }}>Tor</Typography>
      <Switch size="small" checked={on && allowed} disabled={!allowed} onChange={(e) => setOn(e.target.checked)}
        inputProps={{ 'aria-label': 'search the dark web through Tor' }} />
      {on && allowed && <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: down ? 'error.main' : 'success.main' }} />}
    </Stack>
  </Tooltip>
}

/** `http://abc.onion/x` -> `hxxp://abc[.]onion/x`: shown inert; "Copy" gives the real address. */
export const defang = (u: string) => u.replace(/^http/i, 'hxxp').replace(/\./g, '[.]')

const failureText = (v: DarkwebView) => v.message || 'The dark-web search did not run.'

/** The Dark web panel of a lookup (keyword, domain, e-mail or BTC address). */
export function DarkwebPanel({ q, numberFrom, numberTag = '', onView, relevant }: {
  q: string
  /** Free-text search: the links are the closing Sources of the storyline, numbered from `numberFrom` + 1. */
  numberFrom?: number
  /** Prefix of the numbers when another list on the page already uses 1, 2, 3 (`W` -> [W4]). */
  numberTag?: string
  /** Hands the page this panel's answer, so its storyline can summarise it. */
  onView?: (v: DarkwebView | null) => void
  /** After an AI reading (ADR 0051): the ids (`hit:<n>`) of the links it judged to be about the search; the rest are dimmed. */
  relevant?: string[]
}) {
  const { active, reload } = useDarkweb()
  const { can } = useAuth()
  const [view, setView] = useState<DarkwebView | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [wait, setWait] = useState(0)
  const latest = useRef(0)
  useEffect(() => { onView?.(active ? view : null) }, [view, active]) // eslint-disable-line

  const search = async (refresh: boolean, id: number) => {
    setBusy(true)
    try {
      const v = await request<DarkwebView>('/darkweb/search', { method: 'POST', body: JSON.stringify({ q, refresh }) })
      if (id !== latest.current) return
      setView((old) => (v.status === 'unreachable' && !v.hits.length && old?.hits.length ? { ...old, message: v.message, status: 'unreachable' } : v))
      setWait(v.retry_after_seconds)
      reload()   // the Tor dot: this may be what showed it was down
    } catch (e) {
      if (id === latest.current) setError((e as Error).message)
    } finally {
      if (id === latest.current) setBusy(false)
    }
  }

  useEffect(() => {
    const id = ++latest.current
    setView(null); setError(null); setBusy(false); setWait(0)
    if (!active || !q) return
    request<DarkwebView>(`/darkweb?q=${encodeURIComponent(q)}`).then((v) => {
      if (id !== latest.current) return
      setView(v)
      // nothing fresh stored: ask Tor now, if this person may
      if ((v.status === 'none' || (v.status === 'served' && !v.fresh)) && can('lookup:fetch')) void search(false, id)
    }).catch((e) => { if (id === latest.current) setError((e as Error).message) })
  }, [q, active]) // eslint-disable-line

  useEffect(() => {
    if (wait <= 0) return
    const t = setTimeout(() => setWait((w) => w - 1), 1000)
    return () => clearTimeout(t)
  }, [wait])

  if (!active) return null
  if (view && (view.status === 'unsupported' || view.status === 'off')) {
    return <Typography variant="caption" color="text.secondary">Dark web: not searched. {view.message}</Typography>
  }
  const s = view?.search ?? null
  return (
    <Section title={<>{numberFrom != null && 'Sources · '}Dark web (Tor) <Chip size="small" variant="outlined" label="unverified" sx={{ ml: 1 }} /></>}
      action={can('lookup:fetch') && <Tooltip title={wait > 0 ? `Tor was asked a moment ago; again in ${wait}s` : 'Ask the engines again now'}>
        <span><Button size="small" startIcon={<RefreshIcon />} disabled={busy || wait > 0}
          onClick={() => void search(true, latest.current)}>{wait > 0 ? `Search again (${wait}s)` : 'Search again'}</Button></span>
      </Tooltip>}>
      {error && <Alert severity="error" sx={{ mb: 1 }}>{error}</Alert>}
      {busy && <Stack direction="row" spacing={1.5} alignItems="center" sx={{ mb: 1 }}>
        <CircularProgress size={18} /><Typography variant="body2">Asking the dark-web engines through Tor… (up to a minute)</Typography>
      </Stack>}
      {view?.status === 'unreachable' && <Alert severity="warning" sx={{ mb: 1 }}>{failureText(view)}</Alert>}
      {view?.status === 'none' && !busy && !can('lookup:fetch') &&
        <Typography variant="body2" color="text.secondary">Nothing is stored for this yet. An analyst can run the dark-web search.</Typography>}
      {s && <>
        <Typography variant="caption" color="text.secondary" component="div" sx={{ mb: 1 }}>
          Searched {ago(s.searched_at)}{view && !view.fresh ? ' (old: refreshing)' : ''} · {s.engines_ok} of {s.engines_asked} engines answered
          {s.hits_withheld > 0 && ` · ${s.hits_withheld} link${s.hits_withheld > 1 ? 's' : ''} withheld by the content filter`}
          {' · '}Links only: unverified, never part of the verdict, and never opened by Banteay. Copy one only into Tor Browser.
        </Typography>
        {view!.hits.length === 0
          ? <Typography variant="body2" color="text.secondary">No page was found. That says the engines list nothing for this text, not that nothing exists.</Typography>
          : <HitLists q={q} type={s.type} hits={view!.hits} base={numberFrom} tag={numberTag} relevant={relevant} />}
        <EngineBreakdown engines={s.engines} />
      </>}
    </Section>
  )
}

const MATCH_HELP: Record<string, string> = {
  exact: 'The title, address or description contains what you searched.',
  partial: 'Some of the words you searched appear, including a specific one (not only "databreach", "leak" and the like); not all.',
}

export function HitRow({ h, n, i, mark, refKey, tag }: {
  h: DarkwebHit; n?: number; i?: number; mark?: 'yes' | 'no'; tag?: string
  /** The citation id of this row when it is not a numbered hit of this search (`link:<key>`). */
  refKey?: string
}) {
  return <Stack id={refKey ? refId(refKey) : i != null ? refId(`hit:${i}`) : undefined} direction="row" alignItems="flex-start"
    sx={{ py: 0.7, borderTop: 1, borderColor: 'divider', opacity: mark === 'no' ? 0.55 : 1 }}>
    <Box sx={{ flex: 1, minWidth: 0 }}>
      <Typography variant="body2" sx={{ overflowWrap: 'anywhere' }}>
        <RefNo n={n} tag={tag} />{h.title}
        {mark === 'yes' && <Tooltip title="The AI judged this link to be about what you searched. Still unverified."><Chip size="small" color="info" variant="outlined" label="AI: about this" sx={{ ml: 1, height: 18 }} /></Tooltip>}
        {h.match === 'partial' && <Tooltip title={MATCH_HELP.partial}><Chip size="small" variant="outlined" label="partial" sx={{ ml: 1, height: 18 }} /></Tooltip>}
      </Typography>
      {h.snippet && h.snippet !== h.title && <Typography variant="caption" color="text.secondary" component="div"
        sx={{ overflowWrap: 'anywhere', display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>
        {h.snippet}
      </Typography>}
      <Typography variant="caption" color="text.secondary" sx={{ fontFamily: 'monospace', overflowWrap: 'anywhere' }}>
        {defang(h.url)}
      </Typography>
    </Box>
    <Tooltip title={`Listed by ${h.engines.join(', ')}${h.agreement < h.engines.length ? ' (Ahmia over .onion and clearnet count once)' : ''}`}>
      <Chip size="small" label={h.agreement} sx={{ mx: 1 }} />
    </Tooltip>
    <Tooltip title="Copy the address">
      <IconButton size="small" aria-label="copy address" onClick={() => void navigator.clipboard?.writeText(h.url)}>
        <ContentCopyIcon fontSize="inherit" />
      </IconButton>
    </Tooltip>
  </Stack>
}

/** Results that mention the query first; what the engines listed without mentioning it, folded away (ADR 0049). */
function HitLists({ q, type, hits, base, tag, relevant }: {
  q: string; type: string; hits: DarkwebHit[]; base?: number; tag?: string; relevant?: string[]
}) {
  const [open, setOpen] = useState(false)
  const ordered = orderHits(hits)   // the storyline numbers links in this order
  const mentions = ordered.filter((h) => h.match !== 'none')
  const others = ordered.filter((h) => h.match === 'none')
  const no = (i: number) => (base != null ? base + i + 1 : undefined)
  const mark = (i: number) => (relevant ? (relevant.includes(`hit:${i}`) ? 'yes' as const : 'no' as const) : undefined)
  const exactKind = ['domain', 'email', 'btc_address'].includes(type)
  return <>
    {mentions.length === 0
      ? <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
          No result mentions “{q}”{exactKind ? ' exactly' : ''}. {others.length > 0 && 'The engines listed other pages, below; they may not be about it.'}
        </Typography>
      : mentions.map((h, i) => <HitRow key={h.url} h={h} i={i} n={no(i)} tag={tag} mark={mark(i)} />)}
    {others.length > 0 && <Box sx={{ mt: 1 }}>
      <Button size="small" onClick={() => setOpen((o) => !o)}>
        {open ? 'Hide' : 'Show'} {others.length} other link{others.length > 1 ? 's' : ''} the engines listed (they do not mention “{q}”)
      </Button>
      <Collapse in={open} unmountOnExit><Box sx={{ opacity: 0.75 }}>{others.map((h, i) => <HitRow key={h.url} h={h} i={mentions.length + i} n={no(mentions.length + i)} tag={tag} mark={mark(mentions.length + i)} />)}</Box></Collapse>
    </Box>}
  </>
}

/** Which engines answered this search, with how many links and ads; an engine whose page could not be read says so. */
function EngineBreakdown({ engines }: { engines: { name: string; status: string; hits: number; latency_ms: number | null
                                                   error: string | null; ads?: number; layout?: boolean }[] }) {
  const [open, setOpen] = useState(false)
  if (!engines?.length) return null
  const verdict = (e: typeof engines[number]) => e.status !== 'ok' ? (e.error || e.status)
    : e.layout === false ? 'answered; page not understood' : e.hits ? 'answered' : 'answered; nothing listed'
  return <Box sx={{ mt: 1 }}>
    <Button size="small" onClick={() => setOpen((o) => !o)}>{open ? 'Hide' : 'Show'} engines</Button>
    <Collapse in={open} unmountOnExit>
      <Table size="small">
        <TableHead><TableRow><TableCell>Engine</TableCell><TableCell>Result</TableCell><TableCell align="right">Links</TableCell>
          <TableCell align="right">Ads skipped</TableCell><TableCell align="right">Time</TableCell></TableRow></TableHead>
        <TableBody>{engines.map((e) => <TableRow key={e.name}>
          <TableCell>{e.name}</TableCell>
          <TableCell sx={{ color: e.status === 'ok' ? 'text.primary' : 'warning.main' }}>{verdict(e)}</TableCell>
          <TableCell align="right">{e.hits}</TableCell>
          <TableCell align="right">{e.ads ?? 0}</TableCell>
          <TableCell align="right">{e.latency_ms != null ? `${(e.latency_ms / 1000).toFixed(1)} s` : '—'}</TableCell>
        </TableRow>)}</TableBody>
      </Table>
    </Collapse>
  </Box>
}
