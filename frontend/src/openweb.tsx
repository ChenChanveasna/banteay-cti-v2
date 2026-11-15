/**
 * What lies outside the stored indicator data for a search (ADR 0052): news headlines, and what the database
 * already holds about the parent organisation of a sub-domain (`caraga.dotr.gov.ph` -> `dotr.gov.ph`).
 *
 * A reputation source answers "is this host bad?"; it does not say its organisation was breached last week.
 * Both are leads, never evidence: a headline is a publisher's claim, and a stored link is an unverified mention
 * of the parent, not of the host searched. Neither is ever part of the verdict.
 *
 * Numbering: every list that can be cited carries `[n]` numbers that continue across lists (`buildNumbers`), so the
 * storyline above can point into them. `base` is how many entries come before a list.
 */
import { useCallback, useEffect, useState } from 'react'
import { Alert, Box, Button, Chip, CircularProgress, Link as MuiLink, List, ListItemText, Stack, Tooltip, Typography } from '@mui/material'
import TravelExploreIcon from '@mui/icons-material/TravelExplore'
import { Link } from 'react-router-dom'
import { request, safeUrl } from './api'
import type { DarkwebHit, MentionsView, NewsView, Related, RelatedLink } from './api'
import { RefNo, refId } from './citations'
import { HitRow } from './darkweb'
import { orderHits } from './searchStory'
import { Section } from './ui'

/** Headlines for the query: what is held first (a viewer can read it), and an analyst's page asks the news search when
 *  nothing is held. `off` / `unsupported` (an IP, a hash, an internal name) simply show nothing. */
export function useNews(q: string, canFetch: boolean) {
  const [news, setNews] = useState<NewsView | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    let live = true
    setNews(null); setBusy(false)
    if (!q) return
    request<NewsView>(`/news?q=${encodeURIComponent(q)}`).then((held) => {
      if (!live) return
      setNews(held)
      if (held.status !== 'none' || !canFetch) return
      setBusy(true)
      return request<NewsView>('/news/search', { method: 'POST', body: JSON.stringify({ q }) })
        .then((v) => { if (live) setNews(v) }).finally(() => { if (live) setBusy(false) })
    }).catch(() => { if (live) setBusy(false) })
    return () => { live = false }
  }, [q, canFetch])
  return { news, busy }
}

/** Open-web mentions (GitHub, Telegram, X, Facebook, Hudson Rock; ADR 0058): what is held first, and an analyst's page asks
 *  the places when nothing is held, like `useNews`. */
export function useMentions(q: string, canFetch: boolean) {
  const [mentions, setMentions] = useState<MentionsView | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    let live = true
    setMentions(null); setBusy(false)
    if (!q) return
    request<MentionsView>(`/mentions?q=${encodeURIComponent(q)}`).then((held) => {
      if (!live) return
      setMentions(held)
      if (held.status !== 'none' || !canFetch) return
      setBusy(true)
      return request<MentionsView>('/mentions/search', { method: 'POST', body: JSON.stringify({ q }) })
        .then((v) => { if (live) setMentions(v) }).finally(() => { if (live) setBusy(false) })
    }).catch(() => { if (live) setBusy(false) })
    return () => { live = false }
  }, [q, canFetch])
  return { mentions, busy }
}

/** Stored reports and links about the parent organisation. `links` false: the person's Tor switch is off, so no
 *  stored dark-web link is read for them (ADR 0045). */
export function useRelated(q: string, links: boolean) {
  const [related, setRelated] = useState<Related | null>(null)
  const [nonce, setNonce] = useState(0)
  useEffect(() => {
    let live = true
    setRelated(null)
    if (!q) return
    request<Related>(`/related?q=${encodeURIComponent(q)}&links=${links}`)
      .then((r) => { if (live) setRelated(r) }).catch(() => { if (live) setRelated(null) })
    return () => { live = false }
  }, [q, links, nonce])
  return { related, reload: useCallback(() => setNonce((n) => n + 1), []) }
}

export interface Numbers {
  nums: Map<string, number>
  /** How many numbered entries come before each list. */
  base: { news: number; mentions: number; relReports: number; relLinks: number; hits: number }
}

/** One running number over the lists, in the order they are shown: the feed reports, the news, the parent's reports and
 *  links, the dark-web links. A link's key is stable (a hash of its address), so a citation survives a re-ordered list. */
export function buildNumbers(p: {
  reports: { id: number }[]; news: NewsView | null; mentions?: MentionsView | null; related: Related | null; hits: DarkwebHit[]
}): Numbers {
  const nums = new Map<string, number>()
  const add = (key: string) => { nums.set(key, nums.size + 1) }
  p.reports.forEach((r) => add(`report:${r.id}`))
  const news = nums.size
  ;(p.news?.items ?? []).forEach((n) => add(`news:${n.key}`))
  const mention = nums.size
  ;(p.mentions?.items ?? []).forEach((n) => add(`mention:${n.key}`))
  const relReports = nums.size
  ;(p.related?.reports ?? []).filter((r) => !nums.has(`report:${r.id}`)).forEach((r) => add(`report:${r.id}`))
  const relLinks = nums.size
  ;(p.related?.links ?? []).forEach((l) => add(`link:${l.key}`))
  const hits = nums.size
  orderHits(p.hits).forEach((_, i) => add(`hit:${i}`))
  return { nums, base: { news, mentions: mention, relReports, relLinks, hits } }
}

const when = (d: string | null) => (d ? new Date(d).toLocaleDateString() : 'undated')

/** After an AI reading: items it judged to be about the search are marked, the rest dimmed (they stay listed). */
const AiMark = ({ on }: { on: boolean }) => (on ? <Tooltip title="The AI judged this to be about what you searched. Still unverified.">
  <Chip size="small" color="info" variant="outlined" label="AI: about this" sx={{ ml: 1, height: 18 }} /></Tooltip> : null)
const dim = (relevant: string[] | undefined, id: string) => (relevant && !relevant.includes(id) ? 0.55 : 1)

export function NewsSection({ news, nums, tag, relevant }: { news: NewsView | null; nums: Map<string, number>; tag: string; relevant?: string[] }) {
  const [showRest, setShowRest] = useState(false)
  if (!news || ['off', 'unsupported', 'none'].includes(news.status)) return null
  if (news.status === 'error') {
    return <Typography variant="caption" color="text.secondary">News search: {news.message}</Typography>
  }
  // after an AI reading its judgement decides; before it, headlines that do not mention the search (`match: none`) are folded away
  const isMain = (n: NewsView['items'][number]) => (relevant ? relevant.includes(`news:${n.key}`) : n.match !== 'none')
  const main = news.items.filter(isMain)
  const rest = news.items.filter((n) => !isMain(n))
  const row = (n: NewsView['items'][number]) => <ListItemText key={n.key} id={refId(`news:${n.key}`)} sx={{ mb: 1 }}
    primary={<><RefNo n={nums.get(`news:${n.key}`)} tag={tag} />{safeUrl(n.url)
      ? <MuiLink href={safeUrl(n.url)} target="_blank" rel="noopener noreferrer">{n.title}</MuiLink> : n.title}
      <AiMark on={!!relevant?.includes(`news:${n.key}`)} /></>}
    secondary={`${n.publisher || 'unknown publisher'} · ${when(n.published_at)}`} />
  return <Section title="Sources · News headlines">
    {news.items.length === 0
      ? <Typography variant="body2" color="text.secondary">The news search found no headline for this. That says Google News lists
        none for the text below, not that nothing happened.</Typography>
      : <>
        {main.length > 0 && <List dense disablePadding>{main.map(row)}</List>}
        {main.length === 0 && <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
          {relevant ? 'The AI judged none of these headlines to be about what you searched.'
            : 'None of these headlines mentions all the specific words you searched: Google News matches on single words, so they are probably about something else.'}</Typography>}
        {rest.length > 0 && main.length > 0 && <Button size="small" onClick={() => setShowRest((v) => !v)} sx={{ mb: 0.5 }}>
          {showRest ? 'Hide' : 'Show'} {rest.length} {relevant ? 'the AI judged unrelated' : 'that Google News returned but do not mention the search'}</Button>}
        {rest.length > 0 && (showRest || main.length === 0) && <List dense disablePadding sx={{ opacity: 0.7 }}>{rest.map(row)}</List>}
      </>}
    <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
      Searched Google News for: {news.searched}. A headline says a publisher reported something; it is not verified and is
      never part of the verdict. The links go to Google News, which forwards to the publisher.
    </Typography>
  </Section>
}

const PLACE_NOTE: Record<string, string> = {
  ok: '', no_key: 'not set up (no key)', not_configured: 'not set up', rate_limited: 'rate limited', skipped: 'not asked',
  error: 'did not answer',
}

/** GitHub, Telegram, telegra.ph, X, Facebook and Hudson Rock: one list, each item labelled with its place, and a line saying which
 *  places were asked and which could not be. Posts are someone's claim; the AI reading marks the ones really about the search. */
export function MentionsSection({ mentions, nums, tag, relevant }: {
  mentions: MentionsView | null; nums: Map<string, number>; tag: string; relevant?: string[]
}) {
  const [showRest, setShowRest] = useState(false)
  if (!mentions || ['off', 'unsupported', 'none'].includes(mentions.status)) return null
  if (mentions.status === 'error') {
    return <Typography variant="caption" color="text.secondary">Open-web search: {mentions.message}</Typography>
  }
  // after an AI reading its judgement decides what is about the search; before it, a partial match (a name without the event) is folded away
  const isWhole = (m: MentionsView['items'][number]) => (relevant ? relevant.includes(`mention:${m.key}`) : m.match !== 'partial')
  const whole = mentions.items.filter(isWhole)
  const part = mentions.items.filter((m) => !isWhole(m))
  const row = (m: MentionsView['items'][number]) => <ListItemText key={m.key} id={refId(`mention:${m.key}`)} sx={{ mb: 1, opacity: dim(relevant, `mention:${m.key}`) }}
    primary={<><RefNo n={nums.get(`mention:${m.key}`)} tag={tag} />{safeUrl(m.url)
      ? <MuiLink href={safeUrl(m.url)} target="_blank" rel="noopener noreferrer">{m.title}</MuiLink> : m.title}
      <Chip size="small" variant="outlined" label={m.source} sx={{ ml: 1, height: 18 }} />
      {m.match === 'partial' && <Tooltip title="Mentions part of what you searched, not all of it."><Chip size="small" variant="outlined" label="partial" sx={{ ml: 0.5, height: 18 }} /></Tooltip>}
      {m.match === 'listed' && <Tooltip title="The platform's own search matched this; its title does not show where.">
        <Chip size="small" variant="outlined" label="listed" sx={{ ml: 0.5, height: 18 }} /></Tooltip>}
      <AiMark on={!!relevant?.includes(`mention:${m.key}`)} /></>}
    secondary={`${m.place} · ${when(m.published_at)}${m.snippet && m.snippet !== m.title ? ` · ${m.snippet.slice(0, 220)}` : ''}`} />
  return <Section title="Sources · Open web (GitHub, Telegram, X, Facebook, Hudson Rock)">
    <Stack direction="row" spacing={0.5} useFlexGap flexWrap="wrap" sx={{ mb: 1 }}>
      {mentions.providers.map((p) => <Tooltip key={p.name} title={p.message || (p.status === 'ok' ? `${p.count} found` : PLACE_NOTE[p.status])}>
        <Chip size="small" variant={p.status === 'ok' ? 'filled' : 'outlined'} color={p.status === 'ok' ? 'default' : 'warning'}
          label={p.status === 'ok' ? `${p.name} · ${p.count}` : `${p.name} · ${PLACE_NOTE[p.status] || p.status}`} sx={{ height: 20 }} /></Tooltip>)}
    </Stack>
    {mentions.items.length === 0
      ? <Typography variant="body2" color="text.secondary">No post or page on the places that answered mentions this by its
        specific words. That says their searches found none, not that nothing was written.</Typography>
      : <>
        {whole.length > 0 && <List dense disablePadding>{whole.map(row)}</List>}
        {whole.length === 0 && <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{relevant ? 'The AI judged none of these to be about what you searched.'
          : 'None of these mentions all of what you searched; each mentions only part of it, so they may be about a namesake or about the name without the event.'}</Typography>}
        {part.length > 0 && whole.length > 0 && <Button size="small" onClick={() => setShowRest((v) => !v)} sx={{ mb: 0.5 }}>
          {showRest ? 'Hide' : 'Show'} {part.length} {relevant ? 'the AI judged unrelated' : 'that mention only part of it (a name without the event, namesakes)'}</Button>}
        {part.length > 0 && (showRest || whole.length === 0) && <List dense disablePadding>{part.map(row)}</List>}
      </>}
    <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
      Searched for: {mentions.searched}. A post or page says someone wrote something; it is not verified and is never part of the
      verdict. Hudson Rock gives counts of infected computers only, not credentials. Use "AI summary" to see which of these are really about it.
    </Typography>
  </Section>
}

/** Reports and stored links about the parent organisation of a sub-domain, labelled as such. */
export function RelatedSection({ related, nums, tag, canSearch, onSearched, relevant }: {
  related: Related | null; nums: Map<string, number>; tag: string; relevant?: string[]
  /** May this person ask Tor (analyst or admin, switch on)? Then the parent can be searched from here. */
  canSearch: boolean; onSearched: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState('')
  if (!related?.parent) return null
  const parent = related.parent
  const reports = related.reports
  if (!reports.length && !related.links.length && !canSearch) return null
  const search = async () => {
    setBusy(true); setNote('')
    try {
      const v = await request<{ status: string; message: string }>('/darkweb/search', { method: 'POST', body: JSON.stringify({ q: parent }) })
      if (!['fetched', 'served'].includes(v.status)) setNote(v.message)
      onSearched()
    } catch (e) { setNote((e as Error).message) } finally { setBusy(false) }
  }
  return <Section title={`Sources · About the parent organisation ${parent}`}
    action={canSearch && <Tooltip title={`Asks the dark-web engines through Tor about ${parent}: that text leaves this machine, `
      + 'like any dark-web search. What it finds is stored and shown here.'}>
      <span><Button size="small" disabled={busy} onClick={() => void search()}
        startIcon={busy ? <CircularProgress size={14} /> : <TravelExploreIcon />}>Search {parent} on the dark web</Button></span></Tooltip>}>
    <Typography variant="caption" color="text.secondary" component="div" sx={{ mb: 1 }}>
      These are about <b>{parent}</b>, the organisation behind the host you searched, not about the host itself: a breach is
      reported against the organisation. Stored data only: nothing was sent to find them. Unverified.
    </Typography>
    {note && <Alert severity="info" sx={{ mb: 1 }}>{note}</Alert>}
    {!reports.length && !related.links.length && <Typography variant="body2" color="text.secondary">
      Nothing stored mentions {parent} next to a security incident yet.</Typography>}
    {reports.length > 0 && <List dense disablePadding>
      {reports.map((r) => <ListItemText key={r.id} id={refId(`report:${r.id}`)} sx={{ mb: 1, opacity: dim(relevant, `report:${r.id}`) }}
        primary={<><RefNo n={nums.get(`report:${r.id}`)} tag={tag} />
          <MuiLink component={Link} to={`/reports/${r.id}`}>{r.title}</MuiLink><AiMark on={!!relevant?.includes(`report:${r.id}`)} /></>}
        secondary={`Feed report · ${r.source_name} · ${when(r.published_at)}`} />)}
    </List>}
    {related.links.map((l: RelatedLink) => <HitRow key={l.key} refKey={`link:${l.key}`} n={nums.get(`link:${l.key}`)} tag={tag}
      h={{ ...l, match: 'exact' }} mark={relevant ? (relevant.includes(`link:${l.key}`) ? 'yes' : 'no') : undefined} />)}
    {related.links.length > 0 && <Box sx={{ mt: 1 }}><Stack direction="row"><Typography variant="caption" color="text.secondary">
      Stored links from earlier dark-web searches: unverified, never opened by Banteay, shown inert. Copy one only into Tor Browser.
    </Typography></Stack></Box>}
  </Section>
}
