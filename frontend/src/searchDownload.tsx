/**
 * Download of a free-text search as Markdown or STIX (ADR 0059).
 *
 * The page sends what it is showing: the summary (rule-based, or the AI reading if one was asked for) with its numbered citations,
 * a coverage list (what each place was asked and whether it answered), and every numbered reference in the order of the Sources
 * sections. The server renders and sanitises it, adds nothing, and audits the download. The numbers in the file are the numbers on
 * the page, so a citation `[3]` means the same thing in both.
 */
import { useState } from 'react'
import { Button, CircularProgress, Stack, Tooltip, Typography } from '@mui/material'
import DownloadIcon from '@mui/icons-material/Download'
import { token } from './api'
import type { DarkwebAi, DarkwebView, MentionsView, NewsView, Related } from './api'
import { orderHits, storyParagraphs } from './searchStory'
import type { Report } from './searchStory'

interface Ref {
  n: number; id: string; kind: string; title: string; source: string; place: string; date: string | null; snippet: string
  url: string | null; onion: boolean; match: string | null; engines: number | null; relevant: boolean
}

const day = (d: string | null | undefined) => (d ? new Date(d).toISOString().slice(0, 10) : null)

export interface SearchSnapshot {
  q: string; mode: 'free' | 'case'; reports: Report[]; total: number; hasMatches: boolean; dw: DarkwebView | null
  news: NewsView | null; mentions: MentionsView | null; related: Related | null; nums: Map<string, number>
  ai: DarkwebAi | null
}

/** The body of `POST /export/search/<format>`: what the page shows, as plain data. */
export function buildExportBody(p: SearchSnapshot) {
  const aiOk = p.ai?.status === 'ok' ? p.ai : null
  const relevant = new Set(aiOk?.relevant ?? [])
  const refs: Ref[] = []
  const add = (id: string, r: Omit<Ref, 'n' | 'id' | 'relevant'>) => {
    const n = p.nums.get(id)
    if (n !== undefined) refs.push({ n, id, relevant: relevant.has(id), ...r })
  }
  const blank = { source: '', place: '', date: null, snippet: '', url: null, onion: false, match: null, engines: null }
  p.reports.forEach((r) => add(`report:${r.id}`, { ...blank, kind: 'feed report', title: r.title, source: r.source_name, date: day(r.published_at) }))
  ;(p.news?.items ?? []).forEach((n) => add(`news:${n.key}`, { ...blank, kind: 'news headline', title: n.title, source: n.publisher,
    date: day(n.published_at), url: n.url }))
  ;(p.mentions?.items ?? []).forEach((m) => add(`mention:${m.key}`, { ...blank, kind: 'open-web mention', title: m.title, source: m.source,
    place: m.place, date: day(m.published_at), snippet: m.snippet, url: m.url, match: m.match }))
  ;(p.related?.reports ?? []).forEach((r) => add(`report:${r.id}`, { ...blank, kind: 'feed report about the parent organisation',
    title: r.title, source: r.source_name, date: day(r.published_at) }))
  ;(p.related?.links ?? []).forEach((l) => add(`link:${l.key}`, { ...blank, kind: 'stored dark-web link about the parent organisation',
    title: l.title, source: l.is_onion ? 'an .onion site' : l.host, snippet: l.snippet, url: l.url, onion: l.is_onion, engines: l.agreement }))
  orderHits(p.dw?.hits ?? []).forEach((h, i) => add(`hit:${i}`, { ...blank, kind: 'dark-web link', title: h.title,
    source: h.is_onion ? 'an .onion site' : h.host, snippet: h.snippet, url: h.url, onion: h.is_onion, match: h.match, engines: h.agreement }))
  refs.sort((a, b) => a.n - b.n)

  const coverage: string[] = []
  if (p.mode === 'free') coverage.push(`Threat feeds: ${p.total} stored report${p.total === 1 ? '' : 's'} mention the search.`)
  if (p.news && ['served', 'fetched'].includes(p.news.status)) {
    coverage.push(`News: searched Google News for: ${p.news.searched}. ${p.news.items.length} headline${p.news.items.length === 1 ? '' : 's'}.`)
  }
  if (p.mentions && ['served', 'fetched'].includes(p.mentions.status)) {
    const places = p.mentions.providers.map((x) => `${x.name} ${x.status === 'ok' ? `answered (${x.count})` : x.status.replace(/_/g, ' ')}${x.message && x.status !== 'ok' ? `: ${x.message}` : ''}`)
    coverage.push(`Open web: searched for: ${p.mentions.searched}. ${places.join('; ')}.`)
  }
  const s = p.dw?.search
  if (s) {
    coverage.push(`Dark web (through Tor): ${s.engines_ok} of ${s.engines_asked} engines answered; ${s.hit_count} links listed, ${s.mentions ?? 0} mention the search`
      + `${s.hits_withheld ? `, ${s.hits_withheld} withheld by the content filter` : ''}.`)
  }
  return {
    q: p.q,
    paragraphs: storyParagraphs({ ...p, aiOk }).map((par) => par.map((x) => ({ t: x.t, refs: x.refs ?? [] }))),
    ai: aiOk ? { summary: aiOk.summary, story: aiOk.story ?? [], timeline: aiOk.timeline ?? [], findings: aiOk.findings, relevant: aiOk.relevant,
      model: aiOk.model, sent: aiOk.sent } : null,
    references: refs, coverage,
  }
}

const FORMATS = {
  markdown: { label: 'Markdown', file: 'banteay-search.md',
    help: 'The summary with its citations, what each place was asked, and every numbered reference, as one Markdown file. Web addresses are made unclickable.' },
  stix: { label: 'STIX', file: 'banteay-search.json',
    help: 'A STIX 2.1 report whose members are notes labelled "unverified-lead", one per reference. No indicators: these are leads, not intelligence.' },
} as const

export function SearchDownload({ snapshot }: { snapshot: SearchSnapshot }) {
  const [state, setState] = useState<{ busy: keyof typeof FORMATS | null; note: string | null }>({ busy: null, note: null })
  const download = async (format: keyof typeof FORMATS) => {
    setState({ busy: format, note: null })
    try {
      const res = await fetch(`/api/v1/export/search/${format}`, {
        method: 'POST', headers: { Authorization: `Bearer ${token.get()}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(buildExportBody(snapshot)) })
      if (!res.ok) {
        const err = await res.json().catch(() => null)
        setState({ busy: null, note: err?.error?.message ?? `Download failed (${res.status})` }); return
      }
      const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')?.[1] ?? FORMATS[format].file
      const a = document.createElement('a')
      a.href = URL.createObjectURL(await res.blob())
      a.download = name
      a.click()
      URL.revokeObjectURL(a.href)
      setState({ busy: null, note: null })
    } catch { setState({ busy: null, note: 'The server cannot be reached.' }) }
  }
  return <Stack direction="row" spacing={1} alignItems="center" useFlexGap flexWrap="wrap" sx={{ my: 1 }}>
    <Typography variant="caption" color="text.secondary">Download this search:</Typography>
    {(Object.keys(FORMATS) as (keyof typeof FORMATS)[]).map((f) => <Tooltip key={f} title={FORMATS[f].help}>
      <span><Button size="small" variant="outlined" disabled={state.busy !== null} onClick={() => void download(f)}
        startIcon={state.busy === f ? <CircularProgress size={14} /> : <DownloadIcon />}>{FORMATS[f].label}</Button></span></Tooltip>)}
    {state.note && <Typography variant="caption" color="error">{state.note}</Typography>}
  </Stack>
}
