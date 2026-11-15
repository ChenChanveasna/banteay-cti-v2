/**
 * The storyline of a search: one short readable summary of what the feeds, the news, the database and the
 * dark-web engines say about it, with numbered citations into the Sources sections below it.
 *
 * Two shapes. A free-text search (`mode: 'free'`, no indicator or known name) opens with "this is free text, no verdict".
 * A search that has a case file (`mode: 'case'`, a domain, say) already has its own summary above; this card then adds
 * only what lies outside it: the news, what is stored about the parent organisation, and the dark-web links.
 *
 * The default text is built by fixed rules from numbers and titles. The model (ADR 0051, 0052) is used only when an
 * analyst clicks "AI summary": the server then sends titles and descriptions, never addresses, and checks the answer.
 * Every sentence about a headline or a page says what it claims, never that the claim is true.
 */
import { Fragment } from 'react'
import AutoAwesomeIcon from '@mui/icons-material/AutoAwesome'
import { Alert, Box, Button, Chip, CircularProgress, Paper, Stack, Tooltip, Typography } from '@mui/material'
import { Cites } from './citations'
import type { DarkwebAi, DarkwebHit, DarkwebView, MentionsView, NewsView, Related } from './api'

export interface Report { id: number; title: string; published_at: string | null; source_name: string }
export type Sentence = { t: string; refs?: string[] }

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
const clip = (t: string, n: number) => (t.length > n ? `${t.slice(0, n - 1).trimEnd()}…` : t)
const day = (d: string | null) => (d ? new Date(d).toLocaleDateString() : null)

const STOP = new Set(['a', 'an', 'and', 'or', 'the', 'of', 'in', 'on', 'at', 'for', 'to', 'by', 'with', 'from', 'is', 'are'])
const esc = (t: string) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
/** The words of a keyword search that carry meaning (the engines match on these). */
const termsOf = (q: string) => [...new Set(q.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter((w) => w.length > 1 && !STOP.has(w)))]
/** Which of `terms` a link's title, description or address contains, as whole words. */
const covered = (h: DarkwebHit, terms: string[]) => {
  const doc = `${h.title} ${h.snippet} ${h.url}`.toLowerCase()
  return terms.filter((t) => new RegExp(`(?<![\\p{L}\\p{N}])${esc(t)}(?![\\p{L}\\p{N}])`, 'u').test(doc))
}
const quoted = (ts: string[]) => ts.map((t) => `“${t}”`).join(', ')

/** Mentions first, then what the engines listed without mentioning the text (they are folded in the panel).
 *  The number of a link in the Sources section is its position here. */
export const orderHits = (hits: DarkwebHit[]) =>
  [...hits.filter((h) => h.match !== 'none'), ...hits.filter((h) => h.match === 'none')]

function feedSentences(q: string, reports: Report[], total: number): Sentence[] {
  if (!total || !reports.length) return []
  const [first, ...rest] = reports
  const when = day(first.published_at)
  const out: Sentence[] = [
    { t: `Our threat feeds hold ${plural(total, 'report')} that ${total === 1 ? 'mentions' : 'mention'} “${q}”.` },
    { t: `The newest is “${clip(first.title, 110)}” from ${first.source_name}${when ? `, ${when}` : ''}.`,
      refs: [`report:${first.id}`] },
  ]
  const others = rest.slice(0, 2)
  if (others.length) out.push({
    t: `Also covered by ${[...new Set(others.map((r) => r.source_name))].join(' and ')}.`,
    refs: others.map((r) => `report:${r.id}`) })
  return out
}

function darkSentences(q: string, dw: DarkwebView | null): Sentence[] {
  const s = dw?.search
  if (!dw || !s) return []
  const hits = orderHits(dw.hits)
  const mentions = hits.filter((h) => h.match !== 'none')
  const asked = `${s.engines_ok} of ${s.engines_asked} dark-web engines answered`
  const out: Sentence[] = []
  if (!hits.length) {
    out.push({ t: `${asked}, and none listed a page for “${q}”. That says the engines index nothing for this text, not that nothing exists.` })
  } else if (!mentions.length) {
    out.push({ t: `${asked}. They listed ${plural(hits.length, 'page')}, but none mentions “${q}”, so they are probably about something else.` })
  } else {
    const exact = mentions.filter((h) => h.match === 'exact').length
    const onion = mentions.filter((h) => h.is_onion).length
    const detail = exact && exact < mentions.length ? ` (${exact} with all of its words, ${mentions.length - exact} with only some)`
      : exact ? ' (each with all of its words)' : ' (each with only some of its words)'
    out.push({ t: `${asked}. ${plural(mentions.length, 'page')} mention${mentions.length === 1 ? 's' : ''} “${q}”${detail}`
      + `, ${onion ? `${onion} on .onion sites` : 'none on .onion sites'}.` })
    // What the pages share with the search, and what none of them has: a page that only says "data breach" is not
    // about a Philippine one. Words are checked in the title, description and address the engines returned.
    const terms = s.type === 'keyword' || !['domain', 'email', 'btc_address', 'ip', 'hash'].includes(s.type) ? termsOf(q) : []
    const seen = terms.filter((t) => mentions.some((h) => covered(h, [t]).length))
    const missing = terms.filter((t) => !seen.includes(t))
    if (terms.length > 1 && missing.length) out.push({ t: `None of them mentions ${quoted(missing)}`
      + `${seen.length ? `; what they share with the search is only ${quoted(seen)}` : ''}. `
      + 'They are probably general pages on those words, not about this specific topic.' })
    // The page with most of the words comes first, then all-words over some-words, then independent indexes in agreement.
    const top = mentions.map((h, i) => ({ h, i, n: covered(h, terms).length }))
      .sort((a, b) => b.n - a.n || Number(b.h.match === 'exact') - Number(a.h.match === 'exact') || b.h.agreement - a.h.agreement || a.i - b.i)
      .slice(0, 3)
    const lead = top[0]
    const where = lead.h.is_onion ? 'an .onion site' : lead.h.host
    const claim = lead.h.snippet && lead.h.snippet !== lead.h.title ? ` It says: “${clip(lead.h.snippet, 230)}”` : ''
    out.push({ t: `The closest page (listed by ${plural(lead.h.agreement, 'engine')}) is “${clip(lead.h.title, 100)}” on ${where}.${claim}`,
      refs: [`hit:${lead.i}`] })
    const more = top.slice(1)
    if (more.length) out.push({ t: `Next: ${more.map(({ h }) => `“${clip(h.title, 70)}”`).join('; ')}.`, refs: more.map(({ i }) => `hit:${i}`) })
  }
  if (s.hits_withheld > 0) out.push({ t: `${plural(s.hits_withheld, 'more link')} ${s.hits_withheld === 1 ? 'was' : 'were'} withheld by the content filter.` })
  return out
}

/** The open web (GitHub, Telegram, X, Facebook, Hudson Rock): what mentions the whole search comes first, then what mentions only part
 *  of it (a name without the event: an institution's own channel, a namesake). Says what the posts claim, never that it is true. */
function openWebSentences(q: string, mentions: MentionsView | null | undefined): Sentence[] {
  if (!mentions || !['served', 'fetched'].includes(mentions.status)) return []
  const whole = mentions.items.filter((m) => m.match !== 'partial')
  const part = mentions.items.length - whole.length
  const asked = mentions.providers.filter((p) => p.status === 'ok').map((p) => p.name)
  const where = asked.length ? ` (${asked.join(', ')} answered)` : ''
  if (!mentions.items.length) return [{ t: `The open-web search${where} found no post or page that mentions “${q}”. That says the places that answered listed none, not that nothing was written.` }]
  const out: Sentence[] = []
  if (whole.length) {
    const [first, ...rest] = whole
    out.push({ t: `The open-web search${where} found ${plural(whole.length, 'post or page')} that mention${whole.length === 1 ? 's' : ''} “${q}” as a whole`
      + `${part ? `, and ${part} more that mention only part of it (a name without the event, or a namesake)` : ''}.` })
    const claim = first.snippet && first.snippet !== first.title ? ` It says: “${clip(first.snippet, 220)}”` : ''
    out.push({ t: `The first is “${clip(first.title, 100)}” on ${first.source}.${claim}`, refs: [`mention:${first.key}`] })
    const next = rest.slice(0, 2)
    if (next.length) out.push({ t: `Next: ${next.map((m) => `“${clip(m.title, 70)}” (${m.source})`).join('; ')}.`, refs: next.map((m) => `mention:${m.key}`) })
  } else {
    out.push({ t: `The open-web search${where} found ${plural(part, 'post or page')}, but none mentions all of “${q}”: they mention only part of it, so they are probably about a namesake or about the name without the event.` })
  }
  return out
}

const dayOf = (d: string | null) => (d ? new Date(d).toLocaleDateString() : null)

function newsSentences(q: string, news: NewsView | null, related: Related | null): Sentence[] {
  if (!news || !['served', 'fetched'].includes(news.status)) return []
  const subject = related?.parent ?? q
  if (!news.items.length) return [{ t: `The news search found no headline for ${related?.parent ? `its organisation, ${subject}` : `“${q}”`}. `
    + 'That says Google News lists none, not that nothing happened.' }]
  // Google News matches on any one word: only headlines that mention the search (all its specific words) are told as news
  const about = news.items.filter((x) => x.match !== 'none')
  if (!about.length) return [{ t: `The news search returned ${plural(news.items.length, 'headline')}, but none mentions ${related?.parent ? subject : `“${q}”`} as the subject: `
    + 'Google News matches on single words, so they are probably about something else.' }]
  const [first, ...rest] = about
  const n = about.length
  const out: Sentence[] = [{ t: `The news search found ${plural(n, 'headline')} about ${related?.parent ? `its organisation, ${subject}` : `“${q}”`}.` },
    { t: `The newest, from ${first.publisher || 'an unnamed publisher'}${first.published_at ? ` on ${dayOf(first.published_at)}` : ''}: `
      + `“${clip(first.title, 150)}”.`, refs: [`news:${first.key}`] }]
  const more = rest.slice(0, 3)
  if (more.length) out.push({ t: `Also reported: ${more.map((x) => `“${clip(x.title, 90)}” (${x.publisher || 'unnamed'}${x.published_at ? `, ${dayOf(x.published_at)}` : ''})`).join('; ')}.`,
    refs: more.map((x) => `news:${x.key}`) })
  return out
}

function relatedSentences(related: Related | null): Sentence[] {
  if (!related?.parent) return []
  const reports = related.reports, links = related.links
  if (!reports.length && !links.length) return []
  const parts = [reports.length ? plural(related.report_total ?? reports.length, 'feed report') : '',
    links.length ? plural(links.length, 'stored dark-web link') : ''].filter(Boolean)
  const total = (related.report_total ?? reports.length) + links.length
  const out: Sentence[] = [{ t: `About its parent organisation ${related.parent}, not this host itself: ${parts.join(' and ')} in the database `
    + `${total === 1 ? 'mentions' : 'mention'} it or name${total === 1 ? 's' : ''} the organisation next to incident wording.` }]
  const lead = reports[0]
  if (lead) out.push({ t: `A feed report: “${clip(lead.title, 120)}” (${lead.source_name}${lead.published_at ? `, ${dayOf(lead.published_at)}` : ''}).`,
    refs: [`report:${lead.id}`] })
  const leadLinks = links.slice(0, 2)
  if (leadLinks.length) out.push({ t: `Stored links: ${leadLinks.map((l) => `“${clip(l.title, 90)}”`).join('; ')}.`,
    refs: leadLinks.map((l) => `link:${l.key}`) })
  return out
}

/** The summary's paragraphs, built by fixed rules from what the page holds. One function for the card and for the download (ADR 0059),
 *  so the file says exactly what the screen says. With the AI reading (`aiOk`) the rule-based sentences about the outside world
 *  give way to the model's account, as on screen. */
export function storyParagraphs(p: {
  q: string; mode: 'free' | 'case'; reports: Report[]; total: number; hasMatches: boolean; dw: DarkwebView | null
  news: NewsView | null; mentions?: MentionsView | null; related: Related | null; aiOk: DarkwebAi | null
}): Sentence[][] {
  const feed = p.mode === 'free' ? feedSentences(p.q, p.reports, p.total) : []
  const lead: Sentence[] = p.mode === 'free' && !p.hasMatches ? [{ t: `“${p.q}” is free text, not an indicator or a name Banteay knows, so there is no verdict to give. `
    + 'This is what our feeds, the news, the open web and the dark-web engines hold about it.' }] : []
  const outside = p.aiOk ? [] : [newsSentences(p.q, p.news, p.related), openWebSentences(p.q, p.mentions), relatedSentences(p.related), darkSentences(p.q, p.dw)]
  return [lead, feed, ...outside].filter((x) => x.length)
}

/** Null when there is nothing to tell. */
export function SearchStory({ q, mode, reports, total, hasMatches, dw, news, mentions, related, nums, tag = '', ai }: {
  q: string; mode: 'free' | 'case'; reports: Report[]; total: number; hasMatches: boolean; dw: DarkwebView | null
  news: NewsView | null; mentions?: MentionsView | null; related: Related | null; nums: Map<string, number>; tag?: string
  /** The AI reading (ADR 0051, 0052): a button when it can be asked, its answer or note once asked. */
  ai?: { canAsk: boolean; busy: boolean; note: string; result: DarkwebAi | null; ask: () => void }
}) {
  const aiOk = ai?.result?.status === 'ok' ? ai.result : null
  const base = { q, mode, reports, total, hasMatches, dw, news, mentions, related }
  // nothing to say beyond the "free text, no verdict" lead: no card
  const body = storyParagraphs({ ...base, aiOk: null })
  if (!body.some((par) => par.some((x) => !x.t.includes('is free text, not an indicator')))) return null
  const evidence = (news?.items.length ?? 0) + (mentions?.items.length ?? 0) + (related?.reports.length ?? 0) + (related?.links.length ?? 0) + (dw?.search?.mentions ?? 0)
  const canAsk = !!ai?.canAsk && evidence > 0
  // The model's account replaces the rule-based sentences about the outside world; the feed paragraph stays.
  const paragraphs = storyParagraphs({ ...base, aiOk })
  const first = paragraphs.length === 0 || mode === 'case' ? 0 : 1
  return <Paper sx={{ p: 2.5 }}>
    <Stack direction="row" alignItems="center" spacing={1} sx={{ mb: 1.5, flexWrap: 'wrap', gap: 1 }}>
      <Typography variant="subtitle2" color="text.secondary" sx={{ textTransform: 'uppercase', flex: 1 }}>
        {mode === 'case' ? 'In the news and elsewhere' : 'Summary'}</Typography>
      {aiOk && <Chip size="small" variant="outlined" label="AI · citations checked" />}
      {canAsk && !aiOk && <Tooltip title={'DeepSeek reads the headlines, report titles and the titles and descriptions of the stored links '
        + '(never their addresses) and says which are really about your search and what they claim. Text from the news and the dark web '
        + 'is sent to it, so this runs only when you click. Its answer is checked against what it was given.'}>
        <span><Button size="small" disabled={ai!.busy} onClick={ai!.ask}
          startIcon={ai!.busy ? <CircularProgress size={14} /> : <AutoAwesomeIcon />}>AI summary</Button></span></Tooltip>}
    </Stack>
    {ai?.note && <Alert severity="info" sx={{ mb: 1 }}>{ai.note}</Alert>}
    {paragraphs.map((p, i) => <Typography key={i} variant={i === 0 && mode === 'free' ? 'body1' : 'body2'} sx={{ mt: i ? 1.25 : 0, lineHeight: 1.65 }}>
      {p.map((x, j) => <Fragment key={j}>{x.t}<Cites ids={x.refs ?? []} nums={nums} tag={tag} />{' '}</Fragment>)}
    </Typography>)}
    {aiOk && <Box sx={{ mt: paragraphs.length ? 1.25 : 0 }}>
      <Typography variant={first ? 'body2' : 'body1'} sx={{ lineHeight: 1.65, fontWeight: 500 }}>{aiOk.summary}</Typography>
      {(aiOk.story ?? []).length > 0 && <Box sx={{ mt: 1.25 }}>
        <Typography variant="caption" color="text.secondary" sx={{ textTransform: 'uppercase' }}>The story so far</Typography>
        {aiOk.story.map((s, i) => <Typography key={i} variant="body2" sx={{ mt: 0.75, lineHeight: 1.7 }}>
          {s.text}<Cites ids={s.evidence} nums={nums} tag={tag} /></Typography>)}
      </Box>}
      {(aiOk.timeline ?? []).length > 0 && <Box sx={{ mt: 1.5 }}>
        <Typography variant="caption" color="text.secondary" sx={{ textTransform: 'uppercase' }}>Timeline (as claimed, not verified)</Typography>
        <Box component="ul" sx={{ m: 0, mt: 0.5, pl: 0, listStyle: 'none', borderLeft: '2px solid', borderColor: 'divider' }}>
          {aiOk.timeline.map((t, i) => <Box component="li" key={i} sx={{ pl: 1.5, pb: 0.75 }}>
            <Typography variant="body2" sx={{ lineHeight: 1.6 }}><b>{t.date}</b> — {t.text}<Cites ids={t.evidence} nums={nums} tag={tag} /></Typography>
          </Box>)}
        </Box>
      </Box>}
      {aiOk.findings.length > 0 && <Typography variant="caption" color="text.secondary" sx={{ textTransform: 'uppercase', display: 'block', mt: 1.25 }}>Findings</Typography>}
      {aiOk.findings.map((f, i) => <Typography key={i} variant="body2" sx={{ mt: 1, lineHeight: 1.65 }}>
        {f.kind !== 'fact' && <Typography component="span" variant="caption" color="text.secondary"
          sx={{ textTransform: 'uppercase', mr: 0.75 }}>{f.kind}</Typography>}
        {f.text}<Cites ids={f.evidence} nums={nums} tag={tag} />
      </Typography>)}
      <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1 }}>
        {aiOk.relevant.length === 0 ? `The model judged none of the ${aiOk.sent} items it read to be about this search.`
          : `The model judged ${aiOk.relevant.length} of the ${aiOk.sent} items it read to be about this search; the others are folded away below (each section has a button to show them).`}
      </Typography>
    </Box>}
    <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 1.5 }}>
      Treat this as leads, not findings: headlines are what publishers report, posts and dark-web pages are unverified, a partial match can be
      about a namesake, and Banteay never opens the dark-web links. Numbers in brackets point to the sources at the bottom of the page.
    </Typography>
  </Paper>
}
