/**
 * The one place the UI talks to the API (`banteay serve`, /api/v1, ADR 0017).
 *
 * Every error from the API has one shape, {"error": {"code", "message"}}; `request` turns it into an
 * ApiError whose message is written for people, so a page can show `err.message` as it is. A 401 means
 * the token is gone or revoked: it is forgotten and the app goes back to the login page.
 *
 * The token lives in sessionStorage, not localStorage: it disappears when the tab is closed, so a
 * shared lab machine does not stay logged in (ADR 0021).
 */

const BASE = '/api/v1'
const TOKEN_KEY = 'banteay.token'

export const token = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public body?: unknown) {
    super(message)
  }
}

let onUnauthorized: () => void = () => {}
export const setUnauthorizedHandler = (fn: () => void) => { onUnauthorized = fn }

export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  const t = token.get()
  if (t) headers.set('Authorization', `Bearer ${t}`)
  if (init.body) headers.set('Content-Type', 'application/json')
  let res: Response
  try {
    res = await fetch(BASE + path, { ...init, headers })
  } catch {
    throw new ApiError(0, 'network', 'The server cannot be reached. Is `banteay serve` running?')
  }
  // Read as text first: a 204 (e.g. DELETE) says "application/json" but has no body, and res.json() throws on that.
  const text = await res.text()
  const body = text && (res.headers.get('content-type') ?? '').includes('application/json') ? JSON.parse(text) : null
  if (res.status === 401 && t) {
    token.clear()
    onUnauthorized()
  }
  if (!res.ok) {
    const err = body?.error
    throw new ApiError(res.status, err?.code ?? 'http_error', err?.message ?? `${res.status} ${res.statusText}`, body)
  }
  return body as T
}

/** Only http(s) links are ever rendered: a feed or source could hand us `javascript:`. */
export const safeUrl = (u?: string | null) => (u && /^https?:\/\//i.test(u) ? u : undefined)

// ------------------------------------------------------------------ shapes the pages use
export interface User {
  id: number
  username: string
  display_name: string | null
  email: string | null
  role: 'viewer' | 'analyst' | 'admin'
  permissions: string[]
  must_change_password: boolean
}

export interface TokenResponse { access_token: string; user: User }

export interface Opinion {
  source: string; name: string; grade: string; status: string
  verdict: string | null; score: number | null; summary: string | null
  /** Evidence ageing (ADR 0027), on the aggregate's opinions only: whole days since we last confirmed
   *  this answer, and the share (0.1-1) of its weight it still has in the confidence. */
  age_days?: number | null; decay_factor?: number
}

/** How ageing changed the confidence (ADR 0027). `kind` null: this type never ages (file hashes). */
export interface Decay {
  applied: boolean; kind: 'ip' | 'url' | 'domain' | null; grace_days: number | null; half_life_days: number | null
  floor: number; confidence_before: number; newest_age_days: number | null; oldest_age_days: number | null
}

export interface SourceRow extends Opinion {
  checked_at: string | null; stale: boolean; evidence_url: string | null; enabled: boolean
  context_only: boolean
  sample?: Sample   // MalwareBazaar only: its stored sample record
}

/** MalwareBazaar's sample record: each vendor's own verdict, tags, ClamAV, origin (casefile SAMPLE_FIELDS). */
export interface Sample {
  signature: string | null; origin_country: string | null; delivery_method: string | null; reporter: string | null
  tags: string[] | null; clamav: string[] | null; imphash: string | null; tlsh: string | null
  vendors: Record<string, { verdict: string | null; family: string | null; link: string | null }> | null
}

export interface Edge {
  id: number; rel_type: string; confidence: number; direction: 'in' | 'out'
  first_seen: string; last_seen: string; other_type: string; other_key: string; other_name: string
  sources: string[]
}

export interface CaseFile {
  node_id: number
  indicator: { type: string; value: string; display: string; lookup_key: string; sendable: boolean
               block_reason: string | null; notes: string[]; tlp: string | null }
  aggregate: { verdict: string; score: number | null; confidence: number; disagreement: boolean
               benign_context: boolean; opinions: Opinion[]; silent: Opinion[]; rationale: string[]
               decay: Decay | null }
  sources: SourceRow[]
  facts: Record<string, unknown> & { field_sources?: Record<string, { source: string; grade: string }> } | null
  edges: Edge[]
  entities: { type: string; name: string; node_id: number; rel_type: string; sources: string[] }[]
  reports: { id: number; title: string; url: string; published_at: string | null; source_name: string
             role: string }[]
  report_count: number
  last_analysed_at: string | null
  stale: boolean
  /** Per source (ADR 0039): `sources` a Refresh would ask, `cooling` those still in their cooldown (seconds left). */
  refresh: { available: boolean; retry_after_seconds: number; cooldown_seconds: number
             sources?: string[]; cooling?: Record<string, number> }
  last_job: { events: { level: string; source: string; message: string }[] } | null
  entity: { ent_type: string; name: string; aliases: string[]; description: string | null
            external_id: string | null; external_url: string | null
            attributes?: { deprecated?: boolean } } | null
  /** For a URL: its host's stored verdict, shown beside the URL's own (never counted in it). */
  host?: { value: string; type: string; lookup_key: string; verdict: string; score: number | null
           confidence: number } | null
  /** MISP warninglists it is on (local match). `benign`/`scanner` weigh against blocking; `context` is shown only. */
  warninglists?: { name: string; title: string; kind: 'benign' | 'scanner' | 'context'; note: string
                   matched: string; via_host: boolean }[]
  /** The team's own verdict, notes and tags (ADR 0025); beside the aggregate, never mixed into it. */
  analyst?: Analyst
}

export interface AnalystVerdict { id: number; verdict: string | null; reason: string; username: string; created_at: string }
export interface Analyst {
  verdict: AnalystVerdict | null
  history: AnalystVerdict[]
  notes: { id: number; body: string; username: string; created_at: string }[]
  tags: { tag: string; username: string; created_at: string }[]
}

export interface Match {
  node_id: number; lookup_key: string; ent_type: string; name: string; external_id: string | null
  aliases: string[]; description: string | null; match: string
}

export interface LookupResult {
  status: string; message: string; retry_after_seconds: number
  matches: Match[] | null; casefile: CaseFile | null
  /** Free text: the newest feed reports whose title or summary contain the words. */
  reports?: { id: number; title: string; published_at: string | null; source_name: string }[]
  report_total?: number
}

/** Dark-web search through Tor (ADR 0045). `enabled` is the admin's master switch; `tor` is only probed when it is on. */
export interface DarkwebStatus {
  enabled: boolean; engines: number; cache_seconds: number; cooldown_seconds: number
  tor: { configured: boolean; reachable: boolean; is_tor: boolean | null; detail: string } | null
}
/** `match`: does the result mention what was searched (ADR 0049). A domain, e-mail or BTC address must appear
 *  exactly; a keyword's words all (`exact`) or some (`partial`). `agreement`: independent indexes that listed it. */
export interface DarkwebHit { url: string; title: string; host: string; is_onion: boolean; engines: string[]
                              snippet: string; match: 'exact' | 'partial' | 'none'; agreement: number }
export interface DarkwebEngineReport { name: string; status: string; hits: number; latency_ms: number | null
                                       error: string | null; ads?: number; layout?: boolean }
export interface DarkwebEngineHealth { name: string; active: boolean; inactive_reason: string | null
  same_index_as: string | null; searches: number; answered: number; with_links: number; errors: number; timeouts: number
  unreadable: number; links: number; ads: number; median_ms: number | null; last_error: string | null
  last_answered_at: string | null }
export interface DarkwebView {
  /** served | fetched | none | off | unsupported | cooldown | unreachable */
  status: string; message: string; retry_after_seconds: number; fresh: boolean; hits: DarkwebHit[]
  search: { id: number; query: string; type: string; searched_at: string; age_seconds: number; status: string
            engines_asked: number; engines_ok: number; hit_count: number; hits_withheld: number; linked_to_node: boolean
            mentions?: number; engines: DarkwebEngineReport[] } | null
}

/** News headlines for a query (ADR 0052): a publisher's claim, not evidence. `searched` is the exact text sent. */
/** `match`: does the headline mention the search (a keyword search only; Google News matches on any one word). `listed`: not judged. */
export interface NewsItem { key: string; title: string; publisher: string; url: string; published_at: string | null
  match: 'exact' | 'partial' | 'none' | 'listed' }
export interface NewsView {
  status: 'served' | 'fetched' | 'off' | 'unsupported' | 'error' | 'none'; message: string; searched: string
  items: NewsItem[]; fetched_at: string | null
}
/** Open-web mentions (ADR 0058): GitHub, Telegram, telegra.ph, X, Facebook, Hudson Rock. Someone's claim, not evidence.
 *  `providers` says, for each place, whether it answered and why not (no key, no channels listed, rate limited). */
export interface MentionItem {
  key: string; source: string; place: string; title: string; url: string; snippet: string
  /** exact: mentions all of it; partial: a specific word; listed: the platform's own search matched it, its text does not show where */
  match: 'exact' | 'partial' | 'listed'; published_at: string | null
}
export interface MentionProvider {
  name: string; status: 'ok' | 'no_key' | 'not_configured' | 'rate_limited' | 'skipped' | 'error'; count: number; message: string
}
export interface MentionsView {
  status: 'served' | 'fetched' | 'off' | 'unsupported' | 'error' | 'none'; message: string; searched: string
  providers: MentionProvider[]; items: MentionItem[]; fetched_at: string | null
}
/** What sits under SearXNG (GET /mentions/searxng, ADR 0058): the places it is asked about (each can be switched off by an admin)
 *  and the engines it asks, read from the running SearXNG. Nothing is searched to produce it. */
export interface SearxngPlace { name: string; operator: string; hosts: string[]; enabled: boolean }
export interface SearxngEngine { name: string; enabled: boolean; categories: string[] }
export interface SearxngTree {
  enabled: boolean; configured: boolean; error: string
  /** A BRAVE_API_KEY is set, so Brave answers for the places and SearXNG is not asked */
  brave_instead: boolean; places: SearxngPlace[]; engines: SearxngEngine[]
}
/** What the database holds about the parent organisation of a sub-domain (GET /related): stored, nothing is sent. */
export interface RelatedLink { key: string; url: string; title: string; host: string; is_onion: boolean; snippet: string
                               engines: string[]; agreement: number }
export interface Related {
  parent: string | null; label: string | null; darkweb: boolean; links: RelatedLink[]; report_total?: number
  reports: { id: number; title: string; published_at: string | null; source_name: string }[]
}

/** POST /darkweb/summary (ADR 0051): an LLM's reading of the stored links. `relevant` and each finding's `evidence`
 *  (`hit:<n>`) are indexes into the links as the page orders them (mentions first). Anything but `ok`: keep the rules' summary. */
export interface DarkwebAi {
  status: 'ok' | 'no_key' | 'refused' | 'invalid' | 'error' | 'off' | 'none' | 'unsupported'
  /** ids of the items judged to be about the search: `hit:<n>`, `news:<key>`, `mention:<key>`, `link:<key>`, `report:<id>` */
  message: string; model: string; summary: string; relevant: string[]; sent: number; dropped: string[]
  findings: { kind: string; text: string; evidence: string[] }[]
  /** A short narrative in the order things happened, and the claims items date (oldest first); every entry cites what was sent. */
  story: { text: string; evidence: string[] }[]
  timeline: { date: string; text: string; evidence: string[] }[]
}

export interface Assessment {
  verdict: string; score: number | null; confidence: number; confidence_label: string; summary: string
  findings: { kind: string; text: string; evidence: string[] }[]
  recommendations: { action: string; why: string }[]
  engine: string
}

/** A piece of report or reference text given to the model with the case file (ADR 0044). `linked`: the
 *  report names this indicator; otherwise it only mentions the names in `matched`. `same_name_as`: an
 *  ATT&CK entry matched to that case-file name by spelling only, not linked in the graph (ADR 0046). */
export interface Passage {
  id: number; kind: 'report' | 'entity'; title: string; publisher: string; published_at: string | null
  url: string | null; linked: boolean; matched: string[]; same_name_as: string | null; text: string
}

/** POST /analysis/llm (ADR 0036): `assessment` is the model's when `status` is ok, else the rules'. */
export interface LlmSummary {
  status: 'ok' | 'no_key' | 'refused' | 'invalid' | 'error'; message: string; model: string; dropped: string[]
  assessment: Assessment; passages: Passage[]
}
