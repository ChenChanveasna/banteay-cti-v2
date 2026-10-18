/**
 * The graph explorer's relationship groups and its radial layout (ADR 0038). Pure functions, no drawing.
 *
 * The API returns a tree - each node's `tree` edge reached it from a node one hop nearer the root - plus
 * the other edges among the drawn nodes. Here each node's children are put into groups by what the edge
 * means from that node's side: "Communicating files", "Contacted domains", "Dropped files",
 * "Techniques"... A node with two or more groups gets one hub per group, so ten files hang off one
 * "Communicating files" hub instead of ten lines meeting at the domain; a node whose children form one
 * group needs no hub and shows the group's name under its own.
 *
 * The layout is a radial tree: every group gets a slice of the circle in proportion to what hangs below
 * it, so two groups never mix, neighbours on a ring are at least SLOT apart (the rings move out when
 * they would be closer), and the same graph is always drawn the same way.
 */

interface GroupCount { rel_type: string; direction: 'out' | 'in'; node_type: string; total: number }
export interface ApiNode {
  id: number; lookup_key: string; kind: string; type: string; label: string; hop: number; is_root: boolean
  verdict: string | null; score: number | null; external_id: string | null; description: string
  is_synthetic: boolean; degree: number; hidden: number; groups: GroupCount[]
  country: string | null; file_type: string | null; file_name: string | null
}
export interface ApiEdge {
  id: number; source: number; target: number; rel_type: string; confidence: number; is_inferred: boolean
  sources: string[]; tree: boolean
}

/** One kind of relationship seen from one end: "Communicating files" is `communicates-with`, arriving. */
interface Group { key: string; label: string; color: string; hint: string; order: number }

const FAMILY: Record<string, string> = {
  md5: 'file', sha1: 'file', sha256: 'file', sha512: 'file', file_name: 'file', ipv4: 'ip', ipv6: 'ip', cidr: 'ip',
  domain: 'domain', url: 'url', threat_actor: 'actor', attack_group: 'actor', ransomware_group: 'actor',
  malware_family: 'software', attack_software: 'software', attack_technique: 'technique', attack_tactic: 'technique',
}

// One colour per kind of member, so neighbouring groups stand apart: network contacts, files, DNS and
// hosting, vulnerabilities, attribution, techniques, software, threat groups, victims, names.
const C2 = '#ff7043', FILES = '#ffca28', INFRA = '#4fc3f7', VULNS = '#e57373', LINKS = '#f06292', ATTACK = '#9575cd',
  SOFTWARE = '#4dd0e1', ACTORS = '#ff5252', TARGETS = '#4db6ac', NAMES = '#90a4ae'
const CONTACTED = 'Where this file connected to when it was run in a sandbox: the place its C2 server shows up.'
const LINKED = 'Malware families and threat actors that a source links it to.'
const LINKING = 'Indicators that a source links to it.'

// [relation, direction seen from the parent, what is at the other end (none = anything), label, colour, hint].
// The first match wins. The order is also the order of the groups around the circle, so related groups
// sit side by side.
const RULES: [string, 'out' | 'in', string[], string, string, string][] = [
  ['communicates-with', 'out', ['domain'], 'Contacted domains', C2, CONTACTED],
  ['communicates-with', 'out', ['ip'], 'Contacted IPs', C2, CONTACTED],
  ['communicates-with', 'out', ['url'], 'Contacted URLs', C2, CONTACTED],
  ['downloads-from', 'out', [], 'Downloaded from', C2, 'The URLs this file was downloaded from (URLhaus payloads).'],
  ['drops', 'out', [], 'Dropped files', FILES, 'Files this file wrote to disk when it was run.'],
  ['drops', 'in', [], 'Dropped by', FILES, 'Files that wrote this one to disk.'],
  ['contains', 'out', [], 'Contains', FILES, 'What this file carries inside it (an archive, an installer...).'],
  ['contains', 'in', [], 'Contained in', FILES, 'Files that carry this one inside them.'],
  ['communicates-with', 'in', [], 'Communicating files', FILES,
    'Files seen connecting to it when they were run in a sandbox: if they are malicious, it is likely their C2.'],
  ['downloads-from', 'in', [], 'Payloads served', FILES, 'Files downloaded from it: the malware it served (URLhaus).'],
  ['resolves-to', 'out', [], 'Resolves to', INFRA, 'The addresses this domain points to (DNS).'],
  ['resolves-to', 'in', [], 'Resolving domains', INFRA, 'Domains that point to this address (DNS): its co-hosted neighbours.'],
  ['hosted-on', 'in', [], 'Hosted URLs', INFRA, 'URLs served from it.'],
  ['hosted-on', 'out', [], 'Hosted on', INFRA, 'The host that serves this URL.'],
  ['subdomain-of', 'in', [], 'Subdomains', INFRA, 'Names under this domain (from certificates and DNS).'],
  ['subdomain-of', 'out', [], 'Parent domain', INFRA, 'The domain this name sits under.'],
  ['uses-nameserver', 'out', [], 'Name servers', INFRA, 'The DNS servers that answer for this domain.'],
  ['uses-nameserver', 'in', [], 'Domains served', INFRA, 'Domains whose DNS this server answers.'],
  ['part-of', 'out', [], 'Network', INFRA, 'The network or AS this address belongs to.'],
  ['part-of', 'in', [], 'Addresses', INFRA, 'Addresses inside this network.'],
  ['registered-by', 'out', [], 'Registrar', INFRA, 'Who registered this domain.'],
  ['registered-by', 'in', [], 'Registered domains', INFRA, 'Domains registered through it.'],
  ['has-vulnerability', 'out', [], 'Vulnerabilities', VULNS,
    'CVEs in software a scanner saw on this address: inferred from versions, not tested.'],
  ['has-vulnerability', 'in', [], 'Exposed hosts', VULNS, 'Addresses running software with this CVE (inferred, not tested).'],
  ['exploits', 'out', [], 'Exploits', VULNS, 'CVEs it exploits.'],
  ['exploits', 'in', [], 'Exploited by', VULNS, 'Malware and actors that exploit this CVE.'],
  ['indicates', 'out', [], 'Attribution', LINKS, LINKED],
  ['attributed-to', 'out', [], 'Attribution', LINKS, LINKED],
  ['indicates', 'in', [], 'Linked indicators', LINKS, LINKING],
  ['attributed-to', 'in', [], 'Linked indicators', LINKS, LINKING],
  ['uses', 'out', ['technique'], 'Techniques', ATTACK, 'ATT&CK techniques it uses.'],
  ['uses', 'out', ['software'], 'Software', SOFTWARE, 'Malware and tools it uses.'],
  ['uses', 'in', ['actor'], 'Used by groups', ACTORS, 'Threat groups that use it.'],
  ['uses', 'in', ['software'], 'Used by software', SOFTWARE, 'Malware and tools that use it.'],
  ['uses', 'in', ['file'], 'Seen in files', FILES, 'Files whose sandbox runs showed this technique.'],
  ['subtechnique-of', 'in', [], 'Sub-techniques', ATTACK, 'More specific forms of this technique.'],
  ['subtechnique-of', 'out', [], 'Parent technique', ATTACK, 'The technique this one is a form of.'],
  ['targets', 'out', ['domain', 'url'], 'Claimed victims', TARGETS,
    'Organisations its leak site names, from tracker postings: a claim, not a confirmed breach.'],
  ['targets', 'in', ['actor'], 'Named by', ACTORS, 'Ransomware groups whose leak site names it (a claim).'],
  ['targets', 'out', [], 'Targets', TARGETS, 'Who or what it targets.'],
  ['targets', 'in', [], 'Targeted by', TARGETS, 'What targets it.'],
  ['alias-of', 'in', [], 'Also known as', NAMES, 'Names other sources use for it.'],
  ['alias-of', 'out', [], 'Same as', NAMES, 'The ATT&CK entry this name refers to.'],
  ['variant-of', 'in', [], 'Variants', NAMES, 'Later or derived versions of it.'],
  ['variant-of', 'out', [], 'Variant of', NAMES, 'What it is a version of.'],
  ['mentions', 'out', [], 'Mentions', NAMES, 'What it names.'],
  ['mentions', 'in', [], 'Mentioned in', NAMES, 'What names it.'],
  ['related-to', 'out', [], 'Related', NAMES, 'Linked by a source that did not say how.'],
  ['related-to', 'in', [], 'Related', NAMES, 'Linked by a source that did not say how.'],
]

/** The group an edge puts the node at its other end in, seen from this end. Rules that share a label are
 *  one group ("Attribution"), ordered by the first of them; a relation with no rule keeps its own name. */
function groupFor(rel: string, direction: 'out' | 'in', otherType: string): Group {
  const family = FAMILY[otherType] ?? 'other'
  const rule = RULES.find(([r, d, f]) => r === rel && d === direction && (!f.length || f.includes(family)))
  if (!rule) {
    const label = direction === 'out' ? rel : `${rel} (incoming)`
    return { key: label, label, color: NAMES, hint: '', order: RULES.length }
  }
  const [, , , label, color, hint] = rule
  return { key: label, label, color, hint, order: RULES.findIndex((r) => r[3] === label) }
}

/** A node's edges per group, as the API counted them (all of them, drawn or not), biggest group first. */
export function groupTotals(n: ApiNode): { group: Group; total: number }[] {
  const out = new Map<string, { group: Group; total: number }>()
  for (const g of n.groups ?? []) {
    const group = groupFor(g.rel_type, g.direction, g.node_type)
    const row = out.get(group.key) ?? { group, total: 0 }
    row.total += g.total
    out.set(group.key, row)
  }
  return [...out.values()].sort((a, b) => b.total - a.total || a.group.order - b.group.order)
}

// ------------------------------------------------------------------------------------------ the picture
interface Hub { group: Group; members: ApiNode[]; more: number; folded: boolean }
export interface PicNode {
  /** 'n<id>' for a node of the graph, '<parent key>><group>' for a hub */
  key: string
  /** what it hangs from; null for the root */
  parent: string | null
  node?: ApiNode
  hub?: Hub
  /** the group it was reached through: its line's colour */
  group?: Group
  /** a node whose children form a single group: that group, shown under its name */
  note?: string
  inferred?: boolean
}
export interface PicEdge { key: string; from: string; to: string; tree: boolean; rel_type: string; inferred: boolean; color: string }
interface Picture { nodes: PicNode[]; edges: PicEdge[]; groups: { group: Group; count: number }[] }

const VERDICT_RANK: Record<string, number> = { malicious: 0, suspicious: 1, benign: 3 }

/** The tree of groups to draw. `folded` holds hub keys whose members are hidden, `hidden` group keys left
 *  out everywhere; `groups` lists every group met on the way (hidden ones too, so they can come back). */
export function buildPicture(nodes: ApiNode[], edges: ApiEdge[], folded: ReadonlySet<string>,
                             hidden: ReadonlySet<string>): Picture {
  const byId = new Map(nodes.map((n) => [n.id, n]))
  const root = nodes.find((n) => n.is_root) ?? nodes[0]
  const drawnEdges = new Map<string, number>()   // `${node id}|${group}` -> edges of that group in the picture
  const children = new Map<number, { node: ApiNode; group: Group; inferred: boolean }[]>()
  for (const e of edges) {
    const s = byId.get(e.source), t = byId.get(e.target)
    if (!s || !t) continue
    const out = groupFor(e.rel_type, 'out', t.type), into = groupFor(e.rel_type, 'in', s.type)
    for (const k of [`${s.id}|${out.key}`, `${t.id}|${into.key}`]) drawnEdges.set(k, (drawnEdges.get(k) ?? 0) + 1)
    if (!e.tree) continue
    const [parent, child, group] = s.hop < t.hop ? [s, t, out] : [t, s, into]
    children.set(parent.id, [...children.get(parent.id) ?? [], { node: child, group, inferred: e.is_inferred }])
  }

  const pic: PicNode[] = []
  const met = new Map<string, { group: Group; count: number }>()
  const shown = new Set<number>()
  const walk = (n: ApiNode, key: string, parent: string | null, group?: Group, inferred = false) => {
    if (shown.has(n.id)) return   // each node has one tree edge; never loop on data that says otherwise
    shown.add(n.id)
    const me: PicNode = { key, parent, node: n, group, inferred }
    pic.push(me)
    const mine = new Map<string, { group: Group; members: ApiNode[]; inferred: Map<number, boolean> }>()
    for (const c of children.get(n.id) ?? []) {
      const g = mine.get(c.group.key) ?? { group: c.group, members: [] as ApiNode[], inferred: new Map<number, boolean>() }
      g.members.push(c.node)
      g.inferred.set(c.node.id, c.inferred)
      mine.set(c.group.key, g)
      const m = met.get(c.group.key) ?? { group: c.group, count: 0 }
      m.count += 1
      met.set(c.group.key, m)
    }
    const visible = [...mine.values()].filter((g) => !hidden.has(g.group.key))
      .sort((a, b) => a.group.order - b.group.order || a.group.label.localeCompare(b.group.label))
    const totals = groupTotals(n)
    for (const g of visible) {
      g.members.sort((a, b) => (VERDICT_RANK[a.verdict ?? ''] ?? 2) - (VERDICT_RANK[b.verdict ?? ''] ?? 2)   // bad first
        || (a.file_name ?? a.label).localeCompare(b.file_name ?? b.label))
      const total = totals.find((t) => t.group.key === g.group.key)?.total ?? 0
      const more = Math.max(0, total - (drawnEdges.get(`${n.id}|${g.group.key}`) ?? 0))
      if (visible.length === 1) {
        me.note = `${g.group.label} · ${g.members.length}${more ? ` (+${more} more)` : ''}`
        for (const m of g.members) walk(m, `n${m.id}`, key, g.group, g.inferred.get(m.id))
        continue
      }
      const hubKey = `${key}>${g.group.key}`
      const isFolded = folded.has(hubKey)
      pic.push({ key: hubKey, parent: key, group: g.group, hub: { group: g.group, members: g.members, more, folded: isFolded } })
      if (!isFolded) for (const m of g.members) walk(m, `n${m.id}`, hubKey, g.group, g.inferred.get(m.id))
    }
  }
  if (root) walk(root, `n${root.id}`, null)

  const picEdges: PicEdge[] = pic.filter((p) => p.parent).map((p) => ({
    key: `t:${p.key}`, from: p.parent!, to: p.key, tree: true, rel_type: p.group?.label ?? '',
    inferred: !!p.inferred, color: p.group?.color ?? NAMES }))
  for (const e of edges) {
    if (!e.tree && shown.has(e.source) && shown.has(e.target)) {
      picEdges.push({ key: `e:${e.id}`, from: `n${e.source}`, to: `n${e.target}`, tree: false, rel_type: e.rel_type,
                      inferred: e.is_inferred, color: NAMES })
    }
  }
  return { nodes: pic, edges: picEdges, groups: [...met.values()].sort((a, b) => a.group.order - b.group.order) }
}

// ------------------------------------------------------------------------------------------ the layout
export interface Pos { x: number; y: number }

/** Graph units between neighbours on a ring, and the extra space after each group. */
const SLOT = 36
const GAP = 34
/** How far a node sits outside its parent: a hub of the root (its spoke carries the group's name), a hub
 *  of another node, a member of a hub, a child with no hub between. */
const STEP = { rootHub: 215, hub: 95, member: 100, direct: 145 }

/** Where each node of the picture goes, the root at (0, 0). `nodes` in `buildPicture` order: a parent
 *  always comes before its children. */
export function radialLayout(nodes: PicNode[]): Map<string, Pos> {
  const pos = new Map<string, Pos>()
  if (!nodes.length) return pos
  const byKey = new Map(nodes.map((n) => [n.key, n]))
  const kids = new Map<string, PicNode[]>()
  for (const n of nodes) if (n.parent) kids.set(n.parent, [...kids.get(n.parent) ?? [], n])

  const radius = new Map<string, number>()
  for (const n of nodes) {
    const p = n.parent ? byKey.get(n.parent) : undefined
    const step = !p ? 0 : n.hub ? (p.parent ? STEP.hub : STEP.rootHub) : p.hub ? STEP.member : STEP.direct
    radius.set(n.key, (p ? radius.get(p.key)! : 0) + step)
  }
  // The angle each node needs: one SLOT at its own ring, or what its children need at theirs (a slot is a
  // wider angle on an inner ring), plus a GAP after a group so neighbouring groups stand apart.
  const need = new Map<string, number>()
  const needOf = (n: PicNode): number => {
    const r = radius.get(n.key)!
    const below = (kids.get(n.key) ?? []).reduce((s, c) => s + needOf(c), 0)
    const v = Math.max(r ? SLOT / r : 0, below) + (n.hub ? GAP / (r + STEP.member) : 0)
    need.set(n.key, v)
    return v
  }
  const root = nodes[0]
  // More than one turn: push every ring out until it fits (each node's angle shrinks as its ring grows).
  const grow = Math.max(1, needOf(root) / (2 * Math.PI))

  const place = (n: PicNode, a0: number, a1: number) => {
    const a = (a0 + a1) / 2, r = radius.get(n.key)! * grow
    pos.set(n.key, { x: r * Math.cos(a), y: r * Math.sin(a) })
    const k = kids.get(n.key) ?? []
    const sum = k.reduce((s, c) => s + need.get(c.key)!, 0)
    if (!sum) return
    const span = (a1 - a0) * Math.min(1, sum / need.get(n.key)!)   // children centred in their parent's slice
    let start = a0 + (a1 - a0 - span) / 2
    for (const c of k) {
      const share = span * need.get(c.key)! / sum
      place(c, start, start + share)
      start += share
    }
  }
  place(root, -Math.PI / 2, 1.5 * Math.PI)
  return pos
}
