/**
 * The relationship graph on a canvas, drawn as a radial tree of relationship groups (ADR 0038).
 *
 * The root sits in the middle. Each of its groups ("Communicating files", "Contacted domains",
 * "Techniques"...) is a hub on a spoke that carries the group's name, with the number drawn in the hub,
 * and the group's members fan out on the next ring; deeper hops repeat the pattern further out.
 * `radialLayout` (graphGroups.ts) gives every node a home in its group's slice of the circle, and a
 * d3-force simulation (as in v1) makes the picture float: each node is pulled towards its home, held to
 * its parent at the layout's distance and kept off its neighbours. A new graph blooms out of the root.
 * A node dragged somewhere stays there, and what hangs from it moves along (its home moves with it);
 * folding, hiding or fetching keeps that arrangement, and Reset puts everything back. Edges
 * outside the tree are faint curves through the middle and can be switched off. Nodes look like
 * VirusTotal Graph (vt.tsx): an IP is its country's flag, a file a page with its type.
 *
 * v1's canvas had the floating but no groups: every neighbour was pushed around the root by the same
 * forces, so ten files, three name servers and an actor ended up mixed in one ring.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { forceCollide, forceLink, forceManyBody, forceSimulation } from 'd3-force'
import type { ForceLink, Simulation, SimulationNodeDatum } from 'd3-force'
import { Box, IconButton, Stack, Tooltip, Typography } from '@mui/material'
import CenterFocusStrongIcon from '@mui/icons-material/CenterFocusStrong'
import ZoomInIcon from '@mui/icons-material/ZoomIn'
import ZoomOutIcon from '@mui/icons-material/ZoomOut'
import PhotoCameraIcon from '@mui/icons-material/PhotoCamera'
import PlayArrowIcon from '@mui/icons-material/PlayArrow'
import PauseIcon from '@mui/icons-material/Pause'
import RestartAltIcon from '@mui/icons-material/RestartAlt'
import LinkIcon from '@mui/icons-material/Link'
import LinkOffIcon from '@mui/icons-material/LinkOff'
import { radialLayout } from '../graphGroups'
import type { PicEdge, PicNode, Pos } from '../graphGroups'

/** How a node of the graph is drawn; the page derives it from the API node (colour, glyph, shape). */
export interface Look {
  kind: string; type_label: string; label: string; is_root: boolean; score: number; is_synthetic: boolean
  color: string; icon: string
  /** VirusTotal-style shapes (see vt.tsx): 'flag' = an IP drawn as its country's flag (`flag` is the
   *  image URL; none = a black rectangle), 'file' = a document with a type badge (`badge`, e.g. EXE). */
  shape?: 'circle' | 'flag' | 'file'
  flag?: string
  badge?: string
}
export type DrawNode = PicNode & { look?: Look }
/** A node in the simulation: where it is now (x, y, and how it moves) and its home in the layout. */
type SimNode = DrawNode & SimulationNodeDatum & { x: number; y: number; homeX: number; homeY: number }
interface SimLink { source: SimNode; target: SimNode }
/** A link's length is the distance between the two homes, so moving a home moves the spring too. */
const homeDistance = (l: SimLink) => Math.hypot(l.target.homeX - l.source.homeX, l.target.homeY - l.source.homeY)

export interface GraphCanvasProps {
  nodes: DrawNode[]
  edges: PicEdge[]
  selectedKey?: string | null
  onSelect?: (node: DrawNode | null) => void
  /** double-click: the page centres the graph on a node, folds or unfolds a hub */
  onOpen?: (node: DrawNode) => void
  height?: number | string
}

const ICON_GLYPH: Record<string, string> = {
  actor: '☠', campaign: '⚑', incident: '☡', malware: '☣', tool: '⚒', technique: '⌘',
  vuln: '⚠', identity: '⌂', sector: '⌂', location: '⊕', infra: '▤',
  ip: '◉', domain: '⌾', url: '⇢', file: '⛁', email: '✉', asn: '⧉',
  registry: '⌸', wallet: '฿', generic: '•',
}
const BG = '#0b1017'
const FONT = 'Inter, system-ui, "Noto Sans Khmer", sans-serif'
const HUB_R = 12
/** More edges than this outside the tree and they start switched off (T1059 has 27, APT28 at two hops ~800). */
const MAX_EXTRA_SHOWN = 24
/** Below this zoom the members' names are too small to read: hovering one still shows it. */
const MIN_LABEL_ZOOM = 0.38

/** A node's radius in graph units; `px` is one screen pixel, so a zoomed-out hub or node stays big
 *  enough to see and to click. */
const radiusOf = (n: DrawNode, px: number) => (n.hub ? Math.max(HUB_R, 10 * px) : Math.max(5.5 * px, !n.look ? 9
  : (n.look.is_root ? 20 : n.look.kind === 'entity' ? 12 : 9) + Math.min(n.look.score, 100) / 14))
const LEAF_CHARS = 22
/** A hash is cut harder than a name: its first characters are what an analyst compares. */
const shortLabel = (s: string, max: number) => {
  const m = /^[0-9a-f]{32,}$/i.test(s) ? Math.min(max, 14) : max
  return s.length > m ? `${s.slice(0, m - 1)}…` : s
}

// Flag images, loaded once per URL; the canvas redraws when one arrives.
const images = new Map<string, HTMLImageElement>()
function imageFor(url: string, onLoad: () => void): HTMLImageElement | null {
  let img = images.get(url)
  if (!img) {
    img = new Image()
    img.onload = onLoad
    img.src = url
    images.set(url, img)
  }
  return img.complete && img.naturalWidth > 0 ? img : null
}

/** Text with a dark outline, so it stays readable over lines. */
function haloText(ctx: CanvasRenderingContext2D, text: string, x: number, y: number, px: number, color: string) {
  ctx.lineWidth = 3.5 * px
  ctx.lineJoin = 'round'
  ctx.strokeStyle = BG
  ctx.strokeText(text, x, y)
  ctx.fillStyle = color
  ctx.fillText(text, x, y)
}
/** A horizontal label on a dark plate, centred on (x, y). */
function plateText(ctx: CanvasRenderingContext2D, text: string, x: number, y: number, px: number, color: string,
                   weight = '') {
  ctx.font = `${weight}${11 * px}px ${FONT}`
  ctx.textAlign = 'center'
  ctx.textBaseline = 'middle'
  const tw = ctx.measureText(text).width
  ctx.fillStyle = 'rgba(11,16,23,0.82)'
  ctx.fillRect(x - tw / 2 - 3 * px, y - 7.5 * px, tw + 6 * px, 15 * px)
  ctx.fillStyle = color
  ctx.fillText(text, x, y)
}

interface Box2 { x0: number; x1: number; y0: number; y1: number }
/** How far a ray from the origin along (dx, dy) runs before it leaves `b`; 0 when it never enters it. */
function rayExit(dx: number, dy: number, b: Box2): number {
  let t0 = 0, t1 = Infinity
  for (const [d, lo, hi] of [[dx, b.x0, b.x1], [dy, b.y0, b.y1]]) {
    if (Math.abs(d) < 1e-9) { if (lo > 0 || hi < 0) return 0; continue }
    t0 = Math.max(t0, Math.min(lo / d, hi / d))
    t1 = Math.min(t1, Math.max(lo / d, hi / d))
  }
  return t0 <= t1 ? t1 : 0
}

export default function GraphCanvas({ nodes, edges, selectedKey, onSelect, onOpen, height = '100%' }: GraphCanvasProps) {
  const wrapRef = useRef<HTMLDivElement | null>(null)
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const posRef = useRef(new Map<string, SimNode>())
  const simRef = useRef<Simulation<SimNode, undefined> | null>(null)
  const viewRef = useRef({ k: 1, x: 0, y: 0 })
  const sizeRef = useRef({ w: 0, h: 0 })
  const hoverRef = useRef<string | null>(null)
  const dragRef = useRef({ key: null as string | null, panning: false, lastX: 0, lastY: 0, travel: 0 })
  const fitPending = useRef(true)
  const lastRoot = useRef<string | undefined>(undefined)
  /** Where the analyst dropped nodes (their new homes), kept until Reset or another graph. */
  const placedRef = useRef(new Map<string, Pos>())
  const [hoverText, setHoverText] = useState<string | null>(null)
  const [running, setRunning] = useState(true)
  /** The analyst's own choice for the links outside the groups; null = the default for this picture. */
  const [extraChoice, setExtraChoice] = useState<boolean | null>(null)

  const rootKey = nodes[0]?.key
  const byKey = useMemo(() => new Map(nodes.map((n) => [n.key, n])), [nodes])
  const kids = useMemo(() => {
    const m = new Map<string, string[]>()
    for (const n of nodes) if (n.parent) m.set(n.parent, [...m.get(n.parent) ?? [], n.key])
    return m
  }, [nodes])
  const layout = useMemo(() => radialLayout(nodes), [nodes])
  const extraCount = useMemo(() => edges.filter((e) => !e.tree).length, [edges])
  const showExtra = extraChoice ?? extraCount <= MAX_EXTRA_SHOWN
  // The event handlers are registered once and read the latest props from here.
  const latest = useRef({ nodes, edges, byKey, kids, layout, onSelect, onOpen })
  latest.current = { nodes, edges, byKey, kids, layout, onSelect, onOpen }

  // ---------------------------------------------------------------- draw
  const draw = useCallback(() => {
    const canvas = canvasRef.current
    const ctx = canvas?.getContext('2d')
    if (!canvas || !ctx) return
    const { w, h } = sizeRef.current
    const dpr = window.devicePixelRatio || 1
    const view = viewRef.current
    const pos = posRef.current
    const px = 1 / view.k   // one screen pixel, in graph units

    ctx.save()
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.fillStyle = BG
    ctx.fillRect(0, 0, w, h)
    // Faint grid gives the canvas a sense of scale while panning.
    ctx.strokeStyle = '#121b26'
    ctx.lineWidth = 1
    const step = 40 * view.k
    if (step > 12) {
      ctx.beginPath()
      for (let gx = view.x % step; gx < w; gx += step) { ctx.moveTo(gx, 0); ctx.lineTo(gx, h) }
      for (let gy = view.y % step; gy < h; gy += step) { ctx.moveTo(0, gy); ctx.lineTo(w, gy) }
      ctx.stroke()
    }
    ctx.translate(view.x, view.y)
    ctx.scale(view.k, view.k)

    const centre = (rootKey && pos.get(rootKey)) || { x: 0, y: 0 }
    // The hovered node lights up its line to the root, its children and its other edges; the rest dims.
    const hover = hoverRef.current
    const lit = new Set<string>()
    if (hover) {
      for (let k: string | null | undefined = hover; k; k = byKey.get(k)?.parent) lit.add(k)
      for (const c of kids.get(hover) ?? []) lit.add(c)
      for (const e of edges) if (!e.tree && (e.from === hover || e.to === hover)) { lit.add(e.from); lit.add(e.to) }
    }

    // ---- edges outside the tree: faint curves bent towards the middle
    for (const e of edges) {
      const a = pos.get(e.from), b = pos.get(e.to), target = byKey.get(e.to)
      if (e.tree || !a || !b || !target) continue
      const on = hover !== null && (e.from === hover || e.to === hover)
      if (!showExtra && !on) continue
      const c = { x: centre.x + ((a.x + b.x) / 2 - centre.x) * 0.4, y: centre.y + ((a.y + b.y) / 2 - centre.y) * 0.4 }
      ctx.globalAlpha = on ? 0.95 : hover ? 0.06 : 0.38
      ctx.strokeStyle = on ? '#7fdbff' : '#6a8299'
      ctx.lineWidth = (on ? 1.5 : 0.8) * px
      ctx.setLineDash(e.inferred ? [5 * px, 4 * px] : [])
      ctx.beginPath()
      ctx.moveTo(a.x, a.y)
      ctx.quadraticCurveTo(c.x, c.y, b.x, b.y)
      ctx.stroke()
      ctx.setLineDash([])
      if (on) {   // an arrowhead where the curve meets the target, and the relation's name
        const ang = Math.atan2(b.y - c.y, b.x - c.x), back = radiusOf(target, px) + 3 * px, size = 7 * px
        const ex = b.x - Math.cos(ang) * back, ey = b.y - Math.sin(ang) * back
        ctx.fillStyle = '#7fdbff'
        ctx.beginPath()
        ctx.moveTo(ex, ey)
        ctx.lineTo(ex - size * Math.cos(ang - 0.4), ey - size * Math.sin(ang - 0.4))
        ctx.lineTo(ex - size * Math.cos(ang + 0.4), ey - size * Math.sin(ang + 0.4))
        ctx.closePath()
        ctx.fill()
        plateText(ctx, e.rel_type, 0.25 * a.x + 0.5 * c.x + 0.25 * b.x, 0.25 * a.y + 0.5 * c.y + 0.25 * b.y, px, '#9fe6ff')
      }
    }
    ctx.globalAlpha = 1

    // ---- the tree: a straight spoke to each hub, a radial curve to each member
    for (const e of edges) {
      const a = pos.get(e.from), b = pos.get(e.to), child = byKey.get(e.to)
      if (!e.tree || !a || !b || !child) continue
      const on = hover !== null && lit.has(e.from) && lit.has(e.to)
      ctx.globalAlpha = on ? 1 : hover ? 0.12 : child.hub ? 0.75 : 0.45
      ctx.strokeStyle = e.color
      ctx.lineWidth = ((child.hub ? 1.8 : 1.1) + (on ? 0.6 : 0)) * px
      ctx.setLineDash(e.inferred ? [5 * px, 4 * px] : [])
      ctx.beginPath()
      ctx.moveTo(a.x, a.y)
      const ra = Math.hypot(a.x - centre.x, a.y - centre.y), rb = Math.hypot(b.x - centre.x, b.y - centre.y)
      if (child.hub || ra < 1) ctx.lineTo(b.x, b.y)
      else {   // out along the parent's angle, round, and in along the child's (d3's radial link)
        const aa = Math.atan2(a.y - centre.y, a.x - centre.x), ab = Math.atan2(b.y - centre.y, b.x - centre.x)
        const rm = (ra + rb) / 2
        ctx.bezierCurveTo(centre.x + rm * Math.cos(aa), centre.y + rm * Math.sin(aa),
                          centre.x + rm * Math.cos(ab), centre.y + rm * Math.sin(ab), b.x, b.y)
      }
      ctx.stroke()
      ctx.setLineDash([])
    }
    ctx.globalAlpha = 1

    // ---- nodes
    for (const n of nodes) {
      const p = pos.get(n.key)
      if (!p) continue
      const r = radiusOf(n, px)
      ctx.globalAlpha = hover !== null && !lit.has(n.key) ? 0.22 : 1
      const color = n.hub ? n.hub.group.color : n.look?.color ?? '#90a4ae'
      if (n.key === selectedKey || n.look?.is_root) {
        ctx.beginPath()
        ctx.arc(p.x, p.y, r + 7 * px, 0, Math.PI * 2)
        ctx.fillStyle = `${color}22`
        ctx.fill()
        ctx.strokeStyle = n.key === selectedKey ? '#00e5ff' : `${color}88`
        ctx.lineWidth = 2 * px
        ctx.stroke()
      }
      if (n.hub) {   // a circle in the group's colour with its number of members
        const { group, members, folded } = n.hub
        ctx.beginPath()
        ctx.arc(p.x, p.y, r, 0, Math.PI * 2)
        ctx.fillStyle = '#0f1822'
        ctx.fill()
        ctx.fillStyle = `${group.color}30`
        ctx.fill()
        ctx.lineWidth = 1.8 * px
        ctx.strokeStyle = group.color
        if (folded) ctx.setLineDash([3 * px, 2.5 * px])
        ctx.stroke()
        ctx.setLineDash([])
        const text = folded ? `+${members.length}` : String(members.length)
        ctx.fillStyle = group.color
        ctx.font = `700 ${r * (text.length > 2 ? 0.7 : 0.88)}px Inter, system-ui, sans-serif`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'
        ctx.fillText(text, p.x, p.y + 0.5)
        continue
      }
      const look = n.look
      if (!look) continue
      ctx.lineWidth = (look.is_root ? 2.4 : 1.6) * px
      ctx.strokeStyle = look.color
      if (look.is_synthetic) ctx.setLineDash([4 * px, 3 * px])
      if (look.shape === 'flag') {
        // 4:3 like the flag files; the border carries the verdict colour
        const w = r * 1.9, h = w * 0.75
        const img = look.flag ? imageFor(look.flag, () => drawRef.current()) : null
        if (img) ctx.drawImage(img, p.x - w / 2, p.y - h / 2, w, h)
        else { ctx.fillStyle = '#000'; ctx.fillRect(p.x - w / 2, p.y - h / 2, w, h) }
        ctx.strokeRect(p.x - w / 2, p.y - h / 2, w, h)
      } else if (look.shape === 'file') {
        // a page with a folded corner and the file type written on it
        const w = r * 1.5, h = r * 1.9, fold = w * 0.3, x = p.x - w / 2, y = p.y - h / 2
        ctx.beginPath()
        ctx.moveTo(x, y); ctx.lineTo(x + w - fold, y); ctx.lineTo(x + w, y + fold)
        ctx.lineTo(x + w, y + h); ctx.lineTo(x, y + h); ctx.closePath()
        ctx.fillStyle = '#111923'
        ctx.fill()
        ctx.fillStyle = `${look.color}2e`
        ctx.fill()
        ctx.stroke()
        ctx.beginPath()
        ctx.moveTo(x + w - fold, y); ctx.lineTo(x + w - fold, y + fold); ctx.lineTo(x + w, y + fold)
        ctx.stroke()
        const badge = look.badge ?? 'FILE'
        ctx.fillStyle = look.color
        ctx.font = `700 ${Math.max(6, (w * 1.35) / Math.max(3, badge.length))}px Inter, system-ui, sans-serif`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'
        ctx.fillText(badge, p.x, p.y + h * 0.1)
      } else {
        ctx.beginPath()
        ctx.arc(p.x, p.y, r, 0, Math.PI * 2)
        ctx.fillStyle = BG
        ctx.fill()
        ctx.fillStyle = `${look.color}2e`
        ctx.fill()
        ctx.stroke()
        ctx.fillStyle = look.color
        ctx.font = `${Math.max(9, r * 0.95)}px system-ui, "Segoe UI Symbol", sans-serif`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'
        ctx.fillText(ICON_GLYPH[look.icon] ?? ICON_GLYPH.generic, p.x, p.y + 0.5)
      }
      ctx.setLineDash([])
    }

    // ---- labels, on top of everything
    // The root's name goes below it, else above, right or left: the first spot no spoke of the root
    // crosses. A spoke that still crosses it starts its own name past it.
    const root = rootKey ? byKey.get(rootKey) : undefined
    const rp = rootKey ? pos.get(rootKey) : undefined
    let rootBox: Box2 & { at: 'below' | 'above' | 'right' | 'left' } = { x0: 0, x1: 0, y0: 0, y1: 0, at: 'below' }
    if (root?.look && rp) {
      ctx.font = `600 ${11 * px}px ${FONT}`
      const wide = Math.max(ctx.measureText(shortLabel(root.look.label, 40)).width,
                            root.note ? ctx.measureText(root.note).width : 0) + 6 * px
      const r = radiusOf(root, px), tall = (root.note ? 31 : 15) * px, gap = 6.5 * px
      const spots = [
        { at: 'below' as const, x0: -wide / 2, x1: wide / 2, y0: r + gap, y1: r + gap + tall },
        { at: 'above' as const, x0: -wide / 2, x1: wide / 2, y0: -r - gap - tall, y1: -r - gap },
        { at: 'right' as const, x0: r + gap, x1: r + gap + wide, y0: -7.5 * px, y1: tall - 7.5 * px },
        { at: 'left' as const, x0: -r - gap - wide, x1: -r - gap, y0: -7.5 * px, y1: tall - 7.5 * px },
      ]
      const spokes = (kids.get(root.key) ?? []).flatMap((k) => {   // where they settle: no jumping while floating
        const q = pos.get(k)
        return q && byKey.get(k)?.hub ? [Math.atan2(q.homeY - rp.homeY, q.homeX - rp.homeX)] : []
      })
      const crossings = (b: Box2) => spokes.filter((a) => rayExit(Math.cos(a), Math.sin(a), b) > 0).length
      rootBox = spots.reduce((best, b) => (crossings(b) < crossings(best) ? b : best))
    }
    const rootPlate = (ang: number) => rayExit(Math.cos(ang), Math.sin(ang), rootBox)
    for (const n of nodes) {
      const p = pos.get(n.key)
      if (!p) continue
      const dim = hover !== null && !lit.has(n.key)
      const hot = hover === n.key || selectedKey === n.key
      ctx.globalAlpha = dim ? 0.3 : 1
      if (n.hub) {
        // the group's name along its spoke; deeper spokes are short, so only when zoomed in or hovered
        const a = pos.get(n.parent!), parent = byKey.get(n.parent!)
        if (!a || !parent || !(parent.key === rootKey || view.k >= 1.05 || hot || lit.has(n.key))) continue
        const ang = Math.atan2(p.y - a.y, p.x - a.x)
        // a spoke of the root that crosses the root's own name starts its name past it
        const from = Math.max(radiusOf(parent, px) + 6 * px, parent.key === rootKey ? rootPlate(ang) + 4 * px : 0)
        const to = Math.hypot(p.x - a.x, p.y - a.y) - radiusOf(n, px) - 5 * px
        if (to - from < 24 * px) continue
        ctx.font = `600 ${10 * px}px ${FONT}`
        const { label } = n.hub.group, room = to - from
        let text = n.hub.more ? `${label} +${n.hub.more}` : label
        if (ctx.measureText(text).width > room) text = label   // no room for the "+N"
        if (ctx.measureText(text).width > room) {              // nor for the whole name: shorten it
          while (text.length > 2 && ctx.measureText(`${text}\u2026`).width > room) text = text.slice(0, -1)
          text = `${text}\u2026`
        }
        const mid = (from + to) / 2
        ctx.save()
        ctx.translate(a.x + Math.cos(ang) * mid, a.y + Math.sin(ang) * mid)
        ctx.rotate(Math.cos(ang) < 0 ? ang + Math.PI : ang)
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'
        haloText(ctx, text, 0, 0, px, n.hub.group.color)
        ctx.restore()
        continue
      }
      if (!n.look || n.look.is_root) continue   // the root's name is drawn last, over everything
      const r = radiusOf(n, px)
      const note = n.note && (view.k >= 0.8 || hot) ? n.note : null
      const noteColor = byKey.get(kids.get(n.key)?.[0] ?? '')?.group?.color ?? '#8fa3b8'
      if (view.k < MIN_LABEL_ZOOM && !hot && !lit.has(n.key)) continue
      const color = dim ? '#4a5b6d' : hot ? '#e3ecf5' : '#a9bccf'
      if (kids.get(n.key)?.length) {   // it has its own groups further out: keep its name off their spokes
        plateText(ctx, shortLabel(n.look.label, 20), p.x, p.y + r + 12 * px, px, color)
        if (note) plateText(ctx, note, p.x, p.y + r + 27 * px, px, noteColor)
        continue
      }
      // a leaf: its name points outwards, read left to right on both sides of the circle
      const ang = Math.atan2(p.y - centre.y, p.x - centre.x)
      const flip = Math.cos(ang) < 0
      ctx.save()
      ctx.translate(p.x, p.y)
      ctx.rotate(flip ? ang + Math.PI : ang)
      ctx.font = `${10.5 * px}px ${FONT}`
      ctx.textAlign = flip ? 'right' : 'left'
      ctx.textBaseline = 'middle'
      haloText(ctx, shortLabel(n.look.label, LEAF_CHARS), (r + 5 * px) * (flip ? -1 : 1), 0, px, color)
      ctx.restore()
    }
    if (root?.look && rp) {
      ctx.globalAlpha = hover !== null && !lit.has(root.key) ? 0.3 : 1
      const { x0, x1, y0, at } = rootBox
      const x = rp.x + (at === 'right' ? x0 : at === 'left' ? x1 : 0)
      const align = at === 'right' ? 'left' : at === 'left' ? 'right' : 'center'
      const lines: [string, string, string][] = [[shortLabel(root.look.label, 40), '#e3ecf5', '600 ']]
      if (root.note) lines.push([root.note, byKey.get(kids.get(root.key)?.[0] ?? '')?.group?.color ?? '#8fa3b8', ''])
      lines.forEach(([text, color, weight], i) => {
        ctx.font = `${weight}${11 * px}px ${FONT}`
        const tw = ctx.measureText(text).width, y = rp.y + y0 + (7.5 + 16 * i) * px
        const left = align === 'left' ? x : align === 'right' ? x - tw : x - tw / 2
        ctx.fillStyle = 'rgba(11,16,23,0.82)'
        ctx.fillRect(left - 3 * px, y - 7.5 * px, tw + 6 * px, 15 * px)
        ctx.fillStyle = color
        ctx.textAlign = align
        ctx.textBaseline = 'middle'
        ctx.fillText(text, x, y)
      })
    }
    ctx.globalAlpha = 1
    ctx.restore()
  }, [nodes, edges, byKey, kids, rootKey, selectedKey, showExtra])
  const drawRef = useRef(draw)
  drawRef.current = draw
  useEffect(() => { draw() }, [draw])
  // A canvas does not repaint when a web font arrives: draw again once the Khmer font has loaded.
  useEffect(() => { document.fonts.load('11px "Noto Sans Khmer"', 'ក').then(() => drawRef.current()) }, [])

  // ------------------------------------------------------------- viewport
  /** The largest zoom (up to 1.6) at which every node and every name fits. A name keeps its size on
   *  screen whatever the zoom, so it is measured once and added outside the zoomed positions. */
  const fit = useCallback((pos: Map<string, Pos> = posRef.current) => {
    const { w, h } = sizeRef.current
    const ctx = canvasRef.current?.getContext('2d')
    const { nodes: ns, kids: ks } = latest.current
    if (!ctx || !ns.length || w < 50 || h < 50) return false
    const centre = pos.get(ns[0].key) ?? { x: 0, y: 0 }
    const parts = ns.flatMap((n) => {
      const p = pos.get(n.key)
      if (!p) return []
      ctx.font = `10.5px ${FONT}`
      const leaf = !!n.look && !n.look.is_root && !ks.get(n.key)?.length
      const ang = Math.atan2(p.y - centre.y, p.x - centre.x)
      const out = leaf ? ctx.measureText(shortLabel(n.look!.label, LEAF_CHARS)).width + 8 : 0   // a name pointing outwards
      ctx.font = `600 11px ${FONT}`
      // a name on a plate under the node (the root, or a node with groups of its own), with its note
      const below = n.look && !leaf ? ctx.measureText(shortLabel(n.look.label, n.look.is_root ? 40 : 20)).width / 2 + 4 : 0
      return [{ n, p, cos: Math.cos(ang), sin: Math.sin(ang), out, below }]
    })
    const box = (k: number) => {   // in screen pixels, around the origin, at zoom k
      let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity
      for (const { n, p, cos, sin, out, below } of parts) {
        const x = p.x * k, y = p.y * k, rr = radiusOf(n, 1 / k) * k + 4
        const ex = x + cos * (rr + out), ey = y + sin * (rr + out)
        x0 = Math.min(x0, x - rr, ex, x - below)
        x1 = Math.max(x1, x + rr, ex, x + below)
        y0 = Math.min(y0, y - rr, ey)
        y1 = Math.max(y1, y + rr, ey, below ? y + rr + 40 : y)
      }
      return { x0, x1, y0, y1 }
    }
    let lo = 0.06, hi = 1.6
    const fits = (k: number) => { const b = box(k); return b.x1 - b.x0 <= w - 24 && b.y1 - b.y0 <= h - 24 }
    if (fits(hi)) lo = hi
    else for (let i = 0; i < 24; i += 1) { const mid = (lo + hi) / 2; if (fits(mid)) lo = mid; else hi = mid }
    const b = box(lo)
    viewRef.current = { k: lo, x: w / 2 - (b.x0 + b.x1) / 2, y: h / 2 - (b.y0 + b.y1) / 2 }
    drawRef.current()
    return true
  }, [])

  // ------------------------------------------------------------ simulation
  useEffect(() => {
    const fresh = lastRoot.current !== rootKey
    lastRoot.current = rootKey
    const old = fresh ? new Map<string, SimNode>() : posRef.current
    if (fresh) placedRef.current.clear()
    const next = new Map<string, SimNode>()
    const moved = new Map<string, Pos>()   // how far each home is from the layout's
    for (const n of nodes) {   // parents come first
      const at = layout.get(n.key) ?? { x: 0, y: 0 }
      const up = (n.parent && moved.get(n.parent)) || { x: 0, y: 0 }
      // where the analyst dropped it, else its place in the layout, moved along with its parent
      const home = placedRef.current.get(n.key) ?? { x: at.x + up.x, y: at.y + up.y }
      moved.set(n.key, { x: home.x - at.x, y: home.y - at.y })
      // a node already drawn stays where it is; a new one starts at its parent (for a new graph: where
      // the parent will settle) and floats out
      const start = (n.parent && (fresh ? layout.get(n.parent) : next.get(n.parent))) || home
      const was = old.get(n.key)
      next.set(n.key, { ...n, homeX: home.x, homeY: home.y, x: was?.x ?? start.x + Math.random() * 6 - 3,
                        y: was?.y ?? start.y + Math.random() * 6 - 3, vx: was?.vx, vy: was?.vy, fx: was?.fx, fy: was?.fy })
    }
    posRef.current = next
    const links: SimLink[] = latest.current.edges.flatMap((e) => {
      const a = next.get(e.from), b = next.get(e.to)
      return e.tree && a && b ? [{ source: a, target: b }] : []
    })
    // A gentle pull home and springy links make it float. d3 weakens every force as the layout cools,
    // so it cools slowly (alphaDecay): pull x heat summed over the run is about 5, which brings a node
    // within 1% of its home before it stops (cooling at d3's usual rate stopped nodes 15% short, and
    // groups overlapped). Most of the movement is over in a second or two; it stops after ~5 s.
    const all = [...next.values()]
    const pullHome = (alpha: number) => {   // read every tick, so a home moved by a drag counts at once
      for (const d of all) {
        const k = (d.parent ? 0.08 : 0.3) * alpha
        d.vx = (d.vx ?? 0) + (d.homeX - d.x) * k
        d.vy = (d.vy ?? 0) + (d.homeY - d.y) * k
      }
    }
    const sim = forceSimulation<SimNode>(all)
      .force('home', pullHome)
      .force('link', forceLink<SimNode, SimLink>(links).distance(homeDistance).strength(0.3))
      .force('collide', forceCollide<SimNode>((d) => radiusOf(d, 1) + 4))
      .force('charge', forceManyBody<SimNode>().strength(-10).distanceMax(60))
      .velocityDecay(0.35)
      .alpha(fresh ? 1 : 0.7)
      .alphaDecay(0.016)
      .alphaMin(0.005)
      .on('tick', () => drawRef.current())
      .on('end', () => setRunning(false))
    simRef.current = sim
    setRunning(true)
    if (fresh) {   // a new graph: frame where it will settle, not where it starts
      setExtraChoice(null)
      fitPending.current = !fit(layout)
    }
    return () => { sim.stop() }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [layout])

  useEffect(() => {
    const wrap = wrapRef.current
    const canvas = canvasRef.current
    if (!wrap || !canvas) return
    const resize = () => {
      const rect = wrap.getBoundingClientRect()
      const dpr = window.devicePixelRatio || 1
      sizeRef.current = { w: rect.width, h: rect.height }
      canvas.width = Math.max(1, Math.round(rect.width * dpr))
      canvas.height = Math.max(1, Math.round(rect.height * dpr))
      canvas.style.width = `${rect.width}px`
      canvas.style.height = `${rect.height}px`
      if (fitPending.current) fitPending.current = !fit(latest.current.layout)
      drawRef.current()
    }
    resize()
    const ro = new ResizeObserver(resize)
    ro.observe(wrap)
    return () => ro.disconnect()
  }, [fit])

  // --------------------------------------------------------------- events
  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const toGraph = (clientX: number, clientY: number) => {
      const rect = canvas.getBoundingClientRect()
      const v = viewRef.current
      return { x: (clientX - rect.left - v.x) / v.k, y: (clientY - rect.top - v.y) / v.k }
    }
    const nodeAt = (clientX: number, clientY: number): DrawNode | null => {
      const { x, y } = toGraph(clientX, clientY)
      const slack = 4 / viewRef.current.k
      const ns = latest.current.nodes
      for (let i = ns.length - 1; i >= 0; i -= 1) {
        const p = posRef.current.get(ns[i].key)
        if (p && Math.hypot(p.x - x, p.y - y) <= radiusOf(ns[i], 1 / viewRef.current.k) + slack) return ns[i]
      }
      return null
    }
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault()
      const rect = canvas.getBoundingClientRect()
      const v = viewRef.current
      const k = Math.max(0.08, Math.min(5, v.k * Math.exp(-ev.deltaY * 0.0016)))
      const px = ev.clientX - rect.left, py = ev.clientY - rect.top
      viewRef.current = { k, x: px - ((px - v.x) / v.k) * k, y: py - ((py - v.y) / v.k) * k }
      drawRef.current()
    }
    const onDown = (ev: MouseEvent) => {
      const hit = nodeAt(ev.clientX, ev.clientY)
      dragRef.current = { key: hit?.key ?? null, panning: !hit, lastX: ev.clientX, lastY: ev.clientY, travel: 0 }
      const s = hit && posRef.current.get(hit.key)
      if (s) {   // hold it under the mouse and wake the layout, so what hangs from it follows
        s.fx = s.x
        s.fy = s.y
        simRef.current?.alphaTarget(0.24).restart()
        setRunning(true)
      }
    }
    const onMove = (ev: MouseEvent) => {
      const d = dragRef.current
      if (d.key || d.panning) {
        const dx = ev.clientX - d.lastX, dy = ev.clientY - d.lastY
        d.travel += Math.abs(dx) + Math.abs(dy)
        d.lastX = ev.clientX
        d.lastY = ev.clientY
        const v = viewRef.current
        const s = d.key ? posRef.current.get(d.key) : undefined
        if (s && d.key) {   // the node follows the mouse and takes its home along, and so does what hangs from it
          const p = toGraph(ev.clientX, ev.clientY)
          const mx = p.x - s.homeX, my = p.y - s.homeY
          const keys = [d.key]
          for (let i = 0; i < keys.length; i += 1) keys.push(...latest.current.kids.get(keys[i]) ?? [])
          for (const k of keys) {
            const n = posRef.current.get(k)
            if (n) { n.homeX += mx; n.homeY += my }
            const q = placedRef.current.get(k)
            if (q && k !== d.key) placedRef.current.set(k, { x: q.x + mx, y: q.y + my })
          }
          s.fx = p.x
          s.fy = p.y
          ;(simRef.current?.force('link') as ForceLink<SimNode, SimLink> | undefined)?.distance(homeDistance)
        } else if (d.panning) viewRef.current = { k: v.k, x: v.x + dx, y: v.y + dy }
        drawRef.current()
        return
      }
      if (ev.target !== canvas) return
      const hit = nodeAt(ev.clientX, ev.clientY)
      if ((hit?.key ?? null) !== hoverRef.current) {
        hoverRef.current = hit?.key ?? null
        canvas.style.cursor = hit ? 'pointer' : 'grab'
        setHoverText(!hit ? null : hit.hub
          ? `${hit.hub.group.label}: ${hit.hub.members.length} ${hit.hub.folded ? 'folded away' : 'drawn'}${hit.hub.more ? `, ${hit.hub.more} more not drawn` : ''}`
            + (hit.hub.folded ? ' (double-click to unfold)' : '')
          : `${hit.look?.type_label}: ${hit.look?.label}`)
        drawRef.current()
      }
    }
    const onUp = () => {
      const d = dragRef.current
      const clicked = d.travel < 4
      const s = d.key ? posRef.current.get(d.key) : undefined
      if (s && d.key) {
        simRef.current?.alphaTarget(0)
        s.fx = null
        s.fy = null
        if (!clicked) {   // it stays where it was dropped; warm enough for its group to settle round it
          placedRef.current.set(d.key, { x: s.homeX, y: s.homeY })
          simRef.current?.alpha(0.5)
        }
      }
      if (d.key && clicked) latest.current.onSelect?.(latest.current.byKey.get(d.key) ?? null)
      else if (d.panning && clicked) latest.current.onSelect?.(null)
      dragRef.current = { key: null, panning: false, lastX: 0, lastY: 0, travel: 0 }
    }
    const onDouble = (ev: MouseEvent) => {
      const hit = nodeAt(ev.clientX, ev.clientY)
      if (hit) latest.current.onOpen?.(hit)
    }
    const onLeave = () => {
      if (hoverRef.current === null) return
      hoverRef.current = null
      setHoverText(null)
      drawRef.current()
    }
    canvas.addEventListener('wheel', onWheel, { passive: false })
    canvas.addEventListener('mousedown', onDown)
    window.addEventListener('mousemove', onMove)
    window.addEventListener('mouseup', onUp)
    canvas.addEventListener('dblclick', onDouble)
    canvas.addEventListener('mouseleave', onLeave)
    return () => {
      canvas.removeEventListener('wheel', onWheel)
      canvas.removeEventListener('mousedown', onDown)
      window.removeEventListener('mousemove', onMove)
      window.removeEventListener('mouseup', onUp)
      canvas.removeEventListener('dblclick', onDouble)
      canvas.removeEventListener('mouseleave', onLeave)
    }
  }, [])

  const zoom = (factor: number) => {
    const { w, h } = sizeRef.current
    const v = viewRef.current
    const k = Math.max(0.08, Math.min(5, v.k * factor))
    viewRef.current = { k, x: w / 2 - ((w / 2 - v.x) / v.k) * k, y: h / 2 - ((h / 2 - v.y) / v.k) * k }
    drawRef.current()
  }
  const toggleRun = () => {
    const sim = simRef.current
    if (!sim) return
    if (running) { sim.stop(); setRunning(false) } else { sim.alpha(0.5).restart(); setRunning(true) }
  }
  const reset = () => {   // forget where nodes were dropped: everything floats back to the layout
    placedRef.current.clear()
    for (const [k, s] of posRef.current) {
      const h = layout.get(k)
      if (h) { s.homeX = h.x; s.homeY = h.y }
    }
    ;(simRef.current?.force('link') as ForceLink<SimNode, SimLink> | undefined)?.distance(homeDistance)
    simRef.current?.alpha(0.8).restart()
    setRunning(true)
  }
  const snapshot = () => {
    const canvas = canvasRef.current
    if (!canvas) return
    const a = document.createElement('a')
    a.href = canvas.toDataURL('image/png')
    a.download = 'banteay-graph.png'
    a.click()
  }

  return (
    <Box ref={wrapRef} sx={{ position: 'relative', width: '100%', height, minHeight: 320, overflow: 'hidden' }}>
      <canvas ref={canvasRef} style={{ display: 'block', cursor: 'grab' }} />

      <Stack spacing={0.5} sx={{ position: 'absolute', top: 10, right: 10 }}>
        {([
          ['in', 'Zoom in', <ZoomInIcon fontSize="small" />, () => zoom(1.3), false],
          ['out', 'Zoom out', <ZoomOutIcon fontSize="small" />, () => zoom(1 / 1.3), false],
          ['fit', 'Fit to view', <CenterFocusStrongIcon fontSize="small" />, () => fit(), false],
          ['run', running ? 'Pause the layout' : 'Resume the layout (float again)',
            running ? <PauseIcon fontSize="small" /> : <PlayArrowIcon fontSize="small" />, toggleRun, false],
          ['reset', 'Put every node back in its place', <RestartAltIcon fontSize="small" />, reset, false],
          ['links', extraCount === 0 ? 'No links outside the groups'
            : showExtra ? `Hide the ${extraCount} links outside the groups`
              : `Show the ${extraCount} links outside the groups (hovering a node shows its own)`,
            showExtra ? <LinkIcon fontSize="small" /> : <LinkOffIcon fontSize="small" />,
            () => setExtraChoice(!showExtra), extraCount === 0],
          ['png', 'Save as PNG', <PhotoCameraIcon fontSize="small" />, snapshot, false],
        ] as Array<[string, string, JSX.Element, () => void, boolean]>).map(([id, title, icon, fn, off]) => (
          <Tooltip title={title} key={id} placement="left" describeChild>
            <span><IconButton size="small" onClick={fn} disabled={off} aria-label={title} sx={{
              bgcolor: '#111923cc', border: '1px solid #1e2b3a', '&:hover': { bgcolor: '#18222f' },
            }}>{icon}</IconButton></span>
          </Tooltip>
        ))}
      </Stack>

      <Box sx={{ position: 'absolute', left: 10, bottom: 8, pointerEvents: 'none' }}>
        <Typography variant="caption" sx={{ color: 'text.secondary' }}>
          {hoverText ?? 'drag a node to move it (what hangs from it follows) · drag the background to pan · scroll to zoom · click to inspect · double-click: centre on a node, fold a group'}
        </Typography>
      </Box>
    </Box>
  )
}
