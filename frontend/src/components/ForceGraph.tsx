/**
 * Canvas force-directed relationship viewer.
 *
 * Built directly on d3-force rather than a wrapper library so the rendering
 * (node glyphs, edge labels, hop shading, selection halo) can match the
 * VirusTotal-style pivot experience the platform is aiming for.
 *
 * Carried over from v1 (`frontend/src/components/ForceGraph.tsx`); only the node/edge types changed.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation, forceX,
  forceY,
} from 'd3-force'
import type { Simulation } from 'd3-force'
import { Box, IconButton, Stack, Tooltip, Typography } from '@mui/material'
import CenterFocusStrongIcon from '@mui/icons-material/CenterFocusStrong'
import ZoomInIcon from '@mui/icons-material/ZoomIn'
import ZoomOutIcon from '@mui/icons-material/ZoomOut'
import PhotoCameraIcon from '@mui/icons-material/PhotoCamera'
import PlayArrowIcon from '@mui/icons-material/PlayArrow'
import PauseIcon from '@mui/icons-material/Pause'

/** What the canvas draws. The graph page maps the API's nodes onto this (colour, glyph, score). */
export interface GraphNode {
  id: number; kind: string; type_label: string; label: string; is_root: boolean
  score: number; is_synthetic: boolean; color: string; icon: string
  /** VirusTotal-style shapes (see vt.tsx): 'flag' = an IP drawn as its country's flag (`flag` is the
   *  image URL; none = a black rectangle), 'file' = a document with a type badge (`badge`, e.g. EXE). */
  shape?: 'circle' | 'flag' | 'file'
  flag?: string
  badge?: string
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
export interface GraphEdge {
  id: number; source: number; target: number; rel_type: string; is_inferred: boolean
}

interface SimNode extends GraphNode {
  x?: number; y?: number; vx?: number; vy?: number
  fx?: number | null; fy?: number | null
}
interface SimEdge extends Omit<GraphEdge, 'source' | 'target'> {
  source: SimNode | number; target: SimNode | number
}

export interface ForceGraphProps {
  nodes: GraphNode[]
  edges: GraphEdge[]
  selectedId?: number | null
  onSelect?: (node: GraphNode | null) => void
  onExpand?: (node: GraphNode) => void
  height?: number | string
  showEdgeLabels?: boolean
}

const ICON_GLYPH: Record<string, string> = {
  actor: '☠', campaign: '⚑', incident: '☡', malware: '☣', tool: '⚒', technique: '⌘',
  vuln: '⚠', identity: '⌂', sector: '⌂', location: '⊕', infra: '▤',
  ip: '◉', domain: '⌾', url: '⇢', file: '⛁', email: '✉', asn: '⧉',
  registry: '⌸', wallet: '฿', generic: '•',
}

const radiusFor = (n: GraphNode) =>
  (n.is_root ? 20 : n.kind === 'entity' ? 12 : 9) + Math.min(n.score, 100) / 14

const MAX_LABEL = 22
const shortLabel = (label: string) =>
  label.length > MAX_LABEL ? `${label.slice(0, MAX_LABEL - 1)}\u2026` : label

/** Collision radius reserves horizontal room for the rendered label so that
 *  dense clusters do not turn into overlapping text. */
const collisionFor = (n: GraphNode) => {
  const labelWidth = shortLabel(n.label).length * 3.1
  return Math.max(radiusFor(n) + 14, labelWidth)
}

export default function ForceGraph({
  nodes, edges, selectedId, onSelect, onExpand, height = '100%',
  showEdgeLabels = true,
}: ForceGraphProps) {
  const wrapRef = useRef<HTMLDivElement | null>(null)
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const simRef = useRef<Simulation<SimNode, undefined> | null>(null)
  const nodesRef = useRef<SimNode[]>([])
  const edgesRef = useRef<SimEdge[]>([])
  const viewRef = useRef({ k: 1, x: 0, y: 0 })
  const dragRef = useRef<{ node: SimNode | null; panning: boolean
                           lastX: number; lastY: number; moved: boolean }>(
    { node: null, panning: false, lastX: 0, lastY: 0, moved: false })
  const hoverRef = useRef<SimNode | null>(null)
  const sizeRef = useRef({ w: 800, h: 600 })
  const [running, setRunning] = useState(true)
  const [hoverLabel, setHoverLabel] = useState<string | null>(null)

  const dataKey = useMemo(
    () => `${nodes.map((n) => n.id).join(',')}|${edges.map((e) => e.id).join(',')}`,
    [nodes, edges],
  )

  // ---------------------------------------------------------------- draw
  const draw = useCallback(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    const { w, h } = sizeRef.current
    const dpr = window.devicePixelRatio || 1
    const view = viewRef.current

    ctx.save()
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.fillStyle = '#0b1017'
    ctx.fillRect(0, 0, w, h)

    // Faint grid gives the canvas a sense of scale while panning.
    ctx.strokeStyle = '#121b26'
    ctx.lineWidth = 1
    const step = 40 * view.k
    if (step > 12) {
      const ox = view.x % step
      const oy = view.y % step
      ctx.beginPath()
      for (let gx = ox; gx < w; gx += step) { ctx.moveTo(gx, 0); ctx.lineTo(gx, h) }
      for (let gy = oy; gy < h; gy += step) { ctx.moveTo(0, gy); ctx.lineTo(w, gy) }
      ctx.stroke()
    }

    ctx.translate(view.x, view.y)
    ctx.scale(view.k, view.k)

    const hovered = hoverRef.current
    const neighbourIds = new Set<number>()
    if (hovered) {
      for (const e of edgesRef.current) {
        const s = e.source as SimNode
        const t = e.target as SimNode
        if (s.id === hovered.id) neighbourIds.add(t.id)
        if (t.id === hovered.id) neighbourIds.add(s.id)
      }
    }

    // ---- edges
    for (const e of edgesRef.current) {
      const s = e.source as SimNode
      const t = e.target as SimNode
      if (s.x == null || t.x == null || s.y == null || t.y == null) continue
      const active = hovered && (s.id === hovered.id || t.id === hovered.id)
      const dim = hovered && !active
      ctx.strokeStyle = active ? '#7fdbff' : dim ? '#1a2431' : '#2c3d51'
      ctx.lineWidth = (active ? 1.8 : 1.1) / view.k
      if (e.is_inferred) ctx.setLineDash([5 / view.k, 4 / view.k])
      else ctx.setLineDash([])

      const tr = radiusFor(t)
      const dx = t.x - s.x
      const dy = t.y - s.y
      const dist = Math.hypot(dx, dy) || 1
      const ex = t.x - (dx / dist) * (tr + 3)
      const ey = t.y - (dy / dist) * (tr + 3)

      ctx.beginPath()
      ctx.moveTo(s.x, s.y)
      ctx.lineTo(ex, ey)
      ctx.stroke()
      ctx.setLineDash([])

      // arrowhead
      const ang = Math.atan2(dy, dx)
      const head = 7 / view.k
      ctx.fillStyle = active ? '#7fdbff' : dim ? '#1a2431' : '#3c526b'
      ctx.beginPath()
      ctx.moveTo(ex, ey)
      ctx.lineTo(ex - head * Math.cos(ang - 0.38), ey - head * Math.sin(ang - 0.38))
      ctx.lineTo(ex - head * Math.cos(ang + 0.38), ey - head * Math.sin(ang + 0.38))
      ctx.closePath()
      ctx.fill()

      if (showEdgeLabels && e.rel_type !== 'derived-from'
          && (view.k > 1.35 || active)) {
        const mx = (s.x + ex) / 2
        const my = (s.y + ey) / 2
        ctx.save()
        ctx.font = `${10 / view.k}px ui-monospace, Menlo, monospace`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'
        const text = e.rel_type
        const pad = 3 / view.k
        const tw = ctx.measureText(text).width
        ctx.fillStyle = 'rgba(11,16,23,0.86)'
        ctx.fillRect(mx - tw / 2 - pad, my - 6 / view.k, tw + pad * 2, 12 / view.k)
        ctx.fillStyle = active ? '#9fe6ff' : '#6d8299'
        ctx.fillText(text, mx, my)
        ctx.restore()
      }
    }

    // ---- nodes
    for (const n of nodesRef.current) {
      if (n.x == null || n.y == null) continue
      const r = radiusFor(n)
      const isSelected = selectedId === n.id
      const dim = hovered && hovered.id !== n.id && !neighbourIds.has(n.id)
      ctx.globalAlpha = dim ? 0.25 : 1

      if (isSelected || n.is_root) {
        ctx.beginPath()
        ctx.arc(n.x, n.y, r + 7 / view.k, 0, Math.PI * 2)
        ctx.fillStyle = `${n.color}22`
        ctx.fill()
        ctx.strokeStyle = isSelected ? '#00e5ff' : `${n.color}88`
        ctx.lineWidth = 2 / view.k
        ctx.stroke()
      }

      ctx.lineWidth = (n.is_root ? 2.4 : 1.6) / view.k
      ctx.strokeStyle = n.color
      if (n.is_synthetic) ctx.setLineDash([4 / view.k, 3 / view.k])
      if (n.shape === 'flag') {
        // 4:3 like the flag files; the border carries the verdict colour
        const w = r * 1.9, h = w * 0.75
        const img = n.flag ? imageFor(n.flag, () => drawRef.current()) : null
        if (img) ctx.drawImage(img, n.x - w / 2, n.y - h / 2, w, h)
        else { ctx.fillStyle = '#000'; ctx.fillRect(n.x - w / 2, n.y - h / 2, w, h) }
        ctx.strokeRect(n.x - w / 2, n.y - h / 2, w, h)
      } else if (n.shape === 'file') {
        // a page with a folded corner and the file type written on it
        const w = r * 1.5, h = r * 1.9, fold = w * 0.3, x = n.x - w / 2, y = n.y - h / 2
        ctx.beginPath()
        ctx.moveTo(x, y); ctx.lineTo(x + w - fold, y); ctx.lineTo(x + w, y + fold)
        ctx.lineTo(x + w, y + h); ctx.lineTo(x, y + h); ctx.closePath()
        ctx.fillStyle = '#111923'
        ctx.fill()
        ctx.fillStyle = `${n.color}2e`
        ctx.fill()
        ctx.stroke()
        ctx.beginPath()
        ctx.moveTo(x + w - fold, y); ctx.lineTo(x + w - fold, y + fold); ctx.lineTo(x + w, y + fold)
        ctx.stroke()
        const badge = n.badge ?? 'FILE'
        ctx.fillStyle = n.color
        ctx.font = `700 ${Math.max(6, (w * 1.35) / Math.max(3, badge.length))}px Inter, system-ui, sans-serif`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'
        ctx.fillText(badge, n.x, n.y + h * 0.1)
      } else {
        ctx.beginPath()
        ctx.arc(n.x, n.y, r, 0, Math.PI * 2)
        ctx.fillStyle = `${n.color}2e`
        ctx.fill()
        ctx.stroke()
        ctx.fillStyle = n.color
        ctx.font = `${Math.max(9, r * 0.95)}px system-ui, "Segoe UI Symbol", sans-serif`
        ctx.textAlign = 'center'
        ctx.textBaseline = 'middle'
        ctx.fillText(ICON_GLYPH[n.icon] ?? ICON_GLYPH.generic, n.x, n.y + 0.5)
      }
      ctx.setLineDash([])

      if (view.k > 0.55 || n.is_root || isSelected) {
        const label = shortLabel(n.label)
        const fontSize = 11 / view.k
        ctx.font = `${fontSize}px Inter, system-ui, "Noto Sans Khmer", sans-serif`
        const tw = ctx.measureText(label).width
        const ly = n.y + r + fontSize
        // A backing plate keeps labels legible where clusters are tight.
        ctx.fillStyle = 'rgba(11,16,23,0.78)'
        ctx.fillRect(n.x - tw / 2 - 2 / view.k, ly - fontSize * 0.62,
                     tw + 4 / view.k, fontSize * 1.25)
        ctx.fillStyle = dim ? '#4a5b6d' : isSelected ? '#e3ecf5' : '#a9bccf'
        ctx.fillText(label, n.x, ly)
      }
      ctx.globalAlpha = 1
    }
    ctx.restore()
  }, [selectedId, showEdgeLabels])
  const drawRef = useRef(draw)
  drawRef.current = draw

  // ------------------------------------------------------------ simulation
  useEffect(() => {
    const previous = new Map(nodesRef.current.map((n) => [n.id, n]))
    const simNodes: SimNode[] = nodes.map((n) => {
      const old = previous.get(n.id)
      return old ? Object.assign(old, n) : { ...n }
    })
    const byId = new Map(simNodes.map((n) => [n.id, n]))
    const simEdges: SimEdge[] = edges
      .filter((e) => byId.has(e.source) && byId.has(e.target))
      .map((e) => ({ ...e, source: byId.get(e.source)!, target: byId.get(e.target)! }))

    nodesRef.current = simNodes
    edgesRef.current = simEdges

    simRef.current?.stop()
    const sim = forceSimulation<SimNode>(simNodes)
      .force('link', forceLink<SimNode, SimEdge>(simEdges)
        .id((d) => d.id)
        .distance((l) => (((l as SimEdge).rel_type === 'derived-from') ? 70 : 130))
        .strength(0.32))
      .force('charge', forceManyBody<SimNode>()
        .strength((d) => (d.is_root ? -900 : d.kind === 'entity' ? -420 : -260))
        .distanceMax(700))
      .force('collide', forceCollide<SimNode>(collisionFor).iterations(3))
      .force('center', forceCenter(0, 0).strength(0.06))
      .force('x', forceX(0).strength(0.035))
      .force('y', forceY(0).strength(0.035))
      .alpha(1)
      .alphaDecay(0.028)
      .on('tick', draw)

    simRef.current = sim
    setRunning(true)
    // Give the layout a head start so the first paint is not a hairball.
    for (let i = 0; i < 60; i += 1) sim.tick()
    fit()
    draw()
    return () => { sim.stop() }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dataKey])

  useEffect(() => { draw() }, [draw, selectedId])
  // A canvas does not repaint when a web font arrives: draw again once the Khmer font has loaded.
  useEffect(() => { document.fonts.load('11px "Noto Sans Khmer"', 'ក').then(() => drawRef.current()) }, [])

  // ------------------------------------------------------------- viewport
  const fit = useCallback(() => {
    const ns = nodesRef.current.filter((n) => n.x != null && n.y != null)
    const { w, h } = sizeRef.current
    if (!ns.length || !w || !h) return
    const xs = ns.map((n) => n.x as number)
    const ys = ns.map((n) => n.y as number)
    const minX = Math.min(...xs) - 60
    const maxX = Math.max(...xs) + 60
    const minY = Math.min(...ys) - 60
    const maxY = Math.max(...ys) + 60
    const k = Math.max(0.15, Math.min(2.2, Math.min(w / (maxX - minX || 1),
                                                    h / (maxY - minY || 1))))
    viewRef.current = {
      k,
      x: w / 2 - ((minX + maxX) / 2) * k,
      y: h / 2 - ((minY + maxY) / 2) * k,
    }
    draw()
  }, [draw])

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
      draw()
    }
    resize()
    const ro = new ResizeObserver(resize)
    ro.observe(wrap)
    return () => ro.disconnect()
  }, [draw])

  // --------------------------------------------------------------- events
  const toGraph = (clientX: number, clientY: number) => {
    const rect = canvasRef.current!.getBoundingClientRect()
    const v = viewRef.current
    return {
      x: (clientX - rect.left - v.x) / v.k,
      y: (clientY - rect.top - v.y) / v.k,
    }
  }

  const nodeAt = (gx: number, gy: number): SimNode | null => {
    for (let i = nodesRef.current.length - 1; i >= 0; i -= 1) {
      const n = nodesRef.current[i]
      if (n.x == null || n.y == null) continue
      if (Math.hypot(n.x - gx, n.y - gy) <= radiusFor(n) + 4) return n
    }
    return null
  }

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return

    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault()
      const rect = canvas.getBoundingClientRect()
      const v = viewRef.current
      const factor = Math.exp(-ev.deltaY * 0.0016)
      const k = Math.max(0.1, Math.min(5, v.k * factor))
      const px = ev.clientX - rect.left
      const py = ev.clientY - rect.top
      viewRef.current = {
        k, x: px - ((px - v.x) / v.k) * k, y: py - ((py - v.y) / v.k) * k,
      }
      draw()
    }

    const onDown = (ev: MouseEvent) => {
      const { x, y } = toGraph(ev.clientX, ev.clientY)
      const hit = nodeAt(x, y)
      dragRef.current = {
        node: hit, panning: !hit, lastX: ev.clientX, lastY: ev.clientY,
        moved: false,
      }
      if (hit) {
        simRef.current?.alphaTarget(0.24).restart()
        setRunning(true)
        hit.fx = hit.x
        hit.fy = hit.y
      }
    }

    const onMove = (ev: MouseEvent) => {
      const d = dragRef.current
      if (d.node) {
        d.moved = true
        const { x, y } = toGraph(ev.clientX, ev.clientY)
        d.node.fx = x
        d.node.fy = y
        draw()
        return
      }
      if (d.panning) {
        d.moved = true
        const v = viewRef.current
        viewRef.current = {
          k: v.k, x: v.x + (ev.clientX - d.lastX), y: v.y + (ev.clientY - d.lastY),
        }
        d.lastX = ev.clientX
        d.lastY = ev.clientY
        draw()
        return
      }
      const { x, y } = toGraph(ev.clientX, ev.clientY)
      const hit = nodeAt(x, y)
      if (hit !== hoverRef.current) {
        hoverRef.current = hit
        canvas.style.cursor = hit ? 'pointer' : 'grab'
        setHoverLabel(hit ? `${hit.type_label}: ${hit.label}` : null)
        draw()
      }
    }

    const onUp = (ev: MouseEvent) => {
      const d = dragRef.current
      if (d.node) {
        simRef.current?.alphaTarget(0)
        if (!ev.shiftKey) { d.node.fx = null; d.node.fy = null }
        if (!d.moved) onSelect?.(d.node)
      } else if (d.panning && !d.moved) {
        onSelect?.(null)
      }
      dragRef.current = { node: null, panning: false, lastX: 0, lastY: 0, moved: false }
      canvas.style.cursor = 'grab'
    }

    const onDouble = (ev: MouseEvent) => {
      const { x, y } = toGraph(ev.clientX, ev.clientY)
      const hit = nodeAt(x, y)
      if (hit) onExpand?.(hit)
    }

    canvas.addEventListener('wheel', onWheel, { passive: false })
    canvas.addEventListener('mousedown', onDown)
    window.addEventListener('mousemove', onMove)
    window.addEventListener('mouseup', onUp)
    canvas.addEventListener('dblclick', onDouble)
    return () => {
      canvas.removeEventListener('wheel', onWheel)
      canvas.removeEventListener('mousedown', onDown)
      window.removeEventListener('mousemove', onMove)
      window.removeEventListener('mouseup', onUp)
      canvas.removeEventListener('dblclick', onDouble)
    }
  }, [draw, onSelect, onExpand])

  const zoom = (factor: number) => {
    const { w, h } = sizeRef.current
    const v = viewRef.current
    const k = Math.max(0.1, Math.min(5, v.k * factor))
    viewRef.current = {
      k, x: w / 2 - ((w / 2 - v.x) / v.k) * k, y: h / 2 - ((h / 2 - v.y) / v.k) * k,
    }
    draw()
  }

  const toggleRun = () => {
    const sim = simRef.current
    if (!sim) return
    if (running) { sim.stop(); setRunning(false) }
    else { sim.alpha(0.4).restart(); setRunning(true) }
  }

  const snapshot = () => {
    const canvas = canvasRef.current
    if (!canvas) return
    const url = canvas.toDataURL('image/png')
    const a = document.createElement('a')
    a.href = url
    a.download = 'banteay-graph.png'
    a.click()
  }

  return (
    <Box ref={wrapRef} sx={{ position: 'relative', width: '100%', height,
      minHeight: 320, overflow: 'hidden' }}>
      <canvas ref={canvasRef} style={{ display: 'block', cursor: 'grab' }} />

      <Stack spacing={0.5} sx={{ position: 'absolute', top: 10, right: 10 }}>
        {([
          ['Zoom in', <ZoomInIcon fontSize="small" key="i" />, () => zoom(1.3)],
          ['Zoom out', <ZoomOutIcon fontSize="small" key="o" />, () => zoom(1 / 1.3)],
          ['Fit to view', <CenterFocusStrongIcon fontSize="small" key="f" />, fit],
          [running ? 'Pause layout' : 'Resume layout',
            running ? <PauseIcon fontSize="small" key="p" />
                    : <PlayArrowIcon fontSize="small" key="r" />, toggleRun],
          ['Save as PNG', <PhotoCameraIcon fontSize="small" key="c" />, snapshot],
        ] as Array<[string, JSX.Element, () => void]>).map(([title, icon, fn]) => (
          <Tooltip title={title} key={title} placement="left">
            <IconButton size="small" onClick={fn} sx={{
              bgcolor: '#111923cc', border: '1px solid #1e2b3a',
              '&:hover': { bgcolor: '#18222f' },
            }}>{icon}</IconButton>
          </Tooltip>
        ))}
      </Stack>

      <Box sx={{ position: 'absolute', left: 10, bottom: 8, pointerEvents: 'none' }}>
        <Typography variant="caption" sx={{ color: 'text.secondary' }}>
          {hoverLabel ?? 'drag to pan · scroll to zoom · click to inspect · double-click to expand · shift-drag to pin'}
        </Typography>
      </Box>
    </Box>
  )
}
