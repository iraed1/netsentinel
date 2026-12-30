import { useEffect, useMemo, useRef, useState } from 'react'
import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation, type SimulationLinkDatum, type SimulationNodeDatum } from 'd3-force'
import { formatBytes } from '../lib/format'
import { t, type Lang } from '../i18n'
import type { AnalysisResult, HostNode } from '../types'

interface GNode extends SimulationNodeDatum {
  id: string
  host: HostNode
}
interface GLink extends SimulationLinkDatum<GNode> {
  bytes: number
}

export function GraphView({ result, lang }: { result: AnalysisResult; lang: Lang }) {
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const wrapRef = useRef<HTMLDivElement>(null)
  const [selected, setSelected] = useState<HostNode | null>(null)
  const [query, setQuery] = useState('')
  const nodes = useMemo(() => {
    const q = query.trim().toLowerCase()
    return result.hosts.filter((h) => !q || h.ip.includes(q) || h.role.includes(q))
  }, [result.hosts, query])
  const nodeIds = useMemo(() => new Set(nodes.map((n) => n.id)), [nodes])
  const links = useMemo(
    () => result.conversations.filter((c) => nodeIds.has(c.source) && nodeIds.has(c.target)),
    [result.conversations, nodeIds],
  )

  useEffect(() => {
    const canvas = canvasRef.current
    const wrap = wrapRef.current
    if (!canvas || !wrap) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const simNodes: GNode[] = nodes.map((h) => ({ id: h.id, host: h }))
    const simLinks: GLink[] = links.map((l) => ({ source: l.source, target: l.target, bytes: l.bytes }))
    let width = wrap.clientWidth
    let height = wrap.clientHeight
    let scale = 1
    let tx = 0
    let ty = 0
    let dragging: GNode | null = null
    let panning = false
    let lastX = 0
    let lastY = 0

    const resize = () => {
      width = wrap.clientWidth
      height = wrap.clientHeight
      const dpr = window.devicePixelRatio || 1
      canvas.width = width * dpr
      canvas.height = height * dpr
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
    resize()

    const sim = forceSimulation(simNodes)
      .force('charge', forceManyBody<GNode>().strength(-180))
      .force(
        'link',
        forceLink<GNode, GLink>(simLinks)
          .id((d) => d.id)
          .distance(90)
          .strength(0.35),
      )
      .force('center', forceCenter(width / 2, height / 2))
      .force('collide', forceCollide<GNode>().radius((d) => 10 + Math.sqrt(d.host.bytes) / 80))

    const color = (role: HostNode['role'], findings: number) => {
      if (findings > 0) return '#f87171'
      if (role === 'gateway') return '#fbbf24'
      if (role === 'external') return '#38bdf8'
      if (role === 'multicast') return '#94a3b8'
      return '#2dd4bf'
    }

    const labeled = new Set(
      [...simNodes]
        .sort((a, b) => b.host.findings - a.host.findings || b.host.bytes - a.host.bytes)
        .slice(0, 10)
        .map((n) => n.id),
    )

    const draw = () => {
      ctx.clearRect(0, 0, width, height)
      ctx.save()
      ctx.translate(tx, ty)
      ctx.scale(scale, scale)
      for (const link of simLinks) {
        const s = link.source as GNode
        const t = link.target as GNode
        if (s.x == null || t.x == null || s.y == null || t.y == null) continue
        ctx.beginPath()
        ctx.moveTo(s.x, s.y)
        ctx.lineTo(t.x, t.y)
        ctx.strokeStyle = 'rgba(56, 189, 248, 0.28)'
        ctx.lineWidth = Math.max(0.6, Math.min(4, Math.log10(link.bytes + 10)))
        ctx.stroke()
      }
      for (const node of simNodes) {
        if (node.x == null || node.y == null) continue
        const r = 7 + Math.min(14, Math.sqrt(node.host.bytes) / 90)
        ctx.beginPath()
        ctx.arc(node.x, node.y, r, 0, Math.PI * 2)
        ctx.fillStyle = color(node.host.role, node.host.findings)
        ctx.fill()
        if (selected?.id === node.id) {
          ctx.strokeStyle = '#fff'
          ctx.lineWidth = 2
          ctx.stroke()
        }
        if (labeled.has(node.id) || selected?.id === node.id) {
          ctx.fillStyle = '#dbe7f7'
          ctx.font = '11px IBM Plex Sans, sans-serif'
          ctx.fillText(node.id, node.x + r + 4, node.y + 3)
        }
      }
      ctx.restore()
    }

    sim.on('tick', draw)

    const toWorld = (ev: PointerEvent) => {
      const rect = canvas.getBoundingClientRect()
      const x = (ev.clientX - rect.left - tx) / scale
      const y = (ev.clientY - rect.top - ty) / scale
      return { x, y }
    }
    const hit = (x: number, y: number) =>
      simNodes.find((n) => n.x != null && n.y != null && (n.x - x) ** 2 + (n.y - y) ** 2 < 16 ** 2)

    const onDown = (ev: PointerEvent) => {
      const { x, y } = toWorld(ev)
      const node = hit(x, y)
      lastX = ev.clientX
      lastY = ev.clientY
      if (node) {
        dragging = node
        node.fx = node.x
        node.fy = node.y
        setSelected(node.host)
      } else {
        panning = true
      }
      canvas.setPointerCapture(ev.pointerId)
    }
    const onMove = (ev: PointerEvent) => {
      if (dragging) {
        const { x, y } = toWorld(ev)
        dragging.fx = x
        dragging.fy = y
        sim.alpha(0.3).restart()
      } else if (panning) {
        tx += ev.clientX - lastX
        ty += ev.clientY - lastY
        lastX = ev.clientX
        lastY = ev.clientY
        draw()
      }
    }
    const onUp = () => {
      if (dragging) {
        dragging.fx = null
        dragging.fy = null
      }
      dragging = null
      panning = false
    }
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault()
      const factor = ev.deltaY < 0 ? 1.08 : 0.92
      scale = Math.min(3.5, Math.max(0.35, scale * factor))
      draw()
    }

    canvas.addEventListener('pointerdown', onDown)
    canvas.addEventListener('pointermove', onMove)
    canvas.addEventListener('pointerup', onUp)
    canvas.addEventListener('wheel', onWheel, { passive: false })
    window.addEventListener('resize', resize)

    return () => {
      sim.stop()
      canvas.removeEventListener('pointerdown', onDown)
      canvas.removeEventListener('pointermove', onMove)
      canvas.removeEventListener('pointerup', onUp)
      canvas.removeEventListener('wheel', onWheel)
      window.removeEventListener('resize', resize)
    }
  }, [nodes, links, selected])

  return (
    <div>
      <div className="page-head">
        <div>
          <h2>{t(lang, 'graph')}</h2>
          <p>{t(lang, 'zoomHint')}</p>
        </div>
        <input className="input" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t(lang, 'filter')} />
      </div>
      <div className="graph-wrap" ref={wrapRef}>
        {nodes.length ? <canvas ref={canvasRef} /> : <p className="muted" style={{ padding: 20 }}>{t(lang, 'emptyGraph')}</p>}
        <div className="graph-legend">
          <span style={{ color: '#2dd4bf' }}>● {t(lang, 'internal')}</span>
          {'  '}
          <span style={{ color: '#38bdf8' }}>● {t(lang, 'external')}</span>
          {'  '}
          <span style={{ color: '#fbbf24' }}>● {t(lang, 'gateway')}</span>
          {'  '}
          <span style={{ color: '#f87171' }}>● {t(lang, 'findings')}</span>
        </div>
        <div className="graph-side">
          {selected ? (
            <>
              <strong className="mono">{selected.ip}</strong>
              <p className="muted">
                {selected.role} · {selected.packets} pkt · {formatBytes(selected.bytes)}
              </p>
              <p className="muted">MAC {selected.macs.join(', ') || '—'}</p>
              <p className="muted">{selected.protocols.join(', ')}</p>
              <p className="muted">
                {t(lang, 'findings')}: {selected.findings}
              </p>
            </>
          ) : (
            <p className="muted">{t(lang, 'clickHost')}</p>
          )}
        </div>
      </div>
    </div>
  )
}
