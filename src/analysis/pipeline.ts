import { buildConversations, buildFlows, buildHosts } from './flows'
import { buildStats } from './stats'
import { runDetectors } from '../detect/engine'
import { decodeFrame, summarizePacket } from '../parse/decode'
import { parseCapture } from '../parse/pcap'
import type { AnalysisResult, AnalyzeProgress, DecodedPacket, TimelineEvent } from '../types'

const MAX_PACKETS = 150_000

export function analyzeCapture(
  buffer: ArrayBuffer,
  fileName: string,
  onProgress?: (p: AnalyzeProgress) => void,
): AnalysisResult {
  const t0 = now()
  onProgress?.({ phase: 'parse', pct: 4, packets: 0, message: 'Reading capture headers' })
  const capture = parseCapture(buffer)
  const truncated = capture.frames.length > MAX_PACKETS
  const frames = truncated ? capture.frames.slice(0, MAX_PACKETS) : capture.frames
  const warnings = [...capture.warnings]
  if (truncated) warnings.push(`Analysis limited to the first ${MAX_PACKETS.toLocaleString()} packets`)

  onProgress?.({ phase: 'decode', pct: 12, packets: 0, message: 'Decoding packets' })
  const decoded: DecodedPacket[] = []
  for (let i = 0; i < frames.length; i++) {
    decoded.push(decodeFrame(frames[i]!, i, capture.linkType))
    if (i % 2000 === 0) {
      onProgress?.({
        phase: 'decode',
        pct: 12 + Math.round((i / Math.max(frames.length, 1)) * 48),
        packets: i,
        message: `Decoded ${i.toLocaleString()} packets`,
      })
    }
  }

  onProgress?.({ phase: 'flows', pct: 64, packets: decoded.length, message: 'Building flows and hosts' })
  const flows = buildFlows(decoded)
  const hosts = buildHosts(decoded, flows)
  const conversations = buildConversations(flows)

  onProgress?.({ phase: 'detect', pct: 78, packets: decoded.length, message: 'Running detection engine' })
  const findings = runDetectors(decoded, flows, hosts)
  const stats = buildStats(decoded, flows, hosts, findings)
  const timeline = buildTimeline(decoded, findings)

  onProgress?.({ phase: 'finalize', pct: 96, packets: decoded.length, message: 'Assembling report' })
  const start = decoded[0]?.ts ?? 0
  const end = decoded[decoded.length - 1]?.ts ?? start

  return {
    meta: {
      fileName,
      fileSize: buffer.byteLength,
      format: capture.format,
      linkType: capture.linkType,
      snapLen: capture.snapLen,
      packetCount: capture.frames.length,
      decodedCount: decoded.length,
      truncated,
      start,
      end,
      durationMs: Math.max(0, end - start),
      parseMs: now() - t0,
      warnings,
    },
    packets: decoded.map(summarizePacket),
    rawPackets: decoded.map((p) => p.raw),
    decoded,
    stats,
    flows,
    hosts,
    conversations,
    findings,
    timeline,
  }
}

function buildTimeline(packets: DecodedPacket[], findings: AnalysisResult['findings']): TimelineEvent[] {
  const events: TimelineEvent[] = []
  if (packets[0]) {
    events.push({
      id: 'start',
      ts: packets[0].ts,
      kind: 'milestone',
      title: 'Capture start',
      titleAr: 'بداية الالتقاط',
      detail: `${packets.length} packets decoded`,
    })
  }
  for (const f of findings) {
    events.push({
      id: f.id,
      ts: f.firstSeen,
      kind: 'finding',
      severity: f.severity,
      title: f.title,
      titleAr: f.titleAr,
      detail: f.summary,
      findingId: f.id,
    })
  }
  if (packets.length) {
    events.push({
      id: 'end',
      ts: packets[packets.length - 1]!.ts,
      kind: 'milestone',
      title: 'Capture end',
      titleAr: 'نهاية الالتقاط',
      detail: 'Last observed packet',
    })
  }
  return events.sort((a, b) => a.ts - b.ts)
}

function now(): number {
  return typeof performance !== 'undefined' ? performance.now() : Date.now()
}
