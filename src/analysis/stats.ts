import { serviceName } from '../lib/ip'
import type { DashboardStats, DecodedPacket, Finding, FlowRecord, HostNode } from '../types'
import { TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN } from '../types'

export function buildStats(
  packets: DecodedPacket[],
  flows: FlowRecord[],
  hosts: HostNode[],
  findings: Finding[],
): DashboardStats {
  const protoMap = new Map<string, { packets: number; bytes: number }>()
  const appMap = new Map<string, { packets: number; bytes: number }>()
  const talkerMap = new Map<string, { packets: number; bytes: number }>()
  const portMap = new Map<string, { port: number; proto: string; packets: number; bytes: number }>()
  let bytes = 0
  let dnsQueries = 0
  let tlsHellos = 0
  let httpRequests = 0
  const tcpFlags = { syn: 0, synAck: 0, fin: 0, rst: 0, ack: 0 }

  const start = packets[0]?.ts ?? 0
  const end = packets[packets.length - 1]?.ts ?? start
  const durationMs = Math.max(0, end - start)
  const bucketCount = Math.min(48, Math.max(12, Math.round(durationMs / 1000) || 12))
  const bucketSize = durationMs > 0 ? durationMs / bucketCount : 1
  const timeline = Array.from({ length: bucketCount }, (_, i) => ({
    t: start + i * bucketSize,
    packets: 0,
    bytes: 0,
    findings: 0,
  }))

  for (const pkt of packets) {
    bytes += pkt.origLen
    const l4 = pkt.tcp ? 'TCP' : pkt.udp ? 'UDP' : pkt.icmp ? 'ICMP' : pkt.arp ? 'ARP' : pkt.ip ? 'IP' : 'Other'
    bump(protoMap, l4, pkt.origLen)
    bump(appMap, pkt.appProto, pkt.origLen)
    if (pkt.ip) {
      bumpTalker(talkerMap, pkt.ip.src, pkt.origLen)
      bumpTalker(talkerMap, pkt.ip.dst, pkt.origLen)
    }
    const sport = pkt.tcp?.srcPort ?? pkt.udp?.srcPort
    const dport = pkt.tcp?.dstPort ?? pkt.udp?.dstPort
    if (sport !== undefined && dport !== undefined) {
      const proto = pkt.tcp ? 'TCP' : 'UDP'
      const port = servicePort(sport, dport)
      const key = `${proto}/${port}`
      const cur = portMap.get(key) ?? { port, proto, packets: 0, bytes: 0 }
      cur.packets++
      cur.bytes += pkt.origLen
      portMap.set(key, cur)
    }
    if (pkt.dns && !pkt.dns.qr) dnsQueries++
    if (pkt.tls) tlsHellos++
    if (pkt.http?.kind === 'request') httpRequests++
    if (pkt.tcp) {
      const syn = (pkt.tcp.flags & TCP_SYN) !== 0
      const ack = (pkt.tcp.flags & TCP_ACK) !== 0
      if (syn && !ack) tcpFlags.syn++
      if (syn && ack) tcpFlags.synAck++
      if (pkt.tcp.flags & TCP_FIN) tcpFlags.fin++
      if (pkt.tcp.flags & TCP_RST) tcpFlags.rst++
      if (ack) tcpFlags.ack++
    }
    if (durationMs > 0) {
      const idx = Math.min(bucketCount - 1, Math.floor((pkt.ts - start) / bucketSize))
      timeline[idx]!.packets++
      timeline[idx]!.bytes += pkt.origLen
    } else {
      timeline[0]!.packets++
      timeline[0]!.bytes += pkt.origLen
    }
  }

  for (const f of findings) {
    if (durationMs > 0) {
      const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor((f.firstSeen - start) / bucketSize)))
      timeline[idx]!.findings++
    }
  }

  return {
    packets: packets.length,
    bytes,
    flows: flows.length,
    hosts: hosts.length,
    durationMs,
    start,
    end,
    protocols: toCounts(protoMap),
    appProtocols: toCounts(appMap),
    topTalkers: [...talkerMap.entries()]
      .map(([ip, v]) => ({ ip, ...v }))
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, 10),
    topPorts: [...portMap.values()]
      .map((p) => ({ ...p, service: serviceName(p.port) }))
      .sort((a, b) => b.packets - a.packets)
      .slice(0, 10),
    timeline,
    tcpFlags,
    dnsQueries,
    tlsHellos,
    httpRequests,
  }
}

function servicePort(sport: number, dport: number): number {
  if (dport < 1024) return dport
  if (sport < 1024) return sport
  return Math.min(sport, dport)
}

function bump(map: Map<string, { packets: number; bytes: number }>, name: string, bytes: number): void {
  const cur = map.get(name) ?? { packets: 0, bytes: 0 }
  cur.packets++
  cur.bytes += bytes
  map.set(name, cur)
}

function bumpTalker(map: Map<string, { packets: number; bytes: number }>, ip: string, bytes: number): void {
  const cur = map.get(ip) ?? { packets: 0, bytes: 0 }
  cur.packets++
  cur.bytes += bytes
  map.set(ip, cur)
}

function toCounts(map: Map<string, { packets: number; bytes: number }>) {
  return [...map.entries()]
    .map(([name, v]) => ({ name, ...v }))
    .sort((a, b) => b.packets - a.packets)
}
