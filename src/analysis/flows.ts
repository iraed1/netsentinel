import { hostRole, isPrivateIp } from '../lib/ip'
import type {
  ConversationEdge,
  DecodedPacket,
  FlowRecord,
  HostNode,
  PeriodicityStats,
  TransportProto,
} from '../types'
import { TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN } from '../types'

export function flowKey(pkt: DecodedPacket): { id: string; proto: TransportProto; a: string; b: string; ap: number; bp: number } | null {
  if (pkt.arp) {
    const a = pkt.arp.senderIp
    const b = pkt.arp.targetIp
    const [left, right] = a < b ? [a, b] : [b, a]
    return { id: `ARP|${left}|${right}`, proto: 'ARP', a: left, b: right, ap: 0, bp: 0 }
  }
  if (!pkt.ip) return null
  const proto: TransportProto = pkt.tcp ? 'TCP' : pkt.udp ? 'UDP' : pkt.icmp ? (pkt.ip.version === 6 ? 'ICMPv6' : 'ICMP') : 'OTHER'
  const sp = pkt.tcp?.srcPort ?? pkt.udp?.srcPort ?? 0
  const dp = pkt.tcp?.dstPort ?? pkt.udp?.dstPort ?? 0
  const leftFirst = pkt.ip.src < pkt.ip.dst || (pkt.ip.src === pkt.ip.dst && sp <= dp)
  const a = leftFirst ? pkt.ip.src : pkt.ip.dst
  const b = leftFirst ? pkt.ip.dst : pkt.ip.src
  const ap = leftFirst ? sp : dp
  const bp = leftFirst ? dp : sp
  return { id: `${proto}|${a}:${ap}|${b}:${bp}`, proto, a, b, ap, bp }
}

export function buildFlows(packets: DecodedPacket[]): FlowRecord[] {
  const map = new Map<string, FlowRecord>()
  for (const pkt of packets) {
    const key = flowKey(pkt)
    if (!key) continue
    let flow = map.get(key.id)
    if (!flow) {
      const src = pkt.ip?.src ?? pkt.arp?.senderIp ?? key.a
      const dst = pkt.ip?.dst ?? pkt.arp?.targetIp ?? key.b
      const srcPort = pkt.tcp?.srcPort ?? pkt.udp?.srcPort ?? 0
      const dstPort = pkt.tcp?.dstPort ?? pkt.udp?.dstPort ?? 0
      flow = {
        id: key.id,
        proto: key.proto,
        src,
        dst,
        srcPort,
        dstPort,
        start: pkt.ts,
        end: pkt.ts,
        packets: 0,
        bytes: 0,
        packetsFwd: 0,
        packetsRev: 0,
        bytesFwd: 0,
        bytesRev: 0,
        tcpFlags: 0,
        syn: 0,
        synAck: 0,
        fin: 0,
        rst: 0,
        packetIndexes: [],
        appProto: pkt.appProto,
        dnsNames: [],
        httpHosts: [],
        meanPayloadEntropy: 0,
        anomalyScore: 0,
        internalSrc: isPrivateIp(src),
        internalDst: isPrivateIp(dst),
      }
      map.set(key.id, flow)
    }

    flow.packets++
    flow.bytes += pkt.origLen
    flow.end = pkt.ts
    flow.packetIndexes.push(pkt.index)
    if (pkt.appProto && pkt.appProto !== 'TCP' && pkt.appProto !== 'UDP') flow.appProto = pkt.appProto

    const fwd = (pkt.ip?.src ?? pkt.arp?.senderIp) === flow.src && (pkt.tcp?.srcPort ?? pkt.udp?.srcPort ?? 0) === flow.srcPort
    if (fwd) {
      flow.packetsFwd++
      flow.bytesFwd += pkt.origLen
    } else {
      flow.packetsRev++
      flow.bytesRev += pkt.origLen
    }

    if (pkt.tcp) {
      flow.tcpFlags |= pkt.tcp.flags
      const syn = (pkt.tcp.flags & TCP_SYN) !== 0
      const ack = (pkt.tcp.flags & TCP_ACK) !== 0
      if (syn && !ack) flow.syn++
      if (syn && ack) flow.synAck++
      if (pkt.tcp.flags & TCP_FIN) flow.fin++
      if (pkt.tcp.flags & TCP_RST) flow.rst++
    }
    if (pkt.dns) {
      for (const q of pkt.dns.questions) {
        if (q.name && !flow.dnsNames.includes(q.name)) flow.dnsNames.push(q.name)
      }
    }
    if (pkt.http?.host && !flow.httpHosts.includes(pkt.http.host)) flow.httpHosts.push(pkt.http.host)
    if (pkt.tls?.sni) flow.sni = pkt.tls.sni
    if (pkt.tls?.ja3) {
      flow.ja3 = pkt.tls.ja3
      flow.ja3Hash = pkt.tls.ja3Hash
    }
    flow.meanPayloadEntropy += pkt.payloadEntropy
  }

  const flows = [...map.values()]
  for (const flow of flows) {
    flow.meanPayloadEntropy = flow.packets ? flow.meanPayloadEntropy / flow.packets : 0
    flow.periodicity = estimatePeriodicity(flow, packets)
  }
  return flows.sort((a, b) => b.bytes - a.bytes)
}

function estimatePeriodicity(flow: FlowRecord, packets: DecodedPacket[]): PeriodicityStats | undefined {
  const times: number[] = []
  for (const idx of flow.packetIndexes) {
    const pkt = packets[idx]
    if (!pkt) continue
    const synOnly = pkt.tcp && (pkt.tcp.flags & TCP_SYN) !== 0 && (pkt.tcp.flags & TCP_ACK) === 0
    if (synOnly || (!pkt.tcp && pkt.appProto === 'DNS' && pkt.dns && !pkt.dns.qr)) times.push(pkt.ts)
  }
  if (times.length < 6) {
    const payloadTimes = flow.packetIndexes
      .map((i) => packets[i])
      .filter((p): p is DecodedPacket => !!p && (p.tcp?.payloadLength ?? 0) > 0)
      .map((p) => p.ts)
    if (payloadTimes.length >= 6) times.splice(0, times.length, ...payloadTimes)
  }
  if (times.length < 6) return undefined
  times.sort((a, b) => a - b)
  const intervals: number[] = []
  for (let i = 1; i < times.length; i++) intervals.push(times[i]! - times[i - 1]!)
  const mean = intervals.reduce((s, x) => s + x, 0) / intervals.length
  if (mean < 200) return undefined
  const variance = intervals.reduce((s, x) => s + (x - mean) ** 2, 0) / intervals.length
  const stdev = Math.sqrt(variance)
  const jitter = mean > 0 ? stdev / mean : 1
  const score = Math.max(0, 1 - jitter)
  return { samples: times.length, meanIntervalMs: mean, stdevMs: stdev, jitter, score }
}

export function buildHosts(packets: DecodedPacket[], flows: FlowRecord[]): HostNode[] {
  const map = new Map<string, HostNode>()
  const touch = (ip: string, mac: string | undefined, bytes: number, proto: string) => {
    if (!ip || ip === '—') return
    let host = map.get(ip)
    if (!host) {
      host = {
        id: ip,
        ip,
        macs: [],
        packets: 0,
        bytes: 0,
        role: hostRole(ip),
        protocols: [],
        findings: 0,
      }
      map.set(ip, host)
    }
    host.packets++
    host.bytes += bytes
    if (mac && !host.macs.includes(mac)) host.macs.push(mac)
    if (proto && !host.protocols.includes(proto)) host.protocols.push(proto)
  }

  for (const pkt of packets) {
    if (pkt.ip) {
      touch(pkt.ip.src, pkt.ethernet?.src, pkt.origLen, pkt.appProto)
      touch(pkt.ip.dst, pkt.ethernet?.dst, pkt.origLen, pkt.appProto)
    } else if (pkt.arp) {
      touch(pkt.arp.senderIp, pkt.arp.senderMac, pkt.origLen, 'ARP')
      touch(pkt.arp.targetIp, pkt.arp.targetMac === '00:00:00:00:00:00' ? undefined : pkt.arp.targetMac, pkt.origLen, 'ARP')
    }
  }

  void flows
  return [...map.values()].sort((a, b) => b.bytes - a.bytes)
}

export function buildConversations(flows: FlowRecord[]): ConversationEdge[] {
  const map = new Map<string, ConversationEdge>()
  for (const flow of flows) {
    if (flow.proto === 'ARP') continue
    const [source, target] = flow.src < flow.dst ? [flow.src, flow.dst] : [flow.dst, flow.src]
    const id = `${source}|${target}`
    let edge = map.get(id)
    if (!edge) {
      edge = {
        id,
        source,
        target,
        packets: 0,
        bytes: 0,
        proto: flow.proto,
        appProto: flow.appProto,
        dstPort: flow.dstPort,
      }
      map.set(id, edge)
    }
    edge.packets += flow.packets
    edge.bytes += flow.bytes
    if (flow.bytes > 0) {
      edge.appProto = flow.appProto
      edge.proto = flow.proto
      edge.dstPort = flow.dstPort
    }
  }
  return [...map.values()].sort((a, b) => b.bytes - a.bytes)
}
