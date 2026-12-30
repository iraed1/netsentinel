import { ipv4, ipv6, mac, readAscii, shannonEntropy, tcpFlagsLabel } from '../lib/bytes'
import { wellKnownApp } from '../lib/ip'
import type { DecodedPacket, PacketSummary } from '../types'
import { parseDns } from './dns'
import { parseFtp, parseHttp } from './http'
import type { RawFrame } from './pcap'
import { parseTlsClientHello } from './tls'

const LINKTYPE_ETHERNET = 1
const LINKTYPE_RAW = 101
const LINKTYPE_LINUX_SLL = 113
const LINKTYPE_IPV4 = 228
const LINKTYPE_IPV6 = 229

export function decodeFrame(frame: RawFrame, index: number, linkType: number): DecodedPacket {
  const raw = frame.data
  const pkt: DecodedPacket = {
    index,
    ts: frame.ts,
    capLen: frame.capLen,
    origLen: frame.origLen,
    raw,
    appProto: 'Other',
    payloadEntropy: 0,
    payloadPreview: '',
  }

  let offset = 0
  let etherType = 0

  if (linkType === LINKTYPE_ETHERNET) {
    if (raw.length < 14) return pkt
    pkt.ethernet = {
      dst: mac(raw, 0),
      src: mac(raw, 6),
      etherType: (raw[12]! << 8) | raw[13]!,
    }
    etherType = pkt.ethernet.etherType
    offset = 14
    if (etherType === 0x8100 && raw.length >= 18) {
      pkt.ethernet.vlan = ((raw[14]! << 8) | raw[15]!) & 0x0fff
      etherType = (raw[16]! << 8) | raw[17]!
      pkt.ethernet.etherType = etherType
      offset = 18
    }
  } else if (linkType === LINKTYPE_LINUX_SLL) {
    if (raw.length < 16) return pkt
    etherType = (raw[14]! << 8) | raw[15]!
    offset = 16
  } else if (linkType === LINKTYPE_RAW || linkType === LINKTYPE_IPV4 || linkType === LINKTYPE_IPV6) {
    const v = raw[0]! >> 4
    etherType = v === 6 ? 0x86dd : 0x0800
    offset = 0
  } else {
    pkt.appProto = `LINK-${linkType}`
    return pkt
  }

  if (etherType === 0x0806) {
    decodeArp(pkt, raw, offset)
    pkt.appProto = 'ARP'
    return pkt
  }
  if (etherType === 0x0800) decodeIpv4(pkt, raw, offset)
  else if (etherType === 0x86dd) decodeIpv6(pkt, raw, offset)
  else {
    pkt.appProto = `ETH-0x${etherType.toString(16)}`
    return pkt
  }

  if (!pkt.ip) return pkt
  const l4 = pkt.ip.headerLength
  const ipOff = offset
  const l4off = ipOff + l4
  if (pkt.ip.protocol === 6) decodeTcp(pkt, raw, l4off)
  else if (pkt.ip.protocol === 17) decodeUdp(pkt, raw, l4off)
  else if (pkt.ip.protocol === 1 || pkt.ip.protocol === 58) decodeIcmp(pkt, raw, l4off)

  classifyApp(pkt, raw)
  return pkt
}

function decodeArp(pkt: DecodedPacket, raw: Uint8Array, offset: number): void {
  if (raw.length < offset + 28) return
  pkt.arp = {
    opcode: (raw[offset + 6]! << 8) | raw[offset + 7]!,
    senderMac: mac(raw, offset + 8),
    senderIp: ipv4(raw, offset + 14),
    targetMac: mac(raw, offset + 18),
    targetIp: ipv4(raw, offset + 24),
  }
}

function decodeIpv4(pkt: DecodedPacket, raw: Uint8Array, offset: number): void {
  if (raw.length < offset + 20) return
  const vihl = raw[offset]!
  if (vihl >> 4 !== 4) return
  const ihl = (vihl & 0x0f) * 4
  if (ihl < 20 || raw.length < offset + ihl) return
  const total = (raw[offset + 2]! << 8) | raw[offset + 3]!
  const flagsFrag = (raw[offset + 6]! << 8) | raw[offset + 7]!
  pkt.ip = {
    version: 4,
    headerLength: ihl,
    length: total || raw.length - offset,
    ttl: raw[offset + 8]!,
    protocol: raw[offset + 9]!,
    src: ipv4(raw, offset + 12),
    dst: ipv4(raw, offset + 16),
    fragmented: (flagsFrag & 0x1fff) !== 0 || (flagsFrag & 0x2000) !== 0,
  }
}

function decodeIpv6(pkt: DecodedPacket, raw: Uint8Array, offset: number): void {
  if (raw.length < offset + 40) return
  if (raw[offset]! >> 4 !== 6) return
  let next = raw[offset + 6]!
  let hdr = 40
  let hops = 0
  while (hops < 8 && (next === 0 || next === 43 || next === 44 || next === 60)) {
    if (raw.length < offset + hdr + 2) break
    const extLen = next === 44 ? 8 : (raw[offset + hdr + 1]! + 1) * 8
    next = raw[offset + hdr]!
    hdr += extLen
    hops++
  }
  pkt.ip = {
    version: 6,
    headerLength: hdr,
    length: 40 + ((raw[offset + 4]! << 8) | raw[offset + 5]!),
    ttl: raw[offset + 7]!,
    protocol: next,
    src: ipv6(raw, offset + 8),
    dst: ipv6(raw, offset + 24),
    fragmented: hops > 0 && next === 44,
  }
}

function decodeTcp(pkt: DecodedPacket, raw: Uint8Array, offset: number): void {
  if (raw.length < offset + 20) return
  const dataOff = (raw[offset + 12]! >> 4) * 4
  if (dataOff < 20) return
  const payloadOffset = offset + dataOff
  pkt.tcp = {
    srcPort: (raw[offset]! << 8) | raw[offset + 1]!,
    dstPort: (raw[offset + 2]! << 8) | raw[offset + 3]!,
    seq: readU32(raw, offset + 4),
    ack: readU32(raw, offset + 8),
    flags: raw[offset + 13]!,
    window: (raw[offset + 14]! << 8) | raw[offset + 15]!,
    headerLength: dataOff,
    payloadOffset,
    payloadLength: Math.max(0, raw.length - payloadOffset),
  }
}

function decodeUdp(pkt: DecodedPacket, raw: Uint8Array, offset: number): void {
  if (raw.length < offset + 8) return
  const length = (raw[offset + 4]! << 8) | raw[offset + 5]!
  pkt.udp = {
    srcPort: (raw[offset]! << 8) | raw[offset + 1]!,
    dstPort: (raw[offset + 2]! << 8) | raw[offset + 3]!,
    length,
    payloadOffset: offset + 8,
    payloadLength: Math.max(0, Math.min(raw.length, offset + length) - (offset + 8)),
  }
}

function decodeIcmp(pkt: DecodedPacket, raw: Uint8Array, offset: number): void {
  if (raw.length < offset + 4) return
  pkt.icmp = { type: raw[offset]!, code: raw[offset + 1]! }
}

function classifyApp(pkt: DecodedPacket, raw: Uint8Array): void {
  const sport = pkt.tcp?.srcPort ?? pkt.udp?.srcPort ?? 0
  const dport = pkt.tcp?.dstPort ?? pkt.udp?.dstPort ?? 0
  const proto = pkt.tcp ? 'TCP' : pkt.udp ? 'UDP' : pkt.icmp ? (pkt.ip?.version === 6 ? 'ICMPv6' : 'ICMP') : 'OTHER'
  const payloadOffset = pkt.tcp?.payloadOffset ?? pkt.udp?.payloadOffset
  const payloadLength = pkt.tcp?.payloadLength ?? pkt.udp?.payloadLength ?? 0
  const payload =
    payloadOffset !== undefined && payloadLength > 0
      ? raw.subarray(payloadOffset, payloadOffset + payloadLength)
      : new Uint8Array()

  pkt.payloadEntropy = shannonEntropy(payload)
  pkt.payloadPreview = payload.length ? readAscii(payload, 0, Math.min(payload.length, 80)) : ''

  if (payload.length && (sport === 53 || dport === 53)) {
    const dns = parseDns(payload)
    if (dns) {
      pkt.dns = dns
      pkt.appProto = 'DNS'
      return
    }
  }

  if (payload.length && pkt.tcp) {
    const tls = parseTlsClientHello(payload)
    if (tls) {
      pkt.tls = tls
      pkt.appProto = 'TLS'
      return
    }
    const http = parseHttp(payload)
    if (http) {
      pkt.http = http
      pkt.appProto = 'HTTP'
      return
    }
    if (sport === 21 || dport === 21) {
      const ftp = parseFtp(payload)
      if (ftp) {
        pkt.ftp = ftp
        pkt.appProto = 'FTP'
        return
      }
    }
    if (sport === 23 || dport === 23) {
      pkt.telnetPreview = payload.length ? readAscii(payload, 0, Math.min(payload.length, 80)) : ''
      pkt.appProto = 'Telnet'
      return
    }
  }

  pkt.appProto = wellKnownApp(proto, sport, dport) ?? proto
}

function readU32(raw: Uint8Array, offset: number): number {
  return ((raw[offset]! << 24) | (raw[offset + 1]! << 16) | (raw[offset + 2]! << 8) | raw[offset + 3]!) >>> 0
}

export function summarizePacket(pkt: DecodedPacket): PacketSummary {
  const src = pkt.ip?.src ?? pkt.arp?.senderIp ?? pkt.ethernet?.src ?? '—'
  const dst = pkt.ip?.dst ?? pkt.arp?.targetIp ?? pkt.ethernet?.dst ?? '—'
  const srcPort = pkt.tcp?.srcPort ?? pkt.udp?.srcPort
  const dstPort = pkt.tcp?.dstPort ?? pkt.udp?.dstPort
  const proto = pkt.tcp ? 'TCP' : pkt.udp ? 'UDP' : pkt.icmp ? (pkt.ip?.version === 6 ? 'ICMPv6' : 'ICMP') : pkt.arp ? 'ARP' : 'OTHER'
  return {
    index: pkt.index,
    ts: pkt.ts,
    capLen: pkt.capLen,
    origLen: pkt.origLen,
    src,
    dst,
    srcPort,
    dstPort,
    proto,
    appProto: pkt.appProto,
    info: packetInfo(pkt),
    flags: pkt.tcp ? tcpFlagsLabel(pkt.tcp.flags) : undefined,
    length: pkt.origLen,
  }
}

export function packetInfo(pkt: DecodedPacket): string {
  if (pkt.arp) {
    const op = pkt.arp.opcode === 1 ? 'who-has' : pkt.arp.opcode === 2 ? 'is-at' : `op ${pkt.arp.opcode}`
    return `ARP ${op} ${pkt.arp.targetIp} tell ${pkt.arp.senderIp}`
  }
  if (pkt.dns) {
    const q = pkt.dns.questions[0]
    if (pkt.dns.qr) return `DNS response ${q?.name ?? ''} ${pkt.dns.answers[0]?.data ?? ''}`.trim()
    return `DNS query ${q?.name ?? ''}`.trim()
  }
  if (pkt.http) {
    if (pkt.http.kind === 'request') return `HTTP ${pkt.http.method} ${pkt.http.host ?? ''}${pkt.http.path ?? ''}`
    return `HTTP ${pkt.http.status}`
  }
  if (pkt.tls) return `TLS ClientHello ${pkt.tls.sni ?? pkt.tls.ja3Hash}`
  if (pkt.ftp) return `FTP ${pkt.ftp.text}`
  if (pkt.icmp) return `ICMP type ${pkt.icmp.type} code ${pkt.icmp.code}`
  if (pkt.tcp) return `${pkt.tcp.srcPort} → ${pkt.tcp.dstPort} [${tcpFlagsLabel(pkt.tcp.flags)}] seq=${pkt.tcp.seq}`
  if (pkt.udp) return `${pkt.udp.srcPort} → ${pkt.udp.dstPort} len=${pkt.udp.length}`
  return pkt.appProto
}
