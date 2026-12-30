import { internetChecksum } from '../lib/bytes'

export interface BuiltPacket {
  ts: number
  data: Uint8Array
}

export function writePcap(packets: BuiltPacket[], snapLen = 65535): Uint8Array {
  const header = new Uint8Array(24)
  const hv = new DataView(header.buffer)
  hv.setUint32(0, 0xa1b2c3d4, false)
  hv.setUint16(4, 2, false)
  hv.setUint16(6, 4, false)
  hv.setUint32(8, 0, false)
  hv.setUint32(12, 0, false)
  hv.setUint32(16, snapLen, false)
  hv.setUint32(20, 1, false)

  const chunks: Uint8Array[] = [header]
  for (const pkt of packets) {
    const rec = new Uint8Array(16 + pkt.data.length)
    const rv = new DataView(rec.buffer)
    const sec = Math.floor(pkt.ts / 1000)
    const usec = Math.round((pkt.ts - sec * 1000) * 1000)
    rv.setUint32(0, sec, false)
    rv.setUint32(4, usec, false)
    rv.setUint32(8, pkt.data.length, false)
    rv.setUint32(12, pkt.data.length, false)
    rec.set(pkt.data, 16)
    chunks.push(rec)
  }
  return concat(chunks)
}

export function writePcapng(packets: BuiltPacket[]): Uint8Array {
  const chunks: Uint8Array[] = []
  chunks.push(pcapngShb())
  chunks.push(pcapngIdb())
  for (const pkt of packets) chunks.push(pcapngEpb(pkt))
  return concat(chunks)
}

function pcapngShb(): Uint8Array {
  const total = 28
  const b = new Uint8Array(total)
  const v = new DataView(b.buffer)
  v.setUint32(0, 0x0a0d0d0a, true)
  v.setUint32(4, total, true)
  v.setUint32(8, 0x1a2b3c4d, true)
  v.setUint16(12, 1, true)
  v.setUint16(14, 0, true)
  v.setUint32(16, 0xffffffff, true)
  v.setUint32(20, 0xffffffff, true)
  v.setUint32(24, total, true)
  return b
}

function pcapngIdb(): Uint8Array {
  const total = 20
  const b = new Uint8Array(total)
  const v = new DataView(b.buffer)
  v.setUint32(0, 1, true)
  v.setUint32(4, total, true)
  v.setUint16(8, 1, true)
  v.setUint16(10, 0, true)
  v.setUint32(12, 65535, true)
  v.setUint32(16, total, true)
  return b
}

function pcapngEpb(pkt: BuiltPacket): Uint8Array {
  const pad = (4 - (pkt.data.length % 4)) % 4
  const total = 32 + pkt.data.length + pad
  const b = new Uint8Array(total)
  const v = new DataView(b.buffer)
  v.setUint32(0, 6, true)
  v.setUint32(4, total, true)
  v.setUint32(8, 0, true)
  const usec = Math.round(pkt.ts * 1000)
  const high = Math.floor(usec / 2 ** 32)
  const low = usec >>> 0
  v.setUint32(12, high, true)
  v.setUint32(16, low, true)
  v.setUint32(20, pkt.data.length, true)
  v.setUint32(24, pkt.data.length, true)
  b.set(pkt.data, 28)
  v.setUint32(total - 4, total, true)
  return b
}

export function ethFrame(dst: string, src: string, etherType: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(14 + payload.length)
  writeMac(out, 0, dst)
  writeMac(out, 6, src)
  out[12] = etherType >> 8
  out[13] = etherType & 0xff
  out.set(payload, 14)
  return out
}

export function arpPacket(
  opcode: number,
  sha: string,
  spa: string,
  tha: string,
  tpa: string,
): Uint8Array {
  const p = new Uint8Array(28)
  p[0] = 0
  p[1] = 1
  p[2] = 0x08
  p[3] = 0x00
  p[4] = 6
  p[5] = 4
  p[6] = opcode >> 8
  p[7] = opcode & 0xff
  writeMac(p, 8, sha)
  writeIp(p, 14, spa)
  writeMac(p, 18, tha)
  writeIp(p, 24, tpa)
  return p
}

export function ipv4Packet(
  src: string,
  dst: string,
  proto: number,
  payload: Uint8Array,
  ttl = 64,
  id = 0x1234,
): Uint8Array {
  const total = 20 + payload.length
  const p = new Uint8Array(total)
  p[0] = 0x45
  p[1] = 0
  p[2] = total >> 8
  p[3] = total & 0xff
  p[4] = id >> 8
  p[5] = id & 0xff
  p[6] = 0x40
  p[8] = ttl
  p[9] = proto
  writeIp(p, 12, src)
  writeIp(p, 16, dst)
  const csum = internetChecksum(p, 0, 20)
  p[10] = csum >> 8
  p[11] = csum & 0xff
  p.set(payload, 20)
  return p
}

export function ipv6Packet(src: string, dst: string, next: number, payload: Uint8Array, hop = 64): Uint8Array {
  const p = new Uint8Array(40 + payload.length)
  p[0] = 0x60
  p[4] = payload.length >> 8
  p[5] = payload.length & 0xff
  p[6] = next
  p[7] = hop
  writeIpv6(p, 8, src)
  writeIpv6(p, 24, dst)
  p.set(payload, 40)
  return p
}

export function tcpSegment(
  srcIp: string,
  dstIp: string,
  sport: number,
  dport: number,
  seq: number,
  ack: number,
  flags: number,
  payload: Uint8Array,
  window = 64240,
): Uint8Array {
  const p = new Uint8Array(20 + payload.length)
  p[0] = sport >> 8
  p[1] = sport & 0xff
  p[2] = dport >> 8
  p[3] = dport & 0xff
  writeU32(p, 4, seq)
  writeU32(p, 8, ack)
  p[12] = 5 << 4
  p[13] = flags
  p[14] = window >> 8
  p[15] = window & 0xff
  p.set(payload, 20)
  const csum = l4Checksum(srcIp, dstIp, 6, p)
  p[16] = csum >> 8
  p[17] = csum & 0xff
  return p
}

export function udpDatagram(
  srcIp: string,
  dstIp: string,
  sport: number,
  dport: number,
  payload: Uint8Array,
): Uint8Array {
  const p = new Uint8Array(8 + payload.length)
  p[0] = sport >> 8
  p[1] = sport & 0xff
  p[2] = dport >> 8
  p[3] = dport & 0xff
  const len = p.length
  p[4] = len >> 8
  p[5] = len & 0xff
  p.set(payload, 8)
  const csum = l4Checksum(srcIp, dstIp, 17, p) || 0xffff
  p[6] = csum >> 8
  p[7] = csum & 0xff
  return p
}

export function icmpEcho(type: number, id: number, seq: number, payload: Uint8Array): Uint8Array {
  const p = new Uint8Array(8 + payload.length)
  p[0] = type
  p[1] = 0
  p[4] = id >> 8
  p[5] = id & 0xff
  p[6] = seq >> 8
  p[7] = seq & 0xff
  p.set(payload, 8)
  const csum = internetChecksum(p, 0, p.length)
  p[2] = csum >> 8
  p[3] = csum & 0xff
  return p
}

export function dnsQuery(id: number, name: string, qtype = 1): Uint8Array {
  return dnsMessage(id, false, name, qtype, [])
}

export function dnsResponse(id: number, name: string, qtype: number, answers: { type: number; data: string; ttl?: number }[]): Uint8Array {
  return dnsMessage(id, true, name, qtype, answers)
}

function dnsMessage(
  id: number,
  qr: boolean,
  name: string,
  qtype: number,
  answers: { type: number; data: string; ttl?: number }[],
): Uint8Array {
  const qname = encodeName(name)
  const parts: number[] = []
  pushU16(parts, id)
  pushU16(parts, qr ? 0x8180 : 0x0100)
  pushU16(parts, 1)
  pushU16(parts, answers.length)
  pushU16(parts, 0)
  pushU16(parts, 0)
  parts.push(...qname, 0)
  pushU16(parts, qtype)
  pushU16(parts, 1)
  for (const ans of answers) {
    parts.push(0xc0, 0x0c)
    pushU16(parts, ans.type)
    pushU16(parts, 1)
    pushU32(parts, ans.ttl ?? 60)
    if (ans.type === 1) {
      pushU16(parts, 4)
      for (const oct of ans.data.split('.')) parts.push(Number(oct))
    } else if (ans.type === 16) {
      const txt = ans.data
      pushU16(parts, txt.length + 1)
      parts.push(txt.length)
      for (let i = 0; i < txt.length; i++) parts.push(txt.charCodeAt(i))
    } else {
      const raw = encodeName(ans.data)
      pushU16(parts, raw.length + 1)
      parts.push(...raw, 0)
    }
  }
  return Uint8Array.from(parts)
}

export function httpRequest(method: string, path: string, host: string, extra: Record<string, string> = {}, body = ''): Uint8Array {
  const headers = {
    Host: host,
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSentinelLab/1.0',
    Accept: '*/*',
    Connection: 'keep-alive',
    ...extra,
  }
  let s = `${method} ${path} HTTP/1.1\r\n`
  for (const [k, v] of Object.entries(headers)) s += `${k}: ${v}\r\n`
  if (body) s += `Content-Length: ${body.length}\r\n`
  s += `\r\n${body}`
  return ascii(s)
}

export function httpResponse(status: number, body: string, contentType = 'text/html'): Uint8Array {
  const s = `HTTP/1.1 ${status} OK\r\nContent-Type: ${contentType}\r\nContent-Length: ${body.length}\r\nConnection: keep-alive\r\n\r\n${body}`
  return ascii(s)
}

export function tlsClientHello(sni: string, version = 0x0303): Uint8Array {
  const random = new Uint8Array(32)
  for (let i = 0; i < 32; i++) random[i] = (i * 17 + 9) & 0xff
  const ciphers = [0x1301, 0x1302, 0x1303, 0xc02f, 0xc030, 0xcca8]
  const sniBytes = ascii(sni)
  const sniExt = concat([
    u16b(0),
    u16b(sniBytes.length + 5),
    u16b(sniBytes.length + 3),
    Uint8Array.of(0),
    u16b(sniBytes.length),
    sniBytes,
  ])
  const groups = concat([u16b(10), u16b(8), u16b(6), u16b(29), u16b(23), u16b(24)])
  const formats = concat([u16b(11), u16b(2), Uint8Array.of(1, 0)])
  const alpn = concat([u16b(16), u16b(14), u16b(12), Uint8Array.of(2), ascii('h2'), Uint8Array.of(8), ascii('http/1.1')])
  const sigalgs = concat([u16b(13), u16b(8), u16b(6), u16b(0x0403), u16b(0x0804), u16b(0x0401)])
  const versions = concat([u16b(43), u16b(5), Uint8Array.of(4, 0x03, 0x04, 0x03, 0x03)])
  const exts = concat([sniExt, groups, formats, alpn, sigalgs, versions])

  const bodyParts = concat([
    u16b(version),
    random,
    Uint8Array.of(0),
    u16b(ciphers.length * 2),
    concat(ciphers.map(u16b)),
    Uint8Array.of(1, 0),
    u16b(exts.length),
    exts,
  ])
  const handshake = concat([Uint8Array.of(1, (bodyParts.length >> 16) & 0xff, (bodyParts.length >> 8) & 0xff, bodyParts.length & 0xff), bodyParts])
  return concat([Uint8Array.of(0x16, 0x03, 0x01, (handshake.length >> 8) & 0xff, handshake.length & 0xff), handshake])
}

export function ascii(s: string): Uint8Array {
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff
  return out
}

function l4Checksum(src: string, dst: string, proto: number, segment: Uint8Array): number {
  const pseudo = new Uint8Array(12 + segment.length)
  writeIp(pseudo, 0, src)
  writeIp(pseudo, 4, dst)
  pseudo[9] = proto
  pseudo[10] = segment.length >> 8
  pseudo[11] = segment.length & 0xff
  pseudo.set(segment, 12)
  return internetChecksum(pseudo, 0, pseudo.length)
}

function encodeName(name: string): number[] {
  const out: number[] = []
  for (const label of name.split('.')) {
    out.push(label.length)
    for (let i = 0; i < label.length; i++) out.push(label.charCodeAt(i))
  }
  return out
}

function writeMac(buf: Uint8Array, offset: number, mac: string): void {
  const parts = mac.split(':')
  for (let i = 0; i < 6; i++) buf[offset + i] = parseInt(parts[i]!, 16)
}

function writeIp(buf: Uint8Array, offset: number, ip: string): void {
  const parts = ip.split('.')
  for (let i = 0; i < 4; i++) buf[offset + i] = Number(parts[i])
}

function writeIpv6(buf: Uint8Array, offset: number, ip: string): void {
  const expanded = expandIpv6(ip)
  for (let i = 0; i < 8; i++) {
    buf[offset + i * 2] = expanded[i]! >> 8
    buf[offset + i * 2 + 1] = expanded[i]! & 0xff
  }
}

function expandIpv6(ip: string): number[] {
  const [head, tail] = ip.split('::')
  const h = head ? head.split(':').filter(Boolean) : []
  const t = tail !== undefined && ip.includes('::') ? (tail ? tail.split(':').filter(Boolean) : []) : []
  if (!ip.includes('::')) return ip.split(':').map((x) => parseInt(x, 16))
  const fill = 8 - h.length - t.length
  return [...h.map((x) => parseInt(x, 16)), ...Array(fill).fill(0), ...t.map((x) => parseInt(x, 16))]
}

function writeU32(buf: Uint8Array, offset: number, n: number): void {
  buf[offset] = (n >>> 24) & 0xff
  buf[offset + 1] = (n >>> 16) & 0xff
  buf[offset + 2] = (n >>> 8) & 0xff
  buf[offset + 3] = n & 0xff
}

function pushU16(parts: number[], n: number): void {
  parts.push((n >> 8) & 0xff, n & 0xff)
}
function pushU32(parts: number[], n: number): void {
  parts.push((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff)
}
function u16b(n: number): Uint8Array {
  return Uint8Array.of((n >> 8) & 0xff, n & 0xff)
}

function concat(chunks: Uint8Array[]): Uint8Array {
  let total = 0
  for (const c of chunks) total += c.length
  const out = new Uint8Array(total)
  let o = 0
  for (const c of chunks) {
    out.set(c, o)
    o += c.length
  }
  return out
}
