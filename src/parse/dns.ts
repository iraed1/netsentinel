import type { DnsAnswer, DnsLayer, DnsQuestion } from '../types'

const TYPE_NAMES: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  65: 'HTTPS',
  255: 'ANY',
}

export function dnsTypeName(t: number): string {
  return TYPE_NAMES[t] ?? `TYPE${t}`
}

export function parseDns(payload: Uint8Array): DnsLayer | null {
  if (payload.length < 12) return null
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength)
  const id = view.getUint16(0, false)
  const flags = view.getUint16(2, false)
  const qd = view.getUint16(4, false)
  const an = view.getUint16(6, false)
  if (qd > 50 || an > 50) return null
  const qr = (flags & 0x8000) !== 0
  const opcode = (flags >> 11) & 0xf
  const truncated = (flags & 0x0200) !== 0
  const rcode = flags & 0xf

  let offset = 12
  const questions: DnsQuestion[] = []
  try {
    for (let i = 0; i < qd; i++) {
      const name = readName(payload, offset)
      offset = name.next
      if (offset + 4 > payload.length) return null
      questions.push({
        name: name.value,
        type: view.getUint16(offset, false),
        class: view.getUint16(offset + 2, false),
      })
      offset += 4
    }
    const answers: DnsAnswer[] = []
    for (let i = 0; i < an; i++) {
      const name = readName(payload, offset)
      offset = name.next
      if (offset + 10 > payload.length) break
      const type = view.getUint16(offset, false)
      const cls = view.getUint16(offset + 2, false)
      const ttl = view.getUint32(offset + 4, false)
      const rdlen = view.getUint16(offset + 8, false)
      offset += 10
      if (offset + rdlen > payload.length) break
      answers.push({
        name: name.value,
        type,
        class: cls,
        ttl,
        data: decodeRdata(payload, offset, rdlen, type),
      })
      offset += rdlen
    }
    if (!questions.length && !answers.length) return null
    return { id, qr, opcode, rcode, questions, answers, truncated }
  } catch {
    return null
  }
}

function readName(payload: Uint8Array, start: number): { value: string; next: number } {
  const labels: string[] = []
  let offset = start
  let jumped = false
  let next = start
  let hops = 0
  while (offset < payload.length) {
    const len = payload[offset]!
    if (len === 0) {
      if (!jumped) next = offset + 1
      break
    }
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= payload.length) throw new Error('bad pointer')
      const ptr = ((len & 0x3f) << 8) | payload[offset + 1]!
      if (!jumped) next = offset + 2
      offset = ptr
      jumped = true
      hops++
      if (hops > 10) throw new Error('pointer loop')
      continue
    }
    if (len > 63) throw new Error('bad label')
    offset++
    if (offset + len > payload.length) throw new Error('truncated label')
    let label = ''
    for (let i = 0; i < len; i++) label += String.fromCharCode(payload[offset + i]!)
    labels.push(label)
    offset += len
    if (!jumped) next = offset
    if (labels.length > 30) throw new Error('too many labels')
  }
  return { value: labels.join('.').toLowerCase(), next }
}

function decodeRdata(payload: Uint8Array, offset: number, rdlen: number, type: number): string {
  if (type === 1 && rdlen === 4) {
    return `${payload[offset]}.${payload[offset + 1]}.${payload[offset + 2]}.${payload[offset + 3]}`
  }
  if (type === 28 && rdlen === 16) {
    const parts: string[] = []
    for (let i = 0; i < 8; i++) {
      parts.push((((payload[offset + i * 2]! << 8) | payload[offset + i * 2 + 1]!) >>> 0).toString(16))
    }
    return parts.join(':')
  }
  if (type === 2 || type === 5 || type === 12) {
    try {
      return readName(payload, offset).value
    } catch {
      return ''
    }
  }
  if (type === 16) {
    const parts: string[] = []
    let o = offset
    const end = offset + rdlen
    while (o < end) {
      const l = payload[o]!
      o++
      if (o + l > end) break
      let s = ''
      for (let i = 0; i < l; i++) s += String.fromCharCode(payload[o + i]!)
      parts.push(s)
      o += l
    }
    return parts.join(' ')
  }
  return `${rdlen} bytes`
}
