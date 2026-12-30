export function u8(view: DataView, offset: number): number {
  return view.getUint8(offset)
}

export function u16(view: DataView, offset: number, le: boolean): number {
  return view.getUint16(offset, le)
}

export function u32(view: DataView, offset: number, le: boolean): number {
  return view.getUint32(offset, le)
}

export function mac(bytes: Uint8Array, offset: number): string {
  const parts: string[] = []
  for (let i = 0; i < 6; i++) {
    parts.push(bytes[offset + i]!.toString(16).padStart(2, '0'))
  }
  return parts.join(':')
}

export function ipv4(bytes: Uint8Array, offset: number): string {
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`
}

export function ipv6(bytes: Uint8Array, offset: number): string {
  const parts: number[] = []
  for (let i = 0; i < 8; i++) {
    parts.push((bytes[offset + i * 2]! << 8) | bytes[offset + i * 2 + 1]!)
  }
  return compressIpv6(parts)
}

function compressIpv6(parts: number[]): string {
  let bestStart = -1
  let bestLen = 0
  let curStart = -1
  let curLen = 0
  for (let i = 0; i < 8; i++) {
    if (parts[i] === 0) {
      if (curStart < 0) curStart = i
      curLen++
      if (curLen > bestLen) {
        bestStart = curStart
        bestLen = curLen
      }
    } else {
      curStart = -1
      curLen = 0
    }
  }
  const hex = parts.map((p) => p.toString(16))
  if (bestLen < 2) return hex.join(':')
  const head = hex.slice(0, bestStart).join(':')
  const tail = hex.slice(bestStart + bestLen).join(':')
  return `${head}::${tail}`
}

export function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  let out = ''
  const end = Math.min(bytes.length, offset + length)
  for (let i = offset; i < end; i++) {
    const c = bytes[i]!
    out += c >= 32 && c < 127 ? String.fromCharCode(c) : '.'
  }
  return out
}

export function readLatin1(bytes: Uint8Array, offset: number, length: number): string {
  let out = ''
  const end = Math.min(bytes.length, offset + length)
  for (let i = offset; i < end; i++) {
    out += String.fromCharCode(bytes[i]!)
  }
  return out
}

export function concatBytes(chunks: Uint8Array[]): Uint8Array {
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

export function internetChecksum(bytes: Uint8Array, start: number, length: number): number {
  let sum = 0
  let i = start
  const end = start + length
  while (i + 1 < end) {
    sum += (bytes[i]! << 8) | bytes[i + 1]!
    i += 2
  }
  if (i < end) sum += bytes[i]! << 8
  while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16)
  return (~sum) & 0xffff
}

export function tcpFlagsLabel(flags: number): string {
  const names: string[] = []
  if (flags & 0x02) names.push('SYN')
  if (flags & 0x10) names.push('ACK')
  if (flags & 0x01) names.push('FIN')
  if (flags & 0x04) names.push('RST')
  if (flags & 0x08) names.push('PSH')
  if (flags & 0x20) names.push('URG')
  return names.join(',') || '—'
}

export function shannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0
  const freq = new Uint32Array(256)
  for (let i = 0; i < bytes.length; i++) freq[bytes[i]!]++
  let h = 0
  const n = bytes.length
  for (let i = 0; i < 256; i++) {
    if (!freq[i]) continue
    const p = freq[i]! / n
    h -= p * Math.log2(p)
  }
  return h
}

export function stringEntropy(s: string): number {
  if (!s.length) return 0
  const freq = new Map<string, number>()
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1)
  let h = 0
  for (const c of freq.values()) {
    const p = c / s.length
    h -= p * Math.log2(p)
  }
  return h
}

export function hexDump(bytes: Uint8Array, max = 512): { offset: string; hex: string; ascii: string }[] {
  const rows: { offset: string; hex: string; ascii: string }[] = []
  const n = Math.min(bytes.length, max)
  for (let i = 0; i < n; i += 16) {
    const slice = bytes.subarray(i, Math.min(i + 16, n))
    const hex: string[] = []
    let ascii = ''
    for (let j = 0; j < 16; j++) {
      if (j < slice.length) {
        hex.push(slice[j]!.toString(16).padStart(2, '0'))
        const c = slice[j]!
        ascii += c >= 32 && c < 127 ? String.fromCharCode(c) : '.'
      } else {
        hex.push('  ')
        ascii += ' '
      }
    }
    rows.push({
      offset: i.toString(16).padStart(4, '0'),
      hex: `${hex.slice(0, 8).join(' ')}  ${hex.slice(8).join(' ')}`,
      ascii,
    })
  }
  return rows
}
