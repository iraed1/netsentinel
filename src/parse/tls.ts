import { md5 } from '../lib/md5'
import type { TlsClientHello } from '../types'

const GREASE = new Set([
  0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
  0xcaca, 0xdada, 0xeaea, 0xfafa,
])

export function parseTlsClientHello(payload: Uint8Array): TlsClientHello | null {
  if (payload.length < 9) return null
  if (payload[0] !== 0x16) return null
  const recordVersion = (payload[1]! << 8) | payload[2]!
  const recLen = (payload[3]! << 8) | payload[4]!
  if (recLen < 4 || payload.length < 5 + 4) return null
  if (payload[5] !== 0x01) return null

  const hsLen = (payload[6]! << 16) | (payload[7]! << 8) | payload[8]!
  let o = 9
  if (o + 2 + 32 + 1 > payload.length) return null
  const handshakeVersion = (payload[o]! << 8) | payload[o + 1]!
  o += 2 + 32
  const sessionLen = payload[o]!
  o += 1 + sessionLen
  if (o + 2 > payload.length) return null
  const csLen = (payload[o]! << 8) | payload[o + 1]!
  o += 2
  if (o + csLen > payload.length) return null
  const cipherSuites: number[] = []
  for (let i = 0; i < csLen; i += 2) {
    cipherSuites.push((payload[o + i]! << 8) | payload[o + i + 1]!)
  }
  o += csLen
  if (o >= payload.length) return null
  const compLen = payload[o]!
  o += 1 + compLen

  const extensions: number[] = []
  const curves: number[] = []
  const pointFormats: number[] = []
  const alpn: string[] = []
  let sni: string | undefined

  if (o + 2 <= payload.length) {
    const extTotal = (payload[o]! << 8) | payload[o + 1]!
    o += 2
    const extEnd = Math.min(payload.length, o + extTotal)
    while (o + 4 <= extEnd) {
      const type = (payload[o]! << 8) | payload[o + 1]!
      const len = (payload[o + 2]! << 8) | payload[o + 3]!
      o += 4
      if (o + len > payload.length) break
      extensions.push(type)
      if (type === 0) sni = parseSni(payload, o, len)
      else if (type === 10) parseCurves(payload, o, len, curves)
      else if (type === 11) parseFormats(payload, o, len, pointFormats)
      else if (type === 16) parseAlpn(payload, o, len, alpn)
      o += len
    }
  }

  void hsLen
  const ja3 = buildJa3(handshakeVersion, cipherSuites, extensions, curves, pointFormats)
  return {
    recordVersion,
    handshakeVersion,
    cipherSuites,
    extensions,
    curves,
    pointFormats,
    sni,
    alpn,
    ja3,
    ja3Hash: md5(ja3),
  }
}

function parseSni(payload: Uint8Array, offset: number, len: number): string | undefined {
  if (len < 5) return undefined
  let o = offset + 2
  const end = offset + len
  while (o + 3 <= end) {
    const nameType = payload[o]!
    const nameLen = (payload[o + 1]! << 8) | payload[o + 2]!
    o += 3
    if (o + nameLen > end) break
    if (nameType === 0) {
      let s = ''
      for (let i = 0; i < nameLen; i++) s += String.fromCharCode(payload[o + i]!)
      return s.toLowerCase()
    }
    o += nameLen
  }
  return undefined
}

function parseCurves(payload: Uint8Array, offset: number, len: number, out: number[]): void {
  if (len < 2) return
  const listLen = (payload[offset]! << 8) | payload[offset + 1]!
  const end = Math.min(offset + len, offset + 2 + listLen)
  for (let o = offset + 2; o + 1 < end; o += 2) {
    out.push((payload[o]! << 8) | payload[o + 1]!)
  }
}

function parseFormats(payload: Uint8Array, offset: number, len: number, out: number[]): void {
  if (len < 1) return
  const listLen = payload[offset]!
  const end = Math.min(offset + len, offset + 1 + listLen)
  for (let o = offset + 1; o < end; o++) out.push(payload[o]!)
}

function parseAlpn(payload: Uint8Array, offset: number, len: number, out: string[]): void {
  if (len < 2) return
  let o = offset + 2
  const end = offset + len
  while (o < end) {
    const l = payload[o]!
    o++
    if (o + l > end) break
    let s = ''
    for (let i = 0; i < l; i++) s += String.fromCharCode(payload[o + i]!)
    out.push(s)
    o += l
  }
}

export function buildJa3(
  version: number,
  ciphers: number[],
  extensions: number[],
  curves: number[],
  formats: number[],
): string {
  const c = ciphers.filter((x) => !GREASE.has(x)).join('-')
  const e = extensions.filter((x) => !GREASE.has(x)).join('-')
  const cu = curves.filter((x) => !GREASE.has(x)).join('-')
  const f = formats.join('-')
  return `${version},${c},${e},${cu},${f}`
}

export function tlsVersionLabel(v: number): string {
  if (v === 0x0300) return 'SSL 3.0'
  if (v === 0x0301) return 'TLS 1.0'
  if (v === 0x0302) return 'TLS 1.1'
  if (v === 0x0303) return 'TLS 1.2'
  if (v === 0x0304) return 'TLS 1.3'
  return `0x${v.toString(16)}`
}
