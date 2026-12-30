import type { CaptureFormat } from '../types'

export interface RawFrame {
  ts: number
  capLen: number
  origLen: number
  data: Uint8Array
}

export interface CaptureFile {
  format: CaptureFormat
  linkType: number
  snapLen: number
  frames: RawFrame[]
  warnings: string[]
}

const PCAP_MAGIC_USEC_BE = 0xa1b2c3d4
const PCAP_MAGIC_USEC_LE = 0xd4c3b2a1
const PCAP_MAGIC_NSEC_BE = 0xa1b23c4d
const PCAP_MAGIC_NSEC_LE = 0x4d3cb2a1
const PCAPNG_MAGIC = 0x0a0d0d0a

export function detectFormat(buffer: ArrayBuffer): CaptureFormat | null {
  if (buffer.byteLength < 4) return null
  const view = new DataView(buffer)
  const be = view.getUint32(0, false)
  const le = view.getUint32(0, true)
  if (be === PCAPNG_MAGIC || le === PCAPNG_MAGIC) return 'pcapng'
  if (
    be === PCAP_MAGIC_USEC_BE ||
    be === PCAP_MAGIC_USEC_LE ||
    be === PCAP_MAGIC_NSEC_BE ||
    be === PCAP_MAGIC_NSEC_LE ||
    le === PCAP_MAGIC_USEC_BE ||
    le === PCAP_MAGIC_NSEC_BE
  ) {
    return 'pcap'
  }
  return null
}

export function parsePcap(buffer: ArrayBuffer): CaptureFile {
  if (buffer.byteLength < 24) throw new Error('PCAP file is too small to contain a global header')
  const view = new DataView(buffer)
  const magicBe = view.getUint32(0, false)
  let le = false
  let nano = false
  if (magicBe === PCAP_MAGIC_USEC_BE) {
    le = false
  } else if (magicBe === PCAP_MAGIC_USEC_LE) {
    le = true
  } else if (magicBe === PCAP_MAGIC_NSEC_BE) {
    nano = true
  } else if (magicBe === PCAP_MAGIC_NSEC_LE) {
    le = true
    nano = true
  } else {
    throw new Error('Unrecognized PCAP magic number')
  }

  const snapLen = view.getUint32(16, le)
  const linkType = view.getUint32(20, le) & 0xffff
  const frames: RawFrame[] = []
  const warnings: string[] = []
  let offset = 24
  const bytes = new Uint8Array(buffer)

  while (offset + 16 <= buffer.byteLength) {
    const tsSec = view.getUint32(offset, le)
    const tsFrac = view.getUint32(offset + 4, le)
    const inclLen = view.getUint32(offset + 8, le)
    const origLen = view.getUint32(offset + 12, le)
    offset += 16
    if (inclLen > 16 * 1024 * 1024) {
      warnings.push(`Stopped at packet ${frames.length}: implausible captured length ${inclLen}`)
      break
    }
    if (offset + inclLen > buffer.byteLength) {
      warnings.push(`Truncated packet record at offset ${offset}`)
      break
    }
    const fracMs = nano ? tsFrac / 1_000_000 : tsFrac / 1000
    frames.push({
      ts: tsSec * 1000 + fracMs,
      capLen: inclLen,
      origLen,
      data: bytes.subarray(offset, offset + inclLen),
    })
    offset += inclLen
  }

  return { format: 'pcap', linkType, snapLen, frames, warnings }
}

export function parseCapture(buffer: ArrayBuffer): CaptureFile {
  const format = detectFormat(buffer)
  if (format === 'pcapng') return parsePcapng(buffer)
  if (format === 'pcap') return parsePcap(buffer)
  throw new Error('File is neither PCAP nor PCAPNG')
}

interface Iface {
  linkType: number
  snapLen: number
  tsResol: number
}

export function parsePcapng(buffer: ArrayBuffer): CaptureFile {
  if (buffer.byteLength < 12) throw new Error('PCAPNG file is too small')
  const bytes = new Uint8Array(buffer)
  const frames: RawFrame[] = []
  const warnings: string[] = []
  const ifaces: Iface[] = []
  let le = true
  let offset = 0
  let linkType = 1
  let snapLen = 65535
  let sawShb = false

  while (offset + 8 <= buffer.byteLength) {
    const view = new DataView(buffer)
    let blockType = view.getUint32(offset, le)
    if (!sawShb) {
      const magic = view.getUint32(offset, false)
      if (magic !== PCAPNG_MAGIC && view.getUint32(offset, true) !== PCAPNG_MAGIC) {
        throw new Error('PCAPNG section header missing')
      }
      blockType = PCAPNG_MAGIC
    }

    if (blockType === PCAPNG_MAGIC) {
      const bomBe = view.getUint32(offset + 8, false)
      const bomLe = view.getUint32(offset + 8, true)
      if (bomBe === 0x1a2b3c4d) le = false
      else if (bomLe === 0x1a2b3c4d) le = true
      else throw new Error('Invalid PCAPNG byte-order magic')
      sawShb = true
      ifaces.length = 0
    }

    const totalLen = view.getUint32(offset + 4, le)
    if (totalLen < 12 || offset + totalLen > buffer.byteLength) {
      warnings.push(`Invalid PCAPNG block length at offset ${offset}`)
      break
    }

    if (blockType === 0x00000001) {
      const ifaceLink = view.getUint16(offset + 8, le)
      const ifaceSnap = view.getUint32(offset + 12, le)
      const tsResol = readTsResol(bytes, offset + 16, totalLen - 16, le)
      ifaces.push({ linkType: ifaceLink, snapLen: ifaceSnap, tsResol })
      if (ifaces.length === 1) {
        linkType = ifaceLink
        snapLen = ifaceSnap
      }
    } else if (blockType === 0x00000006) {
      const ifaceId = view.getUint32(offset + 8, le)
      const tsHigh = view.getUint32(offset + 12, le)
      const tsLow = view.getUint32(offset + 16, le)
      const capLen = view.getUint32(offset + 20, le)
      const origLen = view.getUint32(offset + 24, le)
      const iface = ifaces[ifaceId] ?? ifaces[0]
      const dataOff = offset + 28
      if (dataOff + capLen > offset + totalLen - 4) {
        warnings.push(`Enhanced packet block overruns at offset ${offset}`)
      } else {
        const ts = timestampFromResol(tsHigh, tsLow, iface?.tsResol ?? 6)
        frames.push({
          ts,
          capLen,
          origLen,
          data: bytes.subarray(dataOff, dataOff + capLen),
        })
        if (iface && ifaces.length > 1 && iface.linkType !== linkType) {
          warnings.push('Multiple link types present; decoding uses the first interface')
        }
      }
    } else if (blockType === 0x00000003) {
      const origLen = view.getUint32(offset + 8, le)
      const capLen = Math.min(origLen, snapLen, totalLen - 16)
      const dataOff = offset + 12
      frames.push({
        ts: frames.length ? frames[frames.length - 1]!.ts : 0,
        capLen,
        origLen,
        data: bytes.subarray(dataOff, dataOff + capLen),
      })
    }

    offset += totalLen
  }

  if (!sawShb) throw new Error('PCAPNG section header missing')
  return { format: 'pcapng', linkType, snapLen, frames, warnings }
}

function readTsResol(bytes: Uint8Array, start: number, length: number, le: boolean): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  let off = start
  const end = start + length
  while (off + 4 <= end) {
    const code = view.getUint16(off, le)
    const len = view.getUint16(off + 2, le)
    if (code === 0) break
    if (code === 9 && len >= 1) {
      return bytes[off + 4]!
    }
    off += 4 + ((len + 3) & ~3)
  }
  return 6
}

function timestampFromResol(high: number, low: number, resol: number): number {
  const ticks = high * 2 ** 32 + low
  if (resol & 0x80) {
    const exp = resol & 0x7f
    return (ticks / 2 ** exp) * 1000
  }
  return (ticks / 10 ** resol) * 1000
}
