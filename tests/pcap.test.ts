import { describe, expect, it } from 'vitest'
import {
  arpPacket,
  dnsQuery,
  ethFrame,
  ipv4Packet,
  tcpSegment,
  tlsClientHello,
  udpDatagram,
  writePcap,
  writePcapng,
} from '../src/capture/writer'
import { decodeFrame } from '../src/parse/decode'
import { parseCapture, parsePcap, parsePcapng } from '../src/parse/pcap'
import { md5 } from '../src/lib/md5'

function sampleFrame() {
  const dns = dnsQuery(0x1111, 'example.com')
  const udp = udpDatagram('10.0.0.5', '10.0.0.53', 53000, 53, dns)
  const ip = ipv4Packet('10.0.0.5', '10.0.0.53', 17, udp)
  return ethFrame('00:11:22:33:44:55', '00:aa:bb:cc:dd:ee', 0x0800, ip)
}

describe('PCAP / PCAPNG parsers', () => {
  it('round-trips a classic PCAP and decodes DNS', () => {
    const frame = sampleFrame()
    const buf = writePcap([{ ts: 1_700_000_000_000, data: frame }])
    const parsed = parsePcap(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength))
    expect(parsed.format).toBe('pcap')
    expect(parsed.linkType).toBe(1)
    expect(parsed.frames).toHaveLength(1)
    const pkt = decodeFrame(parsed.frames[0]!, 0, 1)
    expect(pkt.ip?.src).toBe('10.0.0.5')
    expect(pkt.dns?.questions[0]?.name).toBe('example.com')
    expect(pkt.appProto).toBe('DNS')
  })

  it('parses PCAPNG enhanced packet blocks', () => {
    const frame = sampleFrame()
    const buf = writePcapng([{ ts: 1_700_000_000_123, data: frame }])
    const parsed = parsePcapng(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength))
    expect(parsed.format).toBe('pcapng')
    expect(parsed.frames).toHaveLength(1)
    expect(parsed.frames[0]!.data.length).toBe(frame.length)
    const again = parseCapture(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength))
    expect(again.frames).toHaveLength(1)
  })

  it('decodes TCP flags, ARP, and TLS SNI / JA3', () => {
    const syn = ethFrame(
      '00:11:22:33:44:55',
      '00:aa:bb:cc:dd:ee',
      0x0800,
      ipv4Packet('10.0.0.8', '10.0.0.9', 6, tcpSegment('10.0.0.8', '10.0.0.9', 12345, 443, 1, 0, 0x02, new Uint8Array())),
    )
    const synPkt = decodeFrame({ ts: 1, capLen: syn.length, origLen: syn.length, data: syn }, 0, 1)
    expect(synPkt.tcp?.flags).toBe(0x02)
    expect(synPkt.tcp?.dstPort).toBe(443)

    const arp = ethFrame('ff:ff:ff:ff:ff:ff', '00:aa:bb:cc:dd:ee', 0x0806, arpPacket(1, '00:aa:bb:cc:dd:ee', '10.0.0.8', '00:00:00:00:00:00', '10.0.0.1'))
    const arpPkt = decodeFrame({ ts: 1, capLen: arp.length, origLen: arp.length, data: arp }, 1, 1)
    expect(arpPkt.arp?.senderIp).toBe('10.0.0.8')
    expect(arpPkt.appProto).toBe('ARP')

    const hello = tlsClientHello('secure.example')
    const tls = ethFrame(
      '00:11:22:33:44:55',
      '00:aa:bb:cc:dd:ee',
      0x0800,
      ipv4Packet('10.0.0.8', '10.0.0.9', 6, tcpSegment('10.0.0.8', '10.0.0.9', 12345, 443, 2, 1, 0x18, hello)),
    )
    const tlsPkt = decodeFrame({ ts: 2, capLen: tls.length, origLen: tls.length, data: tls }, 2, 1)
    expect(tlsPkt.tls?.sni).toBe('secure.example')
    expect(tlsPkt.tls?.ja3Hash).toMatch(/^[0-9a-f]{32}$/)
  })

  it('computes a stable MD5 for JA3', () => {
    expect(md5('')).toBe('d41d8cd98f00b204e9800998ecf8427e')
    expect(md5('abc')).toBe('900150983cd24fb0d6963f7d28e17f72')
  })
})
