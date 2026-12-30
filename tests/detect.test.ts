import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { analyzeCapture } from '../src/analysis/pipeline'
import { trainIsolationForest } from '../src/detect/iforest'

function load(name: string): ArrayBuffer {
  const buf = readFileSync(resolve('public/samples', name))
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength)
}

describe('detection engine on bundled samples', () => {
  it('finds the staged attacks in the enterprise incident capture', () => {
    const result = analyzeCapture(load('enterprise-incident.pcap'), 'enterprise-incident.pcap')
    const detectors = new Set(result.findings.map((f) => f.detector))
    expect(result.meta.packetCount).toBeGreaterThan(200)
    expect(result.stats.hosts).toBeGreaterThan(5)
    expect(detectors.has('port-scan-vertical')).toBe(true)
    const scan = result.findings.find((f) => f.detector === 'port-scan-vertical')
    expect(Number(scan?.evidence.find((e) => e.label === 'SYN-ACK replies')?.value)).toBeGreaterThan(0)
    expect(detectors.has('port-scan-horizontal')).toBe(true)
    expect(detectors.has('dns-tunnel')).toBe(true)
    expect(detectors.has('c2-beacon')).toBe(true)
    expect(detectors.has('arp-spoof')).toBe(true)
    expect(detectors.has('cleartext-ftp')).toBe(true)
    expect(detectors.has('cleartext-http-basic')).toBe(true)
    expect(result.findings.every((f) => f.mitre.length > 0 && f.evidence.length > 0)).toBe(true)
    expect(result.flows.some((f) => f.ja3Hash)).toBe(true)
    expect(result.decoded.some((p) => p.tls?.sni === 'github.com')).toBe(true)
  })

  it('keeps the benign office capture quiet on high-severity scan/tunnel rules', () => {
    const result = analyzeCapture(load('benign-office.pcap'), 'benign-office.pcap')
    const noisy = result.findings.filter((f) =>
      ['port-scan-vertical', 'port-scan-horizontal', 'dns-tunnel', 'arp-spoof', 'c2-beacon'].includes(f.detector),
    )
    expect(noisy).toHaveLength(0)
    expect(result.stats.dnsQueries).toBeGreaterThan(0)
    expect(result.stats.tlsHellos).toBeGreaterThan(0)
  })

  it('parses the PCAPNG web sample', () => {
    const result = analyzeCapture(load('web-pcapng.pcapng'), 'web-pcapng.pcapng')
    expect(result.meta.format).toBe('pcapng')
    expect(result.decoded.some((p) => p.http?.host === 'example.com')).toBe(true)
    expect(result.decoded.some((p) => p.tls?.sni === 'example.com')).toBe(true)
  })
})

describe('isolation forest', () => {
  it('scores an outlier higher than in-cluster points', () => {
    const data = Array.from({ length: 40 }, (_, i) => [i % 5, (i * 3) % 7, 1])
    data.push([80, 90, 40])
    const forest = trainIsolationForest(data, 60, 32, 7)
    const inlier = forest.score([2, 3, 1])
    const outlier = forest.score([80, 90, 40])
    expect(outlier).toBeGreaterThan(inlier)
  })
})
