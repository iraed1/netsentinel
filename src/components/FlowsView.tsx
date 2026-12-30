import { useMemo, useState } from 'react'
import { hexDump } from '../lib/bytes'
import { formatBytes, formatTsShort } from '../lib/format'
import { t, type Lang } from '../i18n'
import type { AnalysisResult, DecodedPacket, FlowRecord } from '../types'

export function FlowsView({ result, lang }: { result: AnalysisResult; lang: Lang }) {
  const [q, setQ] = useState('')
  const [proto, setProto] = useState('all')
  const [flowId, setFlowId] = useState<string | null>(result.flows[0]?.id ?? null)
  const [pktIndex, setPktIndex] = useState<number | null>(null)

  const flows = useMemo(() => {
    const query = q.trim().toLowerCase()
    return result.flows.filter((f) => {
      if (proto !== 'all' && f.proto !== proto && f.appProto !== proto) return false
      if (!query) return true
      return [f.src, f.dst, String(f.srcPort), String(f.dstPort), f.appProto, f.sni ?? '', f.ja3Hash ?? '', f.dnsNames.join(' ')]
        .join(' ')
        .toLowerCase()
        .includes(query)
    })
  }, [result.flows, q, proto])

  const flow = result.flows.find((f) => f.id === flowId) ?? null
  const packets = flow ? flow.packetIndexes.map((i) => result.packets[i]!).filter(Boolean) : []
  const decoded = pktIndex != null ? result.decoded[pktIndex] : undefined
  const raw = pktIndex != null ? result.rawPackets[pktIndex] : undefined

  return (
    <div>
      <div className="page-head">
        <div>
          <h2>{t(lang, 'flows')}</h2>
          <p>
            {flows.length} / {result.flows.length}
          </p>
        </div>
      </div>
      <div className="toolbar">
        <input className="input" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t(lang, 'searchFlows')} />
        <select className="select" value={proto} onChange={(e) => setProto(e.target.value)}>
          <option value="all">{t(lang, 'all')}</option>
          {['TCP', 'UDP', 'ICMP', 'ARP', 'DNS', 'HTTP', 'TLS', 'FTP'].map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
      </div>
      <div className="stack">
        <div className="table-wrap" style={{ maxHeight: 340 }}>
          <table className="data">
            <thead>
              <tr>
                <th>Proto</th>
                <th>Source</th>
                <th>Destination</th>
                <th>App</th>
                <th>Pkts</th>
                <th>Bytes</th>
                <th>{t(lang, 'anomaly')}</th>
              </tr>
            </thead>
            <tbody>
              {flows.slice(0, 400).map((f) => (
                <tr
                  key={f.id}
                  className={f.id === flowId ? 'selected' : ''}
                  onClick={() => {
                    setFlowId(f.id)
                    setPktIndex(f.packetIndexes[0] ?? null)
                  }}
                >
                  <td>{f.proto}</td>
                  <td className="mono">
                    {f.src}:{f.srcPort}
                  </td>
                  <td className="mono">
                    {f.dst}:{f.dstPort}
                  </td>
                  <td>{f.sni ?? f.appProto}</td>
                  <td>{f.packets}</td>
                  <td>{formatBytes(f.bytes)}</td>
                  <td>{f.anomalyScore ? f.anomalyScore.toFixed(2) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <FlowMeta flow={flow} lang={lang} />
        <div className="split">
          <div className="table-wrap" style={{ maxHeight: 360 }}>
            <table className="data">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Time</th>
                  <th>Info</th>
                </tr>
              </thead>
              <tbody>
                {packets.map((p) => (
                  <tr key={p.index} className={p.index === pktIndex ? 'selected' : ''} onClick={() => setPktIndex(p.index)}>
                    <td>{p.index}</td>
                    <td className="mono">{formatTsShort(p.ts)}</td>
                    <td>{p.info}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <PacketDetail pkt={decoded} raw={raw} lang={lang} />
        </div>
      </div>
    </div>
  )
}

function FlowMeta({ flow, lang }: { flow: FlowRecord | null; lang: Lang }) {
  if (!flow) return <p className="muted">{t(lang, 'selectFlow')}</p>
  return (
    <div className="card">
      <h3>
        {flow.src}:{flow.srcPort} → {flow.dst}:{flow.dstPort}
      </h3>
      <p className="muted">
        {flow.appProto} · {flow.packets} packets · {formatBytes(flow.bytes)} · {t(lang, 'anomaly')} {flow.anomalyScore.toFixed(3)}
      </p>
      {flow.sni ? (
        <p className="muted">
          {t(lang, 'sni')} {flow.sni}
        </p>
      ) : null}
      {flow.ja3Hash ? (
        <p className="mono">
          {t(lang, 'ja3')} {flow.ja3Hash}
        </p>
      ) : null}
    </div>
  )
}

function PacketDetail({ pkt, raw, lang }: { pkt?: DecodedPacket; raw?: Uint8Array; lang: Lang }) {
  if (!pkt || !raw) return <p className="muted">{t(lang, 'selectPacket')}</p>
  const rows = hexDump(raw, 512)
  return (
    <div className="card" style={{ marginTop: 10 }}>
      <h3>
        {t(lang, 'packetDetail')} #{pkt.index}
      </h3>
      <dl className="evidence">
        {pkt.ethernet ? (
          <>
            <dt>Ethernet</dt>
            <dd>
              {pkt.ethernet.src} → {pkt.ethernet.dst}
            </dd>
          </>
        ) : null}
        {pkt.ip ? (
          <>
            <dt>IP</dt>
            <dd>
              {pkt.ip.src} → {pkt.ip.dst} ttl {pkt.ip.ttl}
            </dd>
          </>
        ) : null}
        {pkt.tcp ? (
          <>
            <dt>TCP</dt>
            <dd>
              {pkt.tcp.srcPort} → {pkt.tcp.dstPort} flags 0x{pkt.tcp.flags.toString(16)}
            </dd>
          </>
        ) : null}
        {pkt.dns ? (
          <>
            <dt>DNS</dt>
            <dd>{pkt.dns.questions.map((q) => q.name).join(', ')}</dd>
          </>
        ) : null}
        {pkt.tls ? (
          <>
            <dt>TLS</dt>
            <dd>
              {pkt.tls.sni ?? 'no SNI'} · {pkt.tls.ja3Hash}
            </dd>
          </>
        ) : null}
        {pkt.http ? (
          <>
            <dt>HTTP</dt>
            <dd>
              {pkt.http.method ?? pkt.http.status} {pkt.http.host ?? ''} {pkt.http.path ?? ''}
            </dd>
          </>
        ) : null}
      </dl>
      <h3>{t(lang, 'hexDump')}</h3>
      <div className="hex">
        {rows.map((r) => (
          <div className="hex-row" key={r.offset}>
            <span>{r.offset}</span>
            <span>{r.hex}</span>
            <span>{r.ascii}</span>
          </div>
        ))}
      </div>
    </div>
  )
}
