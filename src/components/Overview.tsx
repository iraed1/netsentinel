import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { formatBytes, formatDuration, formatNumber } from '../lib/format'
import { t, type Lang } from '../i18n'
import type { AnalysisResult } from '../types'

export function Overview({ result, lang }: { result: AnalysisResult; lang: Lang }) {
  const maxProto = Math.max(...result.stats.protocols.map((p) => p.packets), 1)
  const maxApp = Math.max(...result.stats.appProtocols.map((p) => p.packets), 1)
  const maxTalker = Math.max(...result.stats.topTalkers.map((p) => p.bytes), 1)
  const maxPort = Math.max(...result.stats.topPorts.map((p) => p.packets), 1)
  const risk = riskLabel(result, lang)

  return (
    <div>
      <div className="page-head">
        <div>
          <h2>{t(lang, 'overview')}</h2>
          <p className="ltr">
            {result.meta.fileName} · {result.meta.format.toUpperCase()} · {t(lang, 'parseTime')} {result.meta.parseMs.toFixed(0)} ms
          </p>
        </div>
        <div className={`stat card`}>
          <div className="label">{t(lang, 'riskScore')}</div>
          <div className={`value ${risk.cls}`}>{risk.label}</div>
        </div>
      </div>

      <div className="stat-grid">
        <Stat label={t(lang, 'packets')} value={formatNumber(result.stats.packets)} />
        <Stat label={t(lang, 'bytes')} value={formatBytes(result.stats.bytes)} />
        <Stat label={t(lang, 'conversations')} value={formatNumber(result.stats.flows)} />
        <Stat label={t(lang, 'hosts')} value={formatNumber(result.stats.hosts)} />
        <Stat label={t(lang, 'duration')} value={formatDuration(result.stats.durationMs)} />
        <Stat label={t(lang, 'findings')} value={formatNumber(result.findings.length)} hint={`${result.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length} high+`} />
      </div>

      <div className="two-col">
        <div className="card">
          <h3>{t(lang, 'trafficOverTime')}</h3>
          <div style={{ height: 240 }}>
            <ResponsiveContainer>
              <AreaChart data={result.stats.timeline}>
                <defs>
                  <linearGradient id="bytesFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#2dd4bf" stopOpacity={0.45} />
                    <stop offset="100%" stopColor="#2dd4bf" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#223049" vertical={false} />
                <XAxis
                  dataKey="t"
                  tickFormatter={(v) => formatAxisTime(Number(v), result.stats.durationMs)}
                  stroke="#64748b"
                  fontSize={11}
                  minTickGap={28}
                />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ background: '#111a2c', border: '1px solid #223049', borderRadius: 10 }}
                  labelFormatter={(v) => new Date(Number(v)).toISOString()}
                  formatter={(value, name) => [String(value), name === 'packets' ? 'Packets' : String(name)]}
                />
                <Area type="monotone" dataKey="packets" stroke="#2dd4bf" fill="url(#bytesFill)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="card">
          <h3>{t(lang, 'tcpHealth')}</h3>
          <Bar label="SYN" value={result.stats.tcpFlags.syn} max={Math.max(result.stats.tcpFlags.syn, 1)} />
          <Bar label="SYN-ACK" value={result.stats.tcpFlags.synAck} max={Math.max(result.stats.tcpFlags.syn, 1)} />
          <Bar label="RST" value={result.stats.tcpFlags.rst} max={Math.max(result.stats.tcpFlags.syn, 1)} />
          <Bar label="FIN" value={result.stats.tcpFlags.fin} max={Math.max(result.stats.tcpFlags.syn, 1)} />
          <p className="muted" style={{ marginTop: 12 }}>
            DNS {result.stats.dnsQueries} · TLS {result.stats.tlsHellos} · HTTP {result.stats.httpRequests}
          </p>
        </div>
      </div>

      <div className="three-col">
        <div className="card">
          <h3>{t(lang, 'protocolBreakdown')}</h3>
          {result.stats.protocols.map((p) => (
            <Bar key={p.name} label={p.name} value={p.packets} max={maxProto} />
          ))}
        </div>
        <div className="card">
          <h3>{t(lang, 'appProtocols')}</h3>
          {result.stats.appProtocols.slice(0, 8).map((p) => (
            <Bar key={p.name} label={p.name} value={p.packets} max={maxApp} />
          ))}
        </div>
        <div className="card">
          <h3>{t(lang, 'topPorts')}</h3>
          {result.stats.topPorts.map((p) => (
            <Bar key={`${p.proto}${p.port}`} label={`${p.port}/${p.service}`} value={p.packets} max={maxPort} />
          ))}
        </div>
      </div>

      <div className="card" style={{ marginTop: 14 }}>
        <h3>{t(lang, 'topTalkers')}</h3>
        {result.stats.topTalkers.map((p) => (
          <Bar key={p.ip} label={p.ip} value={p.bytes} max={maxTalker} suffix={formatBytes(p.bytes)} />
        ))}
      </div>
    </div>
  )
}

function Stat({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="card stat">
      <div className="label">{label}</div>
      <div className="value ltr">{value}</div>
      {hint ? <div className="hint">{hint}</div> : null}
    </div>
  )
}

function Bar({ label, value, max, suffix }: { label: string; value: number; max: number; suffix?: string }) {
  return (
    <div className="bar-row">
      <span className="mono">{label}</span>
      <div className="bar-track">
        <div className="bar-fill" style={{ width: `${Math.max(4, (value / max) * 100)}%` }} />
      </div>
      <span>{suffix ?? value}</span>
    </div>
  )
}

function formatAxisTime(ts: number, durationMs: number): string {
  const iso = new Date(ts).toISOString()
  return durationMs < 2000 ? iso.slice(11, 23) : iso.slice(11, 19)
}

function riskLabel(result: AnalysisResult, lang: Lang) {
  const crit = result.findings.filter((f) => f.severity === 'critical').length
  const high = result.findings.filter((f) => f.severity === 'high').length
  if (crit) return { label: t(lang, 'severe'), cls: 'risk-severe' }
  if (high) return { label: t(lang, 'elevated'), cls: 'risk-elevated' }
  return { label: t(lang, 'quiet'), cls: 'risk-quiet' }
}
