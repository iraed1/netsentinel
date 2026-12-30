import { formatBytes, formatDuration, formatTs } from './format'
import type { AnalysisResult } from '../types'

export function toJsonReport(result: AnalysisResult): string {
  const { rawPackets: _r, decoded: _d, ...rest } = result
  return JSON.stringify(rest, null, 2)
}

export function toHtmlReport(result: AnalysisResult): string {
  const findings = result.findings
    .map(
      (f) => `
      <article class="finding ${f.severity}">
        <header>
          <span class="sev">${f.severity}</span>
          <h3>${escapeHtml(f.title)}</h3>
        </header>
        <p>${escapeHtml(f.summary)}</p>
        <p><strong>MITRE:</strong> ${f.mitre.map((m) => `${m.id} ${escapeHtml(m.name)}`).join(' · ')}</p>
        <p><strong>Confidence:</strong> ${(f.confidence * 100).toFixed(0)}%</p>
        <ul>${f.evidence.map((e) => `<li><strong>${escapeHtml(e.label)}:</strong> ${escapeHtml(e.value)}</li>`).join('')}</ul>
        <ol>${f.remediation.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ol>
      </article>`,
    )
    .join('\n')

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>NetSentinel report — ${escapeHtml(result.meta.fileName)}</title>
  <style>
    body { font-family: "IBM Plex Sans", Segoe UI, sans-serif; background: #0b1220; color: #e8eef8; margin: 0; padding: 32px; }
    h1,h2,h3 { margin: 0 0 8px; }
    .muted { color: #93a4bf; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }
    .card { background: #121a2b; border: 1px solid #243049; border-radius: 12px; padding: 14px; }
    .finding { border: 1px solid #243049; border-radius: 12px; padding: 16px; margin: 12px 0; background: #121a2b; }
    .finding.critical { border-color: #ef4444; }
    .finding.high { border-color: #f97316; }
    .sev { text-transform: uppercase; font-size: 11px; letter-spacing: .08em; color: #5eead4; }
    table { width: 100%; border-collapse: collapse; }
    td, th { text-align: left; padding: 6px 8px; border-bottom: 1px solid #243049; font-size: 13px; }
  </style>
</head>
<body>
  <p class="muted">NetSentinel · client-side PCAP analysis · Raed Alomari</p>
  <h1>Incident report</h1>
  <p class="muted">${escapeHtml(result.meta.fileName)} · ${result.meta.format.toUpperCase()} · ${formatTs(result.meta.start)} → ${formatTs(result.meta.end)}</p>
  <div class="grid">
    <div class="card"><div class="muted">Packets</div><h2>${result.stats.packets}</h2></div>
    <div class="card"><div class="muted">Bytes</div><h2>${formatBytes(result.stats.bytes)}</h2></div>
    <div class="card"><div class="muted">Flows</div><h2>${result.stats.flows}</h2></div>
    <div class="card"><div class="muted">Findings</div><h2>${result.findings.length}</h2></div>
  </div>
  <p>Duration ${formatDuration(result.stats.durationMs)} · parsed in ${result.meta.parseMs.toFixed(0)} ms · ${result.stats.hosts} hosts</p>
  <h2>Findings</h2>
  ${findings || '<p>No findings.</p>'}
  <h2>Top talkers</h2>
  <table><thead><tr><th>Host</th><th>Packets</th><th>Bytes</th></tr></thead><tbody>
    ${result.stats.topTalkers.map((t) => `<tr><td>${escapeHtml(t.ip)}</td><td>${t.packets}</td><td>${formatBytes(t.bytes)}</td></tr>`).join('')}
  </tbody></table>
  <p class="muted">Generated locally by NetSentinel. No capture data was uploaded.</p>
</body>
</html>`
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!)
}
