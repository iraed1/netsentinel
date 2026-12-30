import { downloadBlob, formatBytes, formatDuration, formatTs } from '../lib/format'
import { toHtmlReport, toJsonReport } from '../lib/report'
import { t, type Lang } from '../i18n'
import type { AnalysisResult } from '../types'

export function ReportView({ result, lang }: { result: AnalysisResult; lang: Lang }) {
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>{t(lang, 'report')}</h2>
          <p>{t(lang, 'methodology')}</p>
        </div>
        <div className="top-actions no-print">
          <button
            className="btn"
            type="button"
            onClick={() => downloadBlob(`${base(result)}.json`, new Blob([toJsonReport(result)], { type: 'application/json' }))}
          >
            {t(lang, 'exportJson')}
          </button>
          <button
            className="btn"
            type="button"
            onClick={() => downloadBlob(`${base(result)}.html`, new Blob([toHtmlReport(result)], { type: 'text/html' }))}
          >
            {t(lang, 'exportHtml')}
          </button>
          <button className="btn primary" type="button" onClick={() => window.print()}>
            {t(lang, 'printPdf')}
          </button>
        </div>
      </div>

      <div className="card">
        <h3>{t(lang, 'captureMeta')}</h3>
        <dl className="evidence">
          <dt>File</dt>
          <dd>{result.meta.fileName}</dd>
          <dt>{t(lang, 'format')}</dt>
          <dd>{result.meta.format}</dd>
          <dt>{t(lang, 'linkType')}</dt>
          <dd>{result.meta.linkType}</dd>
          <dt>{t(lang, 'packets')}</dt>
          <dd>{result.meta.decodedCount}</dd>
          <dt>{t(lang, 'bytes')}</dt>
          <dd>{formatBytes(result.stats.bytes)}</dd>
          <dt>{t(lang, 'duration')}</dt>
          <dd>{formatDuration(result.meta.durationMs)}</dd>
          <dt>Window</dt>
          <dd>
            {formatTs(result.meta.start, lang)} → {formatTs(result.meta.end, lang)}
          </dd>
          <dt>{t(lang, 'parseTime')}</dt>
          <dd>{result.meta.parseMs.toFixed(1)} ms</dd>
        </dl>
        {result.meta.warnings.length ? (
          <p className="muted">
            {t(lang, 'warnings')}: {result.meta.warnings.join(' · ')}
          </p>
        ) : null}
      </div>

      <div className="card" style={{ marginTop: 14 }}>
        <h3>{t(lang, 'findings')}</h3>
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>ID</th>
                <th>{t(lang, 'severity')}</th>
                <th>Title</th>
                <th>MITRE</th>
              </tr>
            </thead>
            <tbody>
              {result.findings.map((f) => (
                <tr key={f.id}>
                  <td>{f.id}</td>
                  <td>
                    <span className={`sev ${f.severity}`}>{f.severity}</span>
                  </td>
                  <td>{lang === 'ar' ? f.titleAr : f.title}</td>
                  <td>{f.mitre.map((m) => m.id).join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}

function base(result: AnalysisResult): string {
  return result.meta.fileName.replace(/\.(pcap|pcapng|cap)$/i, '') + '-netsentinel'
}
