import { useMemo, useState } from 'react'
import { t, type Lang } from '../i18n'
import type { AnalysisResult, Severity } from '../types'

const ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export function ThreatsView({ result, lang }: { result: AnalysisResult; lang: Lang }) {
  const [sev, setSev] = useState<'all' | Severity>('all')
  const findings = useMemo(
    () => result.findings.filter((f) => sev === 'all' || f.severity === sev),
    [result.findings, sev],
  )

  return (
    <div>
      <div className="page-head">
        <div>
          <h2>{t(lang, 'threats')}</h2>
          <p>{t(lang, 'methodology')}</p>
        </div>
      </div>
      <div className="toolbar">
        <button className={`btn ${sev === 'all' ? 'primary' : ''}`} type="button" onClick={() => setSev('all')}>
          {t(lang, 'all')}
        </button>
        {ORDER.map((s) => (
          <button key={s} className={`btn ${sev === s ? 'primary' : ''}`} type="button" onClick={() => setSev(s)}>
            {t(lang, s)}
          </button>
        ))}
      </div>
      {!findings.length ? <p className="muted">{t(lang, 'noFindings')}</p> : null}
      {findings.map((f) => (
        <article key={f.id} className={`finding ${f.severity}`}>
          <div className="chips">
            <span className={`sev ${f.severity}`}>{t(lang, f.severity)}</span>
            <span className="chip">{f.id}</span>
            <span className="chip">{f.detector}</span>
            <span className="chip">
              {t(lang, 'confidence')} {(f.confidence * 100).toFixed(0)}%
            </span>
          </div>
          <h3>{lang === 'ar' ? f.titleAr : f.title}</h3>
          <p>{lang === 'ar' ? f.summaryAr : f.summary}</p>
          <div className="chips">
            {f.mitre.map((m) => (
              <span className="chip" key={m.id}>
                {m.id} · {m.name}
              </span>
            ))}
          </div>
          <h4 style={{ marginBottom: 6 }}>{t(lang, 'evidence')}</h4>
          <dl className="evidence">
            {f.evidence.map((e) => (
              <div key={e.label} style={{ display: 'contents' }}>
                <dt>{e.label}</dt>
                <dd className="ltr">{e.value}</dd>
              </div>
            ))}
          </dl>
          <h4 style={{ marginBottom: 6 }}>{t(lang, 'remediation')}</h4>
          <ol>
            {(lang === 'ar' ? f.remediationAr : f.remediation).map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ol>
        </article>
      ))}
    </div>
  )
}
