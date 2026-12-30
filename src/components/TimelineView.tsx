import { formatTs } from '../lib/format'
import { t, type Lang } from '../i18n'
import type { AnalysisResult } from '../types'

export function TimelineView({ result, lang }: { result: AnalysisResult; lang: Lang }) {
  return (
    <div>
      <div className="page-head">
        <div>
          <h2>{t(lang, 'timeline')}</h2>
          <p>
            {formatTs(result.meta.start, lang)} → {formatTs(result.meta.end, lang)}
          </p>
        </div>
      </div>
      <div className="timeline">
        {result.timeline.map((ev) => (
          <div key={ev.id} className={`tl-item ${ev.kind === 'milestone' ? 'milestone' : ev.severity ?? ''}`}>
            <div className="muted mono">{formatTs(ev.ts, lang)}</div>
            <strong>{lang === 'ar' ? ev.titleAr : ev.title}</strong>
            <p className="muted">{ev.detail}</p>
          </div>
        ))}
      </div>
    </div>
  )
}
