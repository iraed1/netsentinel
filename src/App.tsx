import { useEffect, useMemo, useRef, useState } from 'react'
import { Activity, AlertTriangle, Clock3, FileBarChart, GitBranch, LayoutDashboard, Share2 } from 'lucide-react'
import { FlowsView } from './components/FlowsView'
import { GraphView } from './components/GraphView'
import { Landing } from './components/Landing'
import { Logo } from './components/Logo'
import { Overview } from './components/Overview'
import { ReportView } from './components/ReportView'
import { ThreatsView } from './components/ThreatsView'
import { TimelineView } from './components/TimelineView'
import { t, type Lang } from './i18n'
import type { AnalysisResult, AnalyzeProgress } from './types'

type View = 'overview' | 'graph' | 'flows' | 'threats' | 'timeline' | 'report'

const NAV: { id: View; icon: typeof Activity; key: 'overview' | 'graph' | 'flows' | 'threats' | 'timeline' | 'report' }[] = [
  { id: 'overview', icon: LayoutDashboard, key: 'overview' },
  { id: 'graph', icon: Share2, key: 'graph' },
  { id: 'flows', icon: GitBranch, key: 'flows' },
  { id: 'threats', icon: AlertTriangle, key: 'threats' },
  { id: 'timeline', icon: Clock3, key: 'timeline' },
  { id: 'report', icon: FileBarChart, key: 'report' },
]

export default function App() {
  const [lang, setLang] = useState<Lang>('en')
  const [view, setView] = useState<View>(() => {
    const hash = location.hash.replace('#', '') as View
    return NAV.some((n) => n.id === hash) ? hash : 'overview'
  })
  const [result, setResult] = useState<AnalysisResult | null>(null)
  const [progress, setProgress] = useState<AnalyzeProgress | null>(null)
  const [error, setError] = useState<string>()
  const workerRef = useRef<Worker | null>(null)

  useEffect(() => {
    document.documentElement.lang = lang
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr'
  }, [lang])

  useEffect(() => {
    const onHash = () => {
      const next = location.hash.replace('#', '') as View
      if (NAV.some((n) => n.id === next)) setView(next)
    }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  const analyzeBuffer = (buffer: ArrayBuffer, fileName: string) => {
    setError(undefined)
    setResult(null)
    setProgress({ phase: 'parse', pct: 2, packets: 0, message: t(lang, 'analyzing') })
    workerRef.current?.terminate()
    const worker = new Worker(new URL('./worker/analyzer.worker.ts', import.meta.url), { type: 'module' })
    workerRef.current = worker
    worker.onmessage = (ev: MessageEvent<{ type: string; progress?: AnalyzeProgress; result?: AnalysisResult; message?: string }>) => {
      if (ev.data.type === 'progress' && ev.data.progress) setProgress(ev.data.progress)
      if (ev.data.type === 'done' && ev.data.result) {
        setResult(ev.data.result)
        setProgress(null)
        setView('overview')
        location.hash = 'overview'
        worker.terminate()
      }
      if (ev.data.type === 'error') {
        setError(ev.data.message ?? t(lang, 'error'))
        setProgress(null)
        worker.terminate()
      }
    }
    worker.onerror = () => {
      setError(t(lang, 'error'))
      setProgress(null)
    }
    worker.postMessage({ buffer, fileName }, [buffer])
  }

  const onFile = async (file: File) => {
    const buffer = await file.arrayBuffer()
    analyzeBuffer(buffer, file.name)
  }

  const onSample = async (name: string) => {
    setProgress({ phase: 'parse', pct: 1, packets: 0, message: t(lang, 'loadingSample') })
    try {
      const res = await fetch(`${import.meta.env.BASE_URL}samples/${name}`)
      if (!res.ok) throw new Error(`Sample ${name} is missing`)
      const buffer = await res.arrayBuffer()
      analyzeBuffer(buffer, name)
    } catch (err) {
      setError(err instanceof Error ? err.message : t(lang, 'error'))
      setProgress(null)
    }
  }

  const highCount = useMemo(() => result?.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length ?? 0, [result])

  useEffect(() => {
    document.querySelector('.main')?.scrollTo({ top: 0 })
    window.scrollTo({ top: 0 })
  }, [view, result])

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <Logo />
          <div>
            <h1>{t(lang, 'product')}</h1>
            <p>{result ? result.meta.fileName : t(lang, 'privacy')}</p>
          </div>
        </div>
        <div className="top-actions">
          {result ? (
            <>
              <span className="chip">
                {result.findings.length} {t(lang, 'findings')} · {highCount} {t(lang, 'highPlus')}
              </span>
              <button
                className="btn"
                type="button"
                onClick={() => {
                  setResult(null)
                  setView('overview')
                  location.hash = ''
                }}
              >
                {t(lang, 'newCapture')}
              </button>
            </>
          ) : null}
          <button className="btn ghost" type="button" onClick={() => setLang(lang === 'en' ? 'ar' : 'en')}>
            {t(lang, 'language')}
          </button>
        </div>
      </header>

      {progress ? (
        <div className="progress-screen">
          <div className="card progress-card">
            <h3>{t(lang, 'analyzing')}</h3>
            <p className="muted">{progress.message}</p>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${progress.pct}%` }} />
            </div>
            <p className="muted">
              {progress.packets.toLocaleString()} {t(lang, 'packets')}
            </p>
          </div>
        </div>
      ) : !result ? (
        <Landing lang={lang} onFile={onFile} onSample={onSample} error={error} />
      ) : (
        <div className="workspace">
          <nav className="sidenav">
            {NAV.map((item) => {
              const Icon = item.icon
              return (
                <button
                  key={item.id}
                  className={`nav-item ${view === item.id ? 'active' : ''}`}
                  type="button"
                  onClick={() => {
                    setView(item.id)
                    location.hash = item.id
                  }}
                >
                  <Icon size={16} />
                  {t(lang, item.key)}
                </button>
              )
            })}
          </nav>
          <main className="main">
            {view === 'overview' ? <Overview result={result} lang={lang} /> : null}
            {view === 'graph' ? <GraphView result={result} lang={lang} /> : null}
            {view === 'flows' ? <FlowsView result={result} lang={lang} /> : null}
            {view === 'threats' ? <ThreatsView result={result} lang={lang} /> : null}
            {view === 'timeline' ? <TimelineView result={result} lang={lang} /> : null}
            {view === 'report' ? <ReportView result={result} lang={lang} /> : null}
          </main>
        </div>
      )}
    </div>
  )
}
