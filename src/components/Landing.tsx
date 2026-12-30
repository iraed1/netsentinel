import { useRef, useState } from 'react'
import { FileSearch, Lock, Radar, Shield, Upload } from 'lucide-react'
import { t, type Lang } from '../i18n'

const SAMPLES = [
  { file: 'enterprise-incident.pcap', title: 'sampleIncident', desc: 'sampleIncidentDesc' },
  { file: 'benign-office.pcap', title: 'sampleBenign', desc: 'sampleBenignDesc' },
  { file: 'web-pcapng.pcapng', title: 'samplePcapng', desc: 'samplePcapngDesc' },
] as const

export function Landing({
  lang,
  onFile,
  onSample,
  error,
}: {
  lang: Lang
  onFile: (file: File) => void
  onSample: (file: string) => void
  error?: string
}) {
  const input = useRef<HTMLInputElement>(null)
  const [active, setActive] = useState(false)

  return (
    <div className="landing">
      <div className="hero-kicker">
        <Lock size={14} /> {t(lang, 'privacy')}
      </div>
      <h2>{t(lang, 'tagline')}</h2>
      <p className="lead">
        {lang === 'ar'
          ? 'حلّل التقاطات الشبكة كما يفعل محلل مركز العمليات: تشريح الحزم، التدفقات، الرسم البياني، والكشف القابل للتفسير — دون رفع الملف.'
          : 'Analyze captures the way a SOC analyst would: packet dissection, conversations, a live host graph, and explainable detections — without uploading the file.'}
      </p>

      <div
        className={`dropzone ${active ? 'active' : ''}`}
        onDragOver={(e) => {
          e.preventDefault()
          setActive(true)
        }}
        onDragLeave={() => setActive(false)}
        onDrop={(e) => {
          e.preventDefault()
          setActive(false)
          const file = e.dataTransfer.files[0]
          if (file) onFile(file)
        }}
      >
        <Upload size={28} color="#2dd4bf" />
        <h3>{t(lang, 'dropTitle')}</h3>
        <p>{t(lang, 'dropHint')}</p>
        <button className="btn primary" type="button" onClick={() => input.current?.click()}>
          {t(lang, 'browse')}
        </button>
        <input
          ref={input}
          type="file"
          accept=".pcap,.pcapng,.cap,application/vnd.tcpdump.pcap"
          hidden
          onChange={(e) => {
            const file = e.target.files?.[0]
            if (file) onFile(file)
          }}
        />
        {error ? <p style={{ color: '#fca5a5', marginTop: 14 }}>{error}</p> : null}
      </div>

      <h3 style={{ marginTop: 28, marginBottom: 0 }}>{t(lang, 'samples')}</h3>
      <div className="sample-grid">
        {SAMPLES.map((s) => (
          <button key={s.file} className="sample-card" type="button" onClick={() => onSample(s.file)}>
            <strong>{t(lang, s.title)}</strong>
            <span>{t(lang, s.desc)}</span>
          </button>
        ))}
      </div>

      <h3 style={{ marginTop: 36 }}>{t(lang, 'featuresTitle')}</h3>
      <div className="feature-grid">
        <div className="feature-card">
          <FileSearch size={18} color="#38bdf8" />
          <h4>{t(lang, 'featParse')}</h4>
          <p>{t(lang, 'featParseDesc')}</p>
        </div>
        <div className="feature-card">
          <Radar size={18} color="#2dd4bf" />
          <h4>{t(lang, 'featDetect')}</h4>
          <p>{t(lang, 'featDetectDesc')}</p>
        </div>
        <div className="feature-card">
          <Shield size={18} color="#fbbf24" />
          <h4>{t(lang, 'featMl')}</h4>
          <p>{t(lang, 'featMlDesc')}</p>
        </div>
        <div className="feature-card">
          <Lock size={18} color="#34d399" />
          <h4>{t(lang, 'featPrivacy')}</h4>
          <p>{t(lang, 'featPrivacyDesc')}</p>
        </div>
      </div>
      <p className="footer-note">{t(lang, 'author')} · GitHub @iraed1 · University of Jeddah</p>
    </div>
  )
}
