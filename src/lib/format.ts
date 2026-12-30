export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(2)} MB`
  return `${(n / 1024 ** 3).toFixed(2)} GB`
}

export function formatNumber(n: number): string {
  return new Intl.NumberFormat('en-US').format(n)
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)} ms`
  const s = ms / 1000
  if (s < 60) return `${s.toFixed(2)} s`
  const m = Math.floor(s / 60)
  const rem = s - m * 60
  if (m < 60) return `${m}m ${rem.toFixed(0)}s`
  const h = Math.floor(m / 60)
  return `${h}h ${m % 60}m`
}

export function formatTs(ts: number, locale = 'en'): string {
  if (!ts) return '—'
  return new Date(ts).toLocaleString(locale === 'ar' ? 'ar-SA' : 'en-GB', {
    hour12: false,
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export function formatTsShort(ts: number): string {
  if (!ts) return '—'
  const d = new Date(ts)
  return d.toISOString().slice(11, 23)
}

export function pct(n: number): string {
  return `${Math.round(n * 100)}%`
}

export function downloadBlob(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}
