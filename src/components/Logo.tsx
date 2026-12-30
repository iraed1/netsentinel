export function Logo({ size = 36 }: { size?: number }) {
  return (
    <svg className="logo" width={size} height={size} viewBox="0 0 64 64" fill="none" aria-hidden>
      <path d="M32 6 L54 15 V30 C54 43.5 44.5 54.5 32 59 C19.5 54.5 10 43.5 10 30 V15 Z" fill="#0e1a2e" stroke="#2dd4bf" strokeWidth="2.2" />
      <circle cx="32" cy="30" r="8" stroke="#38bdf8" strokeWidth="2" />
      <circle cx="32" cy="30" r="2.6" fill="#2dd4bf" />
      <path d="M32 16.5 V22 M32 38 V44.5 M18.5 30 H24 M40 30 H45.5" stroke="#38bdf8" strokeWidth="1.8" strokeLinecap="round" />
    </svg>
  )
}
