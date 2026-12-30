export function isPrivateIpv4(ip: string): boolean {
  const p = ip.split('.').map(Number)
  if (p.length !== 4 || p.some((n) => Number.isNaN(n))) return false
  const [a, b] = p
  if (a === 10) return true
  if (a === 127) return true
  if (a === 192 && b === 168) return true
  if (a === 172 && b! >= 16 && b! <= 31) return true
  if (a === 169 && b === 254) return true
  return false
}

export function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase()
  return (
    lower === '::1' ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80:') ||
    lower.startsWith('::ffff:')
  )
}

export function isPrivateIp(ip: string): boolean {
  return ip.includes(':') ? isPrivateIpv6(ip) : isPrivateIpv4(ip)
}

export function isMulticast(ip: string): boolean {
  if (ip.includes(':')) return ip.toLowerCase().startsWith('ff')
  const a = Number(ip.split('.')[0])
  return a >= 224 && a <= 239
}

export function isBroadcast(ip: string): boolean {
  return ip === '255.255.255.255' || ip.endsWith('.255')
}

export function hostRole(ip: string): 'internal' | 'external' | 'gateway' | 'multicast' {
  if (isMulticast(ip) || isBroadcast(ip)) return 'multicast'
  if (isPrivateIp(ip)) {
    if (ip.endsWith('.1') || ip.endsWith('.254')) return 'gateway'
    return 'internal'
  }
  return 'external'
}

const SERVICES: Record<number, string> = {
  20: 'ftp-data',
  21: 'ftp',
  22: 'ssh',
  23: 'telnet',
  25: 'smtp',
  53: 'dns',
  67: 'dhcp',
  68: 'dhcp',
  80: 'http',
  110: 'pop3',
  123: 'ntp',
  143: 'imap',
  161: 'snmp',
  389: 'ldap',
  443: 'https',
  445: 'smb',
  465: 'smtps',
  587: 'submission',
  993: 'imaps',
  995: 'pop3s',
  1433: 'mssql',
  1521: 'oracle',
  3306: 'mysql',
  3389: 'rdp',
  5432: 'postgres',
  5900: 'vnc',
  6379: 'redis',
  8080: 'http-alt',
  8443: 'https-alt',
}

export function serviceName(port: number): string {
  return SERVICES[port] ?? (port < 1024 ? `port-${port}` : 'ephemeral')
}

export function wellKnownApp(proto: string, sport: number, dport: number): string | undefined {
  const ports = [sport, dport]
  if (ports.includes(53)) return 'DNS'
  if (ports.includes(80) || ports.includes(8080)) return 'HTTP'
  if (ports.includes(443) || ports.includes(8443)) return 'TLS'
  if (ports.includes(21)) return 'FTP'
  if (ports.includes(23)) return 'Telnet'
  if (ports.includes(22)) return 'SSH'
  if (ports.includes(25) || ports.includes(587)) return 'SMTP'
  if (ports.includes(445)) return 'SMB'
  if (ports.includes(3389)) return 'RDP'
  if (proto === 'ICMP' || proto === 'ICMPv6') return proto
  if (proto === 'ARP') return 'ARP'
  return undefined
}
