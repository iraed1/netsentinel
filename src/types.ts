export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export type CaptureFormat = 'pcap' | 'pcapng'

export type TransportProto = 'TCP' | 'UDP' | 'ICMP' | 'ICMPv6' | 'ARP' | 'OTHER'

export interface EthernetLayer {
  dst: string
  src: string
  etherType: number
  vlan?: number
}

export interface ArpLayer {
  opcode: number
  senderMac: string
  senderIp: string
  targetMac: string
  targetIp: string
}

export interface IpLayer {
  version: 4 | 6
  src: string
  dst: string
  protocol: number
  ttl: number
  length: number
  fragmented: boolean
  headerLength: number
}

export interface TcpLayer {
  srcPort: number
  dstPort: number
  seq: number
  ack: number
  flags: number
  window: number
  headerLength: number
  payloadOffset: number
  payloadLength: number
}

export interface UdpLayer {
  srcPort: number
  dstPort: number
  length: number
  payloadOffset: number
  payloadLength: number
}

export interface IcmpLayer {
  type: number
  code: number
}

export interface DnsQuestion {
  name: string
  type: number
  class: number
}

export interface DnsAnswer {
  name: string
  type: number
  class: number
  ttl: number
  data: string
}

export interface DnsLayer {
  id: number
  qr: boolean
  opcode: number
  rcode: number
  questions: DnsQuestion[]
  answers: DnsAnswer[]
  truncated: boolean
}

export interface HttpLayer {
  kind: 'request' | 'response'
  method?: string
  path?: string
  status?: number
  host?: string
  userAgent?: string
  authorization?: string
  contentType?: string
  contentLength?: number
  bodyPreview?: string
}

export interface TlsClientHello {
  recordVersion: number
  handshakeVersion: number
  cipherSuites: number[]
  extensions: number[]
  curves: number[]
  pointFormats: number[]
  sni?: string
  alpn: string[]
  ja3: string
  ja3Hash: string
}

export interface FtpLayer {
  command?: string
  argument?: string
  replyCode?: number
  text: string
}

export interface DecodedPacket {
  index: number
  ts: number
  capLen: number
  origLen: number
  raw: Uint8Array
  ethernet?: EthernetLayer
  arp?: ArpLayer
  ip?: IpLayer
  tcp?: TcpLayer
  udp?: UdpLayer
  icmp?: IcmpLayer
  dns?: DnsLayer
  http?: HttpLayer
  tls?: TlsClientHello
  ftp?: FtpLayer
  telnetPreview?: string
  appProto: string
  payloadEntropy: number
  payloadPreview: string
}

export interface PacketSummary {
  index: number
  ts: number
  capLen: number
  origLen: number
  src: string
  dst: string
  srcPort?: number
  dstPort?: number
  proto: string
  appProto: string
  info: string
  flags?: string
  length: number
}

export interface FlowRecord {
  id: string
  proto: TransportProto
  src: string
  dst: string
  srcPort: number
  dstPort: number
  start: number
  end: number
  packets: number
  bytes: number
  packetsFwd: number
  packetsRev: number
  bytesFwd: number
  bytesRev: number
  tcpFlags: number
  syn: number
  synAck: number
  fin: number
  rst: number
  packetIndexes: number[]
  appProto: string
  sni?: string
  ja3?: string
  ja3Hash?: string
  dnsNames: string[]
  httpHosts: string[]
  meanPayloadEntropy: number
  periodicity?: PeriodicityStats
  anomalyScore: number
  internalSrc: boolean
  internalDst: boolean
}

export interface PeriodicityStats {
  samples: number
  meanIntervalMs: number
  stdevMs: number
  jitter: number
  score: number
}

export interface HostNode {
  id: string
  ip: string
  macs: string[]
  packets: number
  bytes: number
  role: 'internal' | 'external' | 'gateway' | 'multicast'
  protocols: string[]
  findings: number
}

export interface ConversationEdge {
  id: string
  source: string
  target: string
  packets: number
  bytes: number
  proto: string
  appProto: string
  dstPort: number
}

export interface ProtocolCount {
  name: string
  packets: number
  bytes: number
}

export interface TalkerStat {
  ip: string
  packets: number
  bytes: number
}

export interface PortStat {
  port: number
  proto: string
  service: string
  packets: number
  bytes: number
}

export interface TimeBucket {
  t: number
  packets: number
  bytes: number
  findings: number
}

export interface DashboardStats {
  packets: number
  bytes: number
  flows: number
  hosts: number
  durationMs: number
  start: number
  end: number
  protocols: ProtocolCount[]
  appProtocols: ProtocolCount[]
  topTalkers: TalkerStat[]
  topPorts: PortStat[]
  timeline: TimeBucket[]
  tcpFlags: { syn: number; synAck: number; fin: number; rst: number; ack: number }
  dnsQueries: number
  tlsHellos: number
  httpRequests: number
}

export interface MitreRef {
  id: string
  name: string
  tactic: string
}

export interface EvidenceItem {
  label: string
  value: string
}

export interface Finding {
  id: string
  detector: string
  title: string
  titleAr: string
  severity: Severity
  confidence: number
  mitre: MitreRef[]
  summary: string
  summaryAr: string
  evidence: EvidenceItem[]
  remediation: string[]
  remediationAr: string[]
  hosts: string[]
  flowIds: string[]
  packetIndexes: number[]
  firstSeen: number
  lastSeen: number
}

export interface TimelineEvent {
  id: string
  ts: number
  kind: 'finding' | 'milestone'
  severity?: Severity
  title: string
  titleAr: string
  detail: string
  findingId?: string
}

export interface CaptureMeta {
  fileName: string
  fileSize: number
  format: CaptureFormat
  linkType: number
  snapLen: number
  packetCount: number
  decodedCount: number
  truncated: boolean
  start: number
  end: number
  durationMs: number
  parseMs: number
  warnings: string[]
}

export interface AnalysisResult {
  meta: CaptureMeta
  packets: PacketSummary[]
  rawPackets: Uint8Array[]
  decoded: DecodedPacket[]
  stats: DashboardStats
  flows: FlowRecord[]
  hosts: HostNode[]
  conversations: ConversationEdge[]
  findings: Finding[]
  timeline: TimelineEvent[]
}

export interface AnalyzeProgress {
  phase: 'parse' | 'decode' | 'flows' | 'detect' | 'finalize'
  pct: number
  packets: number
  message: string
}

export const TCP_FIN = 0x01
export const TCP_SYN = 0x02
export const TCP_RST = 0x04
export const TCP_PSH = 0x08
export const TCP_ACK = 0x10
export const TCP_URG = 0x20
