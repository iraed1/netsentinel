import { stringEntropy } from '../lib/bytes'
import { isPrivateIp, serviceName } from '../lib/ip'
import { tlsVersionLabel } from '../parse/tls'
import type { DecodedPacket, Finding, FlowRecord, HostNode, Severity } from '../types'
import { TCP_ACK, TCP_SYN } from '../types'
import { trainIsolationForest, zscoreNormalize } from './iforest'

const KNOWN_BAD_JA3: Record<string, string> = {
  e7d705a3286e19ea42f587b344ee6865: 'TrickBot / historically observed malware client',
  '6734f37431670b3ab4292b8f60f29984': 'TrickBot variant',
  a0e9f5d64349fb13191bc781f81f42e1: 'Cobalt Strike / jQuery malleable profile (historical)',
  '51c64c77e60f3980eea90869b68c58a8': 'Metasploit / common offensive TLS stack',
}

let findingSeq = 0

export function runDetectors(
  packets: DecodedPacket[],
  flows: FlowRecord[],
  hosts: HostNode[],
): Finding[] {
  findingSeq = 0
  const findings: Finding[] = []
  findings.push(...detectPortScans(packets, flows))
  findings.push(...detectDnsTunneling(packets))
  findings.push(...detectBeaconing(flows))
  findings.push(...detectArpSpoof(packets))
  findings.push(...detectCleartextCreds(packets))
  findings.push(...detectSuspiciousTls(packets, flows))
  findings.push(...detectLargeOutbound(flows))
  findings.push(...scoreAnomalies(flows, findings))

  const hostHits = new Map<string, number>()
  for (const f of findings) {
    for (const h of f.hosts) hostHits.set(h, (hostHits.get(h) ?? 0) + 1)
  }
  for (const host of hosts) host.findings = hostHits.get(host.ip) ?? 0

  return findings
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.confidence - a.confidence)
    .map((f, i) => ({ ...f, id: `F-${String(i + 1).padStart(3, '0')}` }))
}

function detectPortScans(packets: DecodedPacket[], flows: FlowRecord[]): Finding[] {
  const out: Finding[] = []
  const synByPair = new Map<string, { ports: Set<number>; packets: number[]; first: number; last: number; syn: number; synAck: number }>()
  const synBySrcPort = new Map<string, { hosts: Set<string>; packets: number[]; first: number; last: number }>()

  for (const pkt of packets) {
    if (!pkt.tcp || !pkt.ip) continue
    const syn = (pkt.tcp.flags & TCP_SYN) !== 0
    const ack = (pkt.tcp.flags & TCP_ACK) !== 0
    if (!syn) continue
    if (!ack) {
      const pair = `${pkt.ip.src}>${pkt.ip.dst}`
      let rec = synByPair.get(pair)
      if (!rec) {
        rec = { ports: new Set(), packets: [], first: pkt.ts, last: pkt.ts, syn: 0, synAck: 0 }
        synByPair.set(pair, rec)
      }
      rec.last = pkt.ts
      rec.packets.push(pkt.index)
      rec.ports.add(pkt.tcp.dstPort)
      rec.syn++
    } else {
      const pair = `${pkt.ip.dst}>${pkt.ip.src}`
      const rec = synByPair.get(pair)
      if (rec) {
        rec.synAck++
        rec.last = pkt.ts
        rec.packets.push(pkt.index)
      }
    }

    if (!ack) {
      const key = `${pkt.ip.src}|${pkt.tcp.dstPort}`
      let h = synBySrcPort.get(key)
      if (!h) {
        h = { hosts: new Set(), packets: [], first: pkt.ts, last: pkt.ts }
        synBySrcPort.set(key, h)
      }
      h.hosts.add(pkt.ip.dst)
      h.packets.push(pkt.index)
      h.last = pkt.ts
    }
  }

  for (const [pair, rec] of synByPair) {
    const [src, dst] = pair.split('>')
    const unique = rec.ports.size
    const completed = rec.synAck
    const synOnlyRatio = rec.syn ? 1 - completed / Math.max(rec.syn, 1) : 0
    if (unique >= 12 && synOnlyRatio >= 0.6) {
      const window = rec.last - rec.first
      out.push(
        finding({
          detector: 'port-scan-vertical',
          title: `Vertical SYN scan from ${src} against ${dst}`,
          titleAr: `مسح منافذ عمودي من ${src} ضد ${dst}`,
          severity: unique >= 40 ? 'critical' : unique >= 20 ? 'high' : 'medium',
          confidence: Math.min(0.98, 0.55 + unique / 80 + synOnlyRatio * 0.2),
          mitre: [
            { id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery' },
            { id: 'T1595.001', name: 'Scanning IP Blocks', tactic: 'Reconnaissance' },
          ],
          summary: `${src} sent SYN probes to ${unique} distinct ports on ${dst} with a ${(synOnlyRatio * 100).toFixed(0)}% incomplete-handshake ratio, consistent with a TCP SYN scan.`,
          summaryAr: `أرسل ${src} مجسات SYN إلى ${unique} منفذاً مختلفاً على ${dst} بنسبة مصافحة غير مكتملة ${(synOnlyRatio * 100).toFixed(0)}٪، وهو نمط مسح SYN.`,
          evidence: [
            { label: 'Scanner', value: src! },
            { label: 'Target', value: dst! },
            { label: 'Unique destination ports', value: String(unique) },
            { label: 'SYN packets', value: String(rec.syn) },
            { label: 'SYN-ACK replies', value: String(completed) },
            { label: 'Window', value: `${(window / 1000).toFixed(2)} s` },
            { label: 'Sample ports', value: [...rec.ports].slice(0, 16).join(', ') },
          ],
          remediation: [
            'Confirm whether the source is an authorized vulnerability scanner.',
            'Block or rate-limit the scanner at the perimeter and host firewall.',
            'Review exposed services on the target and close unused listeners.',
            'Hunt for follow-on exploitation against any ports that answered.',
          ],
          remediationAr: [
            'تحقق مما إذا كان المصدر ماسحاً مصرحاً به.',
            'احظر الماسح أو قيّد معدله على الجدار الناري.',
            'راجع الخدمات المكشوفة وأغلق المنافذ غير المستخدمة.',
            'ابحث عن استغلال لاحق للمنافذ التي استجابت.',
          ],
          hosts: [src!, dst!],
          flowIds: flows.filter((f) => f.src === src && f.dst === dst).map((f) => f.id).slice(0, 40),
          packetIndexes: rec.packets.slice(0, 80),
          firstSeen: rec.first,
          lastSeen: rec.last,
        }),
      )
    }
  }

  for (const [key, rec] of synBySrcPort) {
    const [src, portStr] = key.split('|')
    const port = Number(portStr)
    if (rec.hosts.size >= 8) {
      out.push(
        finding({
          detector: 'port-scan-horizontal',
          title: `Horizontal sweep from ${src} on port ${port}/${serviceName(port)}`,
          titleAr: `مسح أفقي من ${src} على المنفذ ${port}`,
          severity: rec.hosts.size >= 20 ? 'high' : 'medium',
          confidence: Math.min(0.96, 0.5 + rec.hosts.size / 40),
          mitre: [{ id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery' }],
          summary: `${src} probed TCP/${port} on ${rec.hosts.size} distinct hosts, a classic horizontal sweep for a single service.`,
          summaryAr: `فحص ${src} المنفذ TCP/${port} على ${rec.hosts.size} مضيفاً، وهو مسح أفقي لخدمة واحدة.`,
          evidence: [
            { label: 'Scanner', value: src! },
            { label: 'Port', value: `${port} (${serviceName(port)})` },
            { label: 'Distinct targets', value: String(rec.hosts.size) },
            { label: 'Targets', value: [...rec.hosts].slice(0, 12).join(', ') },
          ],
          remediation: [
            'Identify the scanning host and isolate it if it is not an approved scanner.',
            'Ensure the targeted service is patched and not exposed beyond its trust zone.',
            'Enable scan detection on IDS/IPS and east-west firewalls.',
          ],
          remediationAr: [
            'حدد المضيف الماسح واعزله إن لم يكن ماسحاً معتمداً.',
            'تأكد من ترقيع الخدمة وعدم كشفها خارج نطاق الثقة.',
            'فعّل كشف المسح على أنظمة IDS/IPS والجدران الداخلية.',
          ],
          hosts: [src!, ...[...rec.hosts].slice(0, 8)],
          flowIds: [],
          packetIndexes: rec.packets.slice(0, 80),
          firstSeen: rec.first,
          lastSeen: rec.last,
        }),
      )
    }
  }

  return out
}

function detectDnsTunneling(packets: DecodedPacket[]): Finding[] {
  const byParent = new Map<
    string,
    {
      queries: { name: string; ts: number; index: number; entropy: number; labelLen: number; qtype: number; src: string }[]
    }
  >()

  for (const pkt of packets) {
    if (!pkt.dns || pkt.dns.qr || !pkt.ip) continue
    for (const q of pkt.dns.questions) {
      const parent = parentDomain(q.name)
      const labels = q.name.split('.')
      const sub = labels.slice(0, Math.max(0, labels.length - 2)).join('.')
      const entropy = stringEntropy(sub.replace(/\./g, ''))
      const labelLen = Math.max(0, ...labels.slice(0, -2).map((l) => l.length), sub.length)
      let rec = byParent.get(parent)
      if (!rec) {
        rec = { queries: [] }
        byParent.set(parent, rec)
      }
      rec.queries.push({
        name: q.name,
        ts: pkt.ts,
        index: pkt.index,
        entropy,
        labelLen,
        qtype: q.type,
        src: pkt.ip.src,
      })
    }
  }

  const out: Finding[] = []
  for (const [parent, rec] of byParent) {
    if (rec.queries.length < 8) continue
    const unique = new Set(rec.queries.map((q) => q.name)).size
    const avgEntropy = rec.queries.reduce((s, q) => s + q.entropy, 0) / rec.queries.length
    const longLabels = rec.queries.filter((q) => q.labelLen >= 24).length
    const txtish = rec.queries.filter((q) => q.qtype === 16 || q.qtype === 10 || q.qtype === 5).length
    const uniqueRatio = unique / rec.queries.length
    const suspicious =
      (avgEntropy >= 3.4 && uniqueRatio >= 0.6 && rec.queries.length >= 12) ||
      (longLabels / rec.queries.length >= 0.4 && uniqueRatio >= 0.5) ||
      (txtish / rec.queries.length >= 0.5 && rec.queries.length >= 10 && uniqueRatio >= 0.5)

    if (!suspicious) continue
    const srcs = [...new Set(rec.queries.map((q) => q.src))]
    const severity: Severity = avgEntropy >= 3.8 && rec.queries.length >= 25 ? 'critical' : 'high'
    out.push(
      finding({
        detector: 'dns-tunnel',
        title: `Possible DNS tunneling / exfiltration via ${parent}`,
        titleAr: `احتمال نفق DNS / تسريب عبر ${parent}`,
        severity,
        confidence: Math.min(0.97, 0.45 + avgEntropy / 10 + uniqueRatio * 0.25 + rec.queries.length / 200),
        mitre: [
          { id: 'T1071.004', name: 'Application Layer Protocol: DNS', tactic: 'Command and Control' },
          { id: 'T1048.003', name: 'Exfiltration Over Unencrypted Non-C2 Protocol', tactic: 'Exfiltration' },
        ],
        summary: `${rec.queries.length} queries to ${parent} show high subdomain entropy (${avgEntropy.toFixed(2)} bits), ${unique} unique names, and ${longLabels} long labels — typical of encoded DNS tunnels.`,
        summaryAr: `${rec.queries.length} استعلاماً إلى ${parent} بإنتروبيا نطاق فرعي ${avgEntropy.toFixed(2)} و${unique} اسماً فريداً، وهو نمط أنفاق DNS.`,
        evidence: [
          { label: 'Parent domain', value: parent },
          { label: 'Query volume', value: String(rec.queries.length) },
          { label: 'Unique QNAMEs', value: String(unique) },
          { label: 'Mean label entropy', value: avgEntropy.toFixed(3) },
          { label: 'Long labels (≥24)', value: String(longLabels) },
          { label: 'TXT/NULL/CNAME share', value: `${((txtish / rec.queries.length) * 100).toFixed(0)}%` },
          { label: 'Sources', value: srcs.join(', ') },
          { label: 'Example QNAME', value: rec.queries[0]!.name },
        ],
        remediation: [
          'Inspect the querying hosts for DNS tunneling tools (iodine, dnscat2, custom implants).',
          'Sinkhole or block the parent domain and review recursive resolver logs.',
          'Enforce DNS egress through an inspecting resolver; alert on high-entropy labels.',
          'If confirmed, rotate credentials that may have left via the tunnel.',
        ],
        remediationAr: [
          'افحص الأجهزة المستعلمة بحثاً عن أدوات أنفاق DNS.',
          'احظر النطاق الأصل وراجع سجلات المحلل.',
          'افرض خروج DNS عبر محلل فاحص ونبّه على التسميات عالية الإنتروبيا.',
          'عند التأكيد، دوّر بيانات الاعتماد التي قد تكون سُرّبت.',
        ],
        hosts: srcs,
        flowIds: [],
        packetIndexes: rec.queries.map((q) => q.index).slice(0, 80),
        firstSeen: rec.queries[0]!.ts,
        lastSeen: rec.queries[rec.queries.length - 1]!.ts,
      }),
    )
  }
  return out
}

function detectBeaconing(flows: FlowRecord[]): Finding[] {
  const groups = new Map<string, FlowRecord[]>()
  for (const flow of flows) {
    if (flow.proto !== 'TCP' && flow.proto !== 'UDP') continue
    const key = `${flow.src}|${flow.dst}|${flow.dstPort}|${flow.proto}`
    const list = groups.get(key) ?? []
    list.push(flow)
    groups.set(key, list)
  }

  const out: Finding[] = []
  for (const group of groups.values()) {
    const starts = group.map((f) => f.start).sort((a, b) => a - b)
    const stats = intervalStats(starts)
    if (!stats) continue
    if (stats.samples < 8) continue
    if (stats.jitter > 0.22) continue
    if (stats.meanIntervalMs < 1000 || stats.meanIntervalMs > 15 * 60 * 1000) continue
    const flow = group[0]!
    const bytes = group.reduce((s, f) => s + f.bytes, 0)
    const packets = group.reduce((s, f) => s + f.packets, 0)
    if (bytes / Math.max(packets, 1) > 2500 && starts.length < 20) continue
    const external = !flow.internalDst || !isPrivateIp(flow.dst)
    const severity: Severity = stats.jitter < 0.08 && external ? 'high' : 'medium'
    const sni = group.find((f) => f.sni)?.sni
    const ja3 = group.find((f) => f.ja3Hash)?.ja3Hash
    out.push(
      finding({
        detector: 'c2-beacon',
        title: `Periodic beaconing ${flow.src} → ${flow.dst}:${flow.dstPort}`,
        titleAr: `منارة دورية ${flow.src} → ${flow.dst}:${flow.dstPort}`,
        severity,
        confidence: Math.min(0.95, 0.5 + stats.score * 0.35 + Math.min(stats.samples, 30) / 100),
        mitre: [
          { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control' },
          { id: 'T1573', name: 'Encrypted Channel', tactic: 'Command and Control' },
        ],
        summary: `${stats.samples} check-ins from ${flow.src} to ${flow.dst}:${flow.dstPort} arrived every ${(stats.meanIntervalMs / 1000).toFixed(2)}s with jitter ${(stats.jitter * 100).toFixed(1)}%. Low jitter plus a stable interval is characteristic of C2 beacons.`,
        summaryAr: `${stats.samples} اتصالاً من ${flow.src} إلى ${flow.dst}:${flow.dstPort} كل ${(stats.meanIntervalMs / 1000).toFixed(2)} ث بتذبذب ${(stats.jitter * 100).toFixed(1)}٪، وهو نمط منارات القيادة والسيطرة.`,
        evidence: [
          { label: 'Source', value: flow.src },
          { label: 'Destination', value: `${flow.dst}:${flow.dstPort}` },
          { label: 'Sessions', value: String(group.length) },
          { label: 'Application', value: sni ? `${flow.appProto} (${sni})` : flow.appProto },
          { label: 'Samples', value: String(stats.samples) },
          { label: 'Mean interval', value: `${(stats.meanIntervalMs / 1000).toFixed(3)} s` },
          { label: 'Std. deviation', value: `${(stats.stdevMs / 1000).toFixed(3)} s` },
          { label: 'Jitter (σ/μ)', value: stats.jitter.toFixed(3) },
          { label: 'JA3', value: ja3 ?? '—' },
        ],
        remediation: [
          'Isolate the source host and collect memory / autoruns for implant triage.',
          'Block the destination IP/SNI at the proxy and firewall.',
          'Search the estate for the same JA3, SNI, and interval.',
          'Review proxy logs for matching user-agents and URI patterns.',
        ],
        remediationAr: [
          'اعزل المضيف المصدر واجمع أدلة الذاكرة.',
          'احظر عنوان الوجهة / SNI على الوكيل والجدار الناري.',
          'ابحث في الشبكة عن نفس JA3 وSNI والفاصل الزمني.',
          'راجع سجلات الوكيل لأنماط URI ووكيل المستخدم.',
        ],
        hosts: [flow.src, flow.dst],
        flowIds: group.map((f) => f.id).slice(0, 40),
        packetIndexes: group.flatMap((f) => f.packetIndexes).slice(0, 60),
        firstSeen: starts[0]!,
        lastSeen: starts[starts.length - 1]!,
      }),
    )
  }
  return out
}

function intervalStats(times: number[]): { samples: number; meanIntervalMs: number; stdevMs: number; jitter: number; score: number } | undefined {
  if (times.length < 6) return undefined
  const intervals: number[] = []
  for (let i = 1; i < times.length; i++) intervals.push(times[i]! - times[i - 1]!)
  const mean = intervals.reduce((s, x) => s + x, 0) / intervals.length
  if (mean < 200) return undefined
  const variance = intervals.reduce((s, x) => s + (x - mean) ** 2, 0) / intervals.length
  const stdev = Math.sqrt(variance)
  const jitter = mean > 0 ? stdev / mean : 1
  return { samples: times.length, meanIntervalMs: mean, stdevMs: stdev, jitter, score: Math.max(0, 1 - jitter) }
}

function detectArpSpoof(packets: DecodedPacket[]): Finding[] {
  const ipToMacs = new Map<string, Map<string, { count: number; first: number; last: number; packets: number[] }>>()
  for (const pkt of packets) {
    if (!pkt.arp) continue
    if (pkt.arp.senderIp === '0.0.0.0') continue
    let macs = ipToMacs.get(pkt.arp.senderIp)
    if (!macs) {
      macs = new Map()
      ipToMacs.set(pkt.arp.senderIp, macs)
    }
    let rec = macs.get(pkt.arp.senderMac)
    if (!rec) {
      rec = { count: 0, first: pkt.ts, last: pkt.ts, packets: [] }
      macs.set(pkt.arp.senderMac, rec)
    }
    rec.count++
    rec.last = pkt.ts
    rec.packets.push(pkt.index)
  }

  const out: Finding[] = []
  for (const [ip, macs] of ipToMacs) {
    if (macs.size < 2) continue
    const entries = [...macs.entries()].sort((a, b) => b[1].count - a[1].count)
    const packetsIdx = entries.flatMap((e) => e[1].packets).slice(0, 60)
    const first = Math.min(...entries.map((e) => e[1].first))
    const last = Math.max(...entries.map((e) => e[1].last))
    out.push(
      finding({
        detector: 'arp-spoof',
        title: `ARP spoofing: ${ip} claimed by ${macs.size} MAC addresses`,
        titleAr: `انتحال ARP: العنوان ${ip} تدّعيه ${macs.size} عناوين MAC`,
        severity: ip.endsWith('.1') || ip.endsWith('.254') ? 'critical' : 'high',
        confidence: 0.9,
        mitre: [
          { id: 'T1557.002', name: 'ARP Cache Poisoning', tactic: 'Credential Access' },
          { id: 'T1040', name: 'Network Sniffing', tactic: 'Credential Access' },
        ],
        summary: `Address ${ip} was advertised by multiple MAC addresses (${entries.map((e) => e[0]).join(', ')}). This is the classic signature of ARP cache poisoning used for on-path interception.`,
        summaryAr: `العنوان ${ip} أُعلن من عدة عناوين MAC. هذه بصمة تسميم ARP المستخدمة للاعتراض.`,
        evidence: entries.map(([mac, rec]) => ({
          label: mac,
          value: `${rec.count} advertisements`,
        })),
        remediation: [
          'Identify the host owning the unexpected MAC and isolate it.',
          'Flush ARP caches on affected hosts and the gateway.',
          'Enable Dynamic ARP Inspection / DHCP snooping on access switches.',
          'Hunt for follow-on credential capture or session hijacking.',
        ],
        remediationAr: [
          'حدد الجهاز صاحب عنوان MAC غير المتوقع واعزله.',
          'امسح جداول ARP على الأجهزة المتأثرة والبوابة.',
          'فعّل الفحص الديناميكي لـ ARP وتتبع DHCP على المبدلات.',
          'ابحث عن التقاط بيانات اعتماد أو اختطاف جلسات لاحق.',
        ],
        hosts: [ip],
        flowIds: [],
        packetIndexes: packetsIdx,
        firstSeen: first,
        lastSeen: last,
      }),
    )
  }
  return out
}

function detectCleartextCreds(packets: DecodedPacket[]): Finding[] {
  const out: Finding[] = []
  for (const pkt of packets) {
    if (pkt.ftp?.command === 'PASS' || pkt.ftp?.command === 'USER') {
      const secret = pkt.ftp.command === 'PASS' ? redact(pkt.ftp.argument ?? '') : pkt.ftp.argument ?? ''
      out.push(
        finding({
          detector: 'cleartext-ftp',
          title: `Cleartext FTP ${pkt.ftp.command} from ${pkt.ip?.src ?? '?'}`,
          titleAr: `بيانات FTP غير مشفرة (${pkt.ftp.command})`,
          severity: pkt.ftp.command === 'PASS' ? 'high' : 'medium',
          confidence: 0.97,
          mitre: [
            { id: 'T1040', name: 'Network Sniffing', tactic: 'Credential Access' },
            { id: 'T1552', name: 'Unsecured Credentials', tactic: 'Credential Access' },
          ],
          summary: `FTP ${pkt.ftp.command} was observed in cleartext. Anyone on path can recover the credential.`,
          summaryAr: `لوحظ أمر FTP ${pkt.ftp.command} بنص واضح يمكن لأي طرف على المسار استعادته.`,
          evidence: [
            { label: 'Client', value: pkt.ip?.src ?? '—' },
            { label: 'Server', value: pkt.ip?.dst ?? '—' },
            { label: 'Command', value: pkt.ftp.command },
            { label: 'Value', value: secret },
          ],
          remediation: [
            'Disable FTP; migrate to SFTP or FTPS.',
            'Rotate the exposed account immediately.',
            'Search captures and logs for reuse of the same credential.',
          ],
          remediationAr: [
            'عطّل FTP وانتقل إلى SFTP أو FTPS.',
            'دوّر الحساب المكشوف فوراً.',
            'ابحث عن إعادة استخدام بيانات الاعتماد نفسها.',
          ],
          hosts: [pkt.ip?.src ?? '', pkt.ip?.dst ?? ''].filter(Boolean),
          flowIds: [],
          packetIndexes: [pkt.index],
          firstSeen: pkt.ts,
          lastSeen: pkt.ts,
        }),
      )
    }

    if (pkt.http?.authorization?.toLowerCase().startsWith('basic ')) {
      out.push(
        finding({
          detector: 'cleartext-http-basic',
          title: `HTTP Basic credentials to ${pkt.http.host ?? pkt.ip?.dst}`,
          titleAr: `بيانات اعتماد HTTP Basic غير مشفرة`,
          severity: 'high',
          confidence: 0.96,
          mitre: [{ id: 'T1040', name: 'Network Sniffing', tactic: 'Credential Access' }],
          summary: `An HTTP request carried an Authorization: Basic header. Base64 is encoding, not encryption.`,
          summaryAr: `حمل طلب HTTP ترويسة Authorization: Basic. ترميز Base64 ليس تشفيراً.`,
          evidence: [
            { label: 'Client', value: pkt.ip?.src ?? '—' },
            { label: 'Host', value: pkt.http.host ?? pkt.ip?.dst ?? '—' },
            { label: 'Path', value: pkt.http.path ?? '—' },
            { label: 'Header', value: redactBasic(pkt.http.authorization) },
          ],
          remediation: [
            'Serve the application exclusively over HTTPS.',
            'Rotate the exposed credential and review access logs.',
            'Prefer token or SSO authentication over Basic.',
          ],
          remediationAr: [
            'قدّم التطبيق عبر HTTPS فقط.',
            'دوّر بيانات الاعتماد وراجع سجلات الوصول.',
            'فضّل الرموز أو الدخول الموحد على Basic.',
          ],
          hosts: [pkt.ip?.src ?? '', pkt.ip?.dst ?? ''].filter(Boolean),
          flowIds: [],
          packetIndexes: [pkt.index],
          firstSeen: pkt.ts,
          lastSeen: pkt.ts,
        }),
      )
    }

    if (pkt.http?.kind === 'request' && pkt.http.bodyPreview && /pass(word)?=/i.test(pkt.http.bodyPreview)) {
      out.push(
        finding({
          detector: 'cleartext-http-form',
          title: `Cleartext password in HTTP form POST to ${pkt.http.host ?? pkt.ip?.dst}`,
          titleAr: `كلمة مرور بنص واضح في نموذج HTTP`,
          severity: 'high',
          confidence: 0.9,
          mitre: [{ id: 'T1040', name: 'Network Sniffing', tactic: 'Credential Access' }],
          summary: `An HTTP POST body contained a password field without transport encryption.`,
          summaryAr: `احتوى جسم طلب HTTP POST على حقل كلمة مرور دون تشفير النقل.`,
          evidence: [
            { label: 'Host', value: pkt.http.host ?? '—' },
            { label: 'Path', value: pkt.http.path ?? '—' },
            { label: 'Body preview', value: redactForm(pkt.http.bodyPreview) },
          ],
          remediation: ['Enforce HTTPS with HSTS.', 'Rotate submitted credentials.', 'Add Secure and HttpOnly cookie flags.'],
          remediationAr: ['افرض HTTPS مع HSTS.', 'دوّر بيانات الاعتماد المرسلة.', 'أضف أعلام Secure وHttpOnly.'],
          hosts: [pkt.ip?.src ?? '', pkt.ip?.dst ?? ''].filter(Boolean),
          flowIds: [],
          packetIndexes: [pkt.index],
          firstSeen: pkt.ts,
          lastSeen: pkt.ts,
        }),
      )
    }

    if (pkt.telnetPreview && /(login|password|passwd|username)/i.test(pkt.telnetPreview)) {
      out.push(
        finding({
          detector: 'cleartext-telnet',
          title: `Telnet authentication material from ${telnetClient(pkt)}`,
          titleAr: `مواد مصادقة Telnet غير مشفرة`,
          severity: 'high',
          confidence: 0.88,
          mitre: [{ id: 'T1040', name: 'Network Sniffing', tactic: 'Credential Access' }],
          summary: `Telnet session data included login or password prompts/values. Telnet provides no confidentiality.`,
          summaryAr: `تضمنت جلسة Telnet مطالبات أو قيم تسجيل دخول. Telnet لا يوفر سرية.`,
          evidence: [
            { label: 'Client', value: telnetClient(pkt) },
            { label: 'Server', value: pkt.tcp?.srcPort === 23 ? (pkt.ip?.src ?? '—') : (pkt.ip?.dst ?? '—') },
            { label: 'Preview', value: pkt.telnetPreview },
          ],
          remediation: ['Disable Telnet and require SSH.', 'Rotate any credentials used on the device.', 'Restrict management plane access.'],
          remediationAr: ['عطّل Telnet وافرض SSH.', 'دوّر بيانات الاعتماد المستخدمة.', 'قيّد الوصول إلى مستوى الإدارة.'],
          hosts: [pkt.ip?.src ?? '', pkt.ip?.dst ?? ''].filter(Boolean),
          flowIds: [],
          packetIndexes: [pkt.index],
          firstSeen: pkt.ts,
          lastSeen: pkt.ts,
        }),
      )
    }
  }
  return collapseSimilar(out)
}

function telnetClient(pkt: DecodedPacket): string {
  if (pkt.tcp?.srcPort === 23) return pkt.ip?.dst ?? '?'
  return pkt.ip?.src ?? '?'
}

function detectSuspiciousTls(packets: DecodedPacket[], flows: FlowRecord[]): Finding[] {
  const out: Finding[] = []
  for (const pkt of packets) {
    if (!pkt.tls || !pkt.ip) continue
    const reasons: string[] = []
    if (pkt.tls.handshakeVersion <= 0x0301) reasons.push(`legacy ${tlsVersionLabel(pkt.tls.handshakeVersion)}`)
    if (!pkt.tls.sni) reasons.push('missing SNI')
    if (pkt.tls.sni && /^\d+\.\d+\.\d+\.\d+$/.test(pkt.tls.sni)) reasons.push('SNI is a literal IP')
    const bad = KNOWN_BAD_JA3[pkt.tls.ja3Hash]
    if (bad) reasons.push(`JA3 matches ${bad}`)
    const dport = pkt.tcp?.dstPort ?? 0
    if (dport && dport !== 443 && dport !== 8443 && dport !== 993 && dport !== 995 && dport !== 465) {
      reasons.push(`TLS on unusual port ${dport}`)
    }
    if (!reasons.length) continue
    const flow = flows.find((f) => f.packetIndexes.includes(pkt.index))
    out.push(
      finding({
        detector: 'suspicious-tls',
        title: `Suspicious TLS ClientHello from ${pkt.ip.src}`,
        titleAr: `مصافحة TLS مشبوهة من ${pkt.ip.src}`,
        severity: bad || pkt.tls.handshakeVersion <= 0x0301 ? 'high' : 'medium',
        confidence: bad ? 0.86 : 0.72,
        mitre: [
          { id: 'T1573', name: 'Encrypted Channel', tactic: 'Command and Control' },
          { id: 'T1071.001', name: 'Web Protocols', tactic: 'Command and Control' },
        ],
        summary: `ClientHello from ${pkt.ip.src} to ${pkt.ip.dst} is unusual: ${reasons.join('; ')}.`,
        summaryAr: `مصافحة ClientHello من ${pkt.ip.src} إلى ${pkt.ip.dst} غير اعتيادية: ${reasons.join('؛ ')}.`,
        evidence: [
          { label: 'SNI', value: pkt.tls.sni ?? '(none)' },
          { label: 'Version', value: tlsVersionLabel(pkt.tls.handshakeVersion) },
          { label: 'JA3', value: pkt.tls.ja3 },
          { label: 'JA3 hash', value: pkt.tls.ja3Hash },
          { label: 'ALPN', value: pkt.tls.alpn.join(', ') || '—' },
          { label: 'Reasons', value: reasons.join('; ') },
        ],
        remediation: [
          'Validate the destination against threat intelligence and certificate transparency.',
          'Disable legacy TLS on clients and servers.',
          'If JA3 is associated with malware, isolate the host and hunt laterally.',
        ],
        remediationAr: [
          'تحقق من الوجهة عبر استخبارات التهديد وشفافية الشهادات.',
          'عطّل TLS القديم على العملاء والخوادم.',
          'إذا ارتبط JA3 ببرمجية خبيثة فاعزل المضيف.',
        ],
        hosts: [pkt.ip.src, pkt.ip.dst],
        flowIds: flow ? [flow.id] : [],
        packetIndexes: [pkt.index],
        firstSeen: pkt.ts,
        lastSeen: pkt.ts,
      }),
    )
  }
  return collapseSimilar(out)
}

function detectLargeOutbound(flows: FlowRecord[]): Finding[] {
  const out: Finding[] = []
  const outbound = flows.filter((f) => f.internalSrc && !f.internalDst && f.bytesFwd > 0)
  if (!outbound.length) return out
  const sizes = outbound.map((f) => f.bytesFwd).sort((a, b) => a - b)
  const p95 = sizes[Math.min(sizes.length - 1, Math.floor(sizes.length * 0.95))] ?? 0
  const threshold = Math.max(80_000, p95)
  for (const flow of outbound) {
    if (flow.bytesFwd < threshold) continue
    if (flow.bytesFwd < 50_000) continue
    out.push(
      finding({
        detector: 'large-outbound',
        title: `Large outbound transfer ${flow.src} → ${flow.dst}`,
        titleAr: `نقل صادر كبير ${flow.src} → ${flow.dst}`,
        severity: flow.bytesFwd > 5_000_000 ? 'high' : 'medium',
        confidence: 0.7,
        mitre: [
          { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration' },
          { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tactic: 'Exfiltration' },
        ],
        summary: `${flow.src} sent ${flow.bytesFwd} bytes to external host ${flow.dst}:${flow.dstPort} (${flow.appProto}). Volume exceeds the capture's outbound baseline.`,
        summaryAr: `أرسل ${flow.src} كمية ${flow.bytesFwd} بايت إلى المضيف الخارجي ${flow.dst}. الحجم يتجاوز خط الأساس.`,
        evidence: [
          { label: 'Bytes outbound', value: String(flow.bytesFwd) },
          { label: 'Bytes inbound', value: String(flow.bytesRev) },
          { label: 'Packets', value: String(flow.packets) },
          { label: 'Application', value: flow.sni ?? flow.appProto },
          { label: 'Threshold', value: String(threshold) },
        ],
        remediation: [
          'Confirm the transfer was authorized (backup, SaaS upload, update).',
          'If unexpected, isolate the host and preserve the capture.',
          'Review DLP and proxy logs for the same destination.',
        ],
        remediationAr: [
          'أكد أن النقل مصرح به.',
          'إن كان غير متوقع فاعزل المضيف واحفظ الالتقاط.',
          'راجع سجلات منع التسريب والوكيل لنفس الوجهة.',
        ],
        hosts: [flow.src, flow.dst],
        flowIds: [flow.id],
        packetIndexes: flow.packetIndexes.slice(0, 40),
        firstSeen: flow.start,
        lastSeen: flow.end,
      }),
    )
  }
  return out
}

function scoreAnomalies(flows: FlowRecord[], existing: Finding[]): Finding[] {
  if (flows.length < 8) {
    for (const f of flows) f.anomalyScore = 0
    return []
  }
  const features = flows.map((f) => [
    Math.log1p(f.bytes),
    Math.log1p(f.packets),
    Math.log1p(Math.max(0, f.end - f.start)),
    f.bytes / Math.max(f.packets, 1),
    f.bytesFwd / Math.max(f.bytes, 1),
    f.syn / Math.max(f.packets, 1),
    f.rst / Math.max(f.packets, 1),
    f.meanPayloadEntropy,
    f.dnsNames.length,
    f.periodicity?.score ?? 0,
    f.internalDst ? 0 : 1,
    f.dstPort,
  ])
  const norm = zscoreNormalize(features)
  const forest = trainIsolationForest(norm, 90, Math.min(256, norm.length), 2026)
  const scores = norm.map((row) => forest.score(row))
  for (let i = 0; i < flows.length; i++) flows[i]!.anomalyScore = scores[i]!

  const ranked = flows
    .map((f, i) => ({ f, score: scores[i]! }))
    .sort((a, b) => b.score - a.score)

  const already = new Set(existing.flatMap((e) => e.flowIds))
  const out: Finding[] = []
  for (const row of ranked.slice(0, 5)) {
    if (row.score < 0.62) continue
    if (already.has(row.f.id)) continue
    out.push(
      finding({
        detector: 'isolation-forest',
        title: `Anomalous flow ${row.f.src} → ${row.f.dst}:${row.f.dstPort}`,
        titleAr: `تدفق شاذ ${row.f.src} → ${row.f.dst}:${row.f.dstPort}`,
        severity: row.score >= 0.72 ? 'medium' : 'low',
        confidence: Math.min(0.85, row.score),
        mitre: [{ id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control' }],
        summary: `An isolation forest trained on this capture scored the flow ${row.score.toFixed(3)}. Features include volume, duration, flag mix, entropy, DNS fan-out, and periodicity.`,
        summaryAr: `سجّلت غابة العزل لهذا التدفق ${row.score.toFixed(3)} استناداً إلى الحجم والمدة والأعلام والإنتروبيا والدورية.`,
        evidence: [
          { label: 'Anomaly score', value: row.score.toFixed(3) },
          { label: 'Bytes / packets', value: `${row.f.bytes} / ${row.f.packets}` },
          { label: 'Duration', value: `${((row.f.end - row.f.start) / 1000).toFixed(2)} s` },
          { label: 'Mean payload entropy', value: row.f.meanPayloadEntropy.toFixed(3) },
          { label: 'Application', value: row.f.appProto },
        ],
        remediation: [
          'Treat unsupervised scores as leads, not verdicts.',
          'Pivot to the flow packets and compare with peer hosts.',
          'If the destination is unknown, enrich with passive DNS and WHOIS.',
        ],
        remediationAr: [
          'اعتبر درجات التعلم غير الخاضع للإشراف مؤشرات لا أحكاماً.',
          'انتقل إلى حزم التدفق وقارن مع الأجهزة النظيرة.',
          'إذا كانت الوجهة مجهولة فأثرها بـ DNS السلبي وWHOIS.',
        ],
        hosts: [row.f.src, row.f.dst],
        flowIds: [row.f.id],
        packetIndexes: row.f.packetIndexes.slice(0, 30),
        firstSeen: row.f.start,
        lastSeen: row.f.end,
      }),
    )
  }
  return out
}

function finding(partial: Omit<Finding, 'id'>): Finding {
  findingSeq++
  return { id: `F-${String(findingSeq).padStart(3, '0')}`, ...partial }
}

function severityRank(s: Severity): number {
  return { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[s]
}

function parentDomain(name: string): string {
  const parts = name.split('.').filter(Boolean)
  if (parts.length <= 2) return name
  return parts.slice(-2).join('.')
}

function redact(value: string): string {
  if (value.length <= 2) return '••'
  return `${value[0]}${'•'.repeat(Math.min(10, value.length - 1))}`
}

function redactBasic(header: string): string {
  return header.replace(/Basic\s+\S+/i, 'Basic [redacted]')
}

function redactForm(body: string): string {
  return body.replace(/(pass(word)?=)[^&\s]*/gi, '$1[redacted]')
}

function collapseSimilar(findings: Finding[]): Finding[] {
  const seen = new Set<string>()
  const out: Finding[] = []
  for (const f of findings) {
    const key = `${f.detector}|${f.hosts.join(',')}|${f.title}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push(f)
  }
  return out
}
