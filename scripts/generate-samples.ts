import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  arpPacket,
  ascii,
  dnsQuery,
  dnsResponse,
  ethFrame,
  httpRequest,
  httpResponse,
  icmpEcho,
  ipv4Packet,
  ipv6Packet,
  tcpSegment,
  tlsClientHello,
  udpDatagram,
  writePcap,
  writePcapng,
  type BuiltPacket,
} from '../src/capture/writer.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const OUT = join(ROOT, 'public', 'samples')

const MAC = {
  gw: '00:1a:2b:3c:4d:01',
  ws1: '00:1a:2b:3c:4d:21',
  ws2: '00:1a:2b:3c:4d:22',
  files: '00:1a:2b:3c:4d:10',
  dns: '00:1a:2b:3c:4d:53',
  bad: '00:1a:2b:3c:4d:66',
  attacker: '00:de:ad:be:ef:13',
  spoof: '00:aa:bb:cc:dd:99',
}

const IP = {
  gw: '10.10.0.1',
  ws1: '10.10.0.21',
  ws2: '10.10.0.22',
  files: '10.10.0.10',
  dns: '10.10.0.53',
  bad: '10.10.0.66',
  scanner: '198.51.100.23',
  c2: '203.0.113.88',
  web: '93.184.216.34',
  cdn: '198.51.100.80',
  exfil: '203.0.113.200',
}

const T0 = Date.UTC(2026, 2, 18, 8, 14, 0)

function main(): void {
  mkdirSync(OUT, { recursive: true })
  const incident = buildIncident()
  const benign = buildBenign()
  const pcapng = buildPcapngDemo()

  writeFileSync(join(OUT, 'enterprise-incident.pcap'), writePcap(incident))
  writeFileSync(join(OUT, 'benign-office.pcap'), writePcap(benign))
  writeFileSync(join(OUT, 'web-pcapng.pcapng'), writePcapng(pcapng))
  console.log(`Wrote samples to ${OUT}`)
  console.log(`  enterprise-incident.pcap  ${incident.length} packets`)
  console.log(`  benign-office.pcap        ${benign.length} packets`)
  console.log(`  web-pcapng.pcapng         ${pcapng.length} packets`)
}

function buildIncident(): BuiltPacket[] {
  const pkts: BuiltPacket[] = []
  let t = T0
  const add = (data: Uint8Array, dt = 3) => {
    t += dt
    pkts.push({ ts: t, data })
  }

  // ARP baseline
  add(ethFrame('ff:ff:ff:ff:ff:ff', MAC.ws1, 0x0806, arpPacket(1, MAC.ws1, IP.ws1, '00:00:00:00:00:00', IP.gw)))
  add(ethFrame(MAC.ws1, MAC.gw, 0x0806, arpPacket(2, MAC.gw, IP.gw, MAC.ws1, IP.ws1)))
  add(ethFrame('ff:ff:ff:ff:ff:ff', MAC.ws2, 0x0806, arpPacket(1, MAC.ws2, IP.ws2, '00:00:00:00:00:00', IP.files)))
  add(ethFrame(MAC.ws2, MAC.files, 0x0806, arpPacket(2, MAC.files, IP.files, MAC.ws2, IP.ws2)))

  // Benign DNS + HTTPS + HTTP from workstations
  const sites = [
    { host: 'www.office365.com', ip: '52.96.10.20' },
    { host: 'github.com', ip: '140.82.121.4' },
    { host: 'intranet.corp.local', ip: IP.files },
    { host: 'updates.microsoft.com', ip: '20.190.128.10' },
  ]
  for (const [i, site] of sites.entries()) {
    const client = i % 2 === 0 ? IP.ws1 : IP.ws2
    const mac = i % 2 === 0 ? MAC.ws1 : MAC.ws2
    dnsExchange(add, mac, client, site.host, site.ip, 1000 + i)
    tlsSession(add, mac, client, site.ip, site.host, 41000 + i)
  }

  httpSession(add, MAC.ws1, IP.ws1, IP.files, 'intranet.corp.local', '/', 42000)
  icmpPair(add, MAC.ws1, IP.ws1, IP.gw)

  // IPv6 DNS-ish UDP to show IPv6 decode
  add(
    ethFrame(
      MAC.gw,
      MAC.ws1,
      0x86dd,
      ipv6Packet('2001:db8:10::21', '2001:db8:10::53', 17, udpDatagram('10.10.0.21', '10.10.0.53', 53535, 53, dnsQuery(77, 'ipv6.corp.local'))),
    ),
    8,
  )

  // Vertical SYN scan from external scanner
  const scanStart = t + 400
  t = scanStart
  for (let port = 20; port <= 90; port++) {
    add(
      ethFrame(
        MAC.gw,
        MAC.attacker,
        0x0800,
        ipv4Packet(IP.scanner, IP.files, 6, tcpSegment(IP.scanner, IP.files, 40000 + port, port, 1000 + port, 0, 0x02, new Uint8Array())),
      ),
      7,
    )
    if (port === 22 || port === 80 || port === 445) {
      add(
        ethFrame(
          MAC.attacker,
          MAC.files,
          0x0800,
          ipv4Packet(IP.files, IP.scanner, 6, tcpSegment(IP.files, IP.scanner, port, 40000 + port, 8000, 1001 + port, 0x12, new Uint8Array())),
        ),
        2,
      )
      add(
        ethFrame(
          MAC.gw,
          MAC.attacker,
          0x0800,
          ipv4Packet(IP.scanner, IP.files, 6, tcpSegment(IP.scanner, IP.files, 40000 + port, port, 1001 + port, 8001, 0x04, new Uint8Array())),
        ),
        2,
      )
    } else {
      add(
        ethFrame(
          MAC.attacker,
          MAC.files,
          0x0800,
          ipv4Packet(IP.files, IP.scanner, 6, tcpSegment(IP.files, IP.scanner, port, 40000 + port, 0, 1001 + port, 0x14, new Uint8Array())),
        ),
        2,
      )
    }
  }

  // Horizontal sweep on 445
  for (let host = 20; host <= 32; host++) {
    const dst = `10.10.0.${host}`
    add(
      ethFrame(
        MAC.gw,
        MAC.attacker,
        0x0800,
        ipv4Packet(IP.scanner, dst, 6, tcpSegment(IP.scanner, dst, 45000 + host, 445, 2000 + host, 0, 0x02, new Uint8Array())),
      ),
      11,
    )
  }

  // DNS tunneling from compromised host
  t += 800
  for (let i = 0; i < 36; i++) {
    const label = tunnelLabel(i)
    const qname = `${label}.cdn-sync-check.com`
    add(
      ethFrame(
        MAC.dns,
        MAC.bad,
        0x0800,
        ipv4Packet(IP.bad, IP.dns, 17, udpDatagram(IP.bad, IP.dns, 53000 + i, 53, dnsQuery(2000 + i, qname, i % 3 === 0 ? 16 : 1))),
      ),
      180,
    )
    add(
      ethFrame(
        MAC.bad,
        MAC.dns,
        0x0800,
        ipv4Packet(
          IP.dns,
          IP.bad,
          17,
          udpDatagram(
            IP.dns,
            IP.bad,
            53,
            53000 + i,
            dnsResponse(2000 + i, qname, i % 3 === 0 ? 16 : 1, [
              i % 3 === 0 ? { type: 16, data: tunnelLabel(i + 99) } : { type: 1, data: '203.0.113.88' },
            ]),
          ),
        ),
      ),
      12,
    )
  }

  // C2 beaconing every ~8s with small jitter
  t += 500
  const beaconBase = t
  for (let i = 0; i < 16; i++) {
    const jitter = ((i * 37) % 9) - 4
    t = beaconBase + i * 8000 + jitter * 40
    const sport = 49152 + i
    add(
      ethFrame(MAC.gw, MAC.bad, 0x0800, ipv4Packet(IP.bad, IP.c2, 6, tcpSegment(IP.bad, IP.c2, sport, 443, 9000 + i, 0, 0x02, new Uint8Array()))),
      0,
    )
    add(
      ethFrame(MAC.bad, MAC.gw, 0x0800, ipv4Packet(IP.c2, IP.bad, 6, tcpSegment(IP.c2, IP.bad, 443, sport, 3000, 9001 + i, 0x12, new Uint8Array()))),
      18,
    )
    add(
      ethFrame(MAC.gw, MAC.bad, 0x0800, ipv4Packet(IP.bad, IP.c2, 6, tcpSegment(IP.bad, IP.c2, sport, 443, 9001 + i, 3001, 0x10, new Uint8Array()))),
      4,
    )
    add(
      ethFrame(
        MAC.gw,
        MAC.bad,
        0x0800,
        ipv4Packet(IP.bad, IP.c2, 6, tcpSegment(IP.bad, IP.c2, sport, 443, 9001 + i, 3001, 0x18, tlsClientHello('cdn-sync-check.com'))),
      ),
      6,
    )
    add(
      ethFrame(MAC.gw, MAC.bad, 0x0800, ipv4Packet(IP.bad, IP.c2, 6, tcpSegment(IP.bad, IP.c2, sport, 443, 9200 + i, 3200, 0x11, new Uint8Array()))),
      10,
    )
  }

  // ARP spoof of the gateway
  t += 200
  for (let i = 0; i < 6; i++) {
    add(ethFrame('ff:ff:ff:ff:ff:ff', MAC.spoof, 0x0806, arpPacket(2, MAC.spoof, IP.gw, '00:00:00:00:00:00', IP.ws1)), 40)
    add(ethFrame(MAC.ws1, MAC.gw, 0x0806, arpPacket(2, MAC.gw, IP.gw, MAC.ws1, IP.ws1)), 20)
  }

  // Cleartext FTP
  t += 100
  ftpSession(add)

  // HTTP Basic + form password
  t += 80
  httpSession(add, MAC.ws2, IP.ws2, IP.cdn, 'legacy-intranet.example', '/login', 43000, {
    Authorization: `Basic ${btoa('helpdesk:Winter2026!')}`,
  })
  httpPostLogin(add)

  // Telnet
  t += 60
  telnetSession(add)

  // Suspicious TLS 1.0 without SNI to unusual port
  t += 40
  add(
    ethFrame(
      MAC.gw,
      MAC.bad,
      0x0800,
      ipv4Packet(IP.bad, IP.c2, 6, tcpSegment(IP.bad, IP.c2, 50111, 8444, 1, 0, 0x02, new Uint8Array())),
    ),
  )
  add(
    ethFrame(
      MAC.gw,
      MAC.bad,
      0x0800,
      ipv4Packet(IP.bad, IP.c2, 6, tcpSegment(IP.bad, IP.c2, 50111, 8444, 2, 1, 0x18, tlsClientHelloNoSni())),
    ),
    8,
  )

  // Large outbound transfer
  t += 50
  largeTransfer(add)

  // More benign tail
  t += 30
  dnsExchange(add, MAC.ws2, IP.ws2, 'time.windows.com', '52.168.138.145', 1800)
  icmpPair(add, MAC.ws2, IP.ws2, IP.files)

  return pkts.sort((a, b) => a.ts - b.ts)
}

function buildBenign(): BuiltPacket[] {
  const pkts: BuiltPacket[] = []
  let t = T0
  const add = (data: Uint8Array, dt = 5) => {
    t += dt
    pkts.push({ ts: t, data })
  }
  add(ethFrame('ff:ff:ff:ff:ff:ff', MAC.ws1, 0x0806, arpPacket(1, MAC.ws1, IP.ws1, '00:00:00:00:00:00', IP.gw)))
  add(ethFrame(MAC.ws1, MAC.gw, 0x0806, arpPacket(2, MAC.gw, IP.gw, MAC.ws1, IP.ws1)))
  dnsExchange(add, MAC.ws1, IP.ws1, 'www.office365.com', '52.96.10.20', 11)
  tlsSession(add, MAC.ws1, IP.ws1, '52.96.10.20', 'www.office365.com', 44000)
  dnsExchange(add, MAC.ws2, IP.ws2, 'github.com', '140.82.121.4', 12)
  tlsSession(add, MAC.ws2, IP.ws2, '140.82.121.4', 'github.com', 44010)
  httpSession(add, MAC.ws1, IP.ws1, IP.files, 'intranet.corp.local', '/status', 44020)
  icmpPair(add, MAC.ws1, IP.ws1, IP.gw)
  icmpPair(add, MAC.ws2, IP.ws2, IP.files)
  return pkts
}

function buildPcapngDemo(): BuiltPacket[] {
  const pkts: BuiltPacket[] = []
  let t = T0 + 60_000
  const add = (data: Uint8Array, dt = 6) => {
    t += dt
    pkts.push({ ts: t, data })
  }
  dnsExchange(add, MAC.ws1, IP.ws1, 'example.com', IP.web, 90)
  httpSession(add, MAC.ws1, IP.ws1, IP.web, 'example.com', '/', 45000)
  tlsSession(add, MAC.ws1, IP.ws1, IP.web, 'example.com', 45010)
  return pkts
}

type Adder = (data: Uint8Array, dt?: number) => void

function dnsExchange(add: Adder, mac: string, client: string, name: string, answer: string, id: number): void {
  add(ethFrame(MAC.dns, mac, 0x0800, ipv4Packet(client, IP.dns, 17, udpDatagram(client, IP.dns, 53000, 53, dnsQuery(id, name)))))
  add(
    ethFrame(
      mac,
      MAC.dns,
      0x0800,
      ipv4Packet(IP.dns, client, 17, udpDatagram(IP.dns, client, 53, 53000, dnsResponse(id, name, 1, [{ type: 1, data: answer }]))),
    ),
    14,
  )
}

function tlsSession(add: Adder, mac: string, client: string, server: string, sni: string, sport: number): void {
  add(ethFrame(MAC.gw, mac, 0x0800, ipv4Packet(client, server, 6, tcpSegment(client, server, sport, 443, 100, 0, 0x02, new Uint8Array()))))
  add(ethFrame(mac, MAC.gw, 0x0800, ipv4Packet(server, client, 6, tcpSegment(server, client, 443, sport, 500, 101, 0x12, new Uint8Array()))), 12)
  add(ethFrame(MAC.gw, mac, 0x0800, ipv4Packet(client, server, 6, tcpSegment(client, server, sport, 443, 101, 501, 0x10, new Uint8Array()))), 3)
  add(ethFrame(MAC.gw, mac, 0x0800, ipv4Packet(client, server, 6, tcpSegment(client, server, sport, 443, 101, 501, 0x18, tlsClientHello(sni)))), 4)
  add(ethFrame(MAC.gw, mac, 0x0800, ipv4Packet(client, server, 6, tcpSegment(client, server, sport, 443, 400, 800, 0x11, new Uint8Array()))), 40)
}

function httpSession(
  add: Adder,
  mac: string,
  client: string,
  server: string,
  host: string,
  path: string,
  sport: number,
  extra: Record<string, string> = {},
): void {
  add(ethFrame(server === IP.files ? MAC.files : MAC.gw, mac, 0x0800, ipv4Packet(client, server, 6, tcpSegment(client, server, sport, 80, 10, 0, 0x02, new Uint8Array()))))
  add(ethFrame(mac, server === IP.files ? MAC.files : MAC.gw, 0x0800, ipv4Packet(server, client, 6, tcpSegment(server, client, 80, sport, 20, 11, 0x12, new Uint8Array()))), 8)
  add(ethFrame(server === IP.files ? MAC.files : MAC.gw, mac, 0x0800, ipv4Packet(client, server, 6, tcpSegment(client, server, sport, 80, 11, 21, 0x10, new Uint8Array()))), 2)
  const req = httpRequest('GET', path, host, extra)
  add(ethFrame(server === IP.files ? MAC.files : MAC.gw, mac, 0x0800, ipv4Packet(client, server, 6, tcpSegment(client, server, sport, 80, 11, 21, 0x18, req))), 3)
  const resp = httpResponse(200, '<html>ok</html>')
  add(ethFrame(mac, server === IP.files ? MAC.files : MAC.gw, 0x0800, ipv4Packet(server, client, 6, tcpSegment(server, client, 80, sport, 21, 11 + req.length, 0x18, resp))), 10)
}

function httpPostLogin(add: Adder): void {
  const sport = 43111
  const body = 'username=aisha&password=ClearText123'
  add(ethFrame(MAC.gw, MAC.ws2, 0x0800, ipv4Packet(IP.ws2, IP.cdn, 6, tcpSegment(IP.ws2, IP.cdn, sport, 80, 1, 0, 0x02, new Uint8Array()))))
  add(
    ethFrame(
      MAC.gw,
      MAC.ws2,
      0x0800,
      ipv4Packet(
        IP.ws2,
        IP.cdn,
        6,
        tcpSegment(IP.ws2, IP.cdn, sport, 80, 2, 1, 0x18, httpRequest('POST', '/session', 'legacy-intranet.example', { 'Content-Type': 'application/x-www-form-urlencoded' }, body)),
      ),
    ),
    6,
  )
}

function ftpSession(add: Adder): void {
  const sport = 51021
  const step = (payload: Uint8Array, fromClient: boolean) => {
    if (fromClient) {
      add(ethFrame(MAC.files, MAC.ws1, 0x0800, ipv4Packet(IP.ws1, IP.files, 6, tcpSegment(IP.ws1, IP.files, sport, 21, 50, 80, 0x18, payload))), 8)
    } else {
      add(ethFrame(MAC.ws1, MAC.files, 0x0800, ipv4Packet(IP.files, IP.ws1, 6, tcpSegment(IP.files, IP.ws1, 21, sport, 80, 50, 0x18, payload))), 8)
    }
  }
  add(ethFrame(MAC.files, MAC.ws1, 0x0800, ipv4Packet(IP.ws1, IP.files, 6, tcpSegment(IP.ws1, IP.files, sport, 21, 1, 0, 0x02, new Uint8Array()))))
  add(ethFrame(MAC.ws1, MAC.files, 0x0800, ipv4Packet(IP.files, IP.ws1, 6, tcpSegment(IP.files, IP.ws1, 21, sport, 1, 2, 0x12, new Uint8Array()))), 5)
  step(ascii('220 files.corp.local FTP ready\r\n'), false)
  step(ascii('USER analyst\r\n'), true)
  step(ascii('331 Password required\r\n'), false)
  step(ascii('PASS N3ts3nt!nel\r\n'), true)
  step(ascii('230 Login successful\r\n'), false)
}

function telnetSession(add: Adder): void {
  const sport = 52023
  add(ethFrame(MAC.files, MAC.bad, 0x0800, ipv4Packet(IP.bad, IP.files, 6, tcpSegment(IP.bad, IP.files, sport, 23, 1, 0, 0x02, new Uint8Array()))))
  add(ethFrame(MAC.bad, MAC.files, 0x0800, ipv4Packet(IP.files, IP.bad, 6, tcpSegment(IP.files, IP.bad, 23, sport, 1, 2, 0x18, ascii('login: ')))), 10)
  add(ethFrame(MAC.files, MAC.bad, 0x0800, ipv4Packet(IP.bad, IP.files, 6, tcpSegment(IP.bad, IP.files, sport, 23, 2, 8, 0x18, ascii('root\r\n')))), 20)
  add(ethFrame(MAC.bad, MAC.files, 0x0800, ipv4Packet(IP.files, IP.bad, 6, tcpSegment(IP.files, IP.bad, 23, sport, 8, 8, 0x18, ascii('Password: ')))), 10)
}

function icmpPair(add: Adder, mac: string, src: string, dst: string): void {
  const payload = ascii('netsentinel-lab')
  add(ethFrame(MAC.gw, mac, 0x0800, ipv4Packet(src, dst, 1, icmpEcho(8, 1, 1, payload))))
  add(ethFrame(mac, MAC.gw, 0x0800, ipv4Packet(dst, src, 1, icmpEcho(0, 1, 1, payload))), 6)
}

function largeTransfer(add: Adder): void {
  const sport = 54001
  add(ethFrame(MAC.gw, MAC.bad, 0x0800, ipv4Packet(IP.bad, IP.exfil, 6, tcpSegment(IP.bad, IP.exfil, sport, 443, 1, 0, 0x02, new Uint8Array()))))
  add(ethFrame(MAC.bad, MAC.gw, 0x0800, ipv4Packet(IP.exfil, IP.bad, 6, tcpSegment(IP.exfil, IP.bad, 443, sport, 1, 2, 0x12, new Uint8Array()))), 10)
  const chunk = new Uint8Array(1200)
  for (let i = 0; i < chunk.length; i++) chunk[i] = (i * 13 + 7) & 0xff
  let seq = 2
  for (let i = 0; i < 90; i++) {
    add(ethFrame(MAC.gw, MAC.bad, 0x0800, ipv4Packet(IP.bad, IP.exfil, 6, tcpSegment(IP.bad, IP.exfil, sport, 443, seq, 2, 0x18, chunk))), 4)
    seq += chunk.length
  }
}

function tunnelLabel(i: number): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789'
  let s = ''
  let x = 0x9e3779b9 ^ (i * 0x85ebca6b)
  for (let k = 0; k < 32; k++) {
    x = Math.imul(x ^ (x >>> 15), 0x2c1b3c6d)
    s += alphabet[(x >>> 0) % alphabet.length]
  }
  return s
}

function tlsClientHelloNoSni(): Uint8Array {
  // Minimal TLS 1.0 ClientHello without extensions
  const random = new Uint8Array(32).fill(7)
  const body = [
    0x03, 0x01,
    ...random,
    0x00,
    0x00, 0x04, 0x00, 0x2f, 0x00, 0x35,
    0x01, 0x00,
  ]
  const hs = [0x01, 0x00, 0x00, body.length, ...body]
  return Uint8Array.from([0x16, 0x03, 0x01, 0x00, hs.length, ...hs])
}

function btoa(s: string): string {
  return Buffer.from(s, 'utf8').toString('base64')
}

main()
