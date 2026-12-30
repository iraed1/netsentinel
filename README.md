# NetSentinel

**In-browser PCAP threat analyzer** — drop a capture, get a SOC-style investigation. Nothing leaves the machine.

[![Live demo](https://img.shields.io/badge/live%20demo-iraed1.github.io%2Fnetsentinel-2dd4bf?style=for-the-badge)](https://iraed1.github.io/netsentinel/)
[![License: MIT](https://img.shields.io/badge/license-MIT-38bdf8?style=for-the-badge)](LICENSE)
[![Client-side](https://img.shields.io/badge/privacy-100%25%20client--side-34d399?style=for-the-badge)](#privacy)

<p align="center">
  <img src="docs/screenshots/overview.png" alt="NetSentinel overview dashboard" width="920" />
</p>

NetSentinel is a fully client-side web application that parses **PCAP** and **PCAPNG** captures (Wireshark, tcpdump, and compatible tools) and turns them into an investigation workspace: protocol statistics, a force-directed host graph, conversation tables with hex dumps, explainable threat findings, an attack timeline, and exportable reports.

It is the flagship networking project in the portfolio of **Raed Alomari**, an IT graduate of the University of Jeddah targeting networking and cybersecurity roles.

**Live demo:** [https://iraed1.github.io/netsentinel/](https://iraed1.github.io/netsentinel/)

---

## Why this exists

Packet captures are the ground truth of an incident, but they usually require a desktop toolchain and a trained eye. NetSentinel keeps the analysis on the analyst's laptop:

- No backend, no upload, no telemetry
- Dissection and detection run in a **Web Worker** so large files stay responsive
- Findings are written for a human: severity, evidence, MITRE ATT&CK, and remediation
- Bundled synthetic captures let a visitor try the product in one click

## Features

| Area | What you get |
| --- | --- |
| Capture formats | Classic PCAP (µs/ns, both endiannesses) and PCAPNG (SHB, IDB, EPB, SPB, `if_tsresol`) |
| Link / network | Ethernet, 802.1Q VLAN, Linux cooked, raw IP, IPv4, IPv6 (extension-header skip), ARP |
| Transport / app | TCP, UDP, ICMP/ICMPv6, DNS (questions + answers), HTTP, FTP, Telnet, TLS ClientHello |
| TLS intelligence | SNI, ALPN, cipher/extension lists, GREASE filtering, JA3 string + MD5 |
| Overview | Totals, protocol and application breakdown, top talkers, top ports, traffic over time, TCP handshake health |
| Graph | Force-directed host/conversation map with zoom, pan, filter, and click-through details |
| Flows | Filterable conversation table, per-flow packet list, layered dissection, hex dump |
| Detections | Port scans, DNS tunneling, C2 beaconing, ARP spoofing, cleartext credentials, suspicious TLS, large outbound transfers |
| ML lead | In-browser isolation forest over flow features |
| Timeline & report | Attack timeline, JSON export, standalone HTML report, print-to-PDF |
| UX | Dark professional UI, responsive layout, English default with Arabic RTL toggle |

## Screenshots

| Overview | Threat findings |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Threats](docs/screenshots/threats.png) |

| Network graph | Flow / hex dump |
| --- | --- |
| ![Graph](docs/screenshots/graph.png) | ![Flows](docs/screenshots/flows.png) |

## Detection methodology

Every detector is deterministic and explainable. Thresholds are conservative enough for a lab capture and documented in `src/detect/engine.ts`.

### Port scans — T1046 / T1595.001
- **Vertical SYN scan:** one source, one destination, many unique destination ports, high ratio of incomplete handshakes (SYN without a matching SYN-ACK).
- **Horizontal sweep:** one source, one destination port, many unique targets.

### DNS tunneling / exfiltration — T1071.004 / T1048.003
Queries are grouped by parent domain. A finding requires volume plus at least one of:
- high Shannon entropy of subdomain labels
- long labels (≥ 24 characters)
- a high share of TXT / NULL / CNAME questions
- a high unique-QNAME ratio (encoded payloads rarely repeat)

### C2 beaconing — T1071 / T1573
Sessions are grouped by `(source, destination, destination port)`. Connection start times are reduced to inter-arrival intervals. Low jitter (`σ / μ`) over a stable period between 1 second and 15 minutes is treated as a beacon.

### ARP spoofing — T1557.002
An IPv4 address advertised by more than one MAC address. Gateway addresses (`.1` / `.254`) are scored critical because they enable on-path interception.

### Cleartext credentials — T1040 / T1552
FTP `USER`/`PASS`, Telnet login material, HTTP `Authorization: Basic`, and HTML form posts that contain a password field. Secrets are redacted in the UI.

### Suspicious TLS — T1573
Legacy handshake versions, missing SNI, SNI equal to a literal IP, TLS on unusual ports, and a small set of historically observed malware JA3 hashes.

### Large outbound transfers — T1041 / T1048
Internal → external flows whose outbound byte count exceeds both an absolute floor and the capture's own 95th percentile.

### Isolation forest
An isolation forest (Liu, Ting, Zhou) is trained **in the browser** on z-scored flow features: log volume, duration, bytes/packet, directionality, SYN/RST ratios, payload entropy, DNS fan-out, periodicity, externality, and destination port. High scores that are not already explained by a rule become low/medium leads. Unsupervised scores are leads, not verdicts.

## Architecture

```mermaid
flowchart LR
  UI[React UI] -->|File / sample| Worker[Web Worker]
  Worker --> Parse[PCAP / PCAPNG reader]
  Parse --> Decode[L2–L7 dissectors]
  Decode --> Flows[Flow / host / graph builder]
  Flows --> Detect[Detection engine]
  Detect --> IF[Isolation forest]
  Detect --> UI
  UI --> Export[JSON / HTML / print]
```

```
src/
  parse/          PCAP, PCAPNG, DNS, HTTP, TLS, frame decode
  analysis/       flows, hosts, conversations, dashboard stats
  detect/         rules + isolation forest
  capture/        packet builders used by tests and sample generation
  worker/         analyzer worker
  components/     overview, graph, flows, threats, timeline, report
scripts/
  generate-samples.ts
public/samples/   bundled synthetic captures
```

## Tech stack

- TypeScript, React 19, Vite
- Web Workers for parse + detect
- d3-force for the host graph
- Recharts for traffic over time
- Vitest for parser and detector tests
- GitHub Actions → GitHub Pages (`base: /netsentinel/`)

## Sample captures

Generated by `npm run samples`. They are synthetic lab traffic, not real customer data.

| File | Purpose |
| --- | --- |
| `enterprise-incident.pcap` | Benign office traffic plus a vertical SYN scan, SMB sweep, DNS tunnel, TLS beacon, ARP spoof of the gateway, FTP/HTTP/Telnet secrets, and a large outbound transfer |
| `benign-office.pcap` | DNS, TLS, HTTP, ARP, ICMP — the scan/tunnel/beacon/spoof rules stay quiet |
| `web-pcapng.pcapng` | PCAPNG container with HTTP and TLS to `example.com` |

## Local setup

```bash
git clone https://github.com/iraed1/netsentinel.git
cd netsentinel
npm install
npm run samples   # optional; samples are already committed
npm test
npm run dev
```

The dev server is served at `http://localhost:5173/netsentinel/` to match the GitHub Pages base path.

```bash
npm run build
npm run preview
```

## Deploy to GitHub Pages

The workflow in `.github/workflows/pages.yml` builds and deploys on every push to `main`.

**One-time repository setting:** Settings → Pages → Build and deployment → Source: **GitHub Actions**.

The site is published at [https://iraed1.github.io/netsentinel/](https://iraed1.github.io/netsentinel/).

## Privacy

NetSentinel never uploads a capture. The file is read with the browser File API, transferred to a Web Worker, and discarded with the tab. There is no analytics beacon and no remote API. Sample files are static assets shipped with the site.

Do not open captures that you are not authorized to inspect. Redact secrets before sharing exported reports.

## Roadmap

- TCP stream reassembly and HTTP object extraction
- JA4 fingerprints alongside JA3
- Suricata / Snort rule import for local matching
- PCAPNG name-resolution and interface statistics blocks
- Saved investigation sessions in IndexedDB
- Additional link types (802.11 radiotap, NFLOG)

## Author

**Raed Alomari**  
IT graduate, University of Jeddah  
GitHub: [@iraed1](https://github.com/iraed1)

NetSentinel was designed as a portfolio piece for networking and cybersecurity roles: protocol literacy, detection engineering, and a product-quality interface in one static site.

## License

MIT © 2026 Raed Alomari
