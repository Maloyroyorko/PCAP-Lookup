# PCAP Lookup - Architecture Specification

**Credit:** Maloy Roy Orko - Web Security Insights

## Purpose

A passive, offline-first web application to analyze imported PCAP and PCAPNG network captures. Show which endpoints communicated, protocols, ports, directions, timestamps, bytes, flow summaries and evidence-grounded anomalies.

## Layers

```text
Browser dashboard and reports (HTML/CSS/vanilla JS)
                 |
Raw PHP routes and controllers (auth/CSRF/upload)
                 |
Capture validation + private storage + job status
                 |
Streaming PCAP / PCAPNG container readers
                 |
Link decoders (Ethernet, VLAN, SLL, loopback, raw IP)
                 |
Network decoders (IPv4, IPv6, ARP)
                 |
Transport (TCP, UDP, ICMP) + application metadata (DNS, HTTP, visible TLS)
                 |
Normalized packet records + bidirectional flows
                 |
Analytics (protocols, hosts, time buckets, ports) + explainable anomaly rules
                 |
Bounded indexes / optional local SQLite
                 |
Packet explorer / interactive dashboard / CSV, JSON, PDF exports
```

## Accuracy requirements

- Preserve PCAP byte order and micro/nanosecond timestamps.
- In PCAPNG respect interface-specific timestamps, link types and section ordering.
- Treat fragments, truncated packets and unsupported link types explicitly, with parser warnings.
- Distinguish captured data length from on-wire length.
- Port guesses must be labeled **possible service**, not confirmed application protocol.
- TLS encrypted content is never claimed to be decrypted; metadata requires observed handshake.
- Keep IP classification grounded in RFC reserved/public ranges; do not assume who initiated a conversation without suitable evidence.
- Counts and timestamps used in exports must match the dashboard.

## Proposed file layout

```text
public/index.php
public/assets/css/app.css
public/assets/js/app.js
app/Http/UploadController.php
app/Http/ReportController.php
app/Capture/BinaryReader.php
app/Capture/CaptureValidator.php
app/Capture/PcapReader.php
app/Capture/PcapngReader.php
app/Decode/LinkDecoder.php
app/Decode/NetworkDecoder.php
app/Decode/TransportDecoder.php
app/Decode/ApplicationDecoder.php
app/Analysis/FlowAggregator.php
app/Analysis/ProtocolStats.php
app/Analysis/TimelineBuilder.php
app/Analysis/AnomalyRules.php
app/Storage/AnalysisRepository.php
app/Export/ReportBuilder.php
config/app.php
storage/.gitignore
tests/fixtures/
tests/unit/
tests/integration/
docs/architecture.md
docs/roadmap.md
docs/security-model.md
.github/workflows/tests.yml
```

## Operational model

No required network access. Serve `public/` as document root, keep captures private, bound file and packet limits, escape packet-derived text, provide retention controls. Large captures may require a PHP CLI worker and SQLite; shared hosting is a limited deployment target.

## Validation

Use synthetic test captures and independently measured Tshark/Wireshark references during development. These tools are optional test utilities, not runtime dependencies. An implementation is complete only with passing happy-path, malformed-input and security tests.
