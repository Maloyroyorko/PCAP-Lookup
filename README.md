# PCAP Lookup

**Understand network traffic. Identify communicating IP addresses. Analyze PCAP and PCAPNG captures from your browser.**

Developed by **Maloy Roy Orko | Web Security Insights**.

> PCAP Lookup is a framework-free, passive, offline-first network traffic analyzer written in raw PHP. It is designed for local, single-user use by cybersecurity students, network administrators and digital forensics practitioners working with authorized captures. It is not a replacement for Wireshark or a public multi-user analysis service.

**Project status:** M00–M14 engineering acceptance passed; [PR #16](https://github.com/Maloyroyorko/PCAP-Lookup/pull/16) merged into main. Stable publication remains pending manual validation and explicit approval. [Development status](docs/development-status.md) · [Verified merged CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52061028007)

## Table of contents

- [What can you expect?](#what-can-you-expect)
- [Requirements](#requirements)
- [Installation](#installation)
- [How to use](#how-to-use)
- [Private hosting on cPanel or VPS](#private-hosting-on-cpanel-or-vps)
- [Reports and evidence](#reports-and-evidence)
- [Limits and privacy](#limits-and-privacy)
- [Build, tests and troubleshooting](#build-tests-and-troubleshooting)
- [Documentation](#documentation)
- [Credit and license](#credit-and-license)

## What can you expect?

| Question | What PCAP Lookup shows |
| --- | --- |
| How much traffic is in my capture? | Packet counts, captured and recorded wire bytes, UTC observation bounds and traffic timelines. |
| Which IP addresses communicated? | Observed IPv4/IPv6 endpoints, top senders/receivers, canonical bidirectional IP pairs and endpoint groups. |
| Which protocols and ports were used? | Decoded network and transport categories, validated TCP/UDP ports, TCP flags, ICMP/ICMPv6 types and protocol distributions. |
| What applications were observed? | Bounded packet-local DNS, HTTP/1 and TLS ClientHello structural signatures; separate, unverified port hints. |
| Which records match a question? | Packet-header inspection with IP, protocol and port filters, pagination, record offsets and capture-relative evidence. |
| Are there unusual aggregate patterns? | Five configurable indicators covering TCP RST share, peak time-bucket share, dominant protocol share, destination-port diversity and captured volume; evidence and false-positive explanations. |
| Can I document results? | SHA-256 identification, aggregate JSON, typed CSV and printable HTML (browser Save PDF). |

### Supported capture and protocol coverage

- Classic PCAP 2.4 (both byte orders and timestamp precisions); PCAPNG 1.0 with per-interface timestamps, link types and section boundaries.
- Ethernet, VLAN, Linux cooked SLL/SLL2, NULL/LOOP, raw IP and ARP; IPv4 and IPv6 network headers, bounded TCP, UDP, ICMP and ICMPv6 transport decoding.
- Separate captured/wire-byte totals, warning categories and observed directional counts; non-atomic fragments are not assigned transport ports.
- Local dark/light interface, charts with exact numeric tables, optional temporary SQLite aggregation.

A port is not proof of an application, an IP is not proof of identity, and an indicator is not a security verdict. The analyzer does not reconstruct missing traffic or validate every protocol.

## Requirements

| Component | Requirement |
| --- | --- |
| Operating system | Kali/Debian-based Linux, Windows using CLI PHP; Linux and Windows CI tested |
| PHP | 64-bit PHP 8.2, 8.3 or 8.4 with standard extensions |
| Database | None required; PDO SQLite optional for aggregation |
| Frontend | Modern browser, HTML/CSS/vanilla JavaScript, local assets |
| Runtime dependencies | No Composer, MySQL, external APIs, AI or cloud services |
| Development only | Git (source checkout), Python 3 (packaging and HTTP tests), Node.js (UI regression tests) |

## Installation

### Option A — Kali Linux / Debian-based Linux

Install PHP and Git using your distribution's packages. Confirm the installed PHP version is in the tested range.

```bash
sudo apt update
sudo apt install git php-cli php-sqlite3
git clone https://github.com/Maloyroyorko/PCAP-Lookup.git
cd PCAP-Lookup
php -v
php -m
php -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public
```

Open **http://127.0.0.1:8080** in your browser. Keep the terminal running; press Ctrl+C to stop. Use another unused local port if needed. Do not expose this development server on a network interface.

### Option B — Windows / XAMPP

Download the repository source ZIP from GitHub (Code → Download ZIP), extract it to a private directory such as `C:\PCAP-Lookup`, and open PowerShell there. Use XAMPP's bundled 64-bit PHP CLI, not the public htdocs folder.

```powershell
cd C:\PCAP-Lookup
& C:\xampp\php\php.exe -v
& C:\xampp\php\php.exe -m
& C:\xampp\php\php.exe -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public
```

Adjust both paths to your installation. Open **http://127.0.0.1:8080** and press Ctrl+C when finished. If PDO SQLite is missing, use the memory backend. Manual XAMPP Apache configuration has not been validated; see [deployment guide](docs/deployment.md).

### Option C — Verified release candidate archive

Use the candidate ZIP and checksum from a successful [GitHub Actions run](https://github.com/Maloyroyorko/PCAP-Lookup/actions), or build your own from reviewed source as described below. CI artifacts are temporary, may require sign-in, and are not GitHub Releases. Verify the archive before extracting.

Linux:
```bash
sha256sum -c SHA256SUMS.txt
```

PowerShell:
```powershell
Get-FileHash .\PCAP-Lookup-v1.0.0-rc.1.zip -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

Compare the complete checksum; extract the package and run the same local PHP command from its root. A checksum is not a signature of publisher identity.

## How to use

1. Launch the local PHP server using an installation command above.
2. Open the dashboard and choose a supported `.pcap`, `.cap` or `.pcapng` capture (maximum 16 MiB; format validated by content).
3. Leave the processing backend on memory unless you explicitly need to evaluate the optional SQLite backend.
4. Select **Analyze capture**.
5. Review Capture summary, protocol distribution, communicating IP addresses, conversation directions, ports, time buckets, warnings and evidence categories.
6. For a more focused view, enter exact IP/protocol/port filters in the packet inspector or prepare filters using a conversation button. Re-select the same capture and submit the form to apply a new filter or page. The aggregate charts still describe the full capture.
7. Adjust indicator thresholds or stricter processing limits when needed. An exceeded resource limit rejects the analysis instead of returning misleading partial results.
8. Re-select the capture and choose **Export JSON**, **Export CSV** or **Print-ready report**. Select Print / Save PDF in your browser for a PDF.
9. Choose **Clear results** and stop the server when you finish.

There is no separate command-line PCAP analysis tool in this version: the PHP command starts the browser interface.

### First demonstration: known synthetic results

The candidate package includes `examples/demo.pcap` and `examples/demo.pcapng` (created by the release builder). Upload either one. You should see this synthetic header-only traffic:

| Observation | Expected result |
| --- | --- |
| Records | 1 |
| Captured bytes / wire bytes | 54 / 54 |
| Protocol | TCP |
| Source IP | 192.0.2.1 |
| Destination IP | 198.51.100.2 |
| Destination port | 443 |
| Unique IP endpoints | 2 |

These are reserved documentation addresses, not real services. TCP port 443 is a hint; this sample does not establish a TLS session. The two fixtures have different timestamps.

## Private hosting on cPanel or VPS

**Do not expose the current release candidate as a public anonymous upload service.** The application has no built-in login or multi-user isolation. It is designed and tested for local use.

For an administrator-reviewed, private evaluation on a live hosting account:

- Use a private directory outside existing websites, then configure a dedicated restricted hostname with the document root set to the project's `public/` directory only.
- Require HTTPS and administrator-managed private access (e.g. VPN/authenticated gateway) before allowing access to any route. Keep PHP upload/session/temp paths private and isolate the PHP account.
- Use 64-bit PHP 8.2–8.4, `upload_max_filesize=18M`, `post_max_size=20M`, `memory_limit=128M`; server-side resource limits and security review remain necessary.
- Use synthetic captures for initial checks. Uploads are processed on the hosting server, not locally in your browser.
- Do not copy the full project into public_html or deploy at a URL prefix such as `/pcap/`; the current router expects the root URL. If your provider cannot meet the private access or document-root requirements, use local deployment.

See the [cPanel/shared hosting (no SSH) and private VPS checklist](docs/deployment.md#private-hosting-evaluation-cpanel-shared-hosting-or-vps). This is deployment guidance, not a tested or certified live-hosting configuration.

## Reports and evidence

| Output | Contents |
| --- | --- |
| JSON | Versioned aggregate report, exact capture identity, totals, distributions, timeline, indicators, warnings and limitations |
| CSV | Typed long-form aggregate export; import path/value as text to preserve precise identifiers |
| Print-ready HTML | Browser-printable aggregate report; Save PDF locally |
| SHA-256 | Fingerprint of capture bytes, useful for identification, not proof of origin or chain of custody |

Exports are full-capture aggregate metadata, not packet payloads or the currently filtered packet page. Raw payloads, credentials, domains, URLs and decrypted content are not extracted. Treat exported IP metadata as sensitive.

## Limits and privacy

- Hard ceilings: 16 MiB input, 200,000 packet records, 256 KiB per record, 10,000 groups per bounded map; PCAPNG-specific block/interface limits also apply.
- No live sniffing, active scanning, TCP stream/IP fragment reassembly, decryption, payload recovery, comprehensive application decoding or automatic attack attribution.
- No persistent capture/report storage in normal processing. PHP-managed temporary uploads and optional SQLite aggregate files are cleaned up; abrupt process failures may require administrator cleanup.
- SQLite is optional and does not guarantee lower peak memory usage. Synchronous analysis may take time; no background job or live web progress.
- Unsupported or truncated records can lack decoded fields. Results describe observed records, not necessarily unique sessions or on-network traffic.
- No independent security audit, public hosting validation, broad real-capture accuracy benchmark or stable release claim.

See [detailed processing limits](docs/install.md), [security model](docs/security-model.md) and [security policy](SECURITY.md).

## Build, tests and troubleshooting

Run from the repository root (PHP on PATH; install Python 3 and Node.js for development tests):

```bash
php tests/smoke.php
php tests/pcap_reader.php
php tests/pcapng_reader.php
php tests/link_network_decoder.php
php tests/transport_decoder.php
php tests/conversation_engine.php
php tests/application_classifier.php
php tests/traffic_analytics.php
php -d memory_limit=128M tests/packet_inspector.php
php tests/anomaly_rules.php
php tests/report_exports.php
php -d memory_limit=128M tests/processing_limits.php
php -d memory_limit=128M tests/security_regression.php
node tests/analytics_ui.js
node tests/inspector_ui.js
python3 tests/http_upload.py
python3 scripts/build_release.py
python3 tests/release_acceptance.py
```

Use `python` rather than `python3` if that is your Windows executable. Full regression testing requires PDO SQLite. The builder creates the deterministic candidate ZIP, synthetic fixtures and SHA-256 checksum in `dist/`. Release acceptance tests clean extraction and local HTTP behavior.

| Symptom | What to check |
| --- | --- |
| PHP not found | Install CLI PHP or use the full XAMPP PHP executable path. |
| Port already in use | Choose another unused loopback port. |
| Upload rejected | Check file format, size, PHP upload/post limits and app record/group limits. |
| SQLite unavailable | Select memory or enable the installed PDO SQLite extension in your PHP configuration. |
| 404 / missing styles | Launch from the project root with `-t public`; use the hostname root rather than a subdirectory. |
| Missing protocol/IP details | Review decoder warnings and unsupported/truncated/fragmented records. |
| Search or export requires file again | Expected behavior: re-select the same capture; files are not retained. |

## Documentation

- [Detailed installation and protocol behavior](docs/install.md)
- [Deployment and private hosting](docs/deployment.md)
- [Architecture](docs/architecture.md)
- [Roadmap (M00–M14)](docs/roadmap.md)
- [Development status and acceptance evidence](docs/development-status.md)
- [Release notes](RELEASE-NOTES.md)
- [Security model](docs/security-model.md) and [security policy](SECURITY.md)
- [Contribution guide](CONTRIBUTING.md)

## Credit and license

**Creator and project credit: Maloy Roy Orko | Web Security Insights**

- GitHub: [Maloyroyorko](https://github.com/Maloyroyorko)
- Project: [PCAP-Lookup](https://github.com/Maloyroyorko/PCAP-Lookup)

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Maloy Roy Orko | Web Security Insights.
