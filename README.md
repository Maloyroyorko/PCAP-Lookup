# PCAP Lookup

**Raw PHP network traffic analysis and PCAP forensics.**

**Creator:** Maloy Roy Orko | Web Security Insights

> **Status:** v1.0.0-rc.1 candidate merged into `main` with maintainer authorization ([PR #16](https://github.com/Maloyroyorko/PCAP-Lookup/pull/16)). M00–M14 automated engineering acceptance passed, including fresh extracted installations on Linux and Windows. Licensed under MIT. Stable publication remains gated by manual validation and explicit stable approval. See [development status](docs/development-status.md).

## Goals

Provide a browser dashboard for PCAP/PCAPNG analysis: communicating IP addresses, ports, protocol statistics, flows, timelines, DNS/HTTP/TLS metadata when available, and evidence-based anomaly indicators.

## Technical direction

Raw PHP 8.2+ backend, HTML/CSS/vanilla JavaScript, no mandatory runtime framework, no paid services, no AI requirement. Offline-first; optional SQLite for bounded-memory aggregation. Keep uploaded captures outside the public root and label protocol inference accurately.

## Run locally

    php -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public

Open http://127.0.0.1:8080 and upload a classic PCAP 2.4 or PCAPNG 1.0 capture (up to 16 MiB). The alpha includes Ethernet/VLAN, Linux cooked v1/v2, loopback, raw IP, ARP and bounded IPv4/IPv6 header decoding, with no fragment reassembly, alongside bounded TCP/UDP/ICMP/ICMPv6 header analysis and observed transport statistics, canonical bidirectional IP pairs and endpoint groups with directional counts, bytes and time bounds. The M07 implementation adds packet-local DNS, HTTP/1 and TLS ClientHello signature counts, clearly separated from unverified port hints; no sensitive content extraction or reassembly. M07 synthetic acceptance passed. M08 adds local traffic analytics charts with bounded UTC timeline buckets, protocol and destination port distributions, and top IP senders/receivers. M08 synthetic acceptance passed. M09 adds exact bidirectional packet-header filters, bounded 50-record pages and capture-relative evidence. Re-select the same capture for each search or page; no persistent capture storage. M09 synthetic acceptance passed. M10 adds five explainable, configurable aggregate traffic indicators with exact evidence and false-positive cautions, not security verdicts. M10 synthetic acceptance passed. M11 adds capture SHA-256 identification, versioned aggregate JSON, typed CSV and print-ready HTML (browser Save PDF), with evidence, warnings and no retained captures. M11 synthetic acceptance passed. M12 adds configurable stricter resource caps, optional private temporary PDO SQLite aggregate storage, cooperative progress/cancellation callbacks and bounded stress fixtures. The 16 MiB/200,000-record hard ceilings remain. M12 synthetic acceptance passed, including both 200,000-record backend benchmarks. M13 adds deterministic malformed-container boundary coverage, upload/session safety, output encoding and cleanup checks. M13 automated acceptance passed. For current limitations and tests see [setup](docs/install.md).

## Release candidate

Build the reproducible candidate ZIP and SHA-256 checksum using `python3 scripts/build_release.py`. Test a clean extracted installation with `python3 tests/release_acceptance.py` (PHP on PATH). Synthetic examples are generated during packaging. See [deployment guide](docs/deployment.md) and [release notes](RELEASE-NOTES.md). No stable release has been published.

## Documentation

- [Architecture](docs/architecture.md)
- [Milestone plan](docs/roadmap.md)
- [Security model](docs/security-model.md)
- [Security policy](SECURITY.md)
- [Contribution guide](CONTRIBUTING.md)

## Release phases

Alpha: M00–M06. Beta: M07–M11. Release preparation: M12–M14. Each milestone needs tests and documented verification before being marked complete.

## Licensing

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Maloy Roy Orko | Web Security Insights.

© Maloy Roy Orko - Web Security Insights.
