# PCAP Lookup

**Raw PHP network traffic analysis and PCAP forensics.**

**Creator:** Maloy Roy Orko | Web Security Insights

> **Status:** Project architecture and milestones prepared. The full analyzer is **not implemented** in this GitHub repository yet; M00–M14 track the implementation and validation.

## Goals

Provide a browser dashboard for PCAP/PCAPNG analysis: communicating IP addresses, ports, protocol statistics, flows, timelines, DNS/HTTP/TLS metadata when available, and evidence-based anomaly indicators.

## Technical direction

Raw PHP 8.2+ backend, HTML/CSS/vanilla JavaScript, no mandatory runtime framework, no paid services, no AI requirement. Offline-first; optional SQLite for bounded-memory aggregation. Keep uploaded captures outside the public root and label protocol inference accurately.

## Documentation

- [Architecture](docs/architecture.md)
- [Milestone plan](docs/roadmap.md)
- [Security model](docs/security-model.md)
- [Contribution guide](CONTRIBUTING.md)

## Release phases

Alpha: M00–M06. Beta: M07–M11. Stable: M12–M14. Each milestone needs tests and documented verification before being marked complete.

## Licensing

No license chosen yet. A LICENSE file will be added in M00 after the maintainer selects a license.

© Maloy Roy Orko - Web Security Insights.
