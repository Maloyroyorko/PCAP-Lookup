# PCAP Lookup - Engineering Milestones

**Credit:** Maloy Roy Orko - Web Security Insights

> See [development status](development-status.md) for current verified implementation status. Unchecked roadmap items remain pending. Link all PRs to the matching GitHub issue.

## M00 - Repository foundation

**Deliverables:** Repository conventions, license decision, CI, documentation and security policy.

**Acceptance:** README, source layout, conventions, MIT license, security policy, test workflow and release-package preservation checks.

- [x] Functional implementation
- [x] Unit/integration tests and synthetic fixtures
- [x] Malformed and negative tests (existing regression suites)
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52057305774))
- [x] Maintainer-authorized merge (PR #16)

## M01 - Secure upload & dashboard skeleton

**Deliverables:** Raw PHP upload controller, safe capture storage, dark/light responsive UI, CSRF protection.

**Acceptance:** Valid capture accepted, malformed and oversized uploads rejected.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51546124457))
- [x] Maintainer-authorized merge (PR #16)

## M02 - Classic PCAP reader

**Deliverables:** Streaming headers/records, both endian modes and micro/nanosecond timestamps.

**Acceptance:** Packet totals, lengths and timestamps match synthetic expected values; 131 regression assertions passed per PHP version.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51547057221))
- [x] Maintainer-authorized merge (PR #16)

## M03 - PCAPNG reader

**Deliverables:** SHB, IDB, EPB, SPB, interface-specific link types and time resolution.

**Acceptance:** Synthetic mixed interface and byte-order captures parse correctly; 154 regression assertions passed per PHP version.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51621383640))
- [x] Maintainer-authorized merge (PR #16)

## M04 - Link and network decoders

**Deliverables:** Ethernet/VLAN, SLL/SLL2, NULL/LOOP, raw IP, ARP, IPv4/IPv6 and fragment handling.

**Acceptance:** Correct address extraction and safe handling of invalid frames; 494 synthetic regression assertions passed per PHP version.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51624794122))
- [x] Maintainer-authorized merge (PR #16)

## M05 - Transport decoders

**Deliverables:** TCP, UDP, ICMP/ICMPv6 ports, flags, sizes and metadata.

**Acceptance:** Transport summaries reconcile with fixture packets; 778 synthetic regression assertions passed per PHP version.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51626277341))
- [x] Maintainer-authorized merge (PR #16)

## M06 - IP conversation engine

**Deliverables:** Canonical bidirectional flows, endpoints, peers, packet and byte directions.

**Acceptance:** Correct IP pair and source/destination summaries, directional byte totals and exact timed bounds; 171 synthetic regression assertions passed per PHP version.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51627763652))
- [x] Maintainer-authorized merge (PR #16)

## M07 - Application metadata

**Deliverables:** DNS, visible HTTP/1 and TLS ClientHello metadata, known/guessed service distinction.

**Acceptance:** No inferred values misrepresented as observed. Packet-local structural signatures and fixed-label aggregate metadata only; incomplete and unsupported data may yield unverified port hints. 267 synthetic regression assertions passed per PHP version.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51747381669))
- [x] Maintainer-authorized merge (PR #16)

## M08 - Traffic analytics dashboard

**Deliverables:** Overview, traffic timeline, protocol distribution, top talkers and ports.

**Acceptance:** Charts reconcile with actual capture counts, including timed/untimed and Other/unassigned rows for packet, captured byte and recorded wire byte metrics. 233 synthetic regression assertions passed per PHP version, plus Node metric switch and HTTP integration tests.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51748456047))
- [x] Maintainer-authorized merge (PR #16)

## M09 - Packet inspector & search

**Deliverables:** Packet pagination, filters and drill-down from hosts and flows.

**Acceptance:** Bounded streaming pages count all matches, cite capture-relative record numbers and offsets, and retain no payload or capture file. 69 synthetic assertions per PHP version, plus Node and HTTP integration checks passed.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51912529690))
- [x] Maintainer-authorized merge (PR #16)

## M10 - Explainable anomaly rules

**Deliverables:** Rule-based resets, burst traffic, port spread and abnormal ratios.

**Acceptance:** Reproducible aggregate threshold evidence, insufficient-data handling and clear false-positive cautions. 59 synthetic assertions per PHP version, plus HTTP integration checks passed.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51915665395))
- [x] Maintainer-authorized merge (PR #16)

## M11 - Reports & exports

**Deliverables:** CSV, JSON, print-ready PDF, SHA-256, capture limitations.

**Acceptance:** Shared bounded aggregate report projection reproduces summaries and evidence; SHA-256, typed CSV formula handling, JSON and browser print-ready HTML verified. 46 synthetic assertions per PHP version, plus HTTP integration checks passed.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51916379459))
- [x] Maintainer-authorized merge (PR #16)

## M12 - Large-capture processing

**Deliverables:** Bounded memory, SQLite option, progress, cancellation and cleanup.

**Acceptance:** Both memory and optional SQLite aggregate backends reconcile and pass stress tests within documented ceilings, with cooperative cancellation and temporary cleanup. 39 synthetic assertions per PHP version, both 200,000-record benchmarks and HTTP integration checks passed.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51922156190))
- [x] Maintainer-authorized merge (PR #16)

## M13 - Security regression testing

**Deliverables:** Malformed-file corpus, fuzz tests, XSS, CSRF and CSV injection coverage.

**Acceptance:** 379 deterministic defensive assertions per PHP version, including 330 byte-prefix cases, plus expanded local HTTP integration. All prior suites and stress benchmarks retained.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51995484026))
- [x] Maintainer-authorized merge (PR #16)

## M14 - Release and deployment

**Deliverables:** XAMPP, Kali/Linux guides, fixtures, CI matrix and versioned package.

**Acceptance:** Release candidate clean extraction, reproducible checksum and end-to-end acceptance verified across Linux/Windows PHP 8.2/8.3/8.4. Stable publication gated.

- [x] Functional implementation
- [x] Unit/integration tests
- [x] Malformed and negative tests (existing integration suite)
- [x] Documentation
- [x] CI passing ([verified run](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52052252748))
- [x] Maintainer-authorized merge (PR #16)
- [ ] Manual release validation and explicit stable publication approval
