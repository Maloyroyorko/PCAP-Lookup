# Development status — 24 December 2026

**Creator:** Maloy Roy Orko | Web Security Insights

## Implementation snapshot

| Milestone | Status | Evidence |
| --- | --- | --- |
| M00 — Foundation | In progress | README, architecture, roadmap, security model, contribution guide and .gitignore committed on main; license choice and full conventions/CI baseline pending |
| M01 — Secure upload/UI | In progress | PHP dashboard and upload validation on feature/m01-pcap-alpha; test of real HTTP upload and security hardening pending |
| M02 — Classic PCAP parser | In progress | Streaming reader, byte-order and timestamps coded; basic synthetic fixtures passed in CI; malformed-file regression still needed |
| M03 — PCAPNG | Not started | Planned milestone |
| M04 — Link and network decoding | Partial | Ethernet/raw-IP, IPv4/IPv6, ARP support in alpha, more link types and fragments pending |
| M05 — Transport decoding | Partial | TCP/UDP/ICMP recognition and ports, extended metadata pending |
| M06 — IP conversations | Partial | Host counts and aggregated bidirectional pairs; direction-by-direction metrics pending |
| M07–M14 | Not started | See roadmap |

## Verification

GitHub Actions for commit `f9fd5fd7adb9628514166c888b48ee8880cd906f` completed with conclusion **success** on the feature branch (PHP syntax checks and synthetic PCAP smoke tests across configured PHP versions).

**This does not establish a production-ready application.** Browser upload and diverse real-world PCAP samples remain untested. Maintain draft PR #16 until review and acceptance.

## Reproducible local use

Run `php -S 127.0.0.1:8080 -t public` from repository root and open http://127.0.0.1:8080, then upload a classic PCAP of up to 16 MiB.

## Review

- [Draft PR #16](https://github.com/Maloyroyorko/PCAP-Lookup/pull/16)
- [M01 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/2)
- [M02 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/3)
