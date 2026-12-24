# Development status — 24 December 2026

**Creator:** Maloy Roy Orko | Web Security Insights

## Implementation snapshot

| Milestone | Status | Evidence |
| --- | --- | --- |
| M00 — Foundation | In progress | README, architecture, roadmap, security model, contribution guide and .gitignore committed on main; license choice and full conventions/CI baseline pending |
| M01 — Secure upload/UI | Implemented; automated acceptance passed; PR review pending | UploadController, monochrome theme, bounded aggregation, local HTTP suite; see CI evidence below. |
| M02 — Classic PCAP parser | In progress | Streaming reader, byte-order and timestamps coded; basic synthetic fixtures passed in CI; malformed-file regression still needed |
| M03 — PCAPNG | Not started | Planned milestone |
| M04 — Link and network decoding | Partial | Ethernet/raw-IP, IPv4/IPv6, ARP support in alpha, more link types and fragments pending |
| M05 — Transport decoding | Partial | TCP/UDP/ICMP recognition and ports, extended metadata pending |
| M06 — IP conversations | Partial | Host counts and aggregated bidirectional pairs; direction-by-direction metrics pending |
| M07–M14 | Not started | See roadmap |

## M01 verification — 24 December 2026

- Tested commit: `29f187d89189321d7bfc9815799e6ccc1ea39ec1`.
- [GitHub Actions run 51546124457](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51546124457): **success**; PHP 8.2, 8.3 and 8.4 each passed PHP lint, PCAP smoke checks and M01 local HTTP integration checks.
- Positive synthetic capture accepted; invalid signature, malformed version, truncated and empty files rejected; 16 MiB cap enforced; missing/wrong/non-scalar CSRF rejected; missing/non-scalar file rejected.
- Verified no-store/CSP and session cookie flags, local asset responses, cleanup of accepted and rejected uploads, reset behavior, unsupported method and unknown source route.
- First integration run 51545978358 failed on PHP 8.4's unknown-route response; explicit 404 handling fixed it. No test was removed or weakened.
- Python syntax and JS syntax were checked locally; PHP runtime verification ran in GitHub Actions. No manual browser rendering review or public deployment assessment was conducted.
- M01 acceptance tests passed; issue remains open until draft PR #16 is reviewed. M02–M14 statuses unchanged.

## Earlier alpha verification

GitHub Actions for commit `f9fd5fd7adb9628514166c888b48ee8880cd906f` completed with conclusion **success** on the feature branch (PHP syntax checks and synthetic PCAP smoke tests across configured PHP versions).

**This does not establish a production-ready application.** HTTP uploads have now been tested using synthetic fixtures; diverse real-world captures, visual browser review and production deployment remain outside this acceptance. Maintain draft PR #16 until review.

## Reproducible local use

Run `php -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public` from repository root and open http://127.0.0.1:8080, then upload a classic PCAP of up to 16 MiB.

## Review

- [Draft PR #16](https://github.com/Maloyroyorko/PCAP-Lookup/pull/16)
- [M01 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/2)
- [M02 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/3)
