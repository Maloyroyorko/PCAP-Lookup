# Development status — 24 December 2026

**Creator:** Maloy Roy Orko | Web Security Insights

## Implementation snapshot

| Milestone | Status | Evidence |
| --- | --- | --- |
| M00 — Foundation | In progress | README, architecture, roadmap, security model, contribution guide and .gitignore committed on main; license choice and full conventions/CI baseline pending |
| M01 — Secure upload/UI | Implemented; automated acceptance passed; PR review pending | UploadController, monochrome theme, bounded aggregation, local HTTP suite; see CI evidence below. |
| M02 — Classic PCAP parser | Implemented; automated acceptance passed; PR review pending | Dedicated reader and 131 regression assertions per PHP version; see CI evidence below. |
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

## M02 verification — 24 December 2026

- Tested commit: `27da3e0ce4c4410d8416a272a137a18101a7623b`.
- [Push run 51547057221](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51547057221) and [PR run 51547065401](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51547065401): both **success**. PHP 8.2, 8.3 and 8.4 all passed lint, original smoke tests, 131 M02 regression assertions per version, and the M01 HTTP integration suite.
- Dedicated streaming classic-PCAP reader: all four byte-order/precision combinations, exact nanosecond integers, record offsets, captured and wire lengths, clean EOF and explicit malformed-record errors. The analyzer preserves exact start/end bounds.
- Synthetic cases cover header-only and zero-length records, unsigned timestamp boundaries, out-of-order records, unknown link types, truncated metadata/data, invalid version/magic/fraction/length and packet/snapshot limits.
- First CI run 51546950395 failed because the synthetic helper name collided with PHP's built-in header() function; renamed and retested without weakening assertions.
- No PHP runtime is available in the editing workspace; PHP verification is from Actions. No independent Wireshark/Tshark comparison or real-world corpus was performed. Legacy dashboard floating-point display fields may round nanoseconds; exact fields are retained internally.
- Implementation and automated acceptance passed; issue #3 remains open for reviewer acceptance of draft PR #16. M03 and later statuses unchanged.

## Earlier alpha verification

GitHub Actions for commit `f9fd5fd7adb9628514166c888b48ee8880cd906f` completed with conclusion **success** on the feature branch (PHP syntax checks and synthetic PCAP smoke tests across configured PHP versions).

**This does not establish a production-ready application.** HTTP uploads have now been tested using synthetic fixtures; diverse real-world captures, visual browser review and production deployment remain outside this acceptance. Maintain draft PR #16 until review.

## Reproducible local use

Run `php -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public` from repository root and open http://127.0.0.1:8080, then upload a classic PCAP of up to 16 MiB.

## Review

- [Draft PR #16](https://github.com/Maloyroyorko/PCAP-Lookup/pull/16)
- [M01 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/2)
- [M02 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/3)
