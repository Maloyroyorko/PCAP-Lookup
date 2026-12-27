# Development status — merged release candidate

**Creator:** Maloy Roy Orko | Web Security Insights

## Implementation snapshot

| Milestone | Status | Evidence |
| --- | --- | --- |
| M00 — Foundation | Implemented; automated acceptance passed; merged | MIT license, repository conventions, security policy, CI and packaging checks verified. |
| M01 — Secure upload/UI | Implemented; automated acceptance passed; merged | UploadController, monochrome theme, bounded aggregation, local HTTP suite; see CI evidence below. |
| M02 — Classic PCAP parser | Implemented; automated acceptance passed; merged | Dedicated reader and 131 regression assertions per PHP version; see CI evidence below. |
| M03 — PCAPNG | Implemented; automated acceptance passed; merged | SHB/IDB/EPB/SPB, mixed sections/interfaces; 154 assertions per PHP version; see CI below. |
| M04 — Link and network decoding | Implemented; automated acceptance passed; merged | Eight link types, bounded IPv4/IPv6, ARP, VLAN and fragments; 494 assertions per PHP version. |
| M05 — Transport decoding | Implemented; automated acceptance passed; merged | TCP/UDP/ICMP/ICMPv6 headers, lengths, flags and type/code stats; 778 assertions per PHP version. |
| M06 — IP conversations | Implemented; automated acceptance passed; merged | Canonical direction, IP pairs, peer counts, observed times and production group cap regression; 171 assertions per PHP version. |
| M07 — Application metadata | Implemented; automated acceptance passed; merged | Packet-local DNS, HTTP/1, TLS signatures and separate port hints; 267 assertions per PHP version. |
| M08 — Traffic analytics dashboard | Implemented; automated acceptance passed; merged | Bounded UTC buckets, reconciled distributions, local metric switch; 233 assertions per PHP version. |
| M09 — Packet inspector and search | Implemented; automated acceptance passed; merged | Exact filters, bounded pages, capture-relative evidence; 69 assertions per PHP version. |
| M10 — Explainable anomaly rules | Implemented; automated acceptance passed; merged | Five configurable aggregate indicators; 59 assertions per PHP version. |
| M11 — Reports and exports | Implemented; automated acceptance passed; merged | Aggregate JSON, typed CSV and printable HTML; SHA-256; 46 assertions per PHP version. |
| M12 — Large-capture processing | Implemented; automated acceptance passed; merged | 39 assertions per PHP version; both backends passed 200,000-record stress test. |
| M13 — Security regression testing | Implemented; automated acceptance passed; merged | 379 assertions per PHP version and expanded HTTP integration; see CI evidence below. |
| M14 — Release and deployment | Candidate implemented; automated acceptance passed; stable release gated | Linux/Windows clean-install CI passed; MIT selected; merged; manual validation and stable approval pending. |

## Maintainer-authorized merge and final engineering conclusion

- [PR #16](https://github.com/Maloyroyorko/PCAP-Lookup/pull/16) merged into main at `74765622fd817b2f0d2f46fd5fb5439e513497f2` with explicit maintainer authorization. The exact pre-merge head `a75d5204fee40b8ae589d06b727f03930e4b02cb` passed [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52057463663) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52057469905). Historical milestone verification below records the status at each earlier test; references to draft/review pending describe those historical checkpoints, not the current PR state.
- The intended local, passive, raw PHP traffic-summary MVP is implemented: communicating IPs, bidirectional groups, observed protocol and port summaries, timing and byte totals, bounded inspector, explainable indicators and reports. All 15 M00–M14 engineering milestones passed automated acceptance for the candidate. Scope does not include live capture, stream reconstruction, decryption, sensitive payload extraction, multi-gigabyte captures or multi-user/public hosting.
- Merge authorization is not an independent security audit or proof of real-world parser completeness. Manual browser/XAMPP Apache validation, Kali distribution verification, reference-tool comparisons and diverse authorized real captures remain outstanding. Stable version publication requires explicit approval after those checks; do not describe this candidate as a mature replacement for full-featured packet-analysis tools.

## M00 verification — 27 December 2026

- Tested commit `a57541673de76c9faff6b92c67f497be4a18dd0b`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52057305774) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52057311141) both succeeded (18/18 jobs). Existing PHP 8.2/8.3/8.4 regression matrices and 12 Linux/Windows extracted-install jobs passed. All 12 candidate logs confirmed MIT license and security policy preservation, 65 allowlisted package files, and identical archive SHA-256 `432b83fa985289babd496b0975232dfbc13a9c213c017bc94cb5d87464b6eebc`. [Candidate artifact](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52057305774/artifacts/17955390516) (temporary CI artifact, not stable release).
- Maintainer explicitly selected MIT. Full license with 2026 Maloy Roy Orko | Web Security Insights copyright notice committed. Root security policy and contribution/release documentation updated; package fails if required source files are missing and acceptance verifies exact license/policy preservation. No runtime analyzer changes.
- Repository foundation acceptance includes existing synthetic positive and negative tests, architecture, conventions, and CI. Human review and merge into main are not yet completed; issue #1 remains open. Stable publication requires separate explicit approval.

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

## M03 verification

- Tested implementation commit: `bbc6b68c27e68f5d95c82bec11a4ed92a17437a2`.
- [Push CI 51621383640](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51621383640) and [PR CI 51621388493](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51621388493): **success**. PHP 8.2, 8.3, 8.4 each passed PHP lint, original smoke tests, 131 M02 assertions, 154 M03 assertions, and local M01/M03 HTTP integration checks.
- PCAPNG 1.0 SHB/IDB/EPB/SPB reader with section-local endian mode and interface IDs, decimal/binary timestamp resolutions, signed offset, unsigned raw ticks, integer-nanosecond normalization, and explicit untimed SPBs. Captured/wire totals preserved, unsupported link types tracked, unknown blocks counted, obsolete Packet Blocks rejected.
- Synthetic regressions cover mixed sections/interfaces, high timestamp words, rounding, absent times, packet padding, bounds, section length, mirrored block lengths, malformed options, unknown interface and interface count limit. Valid, truncated and invalid-trailer PCAPNG uploads tested; classic PCAP acceptance retained.
- Dashboard exposes format, interfaces and exact nanosecond timestamp display. Upload size, CSRF and temporary cleanup controls maintained. No live capture or decryption.
- Only synthetic fixtures and CI were used; independent Wireshark/Tshark and diverse real-world corpus remain outstanding. Timestamps outside signed nanosecond bounds are rejected; subnanosecond values are rounded down and counted.
- Implementation and automated acceptance passed. Keep issue #4 open and PR #16 draft until human review. M04 and later unchanged.

## M04 verification

- Tested implementation commit: `bc5d1b8da5ba95f7259be86ded056883da2f9c79`.
- [Push CI 51624794122](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51624794122) and [PR CI 51624797945](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51624797945): **success**. PHP 8.2/8.3/8.4 passed lint, original smoke tests, 131 M02, 154 M03 and 494 M04 regression assertions per version, plus M01/M03/M04 HTTP integration checks.
- Dedicated LinkDecoder and NetworkDecoder support Ethernet, up to eight VLAN tags, SLL/SLL2, NULL/LOOP, raw IP/explicit IPv4/IPv6 link types, ARP, IPv4 options and bounded IPv6 extension traversal. Malformed/unsupported/truncated/limit statuses and VLAN/fragment counts reconcile with the capture summary.
- No reassembly or non-atomic fragment ports; ARP addresses are not treated as IP conversation endpoints. Synthetic tests verify mixed header cases, length bounds and status totals; local HTTP fixture verifies SLL2, VLAN, fragment and destination-port display.
- Earlier M04 CI passed 492 assertions; a stricter IPv4 fragment-end range check and IPv6 observed header length regression raised the final count to 494 and both workflows passed again.
- No independent real-world corpus, reference-tool comparison, full transport validation or production deployment assessment. Unsupported extensions, jumbograms, LLC/SNAP and checksum verification remain limitations; M05 transport work remains partial.
- Automated acceptance passed. Issue #5 stays open and PR #16 remains draft for human review.

## M05 verification

- Tested implementation commit: `943c3059205243fa1aa3a2560b3e94264453b4df`.
- [Push CI 51626277341](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51626277341) and [PR CI 51626282065](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51626282065): **success**. PHP 8.2/8.3/8.4 each passed lint, original smoke checks, 131 M02, 154 M03, 494 M04 and 778 M05 assertions, and M01/M03/M04/M05 HTTP integration.
- Dedicated bounded TransportDecoder validates TCP min/data-offset/option envelope, UDP datagram length, ICMP/ICMPv6 common and echo/common error headers. Observed TCP flags/window/sequence/acknowledgment and ICMP type/code fields; declared/captured transport and body lengths. No payload extraction, nested packet interpretation or reassembly.
- Separate transport status counts reconcile with all packets; per-protocol validated-header/byte counts, TCP flag counts, ICMP type/code counts and valid-header-only destination ports. Truncated bodies retain structurally valid header metadata; malformed and truncated headers do not.
- Existing synthetic TCP fixtures previously lacked valid data offsets; corrected those header bytes while retaining the earlier acceptance assertions. Synthetic tests cover flags, length boundaries, partial captures, IPv6 extensions, fragments and aggregate reconciliation. Loopback HTTP verifies panel and malformed-port suppression.
- Synthetic-only validation. No reference-tool comparison, diverse real-world corpus, checksum validation, complete ICMP type-specific validation or transport session inference. Issue #6 remains open and PR #16 draft for human review.

## M06 verification

- Tested implementation commit: `9af673983792f27c26c71ec9ea97d08eb0f655fd`.
- [Push CI 51627763652](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51627763652) and [PR CI 51627769528](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51627769528): **success**. PHP 8.2/8.3/8.4 each passed lint, original smoke tests, 131 M02, 154 M03, 494 M04, 778 M05 and 171 M06 assertions plus local HTTP integration.
- Dedicated bounded ConversationAggregator separates distinct IP hosts, cross-protocol canonical IP pairs and protocol/validated-port endpoint groups. IPv6 labels are bracketed when a port is present; equivalent address spellings normalize; mapped IPv6 remains distinct. Self-addressed traffic, directional packets/captured/wire bytes, peer counts and signed nanosecond time bounds are explicit.
- Grouped and unassigned totals reconcile to captured totals. No inferred ports from invalid transport or fragments; untimed SPBs count without affecting observed time bounds. No session inference or deduplication across capture interfaces/sections.
- Synthetic regressions cover direction reversal, tuple collisions, self traffic, missing ports, protocol separation, caps, mixed sections/endian PCAPNG and out-of-order timestamps. HTTP verifies rendered IPv6 pairs, directional byte counts and exact times.
- An additional maximum-group regression accepted 10,000 IP endpoints, 10,000 IP pairs and 10,000 endpoint groups at once, then rejected cap overflow. All three PHP versions recorded peak PHP allocation 46,137,344 bytes (44 MiB) with the test's 128 MiB memory limit. This is a synthetic aggregator-test allocation, not a production memory benchmark or peak RSS measurement.
- Synthetic-only acceptance; real-world corpus, independent reference-tool comparison, deployment and human review remain outstanding. Issue #7 open, draft PR #16 unmerged.

## M07 verification

- Tested implementation commit `39d329cd0b40af8f10b12ce128b05c4052c5f838`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51747381669) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51747387020) both **success**. PHP 8.2/8.3/8.4 each passed lint, smoke tests, 131 M02, 154 M03, 494 M04, 778 M05, 171 M06 and 267 M07 assertions (1,995 per PHP version), plus combined local HTTP integration.
- Fixed-label packet-local DNS query/response, visible HTTP/1 request/response and TLS ClientHello structural signature counts; port hints separate and ambiguous hints explicit. Every packet has one evidence basis. No names, URLs, credentials, payloads or decryption; no session inference or reassembly. Tests cover malformed/short signatures, bounds, conventional and alternate ports, aggregate reconciliation and dashboard non-disclosure.
- Synthetic-only acceptance; classifier is not full protocol validation. Independent reference-tool comparison, real captures and human review remain outstanding; issue #8 and draft PR #16 remain open.

## M08 verification

- Tested implementation commit `f4caa53685cdaa770771cbb85fb02d636a6cad76`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51748456047) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51748465587) both **success**. PHP 8.2/8.3/8.4 each passed lint, smoke, 131 M02, 154 M03, 494 M04, 778 M05, 171 M06, 267 M07 and 233 M08 assertions (2,228 per PHP version), Node metric-switch tests and combined local HTTP integration.
- Single-pass adaptive UTC buckets (1 second minimum, up to 120 rows), negative timestamps, zero intervals and separate untimed totals. Protocol, transport-specific destination-port, source-IP and destination-IP distributions reconcile independently for packet/captured/wire totals, including Other and unassigned rows. Server-rendered exact tables/native meters and local metric switch preserve content security policy and no-JS fallback.
- Regression fixtures exercise empty/untimed/out-of-order captures, signed nanosecond extremes, coarsening, top-group remainder, zero port, fragment/malformed exclusion and fail-closed reconciliation. HTTP fixture verifies PCAPNG SPB untimed accounting, gap intervals and dashboard totals. Node test uses DOM doubles, not browser rendering.
- Synthetic-only acceptance; human review of responsive layout and real-world capture validation remain pending. Issue #9 and draft PR #16 remain open.

## M09 verification

- Tested implementation commit `39741c3a9a71744eefe66b312c0632da4923b476`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51912529690) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51912536446) both **success**. PHP 8.2/8.3/8.4 each passed lint, smoke, 2,297 M02–M09 assertions (69 M09), Node controls and combined local HTTP integration.
- Streaming exact bidirectional address/port/category/scope matching, count of all matches, bounded 50-row page selection and evidence number/offset/interface/timestamp. Explicit header metadata allowlist; no raw or sensitive-content extraction. Host/group filter presets preserve endpoint binding and port scope; page controls prepare filters without automatic submission.
- Synthetic regressions exercise IPv4/IPv6 normalization, port zero, malformed/fragment exclusions, non-scalar and invalid filters, empty/out-of-range pages, full 200,000-record inspector scan with last page, exact record offsets and unchanged aggregates. HTTP verifies PCAPNG evidence, filtered results, invalid filters and temporary-file cleanup. JavaScript controls tested with DOM doubles.
- Each new search/page requires re-selecting the capture and rescanning it; no server-side persistent capture/index or browser storage of packet records. Real-world performance and manual browser review remain pending. Issue #10 and draft PR #16 remain open.

## M10 verification

- Tested implementation commit `bd419859a0fd6d8092b2372c553df1f223b6d238`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51915665395) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51915670375) both **success**. PHP 8.2/8.3/8.4 each passed lint, smoke, 2,356 M02–M10 assertions (59 M10), Node controls and combined local HTTP integration.
- Five fixed aggregate indicators (TCP reset share, peak UTC bucket share, decoded category concentration, numeric destination-port diversity and captured volume); validated request-local thresholds, exact inclusive comparisons, insufficient-data handling, evidence counts and explicit interpretation caveats. No external baseline, endpoint ranking, attack verdict or additional packet traversal.
- Synthetic regressions cover defaults, overrides, exact boundary/rounding, invalid thresholds and inconsistent aggregates, empty/untimed/single-bucket captures, deterministic ties and actual classic capture decoding. HTTP checks rendered evidence, form state, invalid/non-scalar thresholds and upload cleanup.
- Synthetic-only acceptance. Threshold defaults are illustrative and not calibrated to any real environment; operational validation and human review remain outstanding. Issue #11 and draft PR #16 remain open.

## M11 verification

- Tested implementation commit `50a3e03b89a7814b3a27005af5352ca88d461db6`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51916379459) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51916385213) both **success**. PHP 8.2/8.3/8.4 each passed lint, smoke, 2,402 M02–M11 assertions (46 M11), Node controls and combined local HTTP integration.
- One bounded versioned aggregate projection powers JSON, reversible typed long-form CSV and printable HTML with local print CSS (browser Save PDF). SHA-256 and file size identify private uploaded bytes; fixed attachment filenames, no-store headers, no retained captures, no per-packet rows or sensitive content/filename extraction. Exact nanosecond bounds use decimal strings; compact distributions, timeline and grouped/unassigned totals reconcile; fixed anomaly evidence and limitations included.
- Synthetic tests cover actual capture hash, output parity, signed timestamp extremes, formula-like string escaping, raw/filename exclusion and inconsistent aggregate rejection. HTTP checks JSON/CSV content types and attachments, PCAPNG untimed evidence, printable HTML, invalid/non-scalar format, CSRF and upload cleanup.
- Browser PDF printing is client-side; visual page layout and PDF rendering remain unverified. Real-world captures and human review remain pending. Issue #12 and draft PR #16 remain open.

## M12 verification

- Tested implementation commit `a15c37d7f688333600b5dcf99bbeb6e5ad467a60`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51922156190) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51922161622) both **success**. PHP 8.2/8.3/8.4 each passed lint, smoke, 2,441 M02–M12 assertions (39 M12), Node controls, both stress benchmarks and combined local HTTP integration.
- Request-local stricter file, packet, group and deadline caps, optional ephemeral PDO SQLite aggregate rows in a private workspace, cooperative progress/cancellation callbacks, exact memory/SQLite summary equivalence, processing provenance and temporary cleanup on success, limit breach, cancellation and malformed input.
- Both backends completed 200,000 records, 10,000 endpoints and 9,999 groups from an 11,200,024-byte synthetic capture in every matrix job. Across push/PR runs, memory: 10,633–16,844 ms, peak PHP allocation 56,623,104 bytes (54 MiB); SQLite: 15,320–24,958 ms, peak PHP allocation 75,497,472 bytes (72 MiB). All used a 128 MiB PHP memory limit and emitted 202 progress callbacks. Native allocation/RSS is not measured; SQLite had higher peak PHP allocation in these tests. The final bounded summary is materialized in either mode; no claim of unlimited capture scale or reduced RSS. Hard ceilings remain 16 MiB/200,000/10,000.
- No live browser progress or background cancellation; callbacks are programmatic. Forced termination may leave temporary files. Real-world performance and human review pending. Issue #13 and draft PR #16 remain open.

## M13 verification — 27 December 2026

- Tested implementation commit `74cc16f7b4dcd94eaf57b820ace0e6cfd2e9ba46`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51995484026) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51995488642) both **success**. All six jobs across PHP 8.2/8.3/8.4 passed lint, smoke, 2,820 M02–M13 regression assertions per job (379 new M13), Node controls, both M12 stress benchmarks and combined local HTTP integration. Job logs confirm all 379 M13 assertions and new HTTP checks in every job.
- 330 deterministic byte-prefix cases of two tiny synthetic classic PCAP and PCAPNG containers, distinguishing complete boundaries from partial structures and checking exact record totals. Unexpected PHP diagnostics cause test failures. Repeated valid/rejected/valid analysis in memory and SQLite checks atomic completion, budget enforcement and temporary cleanup.
- Upload error mappings and PHP-managed upload provenance, ordinary local file preservation, harmless HTML metacharacter encoding in inspector attribute contexts, benign formula-like CSV strings, exact CSV/JSON text round-trip, independent session tokens, response cache/MIME/framing policy, filename privacy across dashboard/CSV/JSON/print and recovery following rejected uploads.
- Restored setup guide from M12 implementation commit after finding the final M12 documentation commit had accidentally replaced it with a benchmark note. No parser or production settings changed.
- These are deterministic synthetic regression and loopback HTTP tests, not unrestricted fuzzing, a browser security audit, third-party assessment or guarantee of vulnerability-free operation. No PHP runtime in local editing workspace; Python syntax checked locally and PHP verified via Actions. Real-world captures, deployment review and human PR acceptance remain pending. Issue #14 and draft PR #16 remain open.

## M14 verification — release candidate

- Tested candidate commit `9383b5fd075e18bfc0d49a06c4ba67dff1645472`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52052252748) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52052257813) both **success**, 18 jobs total. Six existing Linux PHP 8.2/8.3/8.4 regression jobs plus twelve fresh extracted-install jobs (Linux and Windows PHP 8.2/8.3/8.4 across push/PR). All twelve candidate logs confirm 63 allowlisted files, deterministic ZIP, SHA-256, 39 M12 processing assertions and full loopback HTTP acceptance. All twelve produced identical SHA-256 `e3a2c0650fbfabcaf0c139d9ae94a91aa972607598805068b54e0431cd10dd21` for that commit's archive. [Candidate CI artifact](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52052252748/artifacts/17952827622) (14-day retention, not a GitHub Release).
- Prepared version 1.0.0-rc.1, release notes, local Kali/Linux and Windows/XAMPP PHP CLI instructions, generated classic/PCAPNG examples, ZIP builder with fixed ordering/timestamps/permissions, checksum and clean-extraction acceptance. No real captures or private state packaged.
- Initial CI runs [52052030493](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52052030493) and [52052167087](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52052167087) identified Windows temporary-path INI parsing and SQLite initialization failures. Normalized aggregate paths and resolved/quoted PHP configuration paths; added direct extracted-package processing tests. No tests were removed or weakened.
- Windows tests use GitHub-hosted PHP CLI, not actual XAMPP Apache; Linux tests use Ubuntu, not Kali directly. No manual browser, real-world capture or deployment audit. No PHP runtime in editing workspace; Python syntax locally checked, execution verified in Actions. Checksums identify exact archive bytes and are not signatures. Documentation changes after the tested commit generate a different archive checksum.
- M14 candidate engineering and automated acceptance passed. Stable publication was gated on license selection and human review. MIT licensing is now selected; human review, merge and explicit release approval remain pending. Issue #15 remains open; no stable tag or GitHub Release created.

## Earlier alpha verification

GitHub Actions for commit `f9fd5fd7adb9628514166c888b48ee8880cd906f` completed with conclusion **success** on the feature branch (PHP syntax checks and synthetic PCAP smoke tests across configured PHP versions).

**This does not establish a production-ready application.** HTTP uploads have now been tested using synthetic fixtures; diverse real-world captures, visual browser review and production deployment remain outside this acceptance. The historical alpha checks predate the maintainer-authorized merge.

## Reproducible local use

Run `php -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public` from repository root and open http://127.0.0.1:8080, then upload a classic PCAP or PCAPNG of up to 16 MiB.

## Review

- [Merged PR #16](https://github.com/Maloyroyorko/PCAP-Lookup/pull/16)
- [M01 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/2)
- [M02 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/3)

- [M03 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/4)

- [M04 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/5)

- [M05 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/6)

- [M06 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/7)

- [M07 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/8)

- [M08 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/9)

- [M09 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/10)

- [M10 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/11)

- [M11 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/12)

- [M12 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/13)

- [M13 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/14)

- [M14 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/15)

- [M00 issue](https://github.com/Maloyroyorko/PCAP-Lookup/issues/1)
