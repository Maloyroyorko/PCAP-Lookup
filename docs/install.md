# PCAP Lookup alpha setup

**Maloy Roy Orko | Web Security Insights**

Requirements: 64-bit PHP 8.2+ with standard extensions. No Composer, MySQL, CDN, or third-party runtime package. Python 3 is only needed for the development HTTP integration test.

## Run locally

From the repository root:

    php -d upload_max_filesize=18M -d post_max_size=20M -d memory_limit=128M -S 127.0.0.1:8080 -t public

Open http://127.0.0.1:8080. Upload a classic PCAP or PCAPNG file up to 16 MiB. The theme defaults to system preference and can be switched in the top bar. Clear results returns to an empty dashboard.

Windows/XAMPP: configure Apache to serve only the public/ directory. Keep PHP's upload_tmp_dir outside the public document root and restrict its permissions. Do not deploy this alpha publicly without authentication and a deployment review. For Apache/Nginx, configure body/time limits and HTTPS where applicable; cookie Secure is set for direct HTTPS requests.

## Test

    php tests/smoke.php
    php tests/pcap_reader.php
    php tests/pcapng_reader.php
    php tests/link_network_decoder.php
    php tests/transport_decoder.php
    php tests/conversation_engine.php
    python3 tests/http_upload.py

The HTTP suite launches PHP on loopback, creates only synthetic captures, checks upload errors/statuses, verifies headers and confirms temporary files are removed.

## Limits and privacy

- 16 MiB file, 200,000 packets, 256 KiB individual packet record, 10,000 distinct IP endpoints combined, 10,000 IP pairs, 10,000 endpoint groups and 10,000 destination port groups. Files exceeding analysis limits return a clear rejection rather than partial totals.
- The PHP upload path is used for analysis and not moved or stored; temporary files are removed after processing. PHP also removes uploads at request end. Session storage contains only the CSRF token, not capture data. Browser theme preference is the only persistent client setting.
- Classic PCAP 2.4 and PCAPNG 1.0. Ethernet/VLAN, Linux cooked v1/v2, NULL/LOOP, raw IPv4/IPv6, ARP and bounded IP header decoding; bounded transport-header decoding and observed statistics. Unsupported or truncated frames may count without decoded fields; richer protocol support is planned.
- Captures and exports can contain sensitive metadata. Local deployment is intended; the application's offline logic does not make remote hosting equivalent to local processing.

## Classic PCAP reader (M02)

- Reads classic PCAP 2.4, all four endian/precision variants. Other classic PCAP versions are not supported; PCAPNG has its own reader.
- Each record has a 1-based packet number, 0-based file offset, captured and original wire lengths, timestamp seconds and fraction, and exact integer nanoseconds (`timestamp_ns`). The summary preserves exact `start_ns` and `end_ns`; legacy floating-point fields may round nanoseconds; the dashboard uses integer nanoseconds.
- Snapshot length must be between 1 byte and 16 MiB. Captured length cannot exceed wire length, snapshot length or the 256 KiB record cap. Truncated records, bad fractional timestamps and excessive packet counts reject the capture. A complete header with no records is valid; a zero-byte upload is not.
- Link-type flags are preserved in `link_type_word`; the low 16 bits identify the link type. Flags are not interpreted by the alpha decoders. Unsupported link types still contribute to packet and byte totals.
- The synthetic suite tests all four magic values, exact timestamps, out-of-order records, byte totals, offsets, zero-length records, empty captures, unsupported link types and malformed/limit cases. The reader accepts only regular local files; no network access.

## PCAPNG reader (M03)

- Supports version 1.0 Section Header, Interface Description, Enhanced Packet and Simple Packet Blocks. Byte order and interface IDs reset at section boundaries; the dashboard lists all section/interface pairs and link types.
- Enhanced records retain the unsigned timestamp high/low words, resolution base/exponent and signed seconds offset. The default is decimal microseconds. Both decimal and binary resolutions (exponents 0–127) are normalized by integer arithmetic to whole nanoseconds, rounded down if needed. Such rounding is counted. Timestamps and offsets outside the supported signed 64-bit nanosecond range are rejected; an unshifted timestamp must also fit that range. Simple Packet Blocks have no timestamp and do not affect time bounds.
- Snapshot length zero means unlimited at the interface level; application caps still apply. In addition to M02 limits: 1 MiB per block, 300,000 blocks, 1,024 interfaces and 1,024 sections per capture. Declared finite section lengths, mirrored block lengths, alignment, packet data, option bounds and interface references are checked.
- Unknown/non-interpreted blocks are counted and skipped, not decoded (including decryption secrets blocks). Obsolete Packet Blocks are rejected rather than silently losing traffic. No payload extraction, live capture or decryption is performed. See M04 below for supported link types; unsupported link types contribute to totals without decoded IP fields.
- Synthetic tests include both section endiannesses, mixed interfaces, exact and subnanosecond timestamps, timestamp-free records, malformed lengths and options, and valid/rejected uploads. No independent real-world or reference-tool comparison is claimed.

## Link and network decoders (M04)

- Supported file link types: NULL (0), Ethernet (1), RAW (101), LOOP (108), SLL (113), IPv4 (228), IPv6 (229), SLL2 (276). NULL accepts recognized family values in either byte order; LOOP uses network byte order. Non-IP/ARP EtherTypes and unsupported link types remain in totals. Ethernet 802.3 LLC/SNAP is not decoded.
- Ethernet source/destination MACs, cooked packet/hardware type, SLL2 interface index and up to eight VLAN tags (802.1Q, 802.1ad, 0x9100) are normalized. VLAN ID, priority and drop-eligible bit are retained.
- ARP validates variable address lengths and returns Ethernet/IPv4 sender/target addresses and operation. These are not counted as IP conversation endpoints.
- IPv4 validates version, IHL, declared length and fragment fields. IPv6 validates its fixed header, payload bounds and walks at most 16 Hop-by-Hop, Routing, Destination Options, Fragment and AH headers. ESP is opaque; jumbograms and other unsupported extensions are not traversed. Padding outside IP-declared length is not decoded.
- No fragment reassembly: both first and later non-atomic fragments suppress transport port attribution. IPv4 retains its indicated IP protocol; IPv6 non-atomic fragments use the IPv6-FRAGMENT category. IPv6 atomic fragments can continue decoding. Incomplete or malformed headers are distinguished from unsupported and limit cases. No checksum validation. M05 validates transport header bounds separately.
- Header decoding status counts reconcile with packet totals. VLAN/fragment counters count observed headers; malformed IP packets do not contribute to source/destination groups. For a captured valid IP header with a truncated body, observed addresses and ports from a complete structurally valid transport header can still be counted within declared/captured length. No fabricated port values or reconstructed payloads.
- Synthetic tests exercise each file link type, stacked VLAN, truncation, ARP, IPv4 options, IPv6 extensions, fragment handling, bounds and aggregate reconciliation; HTTP fixtures verify VLAN and fragment summary display.

## Transport decoders (M05)

- TCP: validates minimum header, data offset (20–60 bytes), captured/declared IP bounds, and option envelope lengths. Observes source/destination ports, nine flag bits (including the historical NS/AE bit), window, sequence and acknowledgment numbers. Option values are not extracted. No stream reassembly, retransmission or session inference.
- UDP: validates eight-byte header and declared UDP length (8 through available declared IP bytes). Trailing IP bytes outside UDP length are not attributed to UDP. UDP zero-length jumbogram semantics are not supported.
- ICMP/ICMPv6: observes common type/code header, validates eight-byte fixed fields for echo and common error types; echo identifier/sequence retained. Other types expose only the four-byte common header. No quoted/inner packet decoding, semantic validation of all type/code combinations or extraction of message data.
- TCP/UDP ports and flag/type counts only originate from structurally valid complete headers. A valid header with an incompletely captured body is tagged truncated_body; malformed or truncated_header records do not yield transport fields. Non-atomic fragments remain excluded from transport attribution. Transport status is tracked separately from link/network status; every packet has a transport summary status (including not_applicable or fragmented).
- Per-protocol summary includes attempted and valid headers, declared and captured transport bytes and bytes after the parsed header. These are observed lengths rather than unique application payload bytes. TCP flag counts overlap, ICMP type/code groups capped at 10,000. Checksum verification is not implemented; capture offload effects and malformed checksums cannot be distinguished.
- Synthetic tests exercise TCP offsets, options, flags and truncation; UDP lengths; ICMP/ICMPv6 echo/common error and unknown types; fragment exclusion, IPv6 extension offsets and aggregate reconciliation. Existing synthetic TCP header fixtures were corrected to have a valid data offset. HTTP tests verify summary fields and reject attribution of a malformed TCP port.

## IP conversation engine (M06)

- Aggregates validated observed IP headers into unique IP endpoints, canonical unordered IP pairs (all protocols), and endpoint groups by protocol plus observed ports where both TCP/UDP ports are validated. Port 0 is a real observed port, not an absent-port sentinel. Unvalidated/missing ports and non-atomic fragments are IP-only; no inferred transport ports or reconstructed flows.
- Numeric packed address order defines A/B; equal IPs use numeric port ordering within port-aware groups. IPv6 socket labels use brackets, and equivalent IPv6 spellings normalize to one address; IPv4-mapped IPv6 stays separate from IPv4. A/B does not indicate initiator, client, server or attacker.
- Per group, observed A-to-B, B-to-A and same-endpoint packet/captured-byte/recorded-wire-byte totals reconcile with the group total. Self IP pairs use the same-endpoint bucket even if an individual port-aware group has distinct ports. Endpoint sent/received directions include self packets in both, and distinct peer counts exclude self. First/last timestamps are exact signed integer nanoseconds of timed records only; untimed records contribute volume but not time bounds.
- Across the entire capture, IP pairs and endpoint groups each reconcile to grouped totals, with separate unassigned packet/captured/wire totals for packets without usable IP endpoints (including ARP and malformed network headers). Captured bytes and recorded original wire bytes are record lengths, not application payload or necessarily unique on-network traffic.
- Aggregates across capture sections and interfaces; duplicate observations, retransmissions, NAT, reuse of an endpoint tuple, and distinct sessions are not deduplicated or inferred. Source/destination counts include observed valid IP headers even when transport is unknown or malformed.
- Maps are bounded at 10,000 total distinct IP endpoints, 10,000 IP pairs and 10,000 endpoint groups; limit breaches reject analysis rather than return misleading partial totals. Display lists up to 200 endpoint/pair/group rows each (capture totals include every accepted group). No persistent capture storage or external enrichment.
- Synthetic fixtures verify both directions, IPv6 label collision avoidance, address normalization, distinct protocol and absent-port grouping, self traffic, untimed and out-of-order timestamps, limits and reconciliation across classic PCAP and mixed-interface/endian PCAPNG. Local HTTP checks direction counts and exact observed times.

## Application metadata (M07)

- Packet-local, bounded classification only: DNS query/response envelope on port 53 (UDP or a single complete TCP length-framed message), visible HTTP/1 request/response start-line signature with header terminator, and a complete first TLS record containing a ClientHello length envelope. These are **structural signatures**, not proof of protocol validity or session/service identity. TLS extensions and DNS resource data are not interpreted; DNS compressed names are not dereferenced.
- Only complete captured TCP/UDP bodies of at most 16,384 bytes are examined; DNS record/question count and TLS extension envelope traversal are limited to 128. No reassembly, decryption, DNS names, HTTP URLs, header values, SNI, credentials or content are returned or retained. Truncated, oversized and unsupported bodies may produce port hints but never an observed signature. Non-atomic fragments and invalid transport headers are not applicable.
- Port hints (53, TCP 80/8080/443, UDP 443) are separate from observed signatures; conflicting hints are ambiguous. Every packet belongs to exactly one basis: observed signature, port hint, unknown or not applicable. Counts are packets, not requests, sessions or unique connections. Signature types are fixed labels only. No network access.
- Run `php tests/application_classifier.php` and `python3 tests/http_upload.py` for synthetic classification, negative and dashboard checks.

## Traffic analytics dashboard (M08)

- Local server-rendered native meter charts and accessible exact numeric tables. The metric switch changes bar lengths between packet count, captured bytes and recorded wire bytes without changing rank or underlying counts. No JavaScript is required to read the results. No remote assets, APIs or network enrichment.
- Single-pass UTC time buckets start at a one-second width, doubling and merging aligned buckets when the observed time range would exceed 120 intervals. Negative timestamps use floor division; intervals with no packets are filled with zero. Bucket labels are UTC start times, not exact packet timestamps. Untimed records contribute separate packet/captured/wire totals and are excluded from time bars; subsecond captures occupy one bucket.
- Protocol, validated TCP/UDP destination-port, observed source-IP and observed destination-IP distributions each reconcile independently with capture packet, captured-byte and recorded wire-byte totals. Rankings are by packet count with deterministic label ties; top ten groups plus Other and unassigned rows preserve totals. Destination ports are transport-specific, port 0 is valid, and invalid/fragment-only/non-port packets have no attributed port. Senders and receivers are separate directions, each including self-addressed packets once; adding their totals together would double-count traffic.
- Fixed 120 timeline rows and existing 10,000 endpoint/group caps; additional transport-specific port groups capped at 10,000. Inconsistent summary totals fail analysis rather than displaying misleading partial counts. Values are capture-record observations, not unique traffic, throughput rates or inferred sessions.
- Test with `php tests/traffic_analytics.php`, `node tests/analytics_ui.js` and `python3 tests/http_upload.py`. PHP and HTTP tests execute in the GitHub Actions matrix; the Node test uses simple DOM doubles, not visual-browser automation.

## Packet inspector and search (M09)

- Optional exact numeric endpoint A/B IP and port filters, matching either direction with address and port bound to the same endpoint. Blank fields are wildcards; IPv4/IPv6 addresses normalize to numeric form. Protocol category is a case-insensitive exact match against the decoded category; port scope can require validated ports or IP-only headers. Port 0 is valid; non-atomic fragments and invalid transport headers cannot supply ports. ARP addresses are not treated as IP endpoints.
- Streaming selection scans every accepted packet, counts every match, and retains only the requested 50 metadata rows; pages 1–4000 cover the 200,000-record reader limit. Empty or beyond-last pages are explicitly empty. Record number and byte offset identify the classic record header or PCAPNG block start; PCAPNG section/interface, exact timestamp or untimed state, capture/wire lengths, link/network/transport status, flags, VLAN count and fixed application evidence labels are rendered. No raw data, MACs, TCP sequence numbers, domains, URLs or sensitive application content are projected.
- Source-IP and canonical IP-pair/endpoint-group buttons prepare exact filters (port scope preserved for groups); previous/next buttons prepare the page number. Nothing submits automatically. Re-select the same capture and submit to apply a new filter or page: deliberate no-persistent-capture design, no session or browser storage of capture/packet records. Without JS the fields and page input work manually. Each request reparses the full bounded capture; aggregate charts are not filtered.
- Invalid filters return HTTP 400, before analysis, and temporary files are cleaned up. The existing upload size, record count and packet size limits remain. Test with `php -d memory_limit=128M tests/packet_inspector.php`, `node tests/inspector_ui.js` and `python3 tests/http_upload.py`. Synthetic UI checks use DOM doubles, not browser rendering.

## Explainable traffic indicators (M10)

- Five fixed capture-local aggregate rules: share of valid TCP headers with RST, largest adaptive UTC time-bucket share of timed records, dominant decoded packet-category share, count of distinct validated numeric destination ports, and total captured bytes. No endpoint-level threat ranking, external baseline, packet content, network activity or attack attribution.
- Defaults (illustrative, not calibrated): 50 eligible packets minimum, 25% RST, 50% peak bucket, 90% protocol share, 50 numeric ports, 8 MiB captured bytes. Each threshold is request-local and configurable in the upload form. Minimum sample applies to ratios/port diversity; volume requires at least one record. A peak needs at least two timeline buckets. Blank/invalid/non-scalar/out-of-range submitted values are rejected with HTTP 400; omitted fields use defaults.
- Inclusive comparisons use exact integer counts; percent rounding is display-only. Evidence includes numerator/denominator or exact count, sample requirement, peak UTC start and bucket width/untimed count, and dominant category. Deterministic ties use earliest bucket or lexical category. Port diversity combines numeric destination ports across TCP and UDP and excludes missing/invalid ports, not a scan detector. Threshold-met/below-threshold/insufficient-data are observations, not severity, threat probability or an all-clear. Every rule has interpretation and false-positive caveats.
- No additional packet traversal or stored data. The rules consume the full capture aggregates, not filtered packet-inspector pages; counts reconcile before evaluation. Capture/session boundaries, duplicated records, sampling, truncation, capture placement and unknown protocols can bias results.
- Run `php tests/anomaly_rules.php` and `python3 tests/http_upload.py` for synthetic threshold, exact boundary, negative, low sample, real reader fixture and form-validation checks.

## Reports and exports (M11)

- Choose Analyze, Export JSON, Export CSV or Print-ready report on the same CSRF-protected upload form. Reports cover the entire capture, not the inspector filters or page, and use the selected anomaly thresholds. Re-select the capture for another action; no persistent capture or generated-report storage. The printable HTML uses local print CSS; use the browser's Print / Save PDF (no server-side PDF dependency). No browser print rendering has been claimed by automated tests.
- SHA-256 is computed from the verified PHP-managed capture bytes before cleanup; file length is server-observed. The identifier fingerprints bytes, not authenticity or chain of custody. The original filename is not used or included. Exact signed nanosecond bounds use decimal strings for precision.
- A single versioned aggregate projection (schema 1.0) drives JSON, CSV and printable HTML: totals, IP grouped/unassigned totals, top ten distributions plus Other/unassigned, time buckets plus untimed, full bounded decoder/application category counts, five anomaly indicators/thresholds/evidence and capture warnings/limitations. No per-packet inspector rows, raw packet bytes, MACs, names, URLs, credentials or detailed endpoint groups. Each volume distribution independently reconciles to capture totals; inconsistent data fails export.
- JSON is an attachment with fixed filename and explicit content type. CSV is a typed long-form table (JSON Pointer path, value_type, value) for exact reconstruction; formula-like strings are prefixed with an apostrophe and marked string_escaped. Remove that prefix only for reversible non-spreadsheet decoding. Import the value and path columns as text in spreadsheets to preserve long identifiers/timestamps and avoid automatic numeric conversion. CSV quotes embedded separators and quotes, with no proprietary escape mode. All reports have no-store headers; no external services or network enrichment.
- Test with `php tests/report_exports.php` and `python3 tests/http_upload.py` for capture identity, output parity, formula-like data, invalid export options, reconciliation, privacy, content types and temporary upload cleanup.

## Large-capture processing (M12)

- Request-local controls allow stricter file bytes (24–16,777,216), records (1–200,000), group count per endpoint/pair/conversation/port/type map (1–10,000), and cooperative analysis deadline (1–120 seconds). Existing hard limits, including PCAPNG block/interface limits and 256 KiB packet-record limit, remain unchanged. The web upload hard limit is still 16 MiB. A configured lower byte cap is checked after upload but before analysis. Limit breaches reject the capture, not partial totals.
- Default memory storage requires no database. Optional PDO SQLite backend stores only bounded endpoint, IP-pair and conversation aggregate rows in a randomly named private temporary directory (0700, DB file 0600). SQLite page limit 16,384 at 4 KiB (64 MiB database), 2 MiB page cache target, prepared statements and one ephemeral transaction; no durable journaling. No raw packets, payloads, upload filename, persistent index or external connection. Store is closed and directory removed in finally on success, rejection and cooperative cancellation. Abrupt process termination can leave temporary files; configure a private temp directory and an administrator-controlled stale-file cleanup policy.
- The analyzer materializes the final bounded maps for existing dashboard and report compatibility, so SQLite does not remove the need for the PHP memory cap or guarantee lower process RSS. It may trade ingestion memory for disk/CPU use. If PDO SQLite is absent, select memory mode; a requested unavailable backend is rejected. CI explicitly enables pdo_sqlite.
- Programmatic progress/cancellation: `Analyzer::analyze($path, $query, $thresholds, $options, $progress, $cancel)` accepts optional callbacks. Progress emits aggregate record/captured-byte counts at start, every 1,000 records and after complete analysis; cancellation callback returns true to abort. Deadline/cancellation checkpoints run at record/block boundaries and before/after summary. No live web progress, background job, hard preemption or reliable browser-disconnect cancellation; the synchronous browser displays completion totals. Hosting PHP time/memory/upload limits still apply and may be stricter.
- Run `php -d memory_limit=128M tests/processing_limits.php` and `php -d memory_limit=128M tests/large_capture_benchmark.php memory` / `sqlite`. Benchmark streams a synthetic 200,000-record, 10,000-endpoint, 9,999-group capture, logs elapsed milliseconds and peak PHP allocation. Measured PHP allocation excludes native allocations/RSS, fixture is synthetic, and timings are not production throughput guarantees.

- Verified synthetic benchmark results: Both backends completed 200,000 records, 10,000 endpoints and 9,999 groups from an 11,200,024-byte synthetic capture in every matrix job. Across push/PR runs, memory: 10,633–16,844 ms, peak PHP allocation 56,623,104 bytes (54 MiB); SQLite: 15,320–24,958 ms, peak PHP allocation 75,497,472 bytes (72 MiB). All used a 128 MiB PHP memory limit and emitted 202 progress callbacks. Native allocation/RSS is not measured; SQLite had higher peak PHP allocation in these tests. See [CI evidence](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/51922156190).

## Security regression (M13)

Run `php -d memory_limit=128M tests/security_regression.php` and `python3 tests/http_upload.py`. The checks use bounded synthetic local fixtures, all byte-prefixes of two small containers, temporary aggregate cleanup, form text escaping, typed CSV, independent session tokens, upload privacy and recovery. No external hosts are contacted. Passing the suite is not a guarantee of security for public deployments.
