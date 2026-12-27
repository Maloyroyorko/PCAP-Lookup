# PCAP Lookup v1.0.0-rc.1 — Release candidate

**Maloy Roy Orko | Web Security Insights**

Candidate prepared for maintainer evaluation, not a stable public release. Licensed under the [MIT License](LICENSE). No tag, GitHub Release or stable deployment is authorized by this file.

## Included

- Raw PHP 8.2+ local browser dashboard and secure temporary upload workflow.
- Streaming PCAP and PCAPNG, bounded link/network/transport header decoding and bidirectional IP conversations.
- Packet-local application signature counts, timeline and traffic distributions, filtered bounded packet-header inspector.
- Explainable aggregate indicators, SHA-256 capture identification, JSON/typed CSV/print-ready report.
- Configurable stricter limits, optional temporary SQLite aggregate storage, processing and cleanup regression tests.
- Synthetic examples, local setup guide, deterministic allowlisted ZIP builder and archive SHA-256 verification.

## Limits

16 MiB capture, 200,000 records and bounded aggregate groups; no multi-gigabyte support, live capture, reassembly, decryption, sensitive payload extraction, external requests or automatic security verdicts. Browser print is client-side. SQLite is optional and did not reduce final PHP allocation in the prior synthetic benchmark. No built-in multi-user authentication. No guarantees of real-world protocol accuracy or public-deployment security.

## Verification and release gates

See [development status](docs/development-status.md) for verified test evidence and [deployment](docs/deployment.md) for clean-install steps. Candidate CI tests do not replace manual browser/XAMPP validation, human PR review and approval to publish stable. PR #16 is merged into main with maintainer authorization; stable publication remains gated.

## Verified candidate implementation

Tested candidate commit `9383b5fd075e18bfc0d49a06c4ba67dff1645472`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52052252748) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52052257813) both **success**, 18 jobs total. Six existing Linux PHP 8.2/8.3/8.4 regression jobs plus twelve fresh extracted-install jobs (Linux and Windows PHP 8.2/8.3/8.4 across push/PR). All twelve candidate logs confirm 63 allowlisted files, deterministic ZIP, SHA-256, 39 M12 processing assertions and full loopback HTTP acceptance. All twelve produced identical SHA-256 `e3a2c0650fbfabcaf0c139d9ae94a91aa972607598805068b54e0431cd10dd21` for that commit's archive. [Candidate CI artifact](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52052252748/artifacts/17952827622) (14-day retention, not a GitHub Release).

The checksum above is specific to the tested implementation commit; rebuilding after documentation changes produces a new checksum. CI artifacts are temporary and are not stable release publication.

## MIT-licensed candidate verification

Tested commit `a57541673de76c9faff6b92c67f497be4a18dd0b`: [push CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52057305774) and [PR CI](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52057311141) both succeeded (18/18 jobs). Existing PHP 8.2/8.3/8.4 regression matrices and 12 Linux/Windows extracted-install jobs passed. All 12 candidate logs confirmed MIT license and security policy preservation, 65 allowlisted package files, and identical archive SHA-256 `432b83fa985289babd496b0975232dfbc13a9c213c017bc94cb5d87464b6eebc`. [Candidate artifact](https://github.com/Maloyroyorko/PCAP-Lookup/actions/runs/52057305774/artifacts/17955390516) (temporary CI artifact, not stable release).

Maintainer-authorized PR #16 merge is complete. Manual validation and explicit stable publication approval remain pending. The exact archive checksum changes when documentation changes.
